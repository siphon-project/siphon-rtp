//! What may move an ICE leg's media path to a later nomination, per leg, and how the engine verifies
//! the probes of a leg it keys (docs/security-and-nat.md §4 layer 4, "a later nomination").
//!
//! The datapath refuses every move on an endpoint the engine has not classified. The engine
//! classifies each leg of a call every time the call's pipeline is set ([`Engine::set_pipeline`]),
//! which is also every time the keys of a leg can change hands: a plain leg moves on its peer's media,
//! a leg the engine keys moves only on a datagram it authenticates with that leg's inbound key, and
//! every other leg (one whose SRTP the engine relays without holding a key, a seat, a takeover, a
//! data-only association, a joined or lent leg) stays where it is. Setting the authority starts a new
//! epoch, so a probe taken or verified under the keys of before never commits after.

use siphon_rtp_datapath::{Datapath, EndpointId, IceMoveAuthority};

use crate::dtls_bridge::IceProbeKey as ProbeKey;

use super::super::{Call, Engine, Party, PipelineKind};

/// What may move `party`'s leg of a call on `kind` to a later nomination. `near_secure` is whether
/// the offerer's own transport was secure: on a kind that keys no one, that is SRTP (or DTLS-SRTP)
/// relayed end to end, which the engine cannot authenticate and whose SSRC anyone can copy.
pub(in crate::engine) fn ice_move_authority(
    kind: PipelineKind,
    near_secure: bool,
    party: Party,
) -> IceMoveAuthority {
    match kind.party_keying() {
        // A crypto bridge sends each party's media where it was signalled; only the DTLS bridge
        // follows the pair ICE selected, so only its DTLS-keyed parties can be moved.
        Some(keying) if kind.is_crypto_bridge() => {
            if keying.of(party).is_dtls() {
                IceMoveAuthority::Authenticated
            } else {
                IceMoveAuthority::Refused
            }
        }
        Some(keying) if keying.of(party).is_secure() => IceMoveAuthority::Authenticated,
        Some(_) => IceMoveAuthority::Media,
        None => match kind {
            PipelineKind::Passthrough | PipelineKind::Media if !near_secure => {
                IceMoveAuthority::Media
            }
            _ => IceMoveAuthority::Refused,
        },
    }
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Set `call`'s pipeline to `kind` and classify what may move each of its legs (see the module).
    /// The one way a call's pipeline changes, so no change of keying leaves a leg's authority behind.
    pub(in crate::engine) fn set_pipeline(&self, call: &mut Call, kind: PipelineKind) {
        call.pipeline = kind;
        self.classify_ice_moves(call);
    }

    /// Classify both legs of `call` as its pipeline stands (see the module).
    pub(in crate::engine) fn classify_ice_moves(&self, call: &Call) {
        let legs = [
            Some((Party::Near, call.near.rtp.id)),
            call.far.as_ref().map(|far| (Party::Far, far.rtp.id)),
        ];
        for (party, endpoint) in legs.into_iter().flatten() {
            let authority = ice_move_authority(call.pipeline, call.near_secure, party);
            self.datapath.set_ice_move_authority(endpoint, authority);
        }
    }

    /// Verify and settle every probe the datapath copied since the last tick. A probe on an endpoint
    /// whose key the engine does not hold (a handshake still running, a leg gone) settles as
    /// unauthenticated, which frees the next datagram from the source to probe again.
    pub(in crate::engine) fn settle_ice_move_probes(&self) {
        for probe in self.datapath.take_ice_move_probes() {
            let committed = match self.ice_probe_key(probe.endpoint) {
                Some(key) => key.settle(&self.datapath, &probe),
                None => self.datapath.settle_ice_move_probe(&probe, false),
            };
            tracing::debug!(
                target: "siphon_rtp::ice",
                endpoint = ?probe.endpoint, source = %probe.source, committed,
                "later ICE nomination probe settled"
            );
        }
    }

    /// The inbound key of `endpoint`, from whichever owner holds it: its DTLS association or the media
    /// actor of its call. (No SDES bridge party is ever `Authenticated`: see [`ice_move_authority`].)
    fn ice_probe_key(&self, endpoint: EndpointId) -> Option<ProbeKey> {
        if let Some(key) = self.dtls_bridge().ice_probe_key(endpoint) {
            return Some(key);
        }
        let call_id = self.endpoint_calls.get(&endpoint)?.value().clone();
        let party = self.calls.get(&call_id).and_then(|call| {
            if call.near.rtp.id == endpoint {
                Some(Party::Near)
            } else {
                call.far
                    .as_ref()
                    .is_some_and(|far| far.rtp.id == endpoint)
                    .then_some(Party::Far)
            }
        })?;
        let (near, far) = self.media.secure_legs(&call_id);
        match party {
            Party::Near => near,
            Party::Far => far,
        }
        .map(ProbeKey::Leg)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_keyed_party_moves_only_on_an_authenticated_probe_and_its_plain_peer_on_media() {
        for kind in [PipelineKind::SrtpMedia, PipelineKind::DtlsMedia] {
            assert_eq!(
                ice_move_authority(kind, false, Party::Far),
                IceMoveAuthority::Authenticated,
                "{kind:?}"
            );
            assert_eq!(
                ice_move_authority(kind, false, Party::Near),
                IceMoveAuthority::Media,
                "{kind:?}"
            );
        }
        for kind in [
            PipelineKind::DtlsBothMedia,
            PipelineKind::SrtpTranscryptMedia,
        ] {
            for party in [Party::Near, Party::Far] {
                assert_eq!(
                    ice_move_authority(kind, true, party),
                    IceMoveAuthority::Authenticated,
                    "{kind:?} {party:?}"
                );
            }
        }
    }

    /// A crypto bridge sends to the signalled address; the DTLS bridge alone follows the selected
    /// pair, so its DTLS parties move and every other party of a bridge stays.
    #[test]
    fn on_a_crypto_bridge_only_a_dtls_party_moves() {
        for (kind, party) in [
            (PipelineKind::Dtls, Party::Far),
            (PipelineKind::DtlsOfferer, Party::Near),
            (PipelineKind::DtlsBoth, Party::Near),
            (PipelineKind::DtlsBoth, Party::Far),
            (PipelineKind::DtlsOffererTranscrypt, Party::Near),
            (PipelineKind::DtlsTranscrypt, Party::Far),
        ] {
            assert_eq!(
                ice_move_authority(kind, true, party),
                IceMoveAuthority::Authenticated,
                "{kind:?} {party:?}"
            );
        }
        for (kind, party) in [
            (PipelineKind::Srtp, Party::Far),
            (PipelineKind::Srtp, Party::Near),
            (PipelineKind::SrtpOfferer, Party::Near),
            (PipelineKind::SrtpTranscrypt, Party::Near),
            (PipelineKind::Dtls, Party::Near),
            (PipelineKind::DtlsOfferer, Party::Far),
            (PipelineKind::DtlsOffererTranscrypt, Party::Far),
            (PipelineKind::DtlsTranscrypt, Party::Near),
        ] {
            assert_eq!(
                ice_move_authority(kind, true, party),
                IceMoveAuthority::Refused,
                "{kind:?} {party:?}"
            );
        }
    }

    #[test]
    fn srtp_relayed_end_to_end_is_never_moved_while_the_same_relay_in_the_clear_is() {
        for kind in [PipelineKind::Passthrough, PipelineKind::Media] {
            assert_eq!(
                ice_move_authority(kind, false, Party::Near),
                IceMoveAuthority::Media,
                "{kind:?} in the clear"
            );
        }
        assert_eq!(
            ice_move_authority(PipelineKind::Passthrough, true, Party::Near),
            IceMoveAuthority::Refused
        );
        assert_eq!(
            ice_move_authority(PipelineKind::Passthrough, true, Party::Far),
            IceMoveAuthority::Refused
        );
    }

    #[test]
    fn a_leg_the_engine_does_not_carry_itself_stays_where_it_is() {
        for kind in [
            PipelineKind::Ws,
            PipelineKind::Seated,
            PipelineKind::DataOnly,
            PipelineKind::Joined,
            PipelineKind::Lent,
        ] {
            for party in [Party::Near, Party::Far] {
                assert_eq!(
                    ice_move_authority(kind, false, party),
                    IceMoveAuthority::Refused,
                    "{kind:?} {party:?}"
                );
            }
        }
    }

    /// Every pipeline change goes through [`Engine::set_pipeline`], or a leg keeps the authority of the
    /// keys it had before. `record_seat` is the one writer outside it, and its caller classifies.
    #[test]
    fn no_pipeline_is_set_without_classifying_its_legs() {
        fn sources(dir: &std::path::Path, found: &mut Vec<std::path::PathBuf>) {
            for entry in std::fs::read_dir(dir).expect("read source dir") {
                let path = entry.expect("dir entry").path();
                if path.is_dir() {
                    sources(&path, found);
                } else if path.extension().is_some_and(|extension| extension == "rs") {
                    found.push(path);
                }
            }
        }
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut files = Vec::new();
        sources(&root, &mut files);
        let mut writers = Vec::new();
        for file in files {
            // A `tests` module and everything under it is compiled for tests only.
            if file
                .strip_prefix(&root)
                .expect("under src")
                .iter()
                .any(|part| part == "tests" || part == "tests.rs")
            {
                continue;
            }
            let text = std::fs::read_to_string(&file).expect("read source");
            // A test module in its own file opens with `#![cfg(test)]`; inline tests follow the last
            // `#[cfg(test)]`, as the size gate counts them.
            if text.trim_start().starts_with("#![cfg(test)]") {
                continue;
            }
            let production = &text[..text.rfind("#[cfg(test)]").unwrap_or(text.len())];
            for line in production.lines() {
                let line = line.trim();
                if line.contains(".pipeline = ") || line.contains("&mut call.pipeline") {
                    writers.push(format!("{}: {line}", file.display()));
                }
            }
        }
        let allowed = |writer: &String| {
            writer.ends_with("call.pipeline = kind;")
                || writer.ends_with("call.pipeline = PipelineKind::Seated;")
        };
        assert_eq!(writers.len(), 2, "{writers:#?}");
        assert!(writers.iter().all(allowed), "{writers:#?}");
    }
}
