//! What may move an ICE leg's media path to a later nomination, per leg, and how the engine verifies
//! the probes of a leg it keys (docs/security-and-nat.md §4 layer 4, "a later nomination").
//!
//! The engine classifies each leg of a call every time the call's pipeline is set
//! ([`Engine::set_pipeline`]), which is also every time the keys of a leg can change hands: a plain leg
//! moves on its peer's media, a leg the engine keys moves only on a datagram it authenticates with
//! that leg's inbound key, and every other leg (one whose SRTP the engine relays without holding a
//! key, a seat, a takeover, a data-only association, a joined or lent leg, the plain party of a
//! bridge) follows on the hardened ICE rule alone ([`IceMoveAuthority::IceRule`]). Setting the authority
//! starts a new epoch, so a probe taken or verified under the keys of before never commits after.
//!
//! A keyed leg whose key is not installed yet (a DTLS handshake still running, an actor not yet handed
//! its leg) is on the ICE rule too, and moves to [`IceMoveAuthority::Authenticated`] on the first ICE
//! tick that finds its key ([`Engine::settle_ice_move_probes`]). Before keys exist there is no SRTP to
//! steal, and DTLS checks the fingerprint: a handshake on a path an attacker steered it to fails
//! against the signalled certificate fingerprint (RFC 5763 §5). Refusing to follow there instead
//! would strand a browser that switches pair before its handshake, whose DTLS flights from the new
//! pair the gate would drop.
//!
//! The window is short: a keyed leg moves on the ICE rule until the tick after its first key lands,
//! one tick (20 ms in the daemon) while it has waited under 30 s, and up to one second (the slow
//! poll) after that. The key-install points deliberately do not classify again:
//! the tick is the one place an awaiting leg is upgraded, so no install path can be missed. The same
//! window opens whenever a re-classification (a hold, a re-answer, a renegotiation: anything that sets
//! the pipeline) finds no key installed at that moment: the leg is back on the ICE rule until the next
//! tick finds its key. A leg still waiting is left as it is on every other tick, so its authority and
//! epoch change only when its class does.

use siphon_rtp_datapath::{Datapath, EndpointId, IceConfig, IceMoveAuthority};

use crate::dtls_bridge::IceProbeKey as ProbeKey;
use crate::ice::driver::EarlyHeld;
use crate::srtp_bridge::BridgeLeg;

use super::super::promote::party_keying::Keying;
use super::super::{Call, Engine, Party, PipelineKind};

/// The ICE ticks (20 ms each in the daemon, so 30 s) a keyed leg waiting for its first key is looked at
/// every tick; a DTLS handshake or an actor hand-over takes far less.
pub(in crate::engine) const ICE_AWAITING_KEY_TICKS: u32 = 1_500;

/// How often, in ICE ticks (1 s), a leg still waiting past [`ICE_AWAITING_KEY_TICKS`] is looked at.
pub(in crate::engine) const ICE_AWAITING_KEY_SLOW_TICKS: u32 = 50;

/// What may move `party`'s leg of a call on `kind` to a later nomination once the leg is keyed.
/// `near_secure` is whether the offerer's own transport was secure: on a relay that keys no one, that
/// is SRTP (or DTLS-SRTP) relayed end to end, which the engine cannot authenticate and whose SSRC
/// anyone can copy; on a single-leg call the engine answers or offers itself (`answer_local`,
/// `offer_local`), it is the sole party's SRTP, which the engine keys (`AttachNearSecureLeg`).
pub(in crate::engine) fn ice_move_authority(
    kind: PipelineKind,
    near_secure: bool,
    party: Party,
) -> IceMoveAuthority {
    match kind.party_keying() {
        // A crypto bridge follows the pair ICE selected for the parties it keys itself: the DTLS
        // bridge for its DTLS-keyed parties, the SDES bridge (`SrtpBridge`) for its SDES parties
        // (`kind.bridges_sdes`). Each holds the party's inbound key, so a later nomination moves
        // such a party on a frame that key authenticates (RFC 3711 §3.3 for SDES, RFC 5764 for
        // DTLS). The plain party of a bridge, and an SDES party the DTLS bridge carries on its plain
        // side (a DTLS transcrypt), has no key here to check a probe with and moves on the ICE rule.
        Some(keying) if kind.is_crypto_bridge() => {
            let bridge_keyed = match keying.of(party) {
                Keying::Dtls => true,
                Keying::Sdes => kind.bridges_sdes(),
                Keying::Plain => false,
            };
            if bridge_keyed {
                IceMoveAuthority::Authenticated
            } else {
                IceMoveAuthority::IceRule
            }
        }
        Some(keying) if keying.of(party).is_secure() => IceMoveAuthority::Authenticated,
        Some(_) => IceMoveAuthority::Media,
        None => match (kind, near_secure, party) {
            (PipelineKind::Passthrough | PipelineKind::Media, false, _) => IceMoveAuthority::Media,
            (PipelineKind::Media, true, Party::Near) => IceMoveAuthority::Authenticated,
            _ => IceMoveAuthority::IceRule,
        },
    }
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Hand an endpoint armed at offer to answer early checks back to the lite or consent path:
    /// clear the forward-only state the arming left. The engine answered its nominating checks
    /// itself, so the datapath's replay memory never saw them: when they were answered under the
    /// credentials now installed, they are seeded into it, so a replay of one is refused and the
    /// session stays open to its peer; only when more arrived than were kept does it start
    /// fail-closed. Cleared first, so parking the arming's memory cannot drop what is seeded.
    pub(in crate::engine) fn release_early_arming(
        &self,
        endpoint: EndpointId,
        held: &EarlyHeld,
        config: &IceConfig,
    ) {
        self.datapath.set_ice(endpoint, None);
        if held.local.ufrag != config.local_ufrag || held.local.pwd != config.local_pwd {
            return;
        }
        let nominations = &held.nominations;
        if nominations.overflowed {
            self.datapath.mark_ice_checks_unseen(endpoint, config);
        } else if !nominations.transactions.is_empty() {
            self.datapath
                .seed_ice_checks(endpoint, config, &nominations.transactions);
        }
    }

    /// Set `call`'s pipeline to `kind` and classify what may move each of its legs (see the module).
    /// The one way a call's pipeline changes, so no change of keying leaves a leg's authority behind.
    pub(in crate::engine) fn set_pipeline(&self, call: &mut Call, kind: PipelineKind) {
        call.pipeline = kind;
        self.classify_ice_moves(call);
    }

    /// Classify both legs of `call` as its pipeline stands (see the module).
    pub(in crate::engine) fn classify_ice_moves(&self, call: &Call) {
        for (party, endpoint) in Self::ice_legs(call) {
            self.classify_ice_leg(call, party, endpoint);
        }
    }

    /// The RTP endpoint of each leg of `call`. RTCP, video and text endpoints are not classified and
    /// stay on the default rule ([`IceMoveAuthority::IceRule`]); the audio leg is the one a later
    /// nomination's probe or media can be checked on.
    fn ice_legs(call: &Call) -> impl Iterator<Item = (Party, EndpointId)> {
        [
            Some((Party::Near, call.near.rtp.id)),
            call.far.as_ref().map(|far| (Party::Far, far.rtp.id)),
        ]
        .into_iter()
        .flatten()
    }

    /// Whether `party`'s leg of `call` would be keyed (put on the probe) if classified now, but its key
    /// is not installed yet: whether classifying it again would change nothing.
    fn awaits_key(&self, call: &Call, party: Party, endpoint: EndpointId) -> bool {
        ice_move_authority(call.pipeline, call.near_secure, party)
            == IceMoveAuthority::Authenticated
            && !self
                .call_probe_key(call, party, endpoint)
                .is_some_and(|key| key.is_keyed())
    }

    /// Classify one leg: a keyed leg whose key is not installed yet stays on the ICE rule and is
    /// remembered, to be classified again once it is: a keyed leg moves on the ICE rule until the tick
    /// after its first key lands (one tick under 30 s of waiting, up to one second after that, the slow
    /// poll), and so does one a re-classification finds with no
    /// key installed at that moment. Returns whether it waits for its key.
    fn classify_ice_leg(&self, call: &Call, party: Party, endpoint: EndpointId) -> bool {
        let awaiting = self.awaits_key(call, party, endpoint);
        let mut authority = ice_move_authority(call.pipeline, call.near_secure, party);
        if awaiting {
            authority = IceMoveAuthority::IceRule;
            self.ice_awaiting_keys.entry(endpoint).or_insert(0);
        } else {
            self.ice_awaiting_keys.remove(&endpoint);
        }
        self.datapath.set_ice_move_authority(endpoint, authority);
        awaiting
    }

    /// Classify again each keyed leg that was waiting for its first key and now has it; a leg whose
    /// call has gone is forgotten. A leg still waiting keeps its authority untouched: setting it again
    /// would start a new epoch and drop the leg's standing proposal every tick. One waiting longer than
    /// [`ICE_AWAITING_KEY_TICKS`] (a handshake that stalled) is looked at once every
    /// [`ICE_AWAITING_KEY_SLOW_TICKS`] from then on, until its key lands or its call goes.
    fn classify_awaiting_keys(&self) {
        if self.ice_awaiting_keys.is_empty() {
            return;
        }
        let waiting: Vec<EndpointId> = self
            .ice_awaiting_keys
            .iter_mut()
            .filter_map(|mut entry| {
                let waited = *entry.value();
                *entry.value_mut() = waited.saturating_add(1);
                (waited < ICE_AWAITING_KEY_TICKS || waited % ICE_AWAITING_KEY_SLOW_TICKS == 0)
                    .then_some(*entry.key())
            })
            .collect();
        for endpoint in waiting {
            let call = self
                .endpoint_calls
                .get(&endpoint)
                .map(|call_id| call_id.value().clone())
                .and_then(|call_id| self.calls.get(&call_id));
            let leg = call.as_ref().and_then(|call| {
                Self::ice_legs(call).find(|(_, leg_endpoint)| *leg_endpoint == endpoint)
            });
            match (call, leg) {
                (Some(call), Some((party, _))) => {
                    if self.awaits_key(&call, party, endpoint) {
                        continue;
                    }
                    if !self.classify_ice_leg(&call, party, endpoint) {
                        tracing::debug!(
                            target: "siphon_rtp::ice",
                            ?endpoint,
                            "keyed ICE leg's first key installed: later nominations now need a probe"
                        );
                    }
                }
                _ => {
                    self.ice_awaiting_keys.remove(&endpoint);
                }
            }
        }
    }

    /// Verify and settle every probe the datapath copied since the last tick, after moving each keyed
    /// leg whose first key has been installed onto the probe. A probe on an endpoint whose key the
    /// engine does not hold (a handshake still running, a leg gone) settles as unauthenticated, which
    /// frees the next datagram from the source to probe again.
    pub(in crate::engine) fn settle_ice_move_probes(&self) {
        self.classify_awaiting_keys();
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

    /// The inbound key of `endpoint`, from whichever owner holds it (see [`Self::call_probe_key`]).
    fn ice_probe_key(&self, endpoint: EndpointId) -> Option<ProbeKey> {
        if let Some(key) = self.dtls_bridge().ice_probe_key(endpoint) {
            return Some(key);
        }
        let call_id = self.endpoint_calls.get(&endpoint)?.value().clone();
        let call = self.calls.get(&call_id)?;
        let (party, _) = Self::ice_legs(&call).find(|(_, leg)| *leg == endpoint)?;
        self.call_probe_key(&call, party, endpoint)
    }

    /// The inbound key of `party`'s leg of `call` on `endpoint`, from whichever owner holds it: its
    /// DTLS association, the media actor of its call, or the call itself for a single-leg call keyed
    /// from the SDP (`near_secure_key`). Reads no engine map but `endpoint_calls` and the owners', so
    /// it can run while the caller holds the call.
    fn call_probe_key(&self, call: &Call, party: Party, endpoint: EndpointId) -> Option<ProbeKey> {
        if let Some(key) = self.dtls_bridge().ice_probe_key(endpoint) {
            return Some(key);
        }
        let (near, far) = self
            .endpoint_calls
            .get(&endpoint)
            .map_or((None, None), |call_id| {
                self.media.secure_legs(call_id.value())
            });
        match party {
            Party::Near => near.or_else(|| call.near_secure_key.as_ref().map(|key| key.0.clone())),
            Party::Far => far,
        }
        // An SDES party the SDES bridge relays: the contexts its flow on this endpoint decrypts with.
        .or_else(|| {
            self.bridge.party_leg(
                endpoint,
                match party {
                    Party::Near => BridgeLeg::Near,
                    Party::Far => BridgeLeg::Far,
                },
            )
        })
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

    /// A crypto bridge moves by probe the parties whose key it holds and follows the selected pair
    /// for: its DTLS parties, and the SDES parties of the SDES bridge. The plain party of a bridge, and
    /// an SDES party the DTLS bridge carries on its plain side, move on the ICE rule.
    #[test]
    fn on_a_crypto_bridge_only_a_party_it_keys_moves_by_probe() {
        for (kind, party) in [
            (PipelineKind::Dtls, Party::Far),
            (PipelineKind::DtlsOfferer, Party::Near),
            (PipelineKind::DtlsBoth, Party::Near),
            (PipelineKind::DtlsBoth, Party::Far),
            (PipelineKind::DtlsOffererTranscrypt, Party::Near),
            (PipelineKind::DtlsTranscrypt, Party::Far),
            (PipelineKind::Srtp, Party::Far),
            (PipelineKind::SrtpOfferer, Party::Near),
            (PipelineKind::SrtpTranscrypt, Party::Near),
            (PipelineKind::SrtpTranscrypt, Party::Far),
        ] {
            assert_eq!(
                ice_move_authority(kind, true, party),
                IceMoveAuthority::Authenticated,
                "{kind:?} {party:?}"
            );
        }
        for (kind, party) in [
            (PipelineKind::Srtp, Party::Near),
            (PipelineKind::SrtpOfferer, Party::Far),
            (PipelineKind::Dtls, Party::Near),
            (PipelineKind::DtlsOfferer, Party::Far),
            (PipelineKind::DtlsOffererTranscrypt, Party::Far),
            (PipelineKind::DtlsTranscrypt, Party::Near),
        ] {
            assert_eq!(
                ice_move_authority(kind, true, party),
                IceMoveAuthority::IceRule,
                "{kind:?} {party:?}"
            );
        }
    }

    #[test]
    fn srtp_relayed_end_to_end_follows_the_ice_rule_while_the_same_relay_in_the_clear_moves_on_media(
    ) {
        for kind in [PipelineKind::Passthrough, PipelineKind::Media] {
            assert_eq!(
                ice_move_authority(kind, false, Party::Near),
                IceMoveAuthority::Media,
                "{kind:?} in the clear"
            );
        }
        assert_eq!(
            ice_move_authority(PipelineKind::Passthrough, true, Party::Near),
            IceMoveAuthority::IceRule
        );
        assert_eq!(
            ice_move_authority(PipelineKind::Passthrough, true, Party::Far),
            IceMoveAuthority::IceRule
        );
    }

    /// `answer_local` and `offer_local` key their sole party's SRTP themselves (`AttachNearSecureLeg`):
    /// that leg moves on a probe its key authenticates, not on the ICE rule of a relayed one.
    #[test]
    fn a_secure_single_leg_call_the_engine_keys_moves_only_on_an_authenticated_probe() {
        assert_eq!(
            ice_move_authority(PipelineKind::Media, true, Party::Near),
            IceMoveAuthority::Authenticated
        );
        assert_eq!(
            ice_move_authority(PipelineKind::Media, true, Party::Far),
            IceMoveAuthority::IceRule
        );
    }

    #[test]
    fn a_leg_the_engine_does_not_carry_itself_follows_the_ice_rule() {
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
                    IceMoveAuthority::IceRule,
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
