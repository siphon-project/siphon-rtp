//! The actor's side of holding a call's DTLS parties, one party at a time.
//!
//! Each DTLS party's association stays on its own leg's endpoint; what moves into the actor on a hold
//! is that association's `SecureLeg`, the very object (master key, rollover counter, replay window,
//! SRTCP index), keyed into the actor's directions for that party alone (RFC 3711 §3.3.1, RFC 5764
//! §4.2). These helpers take a list of parties, so a call keyed by DTLS on both legs hands over both
//! legs exactly as a one-association call hands over its one, and a rebuilt actor takes back every
//! retained leg, never a fresh one.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use siphon_rtp_datapath::{Datapath, EndpointId};
use siphon_rtp_srtp::leg::SecureLeg;

use crate::egress_track::LastForwarded;
use crate::media_pipeline::{HeldEgress, HeldResume, HeldTaps, MediaCall, MediaControl};

use super::super::{Engine, Party};
use super::party_keying::{dtls_parties, PartyKeying};
use super::secure_hold::HeldDirections;

/// A DTLS party's leg, as the actor is handed it.
pub(in crate::engine) type DtlsLeg = (Party, Arc<Mutex<SecureLeg>>);

/// What a bridge leaves the actor for one party when it lets the call go.
#[derive(Default)]
pub(super) struct HeldSide {
    /// The last packet the bridge forwarded toward this party, which the actor continues.
    pub(super) last_toward: Option<LastForwarded>,
    /// The taps on the flow this party sends into.
    pub(super) taps: HeldTaps,
    /// Where RTCP toward this party goes when it keeps RTCP on a port of its own (RFC 5761 §5.1.1).
    pub(super) rtcp: Option<(EndpointId, SocketAddr)>,
}

/// How the actor resumes a held call from what the bridge left each party: the stream toward each
/// continues the bridge's (RFC 3550 §5.1), toward where the party is now. The gate stays shut until
/// the parties' DTLS legs arrive, which lift it themselves.
pub(super) fn held_resume(
    directions: &HeldDirections,
    near: HeldSide,
    far: HeldSide,
) -> HeldResume {
    HeldResume {
        toward_a: HeldEgress {
            last: near.last_toward,
            destination: Some(directions.near_dst),
            rtcp: near.rtcp,
            ..HeldEgress::default()
        },
        toward_b: HeldEgress {
            last: far.last_toward,
            destination: Some(directions.far_dst),
            rtcp: far.rtcp,
            ..HeldEgress::default()
        },
        taps_a: near.taps,
        taps_b: far.taps,
        ungate: false,
    }
}

/// Register `call` inert for a hold whose DTLS `parties` key it once it resumes
/// ([`MediaCall::gated_for_hold`]).
pub(super) fn gated_for_held_dtls(call: MediaCall, parties: &[Party]) -> MediaCall {
    call.gated_for_held_keys(
        parties.contains(&Party::Near),
        parties.contains(&Party::Far),
    )
}

/// The controls that resume a held actor and then key it, one control per DTLS party, each keying
/// that party's directions only.
pub(super) fn held_dtls_controls(resume: HeldResume, legs: &[DtlsLeg]) -> Vec<MediaControl> {
    std::iter::once(MediaControl::ResumeHeld(Box::new(resume)))
        .chain(
            legs.iter()
                .map(|(party, leg)| party.attach_dtls_leg(leg.clone())),
        )
        .collect()
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Resume a held actor and hand it every DTLS party's leg. `false` as soon as the actor cannot be
    /// reached, which the caller undoes.
    pub(super) fn deliver_held_dtls(
        &self,
        call_id: &str,
        resume: HeldResume,
        legs: &[DtlsLeg],
    ) -> bool {
        held_dtls_controls(resume, legs)
            .into_iter()
            .all(|control| self.media.control(call_id, control))
    }

    /// The leg each DTLS party's association retained when the call was held, for an actor rebuilt
    /// from them: the live objects, never new ones. Fails, naming the party, when any is missing.
    pub(super) fn retained_dtls_legs(
        &self,
        keying: PartyKeying,
        endpoints: (EndpointId, EndpointId),
    ) -> Result<Vec<DtlsLeg>, String> {
        let dtls = self.dtls_bridge();
        dtls_parties(keying, endpoints, (None, None))
            .map(|party| {
                dtls.retained(party.endpoint)
                    .map(|leg| (party.party, leg))
                    .ok_or_else(|| {
                        format!(
                            "the {} party's DTLS leg is no longer retained",
                            party.party.label()
                        )
                    })
            })
            .collect()
    }

    /// Take each DTLS party's leg back from the stopped actor, for its association. Every leg is
    /// checked to be retained before any is taken, so a missing one changes nothing.
    pub(super) fn take_retained_dtls_legs(
        &self,
        keying: PartyKeying,
        endpoints: (EndpointId, EndpointId),
    ) -> Result<Vec<(Party, SecureLeg)>, String> {
        let present = self.retained_dtls_legs(keying, endpoints)?;
        let dtls = self.dtls_bridge();
        dtls_parties(keying, endpoints, (None, None))
            .zip(present)
            .map(|(party, _)| {
                dtls.take_retained(party.endpoint)
                    .as_ref()
                    .and_then(super::secure_release::take_leg)
                    .map(|leg| (party.party, leg))
                    .ok_or_else(|| {
                        format!(
                            "the {} party's DTLS leg is no longer retained",
                            party.party.label()
                        )
                    })
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::egress_track::StreamPosition;
    use crate::engine::promote::party_keying::Keying;
    use siphon_rtp_datapath::SourceFilter;
    use siphon_rtp_srtp::sdes::SrtpKeyMaterial;

    fn leg(byte: u8) -> Arc<Mutex<SecureLeg>> {
        let key = SrtpKeyMaterial::from_inline_bytes(&[byte; 30]).expect("key");
        Arc::new(Mutex::new(SecureLeg::new(&key, &key)))
    }

    fn directions() -> HeldDirections {
        HeldDirections {
            near_gate: SourceFilter::Any,
            far_gate: SourceFilter::Any,
            near_dst: "192.0.2.1:4000".parse().expect("near"),
            far_dst: "192.0.2.2:5000".parse().expect("far"),
        }
    }

    fn last(sequence: u16) -> LastForwarded {
        LastForwarded {
            position: StreamPosition {
                ssrc: 0x1234_5678,
                sequence,
                cycles: 0,
                timestamp: u32::from(sequence) * 160,
            },
            at: std::time::Instant::now(),
        }
    }

    #[test]
    fn each_party_resumes_the_stream_toward_it_at_its_own_destination() {
        let rtcp: (EndpointId, SocketAddr) =
            (EndpointId(7), "192.0.2.1:4001".parse().expect("rtcp"));
        let resume = held_resume(
            &directions(),
            HeldSide {
                last_toward: Some(last(10)),
                rtcp: Some(rtcp),
                ..HeldSide::default()
            },
            HeldSide {
                last_toward: Some(last(20)),
                ..HeldSide::default()
            },
        );
        assert_eq!(
            resume.toward_a.last.map(|last| last.position.sequence),
            Some(10)
        );
        assert_eq!(
            resume.toward_b.last.map(|last| last.position.sequence),
            Some(20)
        );
        assert_eq!(resume.toward_a.destination, Some(directions().near_dst));
        assert_eq!(resume.toward_b.destination, Some(directions().far_dst));
        assert_eq!(resume.toward_a.rtcp, Some(rtcp));
        assert_eq!(resume.toward_b.rtcp, None);
        assert!(!resume.ungate, "the DTLS legs lift the gate themselves");
    }

    #[test]
    fn both_dtls_parties_are_keyed_each_on_its_own_side_after_the_resume() {
        let (near_leg, far_leg) = (leg(1), leg(2));
        let both = PartyKeying {
            near: Keying::Dtls,
            far: Keying::Dtls,
        };
        let legs: Vec<DtlsLeg> = both
            .dtls_parties()
            .map(|party| match party {
                Party::Near => (party, near_leg.clone()),
                Party::Far => (party, far_leg.clone()),
            })
            .collect();
        let controls = held_dtls_controls(
            held_resume(&directions(), HeldSide::default(), HeldSide::default()),
            &legs,
        );
        assert_eq!(controls.len(), 3);
        assert!(matches!(controls[0], MediaControl::ResumeHeld(_)));
        // The very objects, moved, never rebuilt.
        match &controls[1] {
            MediaControl::AttachCallerSecureLeg { leg } => assert!(Arc::ptr_eq(leg, &near_leg)),
            _ => panic!("A's leg keys the caller's side"),
        }
        match &controls[2] {
            MediaControl::AttachSecureLeg { leg } => assert!(Arc::ptr_eq(leg, &far_leg)),
            _ => panic!("B's leg keys the callee's side"),
        }
    }

    #[test]
    fn a_one_association_call_is_keyed_once_on_its_dtls_side() {
        let only = leg(3);
        let controls = held_dtls_controls(
            held_resume(&directions(), HeldSide::default(), HeldSide::default()),
            &[(Party::Near, only.clone())],
        );
        assert_eq!(controls.len(), 2);
        assert!(matches!(
            &controls[1],
            MediaControl::AttachCallerSecureLeg { leg } if Arc::ptr_eq(leg, &only)
        ));
    }

    #[test]
    fn a_held_call_with_two_dtls_parties_opens_only_once_both_are_keyed() {
        // The controls arrive one by one on the actor's mailbox, media in between: the first key
        // alone must open neither direction, as each faces the other, still unkeyed, party
        // (RFC 5764 §4.2).
        let (near_leg, far_leg) = (leg(1), leg(2));
        let mut call = gated_for_held_dtls(
            crate::media_pipeline::test_call(),
            &[Party::Near, Party::Far],
        );
        call.resume_held(held_resume(
            &directions(),
            HeldSide::default(),
            HeldSide::default(),
        ));
        assert_eq!(call.gated(), (true, true), "the resume alone opens nothing");
        call.attach_caller_secure_leg(near_leg);
        assert_eq!(
            call.gated(),
            (true, true),
            "A's key alone opens neither direction"
        );
        call.attach_secure_leg(far_leg);
        assert_eq!(
            call.gated(),
            (false, false),
            "both keys open both directions"
        );
    }

    #[test]
    fn a_held_call_with_one_dtls_party_opens_on_its_key() {
        let only = leg(3);
        let mut call = gated_for_held_dtls(crate::media_pipeline::test_call(), &[Party::Far]);
        call.resume_held(held_resume(
            &directions(),
            HeldSide::default(),
            HeldSide::default(),
        ));
        assert_eq!(call.gated(), (true, true));
        call.attach_secure_leg(only);
        assert_eq!(call.gated(), (false, false));
    }
}
