//! Holding a call relayed between two DTLS associations (`PipelineKind::DtlsBoth`) in the decoding
//! media actor, and releasing it back to its bridge.
//!
//! The bridge relays each party's SRTP from one association to the other without decoding it, so
//! nothing that needs the audio (a split, a prompt, a seat) can attach to it. Holding it moves both
//! parties' media into one [`MediaCall`] actor, which is what the call would have been as
//! `DtlsBothMedia`, **without a new handshake on either leg and without rebuilding any crypto
//! state**: each association stays on its own endpoint (RFC 8842 §5.5), and the actor takes each
//! association's very `SecureLeg` (master key, rollover counter, replay window, SRTCP index; RFC 3711
//! §3.3.1), keyed into that party's directions alone (RFC 5764 §4.2). Each stream toward a party
//! continues under the SSRC and numbering the bridge last sent it (RFC 3550 §5.1).
//!
//! The actor is registered **before** the bridge lets go and starts gated, so neither endpoint is ever
//! without an owner; releasing stops the actor first and then turns both pipeline flows back into
//! relaying ones around the same two legs, each stream carrying on from the actor's last packet.

use siphon_rtp_datapath::{Datapath, EndpointId};

use crate::dtls_bridge::both_hold::{BothLegGiveBack, BothLegHeld, BothLegView};
use crate::dtls_bridge::{KeyWait, KeyedParty, PipelineTarget};
use crate::media_pipeline::{HeldTaps, MediaControl};

use super::super::{Engine, Leg, Party, PipelineKind};
use super::held_parties::{gated_for_held_dtls, held_resume, HeldSide};
use super::secure_hold::{HeldDirections, HoldInputs, SecureHold};

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Move a `DtlsBoth` call's media into a decoding actor keyed with both parties' legs. Nothing is
    /// changed when this fails. The caller records what the move is for: a hold remembers the bridge
    /// it goes back to, a seat does not go back.
    pub(super) async fn move_dtls_both_to_actor(
        &self,
        call_id: &str,
        inputs: &HoldInputs,
    ) -> Result<(), String> {
        let (near, far) = (inputs.near, inputs.far);
        let dtls = self.dtls_bridge();
        // RFC 5764 §4.2: each party's leg exists only once its handshake completes. A hold that
        // arrives while either runs waits for it (bounded) rather than refusing.
        for endpoint in [near.rtp.id, far.rtp.id] {
            if self.await_dtls_key(endpoint).await != KeyWait::Keyed
                && !self.calls.contains_key(call_id)
            {
                return Err("call no longer exists".to_string());
            }
        }
        let (near_view, far_view, directions) = self
            .dtls_both_hold_plan(inputs)
            .map_err(|(_, reason)| reason)?;
        // Both parties are keyed by the controls that follow the resume, one at a time: the call
        // opens on the second (RFC 5764 §4.2), never on the first.
        let call = gated_for_held_dtls(
            self.held_media_call(call_id, inputs, &directions, true)?
                .with_app_events(self.call_app_queue(call_id)),
            &[Party::Near, Party::Far],
        );
        self.media
            .register(call, self.datapath.clone(), self.event_sink(inputs.owner));
        let target = |party: KeyedParty| PipelineTarget::Call {
            media: self.media.clone(),
            call_id: call_id.to_string(),
            party,
        };
        let held = dtls.hold_both(
            (near.rtp.id, far.rtp.id),
            (target(KeyedParty::Caller), target(KeyedParty::Callee)),
        );
        let (near_held, far_held) = match held {
            Ok(held) => held,
            Err(reason) => {
                self.media.stop(call_id).await;
                return Err(reason.to_string());
            }
        };
        let BothLegHeld {
            leg: near_leg,
            toward: toward_near,
            taps: near_taps,
        } = near_held;
        let BothLegHeld {
            leg: far_leg,
            toward: toward_far,
            taps: far_taps,
        } = far_held;
        let resume = held_resume(
            &directions,
            HeldSide {
                last_toward: toward_near,
                taps: near_taps,
                rtcp: None,
            },
            HeldSide {
                last_toward: toward_far,
                taps: far_taps,
                rtcp: None,
            },
        );
        // Each key follows the resume and lifts its own party's gate.
        let legs = [(Party::Near, near_leg), (Party::Far, far_leg)];
        if !self.deliver_held_dtls(call_id, resume, &legs) {
            // Hand both legs back to the bridge they came from; nothing was sent, so no stream moved.
            self.media.stop(call_id).await;
            if let Err(reason) = self.give_dtls_both_back(call_id, (near, far), None, false) {
                tracing::error!(target: "siphon_rtp::media", call_id, reason, "DTLS legs restore failed");
            }
            return Err("media actor unavailable".to_string());
        }
        // An ICE leg follows the pair its agent selected (RFC 8445 §8.1.1).
        for (leg, view) in [(near, near_view), (far, far_view)] {
            if let Some(selected) = view
                .destination
                .filter(|_| self.datapath.watch_ice_validated(leg.rtp.id).is_some())
            {
                self.media.control(
                    call_id,
                    MediaControl::IceSelected {
                        endpoint: leg.rtp.id,
                        remote: selected,
                    },
                );
            }
        }
        Ok(())
    }

    /// What holding a `DtlsBoth` call needs from its two legs, read without changing anything: each
    /// leg as the bridge relays it, and where each party is now. The refusal is a `join_leg` token
    /// and the reason: a leg that is not keyed or has no destination yet is `dtls-pending`.
    fn dtls_both_hold_plan(
        &self,
        inputs: &HoldInputs,
    ) -> Result<(BothLegView, BothLegView, HeldDirections), (&'static str, String)> {
        let (near, far) = (inputs.near, inputs.far);
        let (near_view, far_view) = self
            .dtls_bridge()
            .hold_both_view(near.rtp.id, far.rtp.id)
            .map_err(|reason| ("dtls-pending", reason.to_string()))?;
        let destination = |view: Option<std::net::SocketAddr>, leg: &Leg| {
            view.or(leg.remote_rtp).ok_or_else(|| {
                (
                    "dtls-pending",
                    "a DTLS leg has no destination yet".to_string(),
                )
            })
        };
        let directions = HeldDirections {
            near_gate: near_view.gate,
            far_gate: far_view.gate,
            near_dst: destination(near_view.destination, &near)?,
            far_dst: destination(far_view.destination, &far)?,
        };
        Ok((near_view, far_view, directions))
    }

    /// Why moving the `DtlsBoth` call `call_id` into the decoding actor would refuse, as a
    /// `join_leg` token and reason, decided without changing anything: a join runs this while both
    /// calls still relay, so a host that is a bridge between two associations is never left stopped
    /// by a refusal found after the lender was surrendered. The moves that can still fail then
    /// (the actor going away, a concurrent teardown) are not decidable here.
    pub(in crate::engine) fn dtls_both_join_refusal(
        &self,
        call_id: &str,
    ) -> Option<(&'static str, String)> {
        let inputs = match self.hold_inputs(call_id) {
            Ok(inputs) => inputs,
            Err(reason) => return Some(("busy", reason)),
        };
        let (_, _, directions) = match self.dtls_both_hold_plan(&inputs) {
            Ok(plan) => plan,
            Err(refusal) => return Some(refusal),
        };
        self.held_media_call(call_id, &inputs, &directions, true)
            .err()
            .map(|reason| ("no-transcode", reason))
    }

    /// Move a `DtlsBoth` call into the decoding actor for good, as the media twin it would have
    /// been (`PipelineKind::DtlsBothMedia`): what a conference seat takes one party's leg out of.
    pub(in crate::engine) async fn dtls_both_into_actor(
        &self,
        call_id: &str,
    ) -> Result<(), String> {
        let inputs = self.hold_inputs(call_id)?;
        self.move_dtls_both_to_actor(call_id, &inputs).await?;
        if let Some(mut call) = self.calls.get_mut(call_id) {
            self.set_pipeline(&mut call, PipelineKind::DtlsBothMedia);
        }
        Ok(())
    }

    /// Hold a `DtlsBoth` call in the decoding actor ([`Self::move_dtls_both_to_actor`]) and remember
    /// the bridge it goes back to.
    pub(super) async fn hold_dtls_both(
        &self,
        call_id: &str,
        inputs: HoldInputs,
    ) -> Result<(), String> {
        self.move_dtls_both_to_actor(call_id, &inputs).await?;
        self.record_hold(
            call_id,
            SecureHold {
                original: PipelineKind::DtlsBoth,
                latch: (false, false),
                plans: Vec::new(),
                plain: None,
                carry: None,
                releasing: false,
                signalled: (inputs.near.remote_rtp, inputs.far.remote_rtp),
            },
        );
        Ok(())
    }

    /// Give a held `DtlsBoth` call back to its bridge: stop the actor, then turn both pipeline flows
    /// back into relaying ones around the two legs the actor held, each stream toward a party carrying
    /// on from the actor's last packet toward it.
    pub(super) async fn release_dtls_both(
        &self,
        call_id: &str,
        (near, far): (Leg, Leg),
    ) -> Result<(), String> {
        let surrendered = self.media.surrender(call_id).await;
        if surrendered.is_none() {
            tracing::error!(
                target: "siphon_rtp::media",
                call_id,
                "the held call's actor did not report its streams; the bridge carries on from the \
                 peers' own numbering under a fresh SSRC"
            );
        }
        // Direction 0 is A→B: A's gate and taps, and the stream toward B; direction 1 the reverse.
        let back = surrendered.as_ref().map(|state| {
            let [a_to_b, b_to_a] = &state.held;
            (
                (a_to_b.ingress.1, Some(b_to_a.next), a_to_b.taps.clone()),
                (b_to_a.ingress.1, Some(a_to_b.next), b_to_a.taps.clone()),
            )
        });
        let lost = back.is_none();
        self.give_dtls_both_back(call_id, (near, far), back, lost)
    }

    /// Put the two retained legs back into the bridge's relaying flows. `back` is what the actor
    /// reported for each party (its gate, the next position toward it, the taps on what it sends);
    /// without it each party keeps the gate the bridge had and the peers' own numbering stands.
    /// `lost` says an actor that ran could not report, so both streams go out under a fresh SSRC
    /// rather than a numbering it may have run ahead of (RFC 3711 §3.3.1, RFC 3550 §8.2).
    fn give_dtls_both_back(
        &self,
        call_id: &str,
        (near, far): (Leg, Leg),
        back: Option<BothReport>,
        lost: bool,
    ) -> Result<(), String> {
        let dtls = self.dtls_bridge();
        let keying = PipelineKind::DtlsBoth
            .party_keying()
            .ok_or_else(|| "a DtlsBoth call keys no party".to_string())?;
        let mut legs = self.take_retained_dtls_legs(keying, (near.rtp.id, far.rtp.id))?;
        let (Some((_, far_leg)), Some((_, near_leg))) = (legs.pop(), legs.pop()) else {
            return Err(format!(
                "the held call {call_id} has fewer than two DTLS legs to give back"
            ));
        };
        let gate = |endpoint: EndpointId| {
            dtls.accepted_source(endpoint)
                .unwrap_or(siphon_rtp_datapath::SourceFilter::Any)
        };
        let ((near_gate, toward_near, near_taps), (far_gate, toward_far, far_taps)) = back
            .unwrap_or_else(|| {
                (
                    (gate(near.rtp.id), None, HeldTaps::default()),
                    (gate(far.rtp.id), None, HeldTaps::default()),
                )
            });
        dtls.release_both(
            (near.rtp.id, far.rtp.id),
            (
                BothLegGiveBack {
                    leg: near_leg,
                    gate: near_gate,
                    next_toward: toward_near,
                    taps: near_taps,
                },
                BothLegGiveBack {
                    leg: far_leg,
                    gate: far_gate,
                    next_toward: toward_far,
                    taps: far_taps,
                },
            ),
            lost,
        )
        .map_err(str::to_string)
    }
}

/// What a stopped actor reported for A, then B: each party's gate, the next position of the stream
/// toward it, and the taps on what it sends.
type BothReport = (PartyReport, PartyReport);
type PartyReport = (
    siphon_rtp_datapath::SourceFilter,
    Option<crate::egress_track::StreamPosition>,
    HeldTaps,
);
