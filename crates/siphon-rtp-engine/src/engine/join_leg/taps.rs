//! Where a call's decoded recordings, WebSocket tees and SIPREC raw tees sit on the media that carries
//! its leg, and putting them there as the media changes owner (onto a join's relay, back off it, or
//! onto the relay a failed join restores).
//!
//! A call's attachments are written in the call's own terms: a single-leg call has one party, and a
//! two-party host has two, A (near) and B (far). The relay of a join has two parties as well, A the
//! host's kept leg and B the lender's, so each attachment is *placed*: the leg it taps becomes a party
//! of the relay, at that party's own PCM rate.
//!
//! The layout rule for a two-party host, which keeps one of its legs and releases the other: the kept
//! party stays on the channel it was on, and the channel that carried the released party carries the
//! lender while the join stands (what the lender says, and what the lender hears). After the unjoin
//! the call is the kept leg alone, so the released party's channel is silent. A SIPREC stream of the
//! released leg carries its own negotiated codec and the lender's media is another, so that stream is
//! not fed while joined or after (its endpoint stays until the controller ends the subscription).

use siphon_rtp_media::bridge::tee::WsTeeSink;
use siphon_rtp_media::bridge::wire_rate::wire_resampler;
use siphon_rtp_proto::RecordingEndReason;

use siphon_rtp_datapath::Datapath;

use super::super::record::{pcm_rate_of, TapSource};
use super::super::Engine;
use super::unjoin::CarriedSink;
use crate::media_pipeline::{MediaCall, RawTee};

/// One leg of a call, as a party of the relay that carries it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::engine) struct Slot {
    /// The relay's party A (a host's kept leg, or a call's own single leg) rather than party B.
    pub(in crate::engine) relay_a: bool,
    /// The PCM rate the party's audio runs at on the relay.
    pub(in crate::engine) rate: u32,
    /// The slot of a leg the join released: the lender is what it carries now.
    pub(in crate::engine) released: bool,
}

/// How a call's legs map onto the parties of the relay that carries them.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::engine) struct Placement {
    shape: Shape,
    /// By the call's own legs: near (A), then far (B).
    slots: [Slot; 2],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    /// A single-leg call: its one party is the relay's party A or B.
    Single,
    /// A two-party call's own relay: A and B are the parties they were.
    Own,
    /// A two-party host that keeps the near leg (`true`) or the far one: the kept leg is party A, the
    /// lender party B in the released leg's place.
    TwoPartyHost { kept_is_caller: bool },
}

impl Placement {
    /// A single-leg call's one party, party `relay_a` of the relay at `rate`.
    pub(in crate::engine) fn single(relay_a: bool, rate: u32) -> Self {
        let slot = Slot {
            relay_a,
            rate,
            released: false,
        };
        Self {
            shape: Shape::Single,
            slots: [slot, slot],
        }
    }

    /// A two-party host that keeps one leg: the kept leg is the relay's party A, and the lender
    /// (party B) stands in the released leg's place.
    pub(in crate::engine) fn two_party_host(
        kept_is_caller: bool,
        kept_rate: u32,
        lender_rate: u32,
    ) -> Self {
        let kept = Slot {
            relay_a: true,
            rate: kept_rate,
            released: false,
        };
        let lent = Slot {
            relay_a: false,
            rate: lender_rate,
            released: true,
        };
        Self {
            shape: Shape::TwoPartyHost { kept_is_caller },
            slots: if kept_is_caller {
                [kept, lent]
            } else {
                [lent, kept]
            },
        }
    }

    /// A two-party call's own legs, A and B, as the two parties of its own relay.
    pub(in crate::engine) fn own_two_party(near_rate: u32, far_rate: u32) -> Self {
        let slot = |relay_a, rate| Slot {
            relay_a,
            rate,
            released: false,
        };
        Self {
            shape: Shape::Own,
            slots: [slot(true, near_rate), slot(false, far_rate)],
        }
    }

    /// Where what leg `source_a` (A when `true`) sent is on the relay.
    pub(in crate::engine) fn ingress(&self, source_a: bool) -> Slot {
        if self.shape == Shape::Single || source_a {
            self.slots[0]
        } else {
            self.slots[1]
        }
    }

    /// Where a recording's tap sits on the relay: `(is_ingress, slot)`, by what the tap carries.
    ///
    /// For a two-party host that keeps one leg: the kept party's voice, and what the kept party
    /// hears, stay where they were; what the released party said is what the lender says; and what
    /// the released party heard was the kept party's voice, which is the host leg's ingress. A
    /// single-leg call's one party is reached by the direction its recordings address as "toward B"
    /// (`a_to_b` carries the engine's own audio there), so one slot answers for either.
    pub(in crate::engine) fn tap(&self, source: TapSource) -> (bool, Slot) {
        let (is_ingress, leg_is_a) = source.parts();
        match self.shape {
            Shape::Single | Shape::Own => (is_ingress, self.ingress(leg_is_a)),
            Shape::TwoPartyHost { kept_is_caller } => {
                let kept = leg_is_a == kept_is_caller;
                let kept_slot = self.ingress(kept_is_caller);
                match (is_ingress, kept) {
                    (true, _) => (true, self.ingress(leg_is_a)),
                    (false, true) => (false, kept_slot),
                    // What the released party heard was the kept party's own voice.
                    (false, false) => (true, kept_slot),
                }
            }
        }
    }
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// The placement of a call's attachments on the media it has now: a single-leg call's one party,
    /// or a two-party call's two. `None` when the call is gone or a leg has no codec to run at.
    pub(in crate::engine) fn native_placement(&self, call_id: &str) -> Option<Placement> {
        let call = self.calls.get(call_id)?;
        let near_rate = call.near_codec.as_ref().map(pcm_rate_of)?.ok()?;
        if call.is_single_leg() {
            return Some(Placement::single(true, near_rate));
        }
        let far_rate = call.far_codec.as_ref().map(pcm_rate_of)?.ok()?;
        Some(Placement::own_two_party(near_rate, far_rate))
    }

    /// The sinks of every decoded recording on `call_id`, placed on the relay `placement` describes:
    /// `(is_ingress, relay party A, sink)`, each converting its party's rate into the file's. A
    /// recording that cannot be placed is ended as `call_ended`, loudly, and carries nothing.
    pub(in crate::engine) async fn recording_sinks_placed(
        &self,
        call_id: &str,
        placement: &Placement,
    ) -> Vec<CarriedSink> {
        let running: Vec<String> = self
            .recordings
            .iter()
            .filter(|entry| entry.value().call_id == call_id && entry.value().on_media_actor())
            .map(|entry| entry.key().clone())
            .collect();
        let mut carried = Vec::new();
        for recording_id in running {
            let Some((Some(mixer), rate, layout)) =
                self.recordings.get(&recording_id).and_then(|recording| {
                    let taps = recording.taps.as_ref()?;
                    Some((taps.mixer.upgrade(), taps.rate, taps.layout.clone()))
                })
            else {
                continue;
            };
            let mut sinks: Vec<CarriedSink> = Vec::with_capacity(layout.len());
            let mut failed = None;
            for (source, channel) in layout {
                let (is_ingress, slot) = placement.tap(source);
                match wire_resampler(slot.rate, rate) {
                    Ok(resampler) => sinks.push((
                        is_ingress,
                        slot.relay_a,
                        Box::new(WsTeeSink::new(
                            channel,
                            mixer.clone(),
                            recording_id.clone(),
                            resampler,
                        )),
                    )),
                    Err(error) => {
                        failed = Some(error.to_string());
                        break;
                    }
                }
            }
            match failed {
                None => carried.extend(sinks),
                Some(reason) => {
                    tracing::warn!(
                        target: "siphon_rtp::media",
                        call_id,
                        recording_id,
                        reason,
                        "recording cannot follow the call onto its new media path; ending it"
                    );
                    self.stop_wav_recording(&recording_id, RecordingEndReason::CallEnded)
                        .await;
                }
            }
        }
        carried
    }

    /// Restate a two-party host's decoded recordings as the collapsed call's, once the join kept one
    /// leg (the placement rule is [`Placement::tap`]): the taps that follow the kept leg become the
    /// call's one leg's, in the terms a single-leg call's recordings are written in, and the taps of
    /// the released party's voice, which the lender takes over while joined, are dropped from the
    /// layout. Removing a sink by its tag reaches both parties of the relay from the host's route, so
    /// a recording that only tapped the released leg is still stopped.
    pub(in crate::engine) fn restate_recordings_after_collapse(
        &self,
        call_id: &str,
        kept_is_caller: bool,
    ) {
        let placement = Placement::two_party_host(kept_is_caller, 0, 0);
        for mut entry in self.recordings.iter_mut() {
            let recording = entry.value_mut();
            if recording.call_id != call_id {
                continue;
            }
            let had_ingress = !recording.ingress_legs.is_empty();
            let mut layout = Vec::new();
            if let Some(taps) = recording.taps.as_ref() {
                for (source, channel) in &taps.layout {
                    let (is_ingress, slot) = placement.tap(*source);
                    if slot.released {
                        continue;
                    }
                    layout.push((
                        if is_ingress {
                            TapSource::Ingress { source_a: true }
                        } else {
                            TapSource::Egress { toward_a: false }
                        },
                        *channel,
                    ));
                }
            }
            let any = |ingress: bool| {
                layout
                    .iter()
                    .any(|(source, _)| matches!(source, TapSource::Ingress { .. }) == ingress)
            };
            recording.ingress_legs = if had_ingress || any(true) {
                vec![true]
            } else {
                Vec::new()
            };
            recording.egress_legs = if any(false) { vec![false] } else { Vec::new() };
            if let Some(taps) = recording.taps.as_mut() {
                taps.layout = layout;
            }
        }
    }

    /// Every carried attachment of `call_id` on the relay `placement` describes, put on the pending
    /// relay before it is registered: its decoded recordings, WebSocket tees and SIPREC raw tees.
    pub(in crate::engine) async fn carry_taps_onto(
        &self,
        relay: &mut MediaCall,
        call_id: &str,
        placement: &Placement,
    ) {
        for (is_ingress, relay_a, sink) in self.recording_sinks_placed(call_id, placement).await {
            if is_ingress {
                relay.add_fork(relay_a, sink);
            } else {
                relay.add_egress_fork(relay_a, sink);
            }
        }
        for (relay_a, sink) in self.tee_sinks_placed(call_id, placement).await {
            relay.add_fork(relay_a, sink);
        }
        for (relay_a, tee) in self.raw_tees_placed(call_id, placement) {
            relay.add_raw_tee(relay_a, tee);
        }
    }

    /// The WebSocket tees' sinks and the SIPREC raw tees of `call_id` on the media it has now, for an
    /// actor about to be built for it (an ended join, or the restore of a failed one). Its decoded
    /// recordings are rebuilt by [`Self::recording_sinks_to_carry`].
    pub(in crate::engine) async fn native_tee_taps(
        &self,
        call_id: &str,
    ) -> (Vec<CarriedSink>, Vec<(bool, RawTee)>) {
        let Some(placement) = self.native_placement(call_id) else {
            return (Vec::new(), Vec::new());
        };
        let sinks = self
            .tee_sinks_placed(call_id, &placement)
            .await
            .into_iter()
            .map(|(relay_a, sink)| (true, relay_a, sink))
            .collect();
        (sinks, self.raw_tees_placed(call_id, &placement))
    }

    /// The SIPREC raw tees of `call_id`'s answered subscriptions on the relay `placement` describes:
    /// each from its own subscriber endpoint toward its own SRS address. A stream of a leg the join
    /// released, or one still waiting for its answer, has none.
    pub(in crate::engine) fn raw_tees_placed(
        &self,
        call_id: &str,
        placement: &Placement,
    ) -> Vec<(bool, RawTee)> {
        let Some(subscriptions) = self.subscriptions.get(call_id) else {
            return Vec::new();
        };
        subscriptions
            .iter()
            .flat_map(|subscription| subscription.legs.iter())
            .filter(|leg| !leg.source_gone)
            .filter_map(|leg| {
                let slot = placement.ingress(leg.source_a);
                if slot.released {
                    return None;
                }
                Some((
                    slot.relay_a,
                    RawTee {
                        subscriber_endpoint: leg.endpoint.id,
                        srs_dst: leg.srs_rtp?,
                    },
                ))
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slot(relay_a: bool, released: bool) -> Slot {
        Slot {
            relay_a,
            rate: 8_000,
            released,
        }
    }

    #[test]
    fn a_single_legs_taps_all_sit_on_its_one_party() {
        let placement = Placement::single(false, 16_000);
        for source in [
            TapSource::Ingress { source_a: true },
            TapSource::Egress { toward_a: false },
        ] {
            let (_, found) = placement.tap(source);
            assert!(!found.relay_a && found.rate == 16_000 && !found.released);
        }
    }

    #[test]
    fn a_two_party_host_that_keeps_the_caller_maps_each_tap_by_what_it_carries() {
        let placement = Placement::two_party_host(true, 8_000, 8_000);
        // The caller's voice stays on the kept party A.
        assert_eq!(
            placement.tap(TapSource::Ingress { source_a: true }),
            (true, slot(true, false))
        );
        // What the callee said is what the lender says, party B.
        assert_eq!(
            placement.tap(TapSource::Ingress { source_a: false }),
            (true, slot(false, true))
        );
        // What the caller hears (toward A) stays toward A.
        assert_eq!(
            placement.tap(TapSource::Egress { toward_a: true }),
            (false, slot(true, false))
        );
        // What the callee heard was the caller's voice: the kept leg's ingress.
        assert_eq!(
            placement.tap(TapSource::Egress { toward_a: false }),
            (true, slot(true, false))
        );
    }

    #[test]
    fn a_two_party_host_that_keeps_the_callee_swaps_the_roles() {
        let placement = Placement::two_party_host(false, 8_000, 8_000);
        assert_eq!(
            placement.tap(TapSource::Ingress { source_a: false }),
            (true, slot(true, false))
        );
        assert_eq!(
            placement.tap(TapSource::Ingress { source_a: true }),
            (true, slot(false, true))
        );
        // What the caller heard was the callee's voice, the kept leg's ingress.
        assert_eq!(
            placement.tap(TapSource::Egress { toward_a: true }),
            (true, slot(true, false))
        );
        assert_eq!(
            placement.tap(TapSource::Egress { toward_a: false }),
            (false, slot(true, false))
        );
    }

    #[test]
    fn a_two_party_calls_own_placement_keeps_each_leg_on_its_party() {
        let placement = Placement::own_two_party(8_000, 16_000);
        assert!(
            placement
                .tap(TapSource::Ingress { source_a: true })
                .1
                .relay_a
        );
        let (_, far) = placement.tap(TapSource::Ingress { source_a: false });
        assert!(!far.relay_a && far.rate == 16_000);
    }
}
