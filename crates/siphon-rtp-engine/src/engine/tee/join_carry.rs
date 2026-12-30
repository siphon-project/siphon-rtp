//! A WebSocket tee across a `join_leg`: the tee keeps its connection, its stream id and its wire
//! format, and only its sinks move. The tee's frame assembler is held by the engine's registry (not
//! by the sinks), so the stream neither ends nor sends a second `start` while the media that feeds
//! it changes hands; its sinks are built again for the relay (or the call's own pipeline) before that
//! media can take a packet.

use siphon_rtp_datapath::Datapath;
use siphon_rtp_media::bridge::tee::{TeeChannel, WsTeeSink};
use siphon_rtp_media::bridge::wire_rate::wire_resampler;
use siphon_rtp_media::fanout::MediaSink;
use siphon_rtp_proto::WsTeeEndReason;

use super::{Engine, TeeCounters, TeeMixerHandle, TeeTaps};
use crate::engine::join_leg::taps::Placement;

/// What a join of a two-party host did to a tee's sinks.
#[derive(Default)]
pub(super) struct JoinedTee {
    /// A sink of the tee sits on the lender's party of the join's relay, in place of the leg the
    /// join released; a detach takes it off with the rest.
    pub(super) lent: bool,
    /// The wire channel the kept leg keeps feeding once it is the call's one leg (`tapped_legs` is
    /// then `[true]`, which alone would mean the caller's channel). Set when the callee stays.
    pub(super) kept_channel: Option<TeeChannel>,
}

/// What a tee needs to be tapped again, read off the registry.
struct TeeToCarry {
    slot: Option<String>,
    tap_tag: String,
    wire_rate: u32,
    mixer: TeeMixerHandle,
    legs: Vec<bool>,
    kept_channel: Option<TeeChannel>,
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// The call has a tee a join cannot carry: one decoded on a crypto bridge, whose taps sit on the
    /// bridge the join replaces. (A multi-source tee is refused before this is asked.)
    pub(in crate::engine) fn tee_on_bridge(&self, call_id: &str) -> bool {
        self.ws_tees.get(call_id).is_some_and(|tees| {
            tees.iter()
                .any(|tee| !tee.has_ended() && !tee.bridge_taps.is_empty())
        })
    }

    /// The call has a tee that is streaming (one whose transport ended on its own is only waiting to
    /// be reaped, and carries nothing).
    pub(in crate::engine) fn has_live_tee(&self, call_id: &str) -> bool {
        self.ws_tees
            .get(call_id)
            .is_some_and(|tees| tees.iter().any(|tee| !tee.has_ended()))
    }

    /// The sinks of every live tee of `call_id`, placed on the relay `placement` describes: `(relay
    /// party A, sink)` for each leg the tee taps, converting that party's rate into the rate the
    /// consumer was told. A tee that cannot be placed is ended as `call_ended`, loudly, so the
    /// controller hears about it, rather than kept as a stream that will carry no more frames.
    pub(in crate::engine) async fn tee_sinks_placed(
        &self,
        call_id: &str,
        placement: &Placement,
    ) -> Vec<(bool, Box<dyn MediaSink>)> {
        let tees: Vec<TeeToCarry> = self
            .ws_tees
            .get(call_id)
            .map(|tees| {
                tees.iter()
                    .filter(|tee| !tee.has_ended() && tee.bridge_taps.is_empty())
                    .filter_map(|tee| {
                        let TeeCounters::Mixer(mixer) = &tee.counters else {
                            return None;
                        };
                        Some(TeeToCarry {
                            slot: tee.slot.clone(),
                            tap_tag: tee.tap_tag.clone(),
                            wire_rate: tee.wire_rate,
                            mixer: mixer.clone(),
                            legs: tee.tapped_legs.clone(),
                            kept_channel: tee.joined.kept_channel,
                        })
                    })
                    .collect()
            })
            .unwrap_or_default();
        let mut carried = Vec::new();
        for tee in tees {
            let mut sinks: Vec<(bool, Box<dyn MediaSink>)> = Vec::with_capacity(tee.legs.len());
            let mut failed = None;
            for leg_is_a in &tee.legs {
                let slot = placement.ingress(*leg_is_a);
                let channel = match (*leg_is_a, tee.kept_channel) {
                    (true, Some(kept)) => kept,
                    (true, None) => TeeChannel::Caller,
                    (false, _) => TeeChannel::Callee,
                };
                match wire_resampler(slot.rate, tee.wire_rate) {
                    Ok(resampler) => sinks.push((
                        slot.relay_a,
                        Box::new(WsTeeSink::new(
                            channel,
                            tee.mixer.clone(),
                            tee.tap_tag.clone(),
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
                        reason,
                        "ws tee cannot follow the call onto its new media path; ending it"
                    );
                    self.end_ws_tee(
                        call_id,
                        tee.slot.as_deref(),
                        WsTeeEndReason::CallEnded,
                        true,
                    )
                    .await;
                }
            }
        }
        carried
    }

    /// `taps` with the call's one leg on the channel its tee gave it, for a re-tap of a tee whose
    /// host kept the callee (see [`JoinedTee::kept_channel`]).
    pub(super) fn rechannelled(
        &self,
        call_id: &str,
        slot: Option<&str>,
        mut taps: TeeTaps,
    ) -> TeeTaps {
        let kept = self.ws_tees.get(call_id).and_then(|tees| {
            tees.iter()
                .find(|tee| tee.slot.as_deref() == slot)
                .and_then(|tee| tee.joined.kept_channel)
        });
        if let Some(kept) = kept {
            for (source_a, channel, _) in taps.plan.iter_mut() {
                if *source_a {
                    *channel = kept;
                }
            }
        }
        taps
    }

    /// Restate a two-party host's tees as the collapsed call's, once the join kept leg `kept` (the
    /// near leg when `kept_is_caller`): a tee that tapped the kept leg taps the call's one leg, and a
    /// tee that tapped the released one has a sink on the lender's party, which its removal reaches.
    pub(in crate::engine) fn restate_tees_after_collapse(
        &self,
        call_id: &str,
        kept_is_caller: bool,
    ) {
        if let Some(mut tees) = self.ws_tees.get_mut(call_id) {
            for tee in tees.iter_mut() {
                let kept = tee.tapped_legs.contains(&kept_is_caller);
                let released = tee.tapped_legs.contains(&!kept_is_caller);
                tee.tapped_legs = if kept { vec![true] } else { Vec::new() };
                tee.joined.lent = released;
                // The callee that stays keeps the channel it fed, not the caller's.
                if kept && !kept_is_caller {
                    tee.joined.kept_channel = Some(TeeChannel::Callee);
                }
            }
        }
    }

    /// Restate a two-party host's SIPREC subscriptions as the collapsed call's: the stream of the leg
    /// the join kept is the call's one leg, and the stream of the released leg has nothing to carry.
    pub(in crate::engine) fn restate_subscriptions_after_collapse(
        &self,
        call_id: &str,
        kept_is_caller: bool,
    ) {
        if let Some(mut subscriptions) = self.subscriptions.get_mut(call_id) {
            for leg in subscriptions
                .iter_mut()
                .flat_map(|subscription| subscription.legs.iter_mut())
            {
                if leg.source_a == kept_is_caller {
                    leg.source_a = true;
                } else {
                    leg.source_gone = true;
                }
            }
        }
    }
}
