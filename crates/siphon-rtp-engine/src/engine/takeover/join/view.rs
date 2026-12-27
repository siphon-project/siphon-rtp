//! What the taps of a call record while a bot is joined: the **heard view**.
//!
//! A decoded recording or a WebSocket tee carries a channel for "what one party hears". Recordings
//! and interceptions mirror what each party actually heard, so the bot is on exactly one channel:
//! the heard channel of its hearer (the offerer for a join and for a whisper to the offerer, the
//! answerer for a whisper to the answerer, [`WsJoin::hearer`]), never on both parties' channels of a
//! join. SIPREC streams are each party's ingress only (the bot is not in them) and a pcap capture is
//! the wire, which already carries the mix toward each party.
//!
//! * A recording of the actor (channel 0 the offerer's ingress, channel 1 the egress toward the
//!   offerer) needs nothing for the offerer: the bed is mixed before the egress tap. For the
//!   answerer the other channel is swapped, as a takeover of the answerer swaps it: an egress tap of
//!   the direction toward the answerer stands in for the offerer's ingress.
//! * A recording of a crypto bridge, and a tee, carry the other party's plaintext as the hearer's
//!   channel. The same swap: the egress toward the hearer (voice and bot) stands in for it, and the
//!   plaintext tap of the same label is muted ([`crate::media_pipeline::MediaControl::AddHeard`]).
//!
//! The view is given when the join goes on the call ([`Engine::give_join_view`]), to a tap that
//! attaches while the join lasts ([`Engine::tee_joins_join_view`], [`Engine::recording_joins_join_view`])
//! and again to the actor a re-offer installs. It is taken off with the join ([`Engine::join_view_ended`]
//! and the actor's own end of the bed), so no tap stays muted after the bot is gone.
//!
//! A tap that attaches while the join is attaching or ending waits (bounded) for that to settle and
//! then reads the join once more: the attach reads the taps already on the call, a tap that attached
//! earlier wrote its pending record before it looked at the join, so it is seen by one of the two.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use siphon_rtp_datapath::Datapath;
use siphon_rtp_media::bridge::tee::WsTeeSink;
use siphon_rtp_media::bridge::wire_resampler;
use siphon_rtp_proto::TakeoverParty;

use crate::media_pipeline::MediaControl;

use super::super::super::tee::TeeMixerHandle;
use super::super::super::Engine;
use super::super::actor::replaced_channel;
use super::super::actor::{recording_carries_heard_on_actor, tee_channel_taps_heard};
use super::{JoinParts, JoinPhase};

/// How long a tap that attaches while a join is attaching or ending waits for it to settle.
const VIEW_SETTLE_BOUND: Duration = Duration::from_secs(10);

/// The heard view of a join's taps, sent with the attach.
pub(super) struct HeardBatch {
    pub(super) control: Option<MediaControl>,
    adopted: Arc<AtomicBool>,
    tags: Vec<String>,
}

/// A live join's heard view: whose channel carries the bot, at what rate, under which generation.
struct JoinView {
    join_id: u64,
    hearer: TakeoverParty,
    rate: u32,
    epoch: Arc<std::sync::atomic::AtomicU64>,
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// The call's join once it is live: a join that is attaching or ending is waited for (bounded),
    /// and `None` is a call with no join (or one that went while waiting).
    async fn settled_join_view(
        &self,
        call_id: &str,
        deadline: tokio::time::Instant,
    ) -> Result<Option<JoinView>, String> {
        loop {
            // The map's guard is dropped before anything is awaited. The subscription comes first
            // and marks the phase seen after it, so a flip from ending back to live between the
            // read and the wait is never missed.
            let seen = self.ws_joins.get(call_id).map(|join| {
                let hearer = join.hearer();
                let rate = match hearer {
                    Some(TakeoverParty::Offerer) => join.hearers[0].as_ref(),
                    Some(TakeoverParty::Answerer) => join.hearers[1].as_ref(),
                    None => None,
                }
                .map(|seat| seat.rate);
                let mut changed = join.phase.subscribe();
                let phase = *changed.borrow_and_update();
                (
                    phase,
                    join.join_id,
                    hearer,
                    rate,
                    join.epoch.clone(),
                    changed,
                )
            });
            let Some((phase, join_id, hearer, rate, epoch, mut changed)) = seen else {
                return Ok(None);
            };
            if phase == JoinPhase::Live {
                // Nobody receives the bot (every hearer is on hold, RFC 3264 §8.4): the taps carry
                // each party's plain ingress, which is what a party that is sent no bot hears, so
                // there is no view to give.
                let (Some(hearer), Some(rate)) = (hearer, rate) else {
                    return Ok(None);
                };
                return Ok(Some(JoinView {
                    join_id,
                    hearer,
                    rate,
                    epoch,
                }));
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero()
                || tokio::time::timeout(remaining, changed.changed())
                    .await
                    .is_err()
            {
                return Err(
                    "a bot is joining or leaving the call and the tap cannot be given its view in \
                     time; attach again"
                        .to_string(),
                );
            }
        }
    }

    /// Whether the join `join_id` is still registered, in any phase: an ending one may reopen.
    fn join_is_registered(&self, call_id: &str, join_id: u64) -> bool {
        self.ws_joins
            .get(call_id)
            .is_some_and(|join| join.join_id == join_id)
    }

    /// Remember that the actor carries a heard sink under `tags` for the join.
    fn note_join_heard(&self, call_id: &str, join_id: u64, tags: &[String]) {
        if let Some(mut join) = self
            .ws_joins
            .get_mut(call_id)
            .filter(|join| join.join_id == join_id)
        {
            for tag in tags {
                if !join.heard.contains(tag) {
                    join.heard.push(tag.clone());
                }
            }
        }
    }

    /// Hand `heard` to the direction facing the hearer, confirmed. `Ok(true)` when the actor took
    /// them (the join is current), `Ok(false)` when it did not (the join moved on).
    async fn send_join_heard(
        &self,
        call_id: &str,
        view: &JoinView,
        heard: crate::media_pipeline::HeardSinks,
    ) -> Result<bool, String> {
        let adopted = Arc::new(AtomicBool::new(false));
        let issued = view.epoch.load(Ordering::Acquire);
        self.media
            .control_confirmed(
                call_id,
                vec![MediaControl::AddHeard {
                    issued,
                    toward_a: view.hearer == TakeoverParty::Offerer,
                    heard,
                    adopted: adopted.clone(),
                }],
            )
            .await
            .map_err(|error| error.to_string())?;
        Ok(adopted.load(Ordering::Acquire))
    }

    /// The heard view of the taps already on the call, as a control to send in the same batch as
    /// the bot's attach, right after it (and again on the actor a re-offer installed): every
    /// recording and tee whose channel for the hearer is the other party's voice gets a sink of the
    /// egress toward the hearer. In one batch, so no tap carries a source without the bot while the
    /// hearer already hears it. Fails closed: a view that cannot be built is an `Err`, and the join
    /// is refused or ended rather than left recording the wrong channel.
    pub(super) fn join_view_batch(
        &self,
        call_id: &str,
        parts: &JoinParts<'_>,
        hearer: TakeoverParty,
    ) -> Result<Option<HeardBatch>, String> {
        let hearer_seat = match hearer {
            TakeoverParty::Offerer => parts.hearers[0].as_ref(),
            TakeoverParty::Answerer => parts.hearers[1].as_ref(),
        };
        let Some(rate) = hearer_seat.map(|seat| seat.rate) else {
            return Err("ws-takeover-join-party: nobody hears the bot".to_string());
        };
        // The pending records are read inside, before the registered ones.
        let heard = self
            .takeover_heard_sinks(call_id, hearer, rate)
            .map_err(|reason| format!("the join cannot give the taps their view: {reason}"))?;
        if heard.is_empty() {
            return Ok(None);
        }
        let tags: Vec<String> = heard.iter().map(|(tag, _)| tag.clone()).collect();
        // The tags are noted first: a stop that runs while this waits finds its sink listed and
        // takes it off, whichever side saw the other.
        self.note_join_heard(call_id, parts.join_id, &tags);
        let adopted = Arc::new(AtomicBool::new(false));
        Ok(Some(HeardBatch {
            control: Some(MediaControl::AddHeard {
                issued: parts.epoch.load(Ordering::Acquire),
                toward_a: hearer == TakeoverParty::Offerer,
                heard,
                adopted: adopted.clone(),
            }),
            adopted,
            tags,
        }))
    }

    /// After the batch was confirmed: the actor took the view, and taps that failed since went.
    pub(super) async fn finish_join_view(
        &self,
        call_id: &str,
        batch: HeardBatch,
    ) -> Result<(), String> {
        if !batch.adopted.load(Ordering::Acquire) {
            return Err(
                "the join cannot give the taps their view: the actor did not take it".to_string(),
            );
        }
        let tags = batch.tags;
        // A tap that was pending when it was read and has failed since left its sink behind.
        for tag in tags {
            if !self.tee_is_pending_or_registered(call_id, &tag)
                && !self.recording_is_pending_or_registered(call_id, &tag)
            {
                self.leave_join_view(call_id, &tag).await;
            }
        }
        Ok(())
    }

    /// Give a tee that attaches while a bot is joined the join's view (the hearer's egress on the
    /// channel that would carry the other party), **before** its taps go on, so the other party's
    /// plaintext never reaches the hearer's channel. `Ok` when no bot is joined, the tee does not tap
    /// that channel, or the join ended meanwhile. Fails closed.
    pub(in crate::engine) async fn tee_joins_join_view(
        &self,
        call_id: &str,
        tap_tag: &str,
        mixer: &TeeMixerHandle,
        wire_rate: u32,
        taps: (bool, bool),
    ) -> Result<(), String> {
        let deadline = tokio::time::Instant::now() + VIEW_SETTLE_BOUND;
        let refusal = |why: String| {
            format!(
                "a bot is joined to the call and the tee cannot be given its view ({why}); attach \
                 again"
            )
        };
        loop {
            let Some(view) = self.settled_join_view(call_id, deadline).await? else {
                return Ok(());
            };
            if !tee_channel_taps_heard(view.hearer, taps) {
                return Ok(());
            }
            let resampler =
                wire_resampler(view.rate, wire_rate).map_err(|error| refusal(error.to_string()))?;
            let sink = WsTeeSink::new(
                replaced_channel(view.hearer),
                mixer.clone(),
                tap_tag.to_string(),
                resampler,
            );
            self.note_join_heard(call_id, view.join_id, &[tap_tag.to_string()]);
            let adopted = self
                .send_join_heard(call_id, &view, vec![(tap_tag.to_string(), Box::new(sink))])
                .await
                .map_err(|reason| {
                    self.forget_join_heard(call_id, view.join_id, tap_tag);
                    refusal(reason)
                })?;
            if adopted {
                return Ok(());
            }
            self.forget_join_heard(call_id, view.join_id, tap_tag);
            // Only a join that is gone is no refusal: one that is ending may reopen, and is read again.
            if !self.join_is_registered(call_id, view.join_id) {
                return Ok(());
            }
            self.view_retry_pause(deadline, refusal).await?;
        }
    }

    /// A short pause before a tap reads the join again, refused once the bound is up.
    async fn view_retry_pause(
        &self,
        deadline: tokio::time::Instant,
        refusal: impl Fn(String) -> String,
    ) -> Result<(), String> {
        if tokio::time::Instant::now() >= deadline {
            return Err(refusal("the join is not current".to_string()));
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
        Ok(())
    }

    /// Give a recording that starts while a bot is joined the join's view: for the answerer's
    /// hearer, the egress toward the answerer on the channel that carried the offerer's voice,
    /// before the offerer's ingress reaches it. `Ok(true)` when a sink was added (the egress leg is
    /// the recording's to remove). The offerer's recording needs nothing: the bed is mixed before
    /// the egress tap that is its second channel.
    pub(in crate::engine) async fn recording_joins_join_view(
        &self,
        call_id: &str,
        recording_id: &str,
        (mixer, rate, layout): (
            &TeeMixerHandle,
            u32,
            &[(
                crate::engine::record::TapSource,
                siphon_rtp_media::bridge::tee::TeeChannel,
            )],
        ),
    ) -> Result<bool, String> {
        let deadline = tokio::time::Instant::now() + VIEW_SETTLE_BOUND;
        let refusal = |why: String| {
            format!(
                "a bot is joined to the call and the recording cannot be given its view ({why})"
            )
        };
        loop {
            let Some(view) = self.settled_join_view(call_id, deadline).await? else {
                return Ok(false);
            };
            if view.hearer != TakeoverParty::Answerer
                || !recording_carries_heard_on_actor(layout, TakeoverParty::Answerer)
            {
                return Ok(false);
            }
            let resampler =
                wire_resampler(view.rate, rate).map_err(|error| refusal(error.to_string()))?;
            let sink = WsTeeSink::new(
                replaced_channel(TakeoverParty::Answerer),
                mixer.clone(),
                recording_id.to_string(),
                resampler,
            );
            self.note_join_heard(call_id, view.join_id, &[recording_id.to_string()]);
            let adopted = self
                .send_join_heard(
                    call_id,
                    &view,
                    vec![(recording_id.to_string(), Box::new(sink))],
                )
                .await
                .map_err(|reason| {
                    self.forget_join_heard(call_id, view.join_id, recording_id);
                    refusal(reason)
                })?;
            if adopted {
                return Ok(true);
            }
            self.forget_join_heard(call_id, view.join_id, recording_id);
            if !self.join_is_registered(call_id, view.join_id) {
                return Ok(false);
            }
            self.view_retry_pause(deadline, refusal).await?;
        }
    }

    fn forget_join_heard(&self, call_id: &str, join_id: u64, tag: &str) {
        if let Some(mut join) = self
            .ws_joins
            .get_mut(call_id)
            .filter(|join| join.join_id == join_id)
        {
            join.heard.retain(|known| known != tag);
        }
    }

    /// A tap that stands in the join's view is finished (a tee detached, or an attach that failed
    /// after it joined): take its sink off the actor and its label off the join. A no-op for a tap
    /// that never joined.
    pub(in crate::engine) async fn leave_join_view(&self, call_id: &str, tap_tag: &str) {
        // Whether or not the join lists the label: a sink the join added while the tap was being
        // stood up (it read the tap's pending record) may not be listed yet, and must not outlive
        // the tap, nor the mixer it holds.
        let Some(hearer) = self.ws_joins.get_mut(call_id).map(|mut join| {
            join.heard.retain(|known| known != tap_tag);
            join.hearer()
        }) else {
            return;
        };
        // Nobody receives the bot now, so no actor carries a view to take the sink off.
        let Some(hearer) = hearer else {
            return;
        };
        let toward_a = hearer == TakeoverParty::Offerer;
        let removed = self
            .media
            .control_confirmed(
                call_id,
                vec![MediaControl::RemoveEgressForkTagged {
                    toward_a,
                    tag: tap_tag.to_string(),
                }],
            )
            .await;
        if let Err(error) = removed {
            if error != crate::media_pipeline::ConfirmError::NoActor {
                tracing::warn!(
                    target: "siphon_rtp::media",
                    call_id,
                    %error,
                    "a finished tap's sink could not be taken off the joined call; it goes with the bot"
                );
            }
        }
    }

    /// A stopped recording takes its label off the takeover's and the join's view (its sink went
    /// with its egress legs).
    pub(in crate::engine) async fn drop_view_tags(&self, call_id: &str, tag: &str) {
        self.media.drop_takeover_view_tag(call_id, tag);
        self.leave_join_view(call_id, tag).await;
    }

    /// A join put a heard sink on this recording before it was registered (it read the pending
    /// record): the egress leg is the recording's to remove on a stop.
    pub(in crate::engine) fn adopt_join_egress_leg(&self, call_id: &str, recording_id: &str) {
        let Some(toward_a) = self
            .ws_joins
            .get(call_id)
            .filter(|join| join.heard.iter().any(|known| known == recording_id))
            .map(|join| join.hearer() == Some(TakeoverParty::Offerer))
        else {
            return;
        };
        if let Some(mut recording) = self.recordings.get_mut(recording_id) {
            if !recording.egress_legs.contains(&toward_a) {
                recording.egress_legs.push(toward_a);
            }
        }
    }

    /// The join is off the actor: the recordings that took the bot's egress as a channel carry no
    /// sink of their own on it any more, and the join lists no label.
    pub(super) fn join_view_ended(&self, call_id: &str, hearer: Option<TakeoverParty>) {
        if let Some(mut join) = self.ws_joins.get_mut(call_id) {
            join.heard.clear();
        }
        // A join nobody was hearing may have had the answerer's egress legs before it went on hold.
        self.takeover_heard_ended(call_id, hearer.unwrap_or(TakeoverParty::Answerer));
    }
}
