//! How a join ends: a detach, a bot that closes, a delete, a renegotiation the stream cannot follow.
//!
//! **One teardown.** The registry entry is the latch. Whoever moves it from `Live` to `Ending` (under
//! the map's own lock) does the work, and the entry stays, as `Ending`, until the hold is released
//! and the one `ws_bridge_ended` is out. A detach that loses waits for that (bounded) and then
//! answers `ok`; an attach of the same call waits for it before it plans, so it never lands forks or
//! a bed on an actor that is being surrendered.
//!
//! **The bot is told.** Whatever the engine ends the stream for (detach, delete, a re-offer it cannot
//! follow) the transport is asked to send `stop` and a WebSocket Close (RFC 6455 §5.5.1) before it
//! goes, as the takeover's shell does, and is aborted only if it does not finish in time.

use std::sync::atomic::Ordering;
use std::time::Duration;

use siphon_rtp_datapath::Datapath;
use siphon_rtp_proto::{CmdResult, Event, WsBridgeEndReason};

use crate::media_pipeline::{ConfirmError, DetachOutcome};

use super::super::super::record::pcm_rate_of;
use super::super::super::{error_result, ok_empty, Engine, PromotionReason};
use siphon_rtp_media::bridge::join_transport::JoinStopReason;

use super::{
    report_ended, HearerShape, JoinEnded, JoinParts, JoinPhase, WsJoin, JOIN_SETTLE_BOUND,
};

/// How long the transport has to send `stop` and the Close before it is aborted.
const TRANSPORT_CLOSE_BOUND: Duration = Duration::from_secs(3);

/// How many detaches the actor may leave unconfirmed before the join is ended without it.
const MAX_UNCONFIRMED_DETACHES: u32 = 3;

/// How many times the end of a join may fail (a step of it panics) before the join is ended without
/// the failing steps ([`Engine::force_end_ws_join`]).
const MAX_FAILED_ENDS: u32 = 3;

/// How many ended joins are restored at once: a call whose actor is wedged holds up its own restore
/// for seconds, never that of another call.
const MAX_CONCURRENT_RESTORES: usize = 8;

/// Puts a join back to `Live` if the task that was ending it stops before it finished (an error
/// return, a cancelled future, a panic), so the entry is never left `ending` with no owner. A
/// finished end has removed the entry, and this finds nothing.
struct ReopenOnDrop<'a> {
    joins: &'a dashmap::DashMap<String, WsJoin>,
    call_id: &'a str,
    join_id: u64,
}

impl Drop for ReopenOnDrop<'_> {
    fn drop(&mut self) {
        if let Some(join) = self
            .joins
            .get(self.call_id)
            .filter(|join| join.join_id == self.join_id)
        {
            join.phase.send_if_modified(|phase| {
                let ending = *phase == JoinPhase::Ending;
                if ending {
                    *phase = JoinPhase::Live;
                }
                ending
            });
        }
    }
}

/// Run one step of a forced end under its own panic guard: a panic is logged with the step's name and
/// the next step still runs.
async fn guarded_step(call_id: &str, step: &str, work: impl std::future::Future<Output = ()>) {
    use futures_util::future::FutureExt;
    if std::panic::AssertUnwindSafe(work)
        .catch_unwind()
        .await
        .is_err()
    {
        tracing::error!(
            target: "siphon_rtp::media",
            call_id,
            step,
            "a step of forcing a ws join to end panicked; the next step still runs"
        );
    }
}

/// What a task that asked to end a join found.
enum Claim {
    /// The join is not there (or is a later one than the report names): nothing to do.
    Gone,
    /// Another task is ending it.
    Ending {
        join_id: u64,
        phase: tokio::sync::watch::Receiver<JoinPhase>,
    },
    /// The attach has not finished.
    Attaching,
    /// This task owns the teardown.
    Won {
        join_id: u64,
        epoch: std::sync::Arc<std::sync::atomic::AtomicU64>,
        tap_tag: String,
        retired: std::sync::Arc<std::sync::atomic::AtomicBool>,
    },
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Whether `call_id` has a joined bot registered, in any phase.
    pub(in crate::engine) fn has_ws_join(&self, call_id: &str) -> bool {
        self.ws_joins.contains_key(call_id)
    }

    /// Joined or whispering bots currently registered.
    #[must_use]
    pub fn ws_join_count(&self) -> usize {
        self.ws_joins.len()
    }

    /// Wait (bounded) while `call_id`'s join is being ended by another task. Returns when it is gone,
    /// or is not ending any more, or the bound is up.
    pub(super) async fn settle_ending_join(&self, call_id: &str) {
        let Some(mut phase) = self
            .ws_joins
            .get(call_id)
            .filter(|join| *join.phase.borrow() == JoinPhase::Ending)
            .map(|join| join.phase.subscribe())
        else {
            return;
        };
        // A sender that is dropped (the entry went) ends the wait as well.
        let _ = tokio::time::timeout(
            JOIN_SETTLE_BOUND,
            phase.wait_for(|phase| *phase != JoinPhase::Ending),
        )
        .await;
    }

    /// Detach a call's joined bot ([`siphon_rtp_proto::Command::DetachWsBridge`] on a call that has
    /// one): the same teardown as the one a bot's close causes, with reason `detached`. The actor has
    /// to confirm it took the bot off, under the generation the join is at, before anything else
    /// changes; if it does not, `Err` comes back with the join still on the call and the controller
    /// sends the detach again. A detach that finds the join already ending waits for that to finish
    /// and answers `ok`.
    pub(in crate::engine) async fn detach_ws_join(&self, call_id: &str) -> CmdResult {
        match self
            .end_ws_join(call_id, None, WsBridgeEndReason::Detached)
            .await
        {
            Ok(()) => ok_empty(),
            Err(reason) => error_result("detach_ws_bridge", &reason),
        }
    }

    fn claim_end(&self, call_id: &str, expected: Option<u64>) -> Claim {
        let Some(join) = self.ws_joins.get_mut(call_id) else {
            return Claim::Gone;
        };
        if expected.is_some_and(|expected| join.join_id != expected) {
            return Claim::Gone;
        }
        let phase = *join.phase.borrow();
        match phase {
            JoinPhase::Ending => Claim::Ending {
                join_id: join.join_id,
                phase: join.phase.subscribe(),
            },
            JoinPhase::Attaching => Claim::Attaching,
            JoinPhase::Live => {
                join.phase.send_replace(JoinPhase::Ending);
                Claim::Won {
                    join_id: join.join_id,
                    epoch: join.epoch.clone(),
                    tap_tag: join.tap_tag.clone(),
                    retired: join.retired.clone(),
                }
            }
        }
    }

    /// End a join and restore the call: the bot off the actor, the forks off, the transport closed,
    /// the hold released, then one `ws_bridge_ended`. `expected` names the join an automatic end is
    /// for (a report that outlived its join ends nothing).
    pub(super) async fn end_ws_join(
        &self,
        call_id: &str,
        expected: Option<u64>,
        reason: WsBridgeEndReason,
    ) -> Result<(), String> {
        let (join_id, epoch, tap_tag, retired) = match self.claim_end(call_id, expected) {
            Claim::Gone => return Ok(()),
            Claim::Attaching => {
                return Err(
                    "the join is still being attached; send detach_ws_bridge again".to_string(),
                );
            }
            Claim::Ending {
                join_id: waited_on,
                mut phase,
            } => {
                // An automatic end has nothing to add to the task already doing it.
                if expected.is_some() {
                    return Ok(());
                }
                let _ = tokio::time::timeout(
                    JOIN_SETTLE_BOUND,
                    phase.wait_for(|phase| *phase != JoinPhase::Ending),
                )
                .await;
                // Only the join waited on counts: a later join attached to the call meanwhile means
                // the one this detach was for is gone.
                return if self
                    .ws_joins
                    .get(call_id)
                    .is_some_and(|join| join.join_id == waited_on)
                {
                    Err(
                        "the join's teardown did not finish in time, or did not complete; send \
                         detach_ws_bridge again"
                            .to_string(),
                    )
                } else {
                    Ok(())
                };
            }
            Claim::Won {
                join_id,
                epoch,
                tap_tag,
                retired,
            } => (join_id, epoch, tap_tag, retired),
        };
        // Whatever happens next (an error return, a cancelled task, a panic), the entry is not left
        // `ending` with nobody to finish it.
        let _reopen = ReopenOnDrop {
            joins: &self.ws_joins,
            call_id,
            join_id,
        };
        // A join whose end has failed this many times is ended without the steps that fail.
        let failed = self
            .ws_joins
            .get(call_id)
            .filter(|join| join.join_id == join_id)
            .map_or(0, |join| join.failed_ends);
        if failed >= MAX_FAILED_ENDS {
            self.force_end_ws_join(call_id, join_id, &epoch, &tap_tag, &retired)
                .await;
            return Ok(());
        }
        use futures_util::future::FutureExt;
        let requested = reason;
        let attempt = std::panic::AssertUnwindSafe(
            self.run_join_end(call_id, join_id, reason, &epoch, &tap_tag, &retired),
        )
        .catch_unwind()
        .await;
        match attempt {
            Ok(outcome) => outcome,
            Err(_) => {
                // A panic in a step of the end: the entry goes back to `Live` (the guard above), the
                // attempt is counted, and the 1 s sweep finds the join and tries again, up to
                // [`MAX_FAILED_ENDS`] times, when it is ended without the failing step.
                if let Some(mut join) = self
                    .ws_joins
                    .get_mut(call_id)
                    .filter(|join| join.join_id == join_id)
                {
                    join.failed_ends += 1;
                    // The retry the sweep makes ends the join for the reason this end was asked
                    // for (a controller's detach is `detached`), unless one is already named.
                    if let Ok(mut slot) = join.end_reason.lock() {
                        slot.get_or_insert(requested);
                    }
                }
                tracing::error!(
                    target: "siphon_rtp::media",
                    call_id,
                    "ending a ws join panicked; the sweep tries again"
                );
                Err("ending the join failed unexpectedly; send detach_ws_bridge again".to_string())
            }
        }
    }

    /// The steps of a join's end, run by the task that won the claim ([`Self::end_ws_join`]).
    async fn run_join_end(
        &self,
        call_id: &str,
        join_id: u64,
        mut reason: WsBridgeEndReason,
        epoch: &std::sync::Arc<std::sync::atomic::AtomicU64>,
        tap_tag: &str,
        retired: &std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) -> Result<(), String> {
        #[cfg(test)]
        super::end_hook::fire(super::end_hook::key(self), super::end_hook::Step::Start);
        // RFC 3550 §5.1 / RFC 3711 §3.3.1: the bot comes off the actor in one step under the join's
        // generation; the streams carry on where they were.
        let mut forced = false;
        if self.media.is_media_call(call_id) {
            let outcome = self
                .media
                .join_detach(call_id, epoch.load(Ordering::Acquire))
                .await;
            // The wait was long: a delete (or a delete, a new call and a new join) may have taken
            // this join's entry. What is there now is not this task's to end, restore or report.
            if !self.is_this_join(call_id, join_id) {
                return Ok(());
            }
            match outcome {
                Ok(DetachOutcome::Lifted | DetachOutcome::AlreadyOpen)
                | Err(ConfirmError::NoActor | ConfirmError::Gone) => {}
                Ok(DetachOutcome::Stale) => {
                    epoch.fetch_add(1, Ordering::AcqRel);
                    self.reopen_join(call_id, join_id);
                    return Err(
                        "the join moved on while the detach was in flight; the bot is still on the \
                         call, send detach_ws_bridge again"
                            .to_string(),
                    );
                }
                Err(error) => {
                    epoch.fetch_add(1, Ordering::AcqRel);
                    let attempts = self.note_unconfirmed_detach(call_id, join_id);
                    if attempts < MAX_UNCONFIRMED_DETACHES {
                        self.reopen_join(call_id, join_id);
                        return Err(format!(
                            "the media actor did not confirm ({error}); the bot is still on the \
                             call, send detach_ws_bridge again"
                        ));
                    }
                    // The actor has not answered a detach in several tries: it is wedged. Waiting
                    // longer keeps the bot's transport, queues and hold for a call that cannot
                    // take the bot off, so the join ends from the engine's side. Its forks are
                    // retired (they write nothing), the hold is released, and the end is reported
                    // as a transport error: the bot is not known to be off the actor.
                    tracing::error!(
                        target: "siphon_rtp::media",
                        call_id,
                        %error,
                        attempts,
                        "the media actor did not confirm a join detach; forcing the join to end"
                    );
                    retired.store(true, Ordering::Release);
                    reason = WsBridgeEndReason::TransportError;
                    forced = true;
                }
            }
        }
        // A new generation: a retap that was in flight when the bot came off can never put a bed
        // back (the actor ignores a control issued under an older one), and finds the join gone.
        epoch.fetch_add(1, Ordering::AcqRel);
        // A wedged actor is not asked again: the retired forks write nothing, and the actor's own
        // teardown or demotion drops them.
        if !forced {
            self.remove_join_forks(call_id, tap_tag, retired).await;
        }
        self.stop_join_transport(call_id, join_id, stop_reason_of(reason));
        if !self.is_this_join(call_id, join_id) {
            return Ok(());
        }
        // The heard view went with the bed (the actor's own end of it), forced or not: the
        // recordings that took the egress toward the hearer as a channel carry no sink on the actor.
        let hearer = self
            .ws_joins
            .get(call_id)
            .filter(|join| join.join_id == join_id)
            .map(|join| join.hearer());
        if let Some(hearer) = hearer {
            #[cfg(test)]
            super::end_hook::fire(super::end_hook::key(self), super::end_hook::Step::View);
            self.join_view_ended(call_id, hearer);
        }
        self.release_userspace_hold(call_id, PromotionReason::WsJoin)
            .await;
        // Last: the entry goes, and everything waiting on it is released.
        let Some((_, join)) = self
            .ws_joins
            .remove_if(call_id, |_, join| join.join_id == join_id)
        else {
            // A delete took the entry (and announced the end as the call's) while this ran.
            return Ok(());
        };
        // Nothing that can fail sits between the entry going and the one event: it is reported
        // first, the queues are flushed after.
        self.emit_join_ended(call_id, &join, reason);
        join.flush_queues();
        tracing::info!(
            target: "siphon_rtp::media",
            call_id,
            ?reason,
            "ws join ended; the relay is restored"
        );
        drop(join);
        Ok(())
    }

    /// End a join whose end has failed [`MAX_FAILED_ENDS`] times, without waiting for the steps that
    /// failed: the bed and the heard view are dropped, the relay restored, and the one
    /// `ws_bridge_ended` goes out, as `transport_error` (the bot is not known to be off the actor).
    /// Every step is best effort and under a panic guard, so nothing can keep the entry or the
    /// event from going, and the call cannot stay held for a bot that no longer exists.
    async fn force_end_ws_join(
        &self,
        call_id: &str,
        join_id: u64,
        epoch: &std::sync::Arc<std::sync::atomic::AtomicU64>,
        tap_tag: &str,
        retired: &std::sync::Arc<std::sync::atomic::AtomicBool>,
    ) {
        tracing::error!(
            target: "siphon_rtp::media",
            call_id,
            attempts = MAX_FAILED_ENDS,
            "ending a ws join kept failing; forcing it to end"
        );
        retired.store(true, Ordering::Release);
        epoch.fetch_add(1, Ordering::AcqRel);
        // Each step under its own guard: a panic in one never skips the ones after it, and above
        // all never skips the release of the hold, which is what restores the relay.
        guarded_step(call_id, "take the bed off the actor", async {
            if self.media.is_media_call(call_id) {
                // Best effort: the bed comes off if the actor answers, and goes with the actor if not.
                let _ = self
                    .media
                    .join_detach(call_id, epoch.load(Ordering::Acquire))
                    .await;
            }
        })
        .await;
        guarded_step(call_id, "remove the uplink forks", async {
            if self.media.is_media_call(call_id) {
                self.remove_join_forks(call_id, tap_tag, retired).await;
            }
        })
        .await;
        guarded_step(call_id, "stop the transport", async {
            self.stop_join_transport(call_id, join_id, JoinStopReason::TransportError);
        })
        .await;
        guarded_step(call_id, "end the heard view", async {
            // The waits above are long: a delete and a new join of the same call id may have
            // replaced this one. What is there now is not this end's to touch.
            if !self.is_this_join(call_id, join_id) {
                return;
            }
            #[cfg(test)]
            super::end_hook::fire(super::end_hook::key(self), super::end_hook::Step::View);
            let hearer = self
                .ws_joins
                .get(call_id)
                .filter(|join| join.join_id == join_id)
                .map(|join| join.hearer());
            if let Some(hearer) = hearer {
                self.join_view_ended(call_id, hearer);
            }
        })
        .await;
        guarded_step(call_id, "release the hold", async {
            self.release_hold_of_join(call_id, join_id).await;
        })
        .await;
        let Some((_, join)) = self
            .ws_joins
            .remove_if(call_id, |_, join| join.join_id == join_id)
        else {
            return;
        };
        self.emit_join_ended(call_id, &join, WsBridgeEndReason::TransportError);
        join.flush_queues();
    }

    /// Release the join's reason for holding the call, only if the registry still holds this join.
    /// An entry that is gone means a delete owns the call (and a later join of the same id holds it
    /// for itself): releasing then would take the new join's hold away.
    pub(in crate::engine) async fn release_hold_of_join(&self, call_id: &str, join_id: u64) {
        if self.is_this_join(call_id, join_id) {
            self.release_userspace_hold(call_id, PromotionReason::WsJoin)
                .await;
        }
    }

    /// Whether the registry still holds this join (not none, not a later one).
    fn is_this_join(&self, call_id: &str, join_id: u64) -> bool {
        self.ws_joins
            .get(call_id)
            .is_some_and(|join| join.join_id == join_id)
    }

    /// One more detach the actor did not confirm; the count so far.
    fn note_unconfirmed_detach(&self, call_id: &str, join_id: u64) -> u32 {
        self.ws_joins
            .get_mut(call_id)
            .filter(|join| join.join_id == join_id)
            .map_or(MAX_UNCONFIRMED_DETACHES, |mut join| {
                join.unconfirmed_detaches += 1;
                join.unconfirmed_detaches
            })
    }

    /// The actor did not confirm the bot off: the join is live again, and the end can be asked for
    /// once more.
    fn reopen_join(&self, call_id: &str, join_id: u64) {
        if let Some(join) = self
            .ws_joins
            .get(call_id)
            .filter(|join| join.join_id == join_id)
        {
            join.phase.send_replace(JoinPhase::Live);
        }
    }

    /// Ask a join's transport to send `stop` and a Close and finish; abort it if it does not within
    /// [`TRANSPORT_CLOSE_BOUND`]. Nothing is left holding the socket or the queues.
    fn stop_join_transport(&self, call_id: &str, join_id: u64, stop_reason: JoinStopReason) {
        let taken = self
            .ws_joins
            .get_mut(call_id)
            .filter(|join| join.join_id == join_id)
            .map(|mut join| (join.stop.take(), join.transport.take()));
        if let Some((stop, transport)) = taken {
            stop_transport(stop, transport, stop_reason);
        }
    }

    fn emit_join_ended(&self, call_id: &str, join: &WsJoin, reason: WsBridgeEndReason) {
        self.push_event(
            join.owner,
            Event::ws_bridge_ended(
                call_id.to_string(),
                join.from_tag.clone(),
                join.stream_id.clone(),
                reason,
                None,
            )
            .with_ws_bridge_mode(join.mode, join.whisper_to),
        );
        self.pump_all_events();
    }

    /// A transport reported its join ended: restore the call. A report for a join that is gone, that
    /// is not the one it names, or that is already being ended is ignored.
    pub(in crate::engine) async fn finish_ended_join(&self, ended: &JoinEnded) {
        let reason = self
            .ws_joins
            .get(&ended.call_id)
            .filter(|join| join.join_id == ended.join_id && *join.phase.borrow() == JoinPhase::Live)
            .map(|join| {
                join.end_reason
                    .lock()
                    .ok()
                    .and_then(|slot| *slot)
                    .unwrap_or(WsBridgeEndReason::TransportError)
            });
        let Some(reason) = reason else {
            return;
        };
        if let Err(error) = self
            .end_ws_join(&ended.call_id, Some(ended.join_id), reason)
            .await
        {
            tracing::warn!(
                target: "siphon_rtp::media",
                call_id = ended.call_id,
                %error,
                "a joined bot ended but the call could not be restored yet; the sweep tries again"
            );
        }
    }

    /// The daemon's task for the transports' reports: restores each ended join. Runs for the life
    /// of the engine, so a teardown that waits on a wedged actor delays only the next report, never
    /// the 1 s sweeper. A restore that panics is logged and costs that one report (the 1 s sweep
    /// hands the join to this task again), never the task: it is the only thing that restores a
    /// joined call whose bot has gone.
    pub(crate) async fn drive_ended_joins(&self) {
        self.drive_join_reports(|ended| async move { self.finish_ended_join(&ended).await })
            .await;
    }

    /// [`Self::drive_ended_joins`] with the restore passed in, up to [`MAX_CONCURRENT_RESTORES`] at
    /// once, each under a panic guard.
    pub(in crate::engine) async fn drive_join_reports<F, Fut>(&self, restore: F)
    where
        F: Fn(JoinEnded) -> Fut,
        Fut: std::future::Future<Output = ()>,
    {
        use futures_util::future::FutureExt;
        use futures_util::stream::{FuturesUnordered, StreamExt};
        let reports = self.join_ended.1.clone();
        let mut running = FuturesUnordered::new();
        loop {
            tokio::select! {
                Some(()) = running.next(), if !running.is_empty() => {}
                ended = reports.recv_async(), if running.len() < MAX_CONCURRENT_RESTORES => {
                    let Ok(ended) = ended else { break };
                    let call_id = ended.call_id.clone();
                    let restoring = std::panic::AssertUnwindSafe(restore(ended)).catch_unwind();
                    running.push(Box::pin(async move {
                        if restoring.await.is_err() {
                            tracing::error!(
                                target: "siphon_rtp::media",
                                call_id,
                                "restoring the call of an ended join panicked; the sweep tries again"
                            );
                        }
                    }));
                }
            }
        }
        while running.next().await.is_some() {}
    }

    /// The safety net of [`Self::drive_ended_joins`], run on the 1 s sweep: a transport that finished
    /// without its report being heard (the bounded queue was full), and a restore that could not be
    /// confirmed the first time, are found here and handed to the same task. No teardown runs on the
    /// sweeper.
    pub(crate) async fn sweep_ended_joins(&self) {
        let finished: Vec<JoinEnded> = self
            .ws_joins
            .iter()
            .filter(|join| {
                *join.phase.borrow() == JoinPhase::Live
                    && (join.failed_ends > 0
                        || join
                            .transport
                            .as_ref()
                            .is_none_or(tokio::task::JoinHandle::is_finished))
            })
            .map(|join| JoinEnded {
                call_id: join.key().clone(),
                join_id: join.join_id,
            })
            .collect();
        for ended in finished {
            report_ended(&self.join_ended.0, ended.call_id, ended.join_id);
        }
    }

    /// A join's generation counter, for a test that moves it by hand.
    #[cfg(test)]
    pub(in crate::engine) fn join_epoch_of(
        &self,
        call_id: &str,
    ) -> Option<std::sync::Arc<std::sync::atomic::AtomicU64>> {
        self.ws_joins.get(call_id).map(|join| join.epoch.clone())
    }

    /// The reports of ended joins, for a test that drives the restore by hand.
    #[cfg(test)]
    pub(in crate::engine) fn join_ended_reports(&self) -> flume::Receiver<JoinEnded> {
        self.join_ended.1.clone()
    }

    /// A call is being deleted: drop the join with it, **without lifting anything** (the actor goes
    /// with the call). Only the transport and the registry entry go; the bot is told, and the end is
    /// reported as `call_ended` (unless the join never went live, when nothing was announced).
    pub(in crate::engine) async fn drop_ws_join_for_delete(&self, call_id: &str, instance: u64) {
        // Only the join of the instance being torn down: a stale teardown of an earlier call with
        // this id must not take the replacement's join.
        let Some((_, mut join)) = self
            .ws_joins
            .remove_if(call_id, |_, join| join.instance == instance)
        else {
            return;
        };
        stop_transport(
            join.stop.take(),
            join.transport.take(),
            JoinStopReason::CallEnded,
        );
        if *join.phase.borrow() == JoinPhase::Attaching {
            return;
        }
        join.flush_queues();
        self.emit_join_ended(call_id, &join, WsBridgeEndReason::CallEnded);
    }

    /// Move a call's join onto the media path an answer just installed (RFC 3264 §8: the answer to a
    /// re-offer re-installs the call's media path, and the actor the bot was on is gone). The bot
    /// keeps its socket, its stream and its queues: the forks and the beds are put on the new actor.
    /// A re-offer that changed a rate or a frame length the stream was built for, or a media path
    /// that cannot carry the bot (a transcoding secure call the answer resolved to a crypto bridge,
    /// a DTLS re-handshake), ends the join like any end the engine causes: the transport is told to
    /// stop and the restore runs as for a bot that closed, reporting `transport_error`.
    pub(in crate::engine) async fn retap_ws_join(&self, call_id: &str) {
        let Some((join_id, tap_tag, mixer, dtmf, wire_rate, party_rates, hearers, epoch, retired)) =
            self.ws_joins
                .get(call_id)
                .filter(|join| *join.phase.borrow() == JoinPhase::Live)
                .map(|join| {
                    (
                        join.join_id,
                        join.tap_tag.clone(),
                        join.mixer.clone(),
                        join.dtmf.clone(),
                        join.wire_rate,
                        join.party_rates,
                        join.hearers.clone(),
                        join.epoch.clone(),
                        join.retired.clone(),
                    )
                })
        else {
            return;
        };
        let generation = epoch.load(Ordering::Acquire);
        let attached = match self.current_join_shape(call_id).await {
            Ok((rates, shapes))
                if rates == party_rates
                    && hearers.iter().zip(shapes).all(|(seat, shape)| {
                        seat.as_ref().map(|seat| (seat.rate, seat.frame_samples))
                            == shape.filter(|_| seat.is_some())
                    }) =>
            {
                let parts = JoinParts {
                    tap_tag: &tap_tag,
                    mixer: &mixer,
                    dtmf: &dtmf,
                    wire_rate,
                    party_rates,
                    hearers: &hearers,
                    epoch: &epoch,
                    retired: &retired,
                    join_id,
                };
                // The new actor starts without the heard view: the taps it carried over are given
                // it again, with those that attached since.
                self.put_join_on_actor(call_id, &parts).await
            }
            Ok(_) => {
                Err("a rate or frame length the bot's stream was built for changed".to_string())
            }
            Err(reason) => Err(reason),
        };
        match attached {
            Ok(()) => {
                // An end that ran while the forks were going on may already have taken the bot off;
                // what this put back after it is taken off again.
                let still_live = epoch.load(Ordering::Acquire) == generation
                    && self.ws_joins.get(call_id).is_some_and(|join| {
                        join.join_id == join_id && *join.phase.borrow() == JoinPhase::Live
                    });
                if still_live {
                    tracing::info!(
                        target: "siphon_rtp::media",
                        call_id,
                        "ws join re-attached after renegotiation"
                    );
                } else {
                    self.remove_join_forks(call_id, &tap_tag, &retired).await;
                }
            }
            Err(reason) => {
                tracing::warn!(
                    target: "siphon_rtp::media",
                    call_id,
                    reason,
                    "ws join cannot follow the renegotiated media path; ending it and restoring the relay"
                );
                self.fail_ws_join(call_id, join_id);
            }
        }
    }

    /// The decoded rate and egress shape of each party's leg as the call stands now.
    async fn current_join_shape(
        &self,
        call_id: &str,
    ) -> Result<([u32; 2], [HearerShape; 2]), String> {
        let codecs = self
            .owned_call_internal(call_id, |call| {
                [call.near_codec.clone(), call.far_codec.clone()]
            })
            .ok_or_else(|| "call no longer exists".to_string())?;
        let mut rates = [0u32; 2];
        let mut present = Vec::with_capacity(2);
        for (index, codec) in codecs.iter().enumerate() {
            let codec = codec
                .as_ref()
                .ok_or_else(|| "a party has no negotiated codec".to_string())?;
            rates[index] = pcm_rate_of(codec)?;
            present.push(codec.clone());
        }
        let shapes = super::egress_shapes_off_reactor(present).await?;
        Ok((rates, [Some(shapes[0]), Some(shapes[1])]))
    }

    /// End a join the engine cannot carry on: record the reason, tell the transport to stop and
    /// report it, so the daemon restores the call exactly as it does for a bot that closed.
    fn fail_ws_join(&self, call_id: &str, join_id: u64) {
        let Some(mut join) = self
            .ws_joins
            .get_mut(call_id)
            .filter(|join| join.join_id == join_id)
        else {
            return;
        };
        if let Ok(mut slot) = join.end_reason.lock() {
            *slot = Some(WsBridgeEndReason::TransportError);
        }
        if let Some(stop) = join.stop.take() {
            let _ = stop.send(JoinStopReason::TransportError);
        }
        report_ended(&self.join_ended.0, call_id.to_string(), join.join_id);
    }
}

/// The `stop` reason the bot is told for an end the engine names.
fn stop_reason_of(reason: WsBridgeEndReason) -> JoinStopReason {
    match reason {
        WsBridgeEndReason::Detached => JoinStopReason::Detached,
        WsBridgeEndReason::CallEnded => JoinStopReason::CallEnded,
        _ => JoinStopReason::TransportError,
    }
}

/// Tell a transport to finish (it sends `stop` and a Close and waits for the bot's own), and leave it
/// to do that in the background: it is aborted if it has not finished within
/// [`TRANSPORT_CLOSE_BOUND`]. Nothing waits for the bot: the reply of a detach or a delete, the
/// re-offer, and the 1 s sweeper that reaps idle calls never wait on a bot that answers the Close
/// slowly or never.
fn stop_transport(
    stop: Option<tokio::sync::oneshot::Sender<JoinStopReason>>,
    transport: Option<tokio::task::JoinHandle<()>>,
    reason: JoinStopReason,
) {
    if let Some(stop) = stop {
        let _ = stop.send(reason);
    }
    if let Some(transport) = transport {
        siphon_rtp_media::bridge::ws::finish_in_background(transport, TRANSPORT_CLOSE_BOUND);
    }
}

impl WsJoin {
    /// Drop what the bot had sent and the actor had not played: it must not play on after the end.
    pub(super) fn flush_queues(&self) {
        for seat in self.hearers.iter().flatten() {
            seat.reader.flush();
        }
    }
}
