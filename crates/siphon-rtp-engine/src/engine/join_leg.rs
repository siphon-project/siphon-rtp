//! `join_leg`: join the single leg of one call (the **lender**, a browser's DTLS-SRTP `answer_local`
//! or `offer_local` call) with a leg of another (the **host**: a plain RTP, SDES or DTLS-SRTP call)
//! in one relay, without moving either call. A DTLS host is keyed the way the lender is, by its own
//! association (the relay is `DtlsBothMedia`-shaped); neither association is touched.
//!
//! Neither call is signalled and neither changes its dialog state (SDP origin, ICE credentials, DTLS
//! identity, TURN tag, owner). Only the media owner of the lender's endpoint changes: the relay runs
//! in a media actor registered under the host's call id, and the lender's DTLS flow on the bridge is
//! retargeted at it. The association, the selected ICE pair, the source gate and the reply latch all
//! stay: a browser that is keyed once never handshakes again (RFC 5764 §4.2, RFC 8842 §5.5), and
//! nothing is re-latched or re-opened by the move (RFC 3550 §8, docs/security-and-nat.md).
//!
//! The order is what makes a refusal atomic, as for `conference_seat`: every refusal is settled while
//! both calls relay as they did; only then does the engine stop each call's media owner, take the
//! leg's state off it, register the relay with that state, retarget the lender's flow and, last,
//! release the host's other leg when it had one.

//! # Who owns a call's media pipeline
//!
//! Every path that promotes, demotes, deregisters or re-registers a call's actor is checked against
//! this table; a change that adds a path updates it.
//!
//! | phase | owner | the join's claim | interception lock | verbs, holds, releases |
//! |---|---|---|---|---|
//! | free | the call (its own actor or kernel flows) | none | none | run; each holds the verb guard (`join_verb_guard`) from the dispatcher to its end, so a join answers busy meanwhile; the interception's own release takes no guard (it takes the lock) |
//! | claimed (a `join_leg` before its record, or an end of a join) | the join | held | taken after the release loop, held to the end of the commit (a dissolve holds it throughout) | refused `call-joined` before they change anything; a release drops its reason and leaves the media alone |
//! | joined (recorded) | the join's relay | none (dropped under the lock at the record's success) | free | refused `call-joined`; holds and releases are no-ops on the pipeline |
//! | joined, a `reoffer` or a carried verb in flight (a decoded `start_recording`, `stop_recording`, `block_dtmf`, `unblock_dtmf`, `attach_ws_tee`, `detach_ws_tee`, `subscribe_request`, `subscribe_answer`, `unsubscribe`, `start_capture`, `stop_capture`) | the join's relay | held by the verb (`Joins::claim_joined`, both calls), dropped at the verb's end | free | an unjoin or a reap waits for the verb (200 tries, 5 ms apart) and answers `join-leg-busy` if it outlasts the wait; the end of a deleted call ends the join regardless once the wait is out; a `reoffer` holds the interception lock from its last check that the join stands to its last write (the end of a join takes the same lock to take the pair, so the two are exclusive) and then answers `join-leg-ended` having written nothing; a carried verb does not hold that lock, and a `start_recording` whose join ended while its file was opening answers `call-joined: the join ended while the recording was being started; retry` and removes the file; any other verb is refused `call-joined`; the verb writes only the two calls' own state and the relay's egress gates, the gates before the calls |
//! | dissolving | the join | held by `take_pair` | held | as claimed |
//!
//! The guard is taken in the dispatcher (`Engine::join_dispatch_guard`) for every verb that
//! addresses a call and held through the verb's last install; the verbs that dial or open files
//! re-take it (the guard is counted, so two holds on one call proceed together). Guarded: offer,
//! answer, reoffer, answer_local, offer_local, offer_far, `conference_seat`, the media verbs (play,
//! record, tee, fork, anchor, block, echo and the like) and the rest. Not guarded: delete, query,
//! ICE candidates, attach and detach of an interception, join and unjoin themselves, checkpoint,
//! and the other conference verbs (they have their own seat claim). A caller that is not the
//! call's owner is passed on unguarded and answered `unknown call`; it holds no guard. A join and a
//! guarded verb therefore never overlap: a join arriving during a verb is `join-leg-busy`, a verb
//! arriving on a claimed or joined call is `call-joined`. The verbs a joined call answers that are
//! guarded are `reoffer` (restricted form, `join_leg/reoffer.rs`) and the carried verbs (a decoded
//! `start_recording`, `stop_recording`, `block_dtmf`, `unblock_dtmf`, the tee and subscription verbs and the two capture verbs, `join_leg/refusal.rs`): they
//! take the join's own claim on both calls instead of a verb guard, so the end of the join cannot
//! run under them, and a second such verb meanwhile answers `join-leg-busy`. A claim that fails on a verb is only
//! transient (it took the keys, saw the verb and gave way), so the checks inside a verb look at
//! joined calls only, and the failed claim settles its calls. The carry an answer runs never meets
//! a join (it logs an error if it finds the call joined).
//!
//! After the claim is dropped the join settles every call it leaves un-joined
//! ([`Engine::settle_unjoined`]) through the ordinary guarded demote. A call the join reported
//! stopped is not settled (its state matches the reply); the ids travel as locals. The paths that
//! run with neither the guard nor the claim are: the dispatcher's refusal (read-only); the
//! interception's attach and release (ordered by the interception lock and `join_claimed`); the
//! restore of a failed or ended join (it runs under the join's own claim, the owner of the pipeline,
//! so no other writer can reach the call); the sweeper's latch refresh (it skips a call that is
//! claimed or joined); and the non-verb internal paths (ICE and DTLS events, reaps), which end a
//! join only through `end_join_of`, which takes the claim.

use std::sync::{Arc, Mutex};

use dashmap::DashMap;
use siphon_rtp_datapath::{Datapath, FlowAction, SourceFilter};
use siphon_rtp_proto::{CmdResult, JoinedLeg};
use siphon_rtp_srtp::leg::SecureLeg;

use crate::dtls_bridge::{KeyedParty, PipelineTarget};
use crate::media_pipeline::{MediaCall, MediaControl};
use crate::reply_latch::SymmetricLatch;
use crate::x3::X3Taps;

use super::intercept::{tap_pairs, X3TapSource};
use super::negotiate::build_direction;
use super::seat_call::Handover;
use super::{
    error_result, ok_empty, unknown_call, Call, ClientId, Engine, NearSecureKey, Party,
    PipelineKind,
};

mod boxed;
pub(in crate::engine) mod carry;
mod host_rtcp;
mod plan;
mod refusal;
pub(in crate::engine) mod reoffer;
mod restore;
pub(in crate::engine) mod taps;
pub(in crate::engine) mod unjoin;

use plan::refused;
pub(super) use plan::{JoinRole, LegRead};
use restore::HeldLeg;

/// Where a call stands in a join.
#[derive(Clone, Debug)]
pub(super) struct JoinPeer {
    /// The other call of the join.
    pub(super) peer: String,
    pub(super) role: JoinRole,
}

/// The joins of the engine: which calls are joined with which, and which are being joined right now.
/// Drained with the calls.
#[derive(Default)]
pub(super) struct Joins {
    /// Calls a `join_leg` is working on, so two joins naming one call (crossed, or twice) never
    /// interleave: the second is refused `join-leg-busy`.
    claims: Box<DashMap<String, u64>>,
    /// The next claim owner token.
    next_token: std::sync::atomic::AtomicU64,
    /// Calls a verb that dials a bot is working on, with how many: a join over one of them is
    /// refused `join-leg-busy`, so the verb's commit cannot interleave with a join's.
    verbs: Box<DashMap<String, usize>>,
    by_call: Box<DashMap<String, JoinPeer>>,
    /// How many verb guards were ever taken (tests).
    #[cfg(test)]
    guards_taken: std::sync::atomic::AtomicU64,
}

/// Holds both calls of a join in progress; frees them however the join ends.
pub(super) struct JoinClaim<'a> {
    joins: &'a Joins,
    keys: [String; 2],
    /// The owner token each key was claimed with (`0`: held by another owner, not ours to free): a
    /// claim frees only what it took, so it can never drop another owner's hold on a call.
    tokens: [u64; 2],
}

impl Drop for JoinClaim<'_> {
    fn drop(&mut self) {
        for (key, token) in self.keys.iter().zip(self.tokens) {
            if token != 0 {
                self.joins.claims.remove_if(key, |_, owner| *owner == token);
            }
        }
    }
}

/// Why [`Joins::claim`] refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum ClaimRefused {
    /// One of the calls is joined already.
    Joined,
    /// Another join's claim holds a key; that join settles the calls when it ends.
    Held,
    /// A verb that dials a bot holds a call (or held it for a moment).
    Verb,
}

/// What [`Joins::claim_joined`] found.
pub(super) enum JoinedClaim<'a> {
    /// The call is not joined (any more): the verb is an ordinary one.
    NotJoined,
    /// Another operation holds one of the two calls.
    Busy,
    Held(JoinClaim<'a>),
}

/// What a verb holds on its call from the dispatcher to its end (see
/// [`Engine::join_dispatch_guard`]): the verb guard of a call that is not joined, or the join's own
/// claim for the `reoffer` and the carried verbs (`Engine::carried_while_joined`) a joined call
/// answers.
pub(super) enum DispatchHold<'a> {
    Verb(#[allow(dead_code)] VerbGuard<'a>),
    Joined(#[allow(dead_code)] JoinClaim<'a>),
}

/// Held by a verb that dials a bot and then rebuilds the call's media, from before the dial to the
/// end of the verb; frees itself however the verb ends.
pub(super) struct VerbGuard<'a> {
    joins: &'a Joins,
    key: Box<Box<str>>,
}

impl Drop for VerbGuard<'_> {
    fn drop(&mut self) {
        self.joins.verbs.remove_if_mut(&**self.key, |_, count| {
            *count = count.saturating_sub(1);
            *count == 0
        });
    }
}

impl Joins {
    /// A verb's hold on `call_id`; `None` when a join works on the call or has joined it.
    pub(super) fn verb_guard<'a>(&'a self, call_id: &str) -> Option<VerbGuard<'a>> {
        #[cfg(test)]
        self.guards_taken
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        *self.verbs.entry(call_id.to_string()).or_insert(0) += 1;
        let guard = VerbGuard {
            joins: self,
            key: Box::new(call_id.into()),
        };
        if self.claims.contains_key(call_id) || self.by_call.contains_key(call_id) {
            return None;
        }
        Some(guard)
    }

    /// The next owner token (never `0`).
    fn token(&self) -> u64 {
        self.next_token
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            + 1
    }

    /// Take `key` for `token` if nobody holds it; `0` when someone does.
    fn take_key(&self, key: &str) -> u64 {
        let token = self.token();
        match self.claims.entry(key.to_string()) {
            dashmap::mapref::entry::Entry::Vacant(vacant) => {
                vacant.insert(token);
                token
            }
            dashmap::mapref::entry::Entry::Occupied(_) => 0,
        }
    }

    /// Claim both calls, the lexically smaller key first, so two crossed joins contend on the same
    /// key and exactly one wins. Refused when either is already claimed or joined, or a verb that
    /// dials a bot holds either; the refusal says which.
    pub(super) fn claim<'a>(
        &'a self,
        first: &str,
        second: &str,
    ) -> Result<JoinClaim<'a>, ClaimRefused> {
        let mut keys = [first.to_string(), second.to_string()];
        keys.sort();
        if keys.iter().any(|key| self.by_call.contains_key(key)) {
            return Err(ClaimRefused::Joined);
        }
        // A verb in flight keeps its call: refused before any key is taken, so a verb re-taking its
        // guard (nested under the dispatcher's) never meets a transient claim of this join.
        if keys.iter().any(|key| self.verbs.contains_key(key)) {
            return Err(ClaimRefused::Verb);
        }
        let tokens = [self.take_key(&keys[0]), 0];
        let mut claim = JoinClaim {
            joins: self,
            keys,
            tokens,
        };
        // The first key is ours now: a failure on the second drops the claim and frees it.
        if claim.tokens[0] == 0 {
            return Err(ClaimRefused::Held);
        }
        claim.tokens[1] = self.take_key(&claim.keys[1]);
        if claim.tokens[1] == 0 {
            return Err(ClaimRefused::Held);
        }
        // A verb that dials a bot on either call keeps it: the claims are already ours, so a verb
        // arriving now sees them and gives way.
        if claim.keys.iter().any(|key| self.verbs.contains_key(key)) {
            return Err(ClaimRefused::Verb);
        }
        // A join recorded between the first look and the claim (it holds no claim once it is
        // recorded) is not ours to work on.
        if claim.keys.iter().any(|key| self.by_call.contains_key(key)) {
            return Err(ClaimRefused::Joined);
        }
        Ok(claim)
    }

    /// Hold both calls of the join `call_id` is part of for the length of one `reoffer`: the join's
    /// own claim, so the end of the join (an unjoin, a delete, a reap) waits for the verb, and a
    /// second verb on either call is refused. The verb then reads and writes both calls and tells
    /// the relay's actor of a direction change with the join certain to be standing.
    pub(super) fn claim_joined(&self, call_id: &str) -> JoinedClaim<'_> {
        let Some(peer) = self.by_call.get(call_id).map(|joined| joined.peer.clone()) else {
            return JoinedClaim::NotJoined;
        };
        let mut keys = [call_id.to_string(), peer.clone()];
        keys.sort();
        let tokens = [self.take_key(&keys[0]), self.take_key(&keys[1])];
        let claim = JoinClaim {
            joins: self,
            keys,
            tokens,
        };
        // A key another owner holds is theirs; the claim frees only what it took.
        if claim.tokens.contains(&0) {
            return JoinedClaim::Busy;
        }
        // The join may have ended between the look and the claim.
        if self
            .by_call
            .get(call_id)
            .is_some_and(|joined| joined.peer == peer)
        {
            JoinedClaim::Held(claim)
        } else {
            JoinedClaim::NotJoined
        }
    }

    /// Hold `call_id` as a stranger would (a test of the end of a join meeting a foreign claim).
    #[cfg(test)]
    pub(super) fn hold_foreign(&self, call_id: &str) {
        self.claims.insert(call_id.to_string(), self.token());
    }

    /// How many claim keys were ever taken (each take draws a token).
    #[cfg(test)]
    pub(super) fn keys_taken(&self) -> u64 {
        self.next_token.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// How many verb guards were ever taken, refused ones included.
    #[cfg(test)]
    pub(super) fn guards_taken(&self) -> u64 {
        self.guards_taken.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Let go of what [`Self::hold_foreign`] held.
    #[cfg(test)]
    pub(super) fn release_foreign(&self, call_id: &str) {
        self.claims.remove(call_id);
    }

    /// Whether a verb's count stands on `call_id` (tests).
    #[cfg(test)]
    pub(super) fn verbs_held(&self, call_id: &str) -> bool {
        self.verbs.contains_key(call_id)
    }

    /// Whether a `join_leg`, or the end of a join, is working on the call right now.
    pub(super) fn is_claimed(&self, call_id: &str) -> bool {
        self.claims.contains_key(call_id)
    }

    pub(super) fn peer_of(&self, call_id: &str) -> Option<JoinPeer> {
        self.by_call.get(call_id).map(|entry| entry.value().clone())
    }

    pub(super) fn record(&self, host: &str, lender: &str) {
        self.by_call.insert(
            host.to_string(),
            JoinPeer {
                peer: lender.to_string(),
                role: JoinRole::Host,
            },
        );
        self.by_call.insert(
            lender.to_string(),
            JoinPeer {
                peer: host.to_string(),
                role: JoinRole::Lender,
            },
        );
    }

    /// End the join `call_id` is part of, returning `(host, lender)`. Only the first of two racing
    /// callers gets it, which is what makes the end of a join happen once.
    ///
    /// Both calls are claimed first, so an end of either call that looks while the pair is being
    /// put back waits for it (`end_join_of`) and a verb on either is refused. The caller holds the
    /// interception sessions lock and ends the join with `dissolve_locked`, which frees the claims.
    pub(super) fn take_pair(
        &self,
        call_id: &str,
        force: bool,
    ) -> Option<(String, String, JoinClaim<'_>)> {
        let peer = self.by_call.get(call_id)?.peer.clone();
        // Freed when the caller drops it, however its end of the join goes (a dropped future
        // included), never by hand. A key someone else holds stays theirs: this claim owns only
        // what it took, and the other owner's drop frees the rest.
        let tokens = [self.take_key(call_id), self.take_key(&peer)];
        let claim = JoinClaim {
            joins: self,
            keys: [call_id.to_string(), peer],
            tokens,
        };
        // A key held by another owner: a stranger's transient claim, which its owner frees under the
        // interception lock or when its refused join returns. Not ended from under it unless
        // `force` (the end of a call that is going away, which must not leak the join); the caller
        // retries and logs.
        if tokens.contains(&0) && !force {
            return None;
        }
        let (host, lender) = self.take_pair_claimed(call_id)?;
        Some((host, lender, claim))
    }

    /// `take_pair` for a caller that already owns the claims on both calls (a `join_leg` ending the
    /// join it just made): the claim stays its alone, so there is exactly one owner of the keys.
    fn take_pair_claimed(&self, call_id: &str) -> Option<(String, String)> {
        let (_, own) = self.by_call.remove(call_id)?;
        self.by_call.remove(&own.peer);
        Some(match own.role {
            JoinRole::Host => (call_id.to_string(), own.peer),
            JoinRole::Lender => (own.peer, call_id.to_string()),
        })
    }

    /// The `(host, lender)` call ids of the join `call_id` is part of.
    pub(super) fn pair_of(&self, call_id: &str) -> Option<(String, String)> {
        let own = self.peer_of(call_id)?;
        Some(match own.role {
            JoinRole::Host => (call_id.to_string(), own.peer),
            JoinRole::Lender => (own.peer, call_id.to_string()),
        })
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.by_call.is_empty() && self.claims.is_empty() && self.verbs.is_empty()
    }

    /// How many calls are in a join (two for each join).
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.by_call.len() / 2
    }
}

/// Where a test holds a join (or the end of one) open.
#[cfg(test)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum JoinPoint {
    /// The commit window is open: the interception lock is held, nothing has been stopped.
    AfterLock,
    /// The relay is registered and the lender retargeted; the join is not recorded yet.
    BeforeRecord,
    /// The join is recorded and the host's former peer released; nothing has re-checked the calls.
    AfterRecord,
    /// A join's end has taken its pair and holds the claims; nothing is restored yet.
    BeforeRestore,
    /// A call put back on its own pipeline has its media actor, and is about to be checked.
    BeforeHold,
    /// A hold on a call has recorded its reason and done its promotion; it has not returned yet.
    InHold,
    /// A verb holds its call's guard and has not begun.
    InVerb,
    /// A re-offer of a joined call holds the join's claim and has not begun.
    InJoinedReoffer,
    /// A re-offer of a joined call has answered everything it can refuse and is about to tell the
    /// relay and write.
    JoinedReofferCommit,
    /// A release is about to demote a call that nothing holds any more.
    InDemote,
    /// A demote has decided and is about to re-check the call's holds before it deregisters.
    BeforeDeregister,
    /// The lender's key is in; nothing has been released yet and the interception lock is not held.
    BeforeRelease,
}

/// An armed pause: the point, the signal that it was reached, and the signal to go on.
#[cfg(test)]
type ArmedPause = (
    JoinPoint,
    Arc<tokio::sync::Notify>,
    Arc<tokio::sync::Notify>,
);

/// A test hook: arm a point, and the join reaching it reports `reached` and waits for `resume`.
#[cfg(test)]
#[derive(Default)]
pub(super) struct JoinPause {
    armed: Mutex<Option<ArmedPause>>,
    /// The call whose media owner does not answer a surrender, once.
    surrender_fault: Mutex<Option<String>>,
    /// The next restore of a captured two-party host cannot put its capture back, once.
    capture_restore_fault: std::sync::atomic::AtomicBool,
    /// The next retarget of a DTLS host's flow fails, once.
    host_retarget_fault: std::sync::atomic::AtomicBool,
    /// The next redirect of a host's separate RTCP port to the relay fails, once.
    host_rtcp_redirect_fault: std::sync::atomic::AtomicBool,
}

#[cfg(test)]
impl JoinPause {
    /// Arm `point`; returns `(reached, resume)`.
    pub(super) fn arm(
        &self,
        point: JoinPoint,
    ) -> (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
        let (reached, resume) = (
            Arc::new(tokio::sync::Notify::new()),
            Arc::new(tokio::sync::Notify::new()),
        );
        if let Ok(mut armed) = self.armed.lock() {
            *armed = Some((point, reached.clone(), resume.clone()));
        }
        (reached, resume)
    }

    /// Make the next surrender of `call_id` fail, once.
    pub(super) fn fail_surrender_of(&self, call_id: &str) {
        if let Ok(mut fault) = self.surrender_fault.lock() {
            *fault = Some(call_id.to_string());
        }
    }

    /// Make the next restore of a captured two-party host fail to put its capture back, once.
    pub(super) fn fail_capture_restore(&self) {
        self.capture_restore_fault
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Make the next retarget of a DTLS host's flow fail, once.
    pub(super) fn fail_host_retarget(&self) {
        self.host_retarget_fault
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Make the next redirect of a host's RTCP port to the relay fail, once.
    pub(super) fn fail_host_rtcp_redirect(&self) {
        self.host_rtcp_redirect_fault
            .store(true, std::sync::atomic::Ordering::SeqCst);
    }

    /// Whether the injected failure of the RTCP port's redirect is armed (and consume it).
    pub(super) fn take_host_rtcp_redirect_fault(&self) -> bool {
        self.host_rtcp_redirect_fault
            .swap(false, std::sync::atomic::Ordering::SeqCst)
    }

    /// Whether the injected failure of a DTLS host's retarget is armed (and consume it).
    pub(super) fn take_host_retarget_fault(&self) -> bool {
        self.host_retarget_fault
            .swap(false, std::sync::atomic::Ordering::SeqCst)
    }

    pub(super) fn take_capture_restore_fault(&self) -> bool {
        self.capture_restore_fault
            .swap(false, std::sync::atomic::Ordering::SeqCst)
    }

    pub(super) fn take_surrender_fault(&self, call_id: &str) -> bool {
        self.surrender_fault.lock().is_ok_and(|mut fault| {
            if fault.as_deref() == Some(call_id) {
                fault.take();
                true
            } else {
                false
            }
        })
    }

    pub(super) async fn at(&self, point: JoinPoint) {
        let hit = self
            .armed
            .lock()
            .ok()
            .and_then(|mut armed| match armed.as_ref() {
                Some((armed_at, ..)) if *armed_at == point => armed.take(),
                _ => None,
            });
        if let Some((_, reached, resume)) = hit {
            reached.notify_one();
            resume.notified().await;
        }
    }
}

/// What one party's previous media owner left for the relay.
pub(super) struct Surrendered {
    secure: Option<SecureLeg>,
    gate: SourceFilter,
    latch: SymmetricLatch,
    /// The stream the party was receiving, for its RTCP `BYE` (RFC 3550 §6.3.7).
    relayed_ssrc: Option<u32>,
    /// The party's telephone-events were blocked from its peer (`block_dtmf`): the block goes with
    /// the leg, into the relay and back out of it.
    dtmf_blocked: bool,
    /// Both parties' blocks of the actor the call came from, for restoring a two-party host.
    dtmf_blocked_legs: [bool; 2],
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Whether a join is working on the call. Never inlined: the callers sit deep in the takeover
    /// and seating paths, whose debug frames are close to a test thread's stack.
    #[inline(never)]
    pub(super) fn join_claimed(&self, call_id: &str) -> bool {
        self.joins.is_claimed(call_id) || self.joins.peer_of(call_id).is_some()
    }

    /// The hold a verb that dials a bot keeps on the call from before its dial to its end, so a join
    /// cannot start in between (it answers `join-leg-busy`) and a call already joined or claimed is
    /// refused `call-joined`.
    #[inline(never)]
    pub(super) fn join_verb_guard(&self, call_id: &str) -> Result<VerbGuard<'_>, String> {
        self.joins.verb_guard(call_id).ok_or_else(|| {
            "call-joined: a join_leg is working on the call's media or has joined it".to_string()
        })
    }

    /// The hold of [`Self::join_verb_guard`] on every call a multi-source verb names, taken in
    /// sorted order (so two verbs naming the same calls never wait on each other) before the verb
    /// dials or opens a file, and kept to its end. Refused `call-joined` if any is joined or claimed.
    #[inline(never)]
    pub(super) fn join_verb_guards(&self, call_ids: &[&str]) -> Result<Vec<VerbGuard<'_>>, String> {
        let mut sorted: Vec<&str> = call_ids.to_vec();
        sorted.sort_unstable();
        sorted.dedup();
        sorted
            .into_iter()
            .map(|call_id| self.join_verb_guard(call_id))
            .collect()
    }

    /// `Err` naming `call-joined` when `call_id` is joined or a join is working on it: a verb that
    /// reads a second call's audio would otherwise land its sink on the join's relay.
    #[inline(never)]
    pub(super) fn joined_source_refusal(&self, call_id: &str) -> Result<(), String> {
        if self.join_claimed(call_id) {
            return Err(format!(
                "call-joined: call {} is joined with another call's leg in one relay, which owns \
                 its media; it cannot be a source",
                super::scope::Key(call_id)
            ));
        }
        Ok(())
    }

    /// `Err` with the `joined` reason while a `join_leg` (or the end of a join) is working on the
    /// call. The verbs that rebuild a call's media path check this at their own commit point, which
    /// the dispatcher's refusal cannot reach once the verb has begun.
    #[inline(never)]
    pub(super) fn join_claim_refusal(&self, call_id: &str) -> Result<(), String> {
        // Called from verbs under the dispatcher guard, so no join can commit meanwhile and a
        // transient claim is not a reason to refuse: only a call already joined is.
        if self.joins.peer_of(call_id).is_some() {
            return Err(
                "a join_leg is working on the call's media (call-joined); retry when it ends"
                    .to_string(),
            );
        }
        Ok(())
    }
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Join the leg `from_tag` of host call `call_id` with the single leg of `lender`
    /// ([`Command::JoinLeg`]).
    ///
    /// [`Command::JoinLeg`]: siphon_rtp_proto::Command::JoinLeg
    #[allow(clippy::too_many_lines)]
    pub(super) async fn join_leg(
        &self,
        client: ClientId,
        call_id: &str,
        from_tag: &str,
        lender: &JoinedLeg,
    ) -> CmdResult {
        let lender_id = lender.call_id.as_str();
        // Both calls must be the client's before anything else is said, so the verb cannot be used to
        // probe for a call.
        for id in [call_id, lender_id] {
            if !self
                .calls
                .get(id)
                .is_some_and(|call| call.admits(client, id))
            {
                return unknown_call(id);
            }
        }
        if call_id == lender_id {
            return *refused("same-call", "a call cannot be joined with itself");
        }
        let claim = match self.joins.claim(call_id, lender_id) {
            Ok(claim) => claim,
            Err(refusal) => {
                let joined = self.joins.peer_of(call_id).is_some()
                    || self.joins.peer_of(lender_id).is_some();
                // A claim that failed on a verb held the keys for a moment: a release that skipped its
                // demote meanwhile is redone, as for a join that is refused later. A join that lost to
                // another join's claim leaves that to the winner: a demote here would take a verb guard
                // whose count the winner's last look at the verbs can see, and refuse the winner too.
                if refusal == ClaimRefused::Verb && !joined {
                    self.settle_unjoined(&[call_id, lender_id], &[]).await;
                }
                return *refused(
                    "busy",
                    if joined {
                        "the call is already joined, lent, or seated in a conference room"
                    } else {
                        "another operation is working on one of the calls"
                    },
                );
            }
        };
        let mut claim = Some(claim);
        let mut stopped = Vec::new();
        let result = self
            .join_leg_claimed(client, call_id, from_tag, lender, &mut claim, &mut stopped)
            .await;
        // The claim goes (on success it went under the lock already), then the calls the join left
        // un-joined are settled by the ordinary guarded paths: a release that landed while the join
        // owned a call left its pipeline alone.
        drop(claim);
        self.settle_unjoined(&[call_id, lender_id], &stopped).await;
        result
    }

    /// Demote what a release left alone while a join held it, for every call of `ids` that is not
    /// joined and that the join did not report stopped (its state matches the reply).
    pub(super) async fn settle_unjoined(&self, ids: &[&str], stopped: &[String]) {
        for id in ids {
            if stopped.iter().any(|call| call == id) || self.joins.peer_of(id).is_some() {
                continue;
            }
            self.demote_if_idle(id).await;
        }
    }

    /// [`Self::join_leg`] with both calls claimed by the caller.
    #[allow(clippy::too_many_lines)]
    async fn join_leg_claimed(
        &self,
        client: ClientId,
        call_id: &str,
        from_tag: &str,
        lender: &JoinedLeg,
        claim: &mut Option<JoinClaim<'_>>,
        stopped: &mut Vec<String>,
    ) -> CmdResult {
        let lender_id = lender.call_id.as_str();
        let host_first = match self.read_join_leg(client, call_id, from_tag, JoinRole::Host) {
            Ok(read) => read,
            Err(result) => return *result,
        };
        let lent_first =
            match self.read_join_leg(client, lender_id, &lender.from_tag, JoinRole::Lender) {
                Ok(read) => read,
                Err(result) => return *result,
            };
        // RFC 5764 §4.2: no SRTP key before the DTLS handshake completes. A join that arrives while it
        // runs waits for it (bounded).
        // A host's DTLS legs are waited for the same way, each on its own association.
        let unkeyed = !self.await_join_keys(&host_first, &lent_first).await;
        if unkeyed {
            if let Some(gone) = [call_id, lender_id]
                .into_iter()
                .find(|id| !self.calls.contains_key(*id))
            {
                return unknown_call(gone);
            }
            return *refused(
                "dtls-pending",
                "a DTLS-SRTP leg's handshake has not completed",
            );
        }
        // Everything that refuses on what the calls are now is decided before a recording is
        // released: a refused join changes nothing. (Read again below, with the lock held.)
        {
            let remote_of = |read: &LegRead| {
                self.datapath
                    .ice_validated_source(read.seat.leg.rtp.id)
                    .or_else(|| self.latched_remote(&read.seat.leg))
                    .or(read.seat.leg.remote_rtp)
            };
            let (Some(host_remote), Some(lent_remote)) =
                (remote_of(&host_first), remote_of(&lent_first))
            else {
                return *refused("no-peer-address", "a leg has no known peer address");
            };
            if let Err(reason) =
                self.build_join_relay(&host_first, &lent_first, host_remote, lent_remote)
            {
                return *refused("no-transcode", &reason);
            }
            if let Some((token, reason)) = self.host_takeover_refusal(&host_first) {
                return *refused(token, &reason);
            }
        }
        #[cfg(test)]
        self.join_pause.at(JoinPoint::BeforeRelease).await;
        // A recording either call was added to cannot follow it into the relay. Released here, before
        // the interception lock: releasing a hold can carry interceptions onto a rebuilt media path,
        // which takes that lock itself. The calls are read again once the lock is held.
        for id in [call_id, lender_id] {
            self.release_added_sources_for_call(
                id,
                siphon_rtp_proto::RecordingSourceRemovedReason::SourceReleased,
            )
            .await;
            // The release left the pipeline to this join (the claim is held): a host that was
            // promoted only for the recording goes back to its kernel relay now, so a join that then
            // fails restores it, and a refusal leaves it as it was. No interception lock is held,
            // so this may carry an interception, which takes it. (A relock under the lock cannot
            // happen: every release under a claim is a no-op until here.)
            self.demote_if_idle_owned(id).await;
        }
        // The calls' lawful interceptions follow their legs (ETSI TS 103 221-2): a warrant is never
        // refused, since a refusal would tell the target. The set cannot change under the join.
        // Freed on return, before the caller's claim: the lock is never free while the claim is gone.
        let _changing = self.x3_sessions.lock.lock().await;
        #[cfg(test)]
        self.join_pause.at(JoinPoint::AfterLock).await;
        // Both calls are read again now, with the lock held and nothing changed: either can have been
        // deleted, or created again under the same id, while this command waited, and what the relay
        // is built from must be what the calls are now.
        let (host, lent) = match (
            self.read_join_leg(client, call_id, from_tag, JoinRole::Host),
            self.read_join_leg(client, lender_id, &lender.from_tag, JoinRole::Lender),
        ) {
            (Ok(host), Ok(lent)) => {
                if host.instance != host_first.instance || lent.instance != lent_first.instance {
                    return *refused(
                        "call-replaced",
                        "a call was deleted and created again while the join waited",
                    );
                }
                (host, lent)
            }
            (Err(result), _) | (_, Err(result)) => return *result,
        };
        // Where each party receives: the ICE-validated pair, else the source the call latched, else
        // what it signalled. Read now, while each call's owner still reports it.
        let remote_of = |read: &LegRead| {
            self.datapath
                .ice_validated_source(read.seat.leg.rtp.id)
                .or_else(|| self.latched_remote(&read.seat.leg))
                .or(read.seat.leg.remote_rtp)
        };
        let (Some(host_remote), Some(lent_remote)) = (remote_of(&host), remote_of(&lent)) else {
            return *refused("no-peer-address", "a leg has no known peer address");
        };

        // The relay's two directions, built now so a codec this build cannot convert refuses the join
        // with both calls untouched. Gates start closed: the gate in force on each leg is carried in
        // from the actor that enforced it below, never derived from the signalled address.
        let media_call = match self.build_join_relay(&host, &lent, host_remote, lent_remote) {
            Ok(media_call) => media_call,
            Err(reason) => return *refused("no-transcode", &reason),
        };

        // What the host's own take-over refuses for, with the lock held and the calls as they are.
        if let Some((token, reason)) = self.host_takeover_refusal(&host) {
            return *refused(token, &reason);
        }

        // Where each call's attachments sit on the relay, settled with the other refusals.
        let (host_placement, lent_placement) = match self.join_placements(&host, &lent) {
            Ok(placements) => placements,
            Err(reason) => return *refused("no-transcode", &reason),
        };

        // From here on nothing refuses. Each call's own media owner stops and its taps come off.
        for id in [call_id, lender_id] {
            self.cancel_pending_fetches_for_call(id, siphon_rtp_proto::PlayEndReason::Stopped);
            self.media.control(id, MediaControl::StopPlay);
            self.stop_x3_call_taps(id).await;
        }
        // The relay carries the warrants of the leg that stays; a warrant whose target is the leg the
        // join releases is ended only once the join is recorded (`end_departed_warrants`), so a join
        // that fails ends nothing and the controller is told `target_left` only when the target left.
        let taps = self.join_x3_taps(
            call_id,
            lender_id,
            host_remote_local(&host),
            host_remote_local(&lent),
            (!host.seat.single_leg).then_some(host.kept_is_caller),
        );

        // Each call's decoded recordings stay open while their sinks are off the actors that are
        // surrendered, until they stand again (on the relay, or on the calls' own pipelines when
        // the join is undone).
        let _pinned = self.pin_pair_recordings(call_id, lender_id);
        let lent_taken = match self.surrender_leg(lender_id, &lent).await {
            Ok(taken) => taken,
            Err(reason) => {
                // The lender's owner did not answer: nothing else was touched.
                tracing::error!(target: "siphon_rtp::media", call_id = lender_id, reason, "join_leg: the lender's media owner did not hand its leg over");
                // The host was not touched: its actor still carries its capture.
                self.carry_x3_keeping_capture_locked(call_id).await;
                stopped.push(lender_id.to_string());
                self.end_x3_of_stopped_call_locked(lender_id).await;
                return error_result(
                    "join_leg",
                    &format!("internal: {reason}; the lent call's media path is stopped, delete the call"),
                );
            }
        };
        let host_taken = match self.surrender_leg(call_id, &host).await {
            Ok(taken) => taken,
            Err(reason) => {
                tracing::error!(target: "siphon_rtp::media", call_id, reason, "join_leg: the host's media owner did not hand its leg over");
                let restored = self
                    .restore_lent_after_failure(lender_id, &lent, lent_taken, lent_remote)
                    .await;
                stopped.push(call_id.to_string());
                if !restored {
                    stopped.push(lender_id.to_string());
                }
                self.end_x3_of_stopped_call_locked(call_id).await;
                return error_result(
                    "join_leg",
                    &format!(
                        "internal: {reason}; the host's media path is stopped, delete the call{}",
                        if restored { "" } else { " and the lent call" }
                    ),
                );
            }
        };

        // Say goodbye for the stream each party was receiving before the relay's own begins (RFC 3550
        // §6.3.7, as `conference_seat` does): the party sees one source end and another begin.
        let (mut host_taken, mut lent_taken) = (host_taken, lent_taken);
        self.send_goodbye(
            &host.seat.leg,
            (host_remote, host.rtcp_destination),
            host_taken.relayed_ssrc,
            host_taken.secure.as_mut(),
        )
        .await;
        self.send_goodbye(
            &lent.seat.leg,
            (lent_remote, None),
            lent_taken.relayed_ssrc,
            lent_taken.secure.as_mut(),
        )
        .await;

        let host_key = host_taken
            .secure
            .take()
            .map(|leg| Arc::new(Mutex::new(leg)));
        let lent_key = lent_taken
            .secure
            .take()
            .map(|leg| Arc::new(Mutex::new(leg)));
        let held_host = |key: Option<Arc<Mutex<SecureLeg>>>| HeldLeg {
            read: &host,
            key,
            taken: &host_taken,
            remote: host_remote,
        };
        let held_lent = |key: Option<Arc<Mutex<SecureLeg>>>| HeldLeg {
            read: &lent,
            key,
            taken: &lent_taken,
            remote: lent_remote,
        };
        let Some(lent_key) = lent_key else {
            return self
                .unwind_commit(
                    "the lent leg's keys were not handed over",
                    held_host(host_key),
                    held_lent(None),
                    None,
                    None,
                    stopped,
                )
                .await;
        };
        // A DTLS host is keyed by the retarget below, as the lender is; an SDES host's key is the
        // call's own and goes in now. Checked before anything is registered or redirected.
        let host_dtls = host.seat.keying.is_dtls();
        if host_dtls && host_key.is_none() {
            return self
                .unwind_commit(
                    "the host leg's keys were not handed over",
                    held_host(None),
                    held_lent(Some(lent_key)),
                    None,
                    None,
                    stopped,
                )
                .await;
        }
        let mut media_call = media_call;
        media_call.carry_ingress(
            host.seat.leg.rtp.id,
            host_taken.gate,
            &host_taken.latch,
            Some(host_remote),
        );
        media_call.carry_ingress(
            lent.seat.leg.rtp.id,
            lent_taken.gate,
            &lent_taken.latch,
            Some(lent_remote),
        );
        if let Some(key) = host_key.as_ref().filter(|_| !host_dtls) {
            media_call = media_call.with_near_secure_leg(key.clone());
        }
        // A host that keeps RTCP on a port of its own has it carried both ways (RFC 3550 §7).
        media_call = self.with_host_rtcp(
            media_call,
            &held_host(host_key.clone()),
            &held_lent(Some(lent_key.clone())),
        );
        // A block of a party's telephone-events (`block_dtmf`) is in force from the relay's first
        // packet: party A is the host's leg, party B the lender's.
        media_call.set_dtmf_blocked(true, host_taken.dtmf_blocked);
        media_call.set_dtmf_blocked(false, lent_taken.dtmf_blocked);
        if let Some((taps_a, taps_b)) = taps {
            media_call.start_x3((taps_a, taps_b));
        }
        self.carry_taps_onto(&mut media_call, call_id, &host_placement)
            .await;
        self.carry_taps_onto(&mut media_call, lender_id, &lent_placement)
            .await;
        // …and so do the pcap captures: the same files, from the relay's first packet.
        if let Some(capture) = self.relay_capture_of_join(&host, &lent) {
            media_call.start_capture(capture);
        }
        let owner_events = self.event_sink(host.seat.owner);
        // This join's actor, by identity: an unwind stops it and never a later call's.
        let registration = Some(self.media.register(
            media_call,
            self.datapath.clone(),
            owner_events,
        ));
        // A kernel-relayed host's released peer must not forward into the kept party from before the
        // redirect to its release: its flows drop until the join is recorded (a failed join
        // installs the relay's flows again).
        if host.kernel_relay {
            if let Some(peer) = host.seat.peer.as_ref() {
                for endpoint in peer.endpoint_ids() {
                    if let Err(error) = self.datapath.install_flow(endpoint, FlowAction::Drop) {
                        tracing::warn!(target: "siphon_rtp::media", call_id, %error, "join_leg: the released peer's flow could not be dropped");
                    }
                }
            }
        }
        // The host's endpoint redirects to the dispatcher, which routes it to the relay; the lender's
        // already redirects to its DTLS bridge, which keeps the association.
        if let Err(error) = self
            .datapath
            .install_flow(host.seat.leg.rtp.id, FlowAction::Redirect)
            .and_then(|()| self.redirect_host_rtcp(&host))
        {
            tracing::error!(target: "siphon_rtp::media", call_id, %error, "join_leg: redirect the host leg");
            return self
                .unwind_commit(
                    "the host leg could not be redirected to the relay",
                    held_host(host_key),
                    held_lent(Some(lent_key)),
                    None,
                    registration,
                    stopped,
                )
                .await;
        }
        // The lender's association keeps its flow; only the owner it keys and feeds changes. Never
        // `renegotiate`: that re-derives the gate from the signalled address (docs/security-and-nat.md).
        let retargeted = match host_key.as_ref().filter(|_| host_dtls) {
            Some(key) => self.retarget_host_flow(call_id, &host, key.clone()),
            None => Ok(()),
        }
        .and_then(|()| self.retarget_lent_flow(call_id, &lent, lent_key.clone()));
        if let Err(reason) = retargeted {
            tracing::error!(target: "siphon_rtp::media", call_id, reason, "join_leg: retarget a DTLS leg's flow");
            return self
                .unwind_commit(
                    reason,
                    held_host(host_key),
                    held_lent(Some(lent_key)),
                    None,
                    registration,
                    stopped,
                )
                .await;
        }
        // Each leg with an ICE agent keeps following the pair it selects, now into the relay.
        if host.ice {
            self.follow_ice_selection(host.seat.leg.rtp.id);
        }
        if lent.ice {
            self.follow_ice_selection(lent.seat.leg.rtp.id);
        }

        #[cfg(test)]
        self.join_pause.at(JoinPoint::BeforeRecord).await;
        // A DTLS host's key stays with its association on the bridge (retained for a re-offer); only
        // an SDES host's is the call's own to re-key in place.
        let recorded_key = host_key.clone().filter(|_| !host_dtls);
        if let Err(gone) = self.record_join(&host, &lent, recorded_key) {
            // A call was deleted, or created again, while the join moved: the survivor goes back.
            return self
                .unwind_commit(
                    "a call ended while the join was being made",
                    held_host(host_key),
                    held_lent(Some(lent_key)),
                    Some(&gone),
                    registration,
                    stopped,
                )
                .await;
        }
        // A two-party host's captures are the collapsed call's: the released leg's file ends here.
        if !host.seat.single_leg {
            self.restate_captures_after_collapse(call_id, host.kept_is_caller)
                .await;
        }
        // The calls' recordings and DTMF blocks go on, on the relay.
        self.route_into_join(
            call_id,
            lender_id,
            (host_taken.dtmf_blocked, lent_taken.dtmf_blocked),
            (!host.seat.single_leg).then_some(host.kept_is_caller),
        );
        self.end_departed_warrants(call_id, &host).await;
        if !host.seat.single_leg {
            self.normalise_host_warrants(call_id, host.kept_is_caller);
        }
        // Only now, with the join recorded, is the host's former peer released: a join that failed
        // before this point leaves a kernel-relayed host able to take its flows back.
        if let Some(peer) = host.seat.peer {
            self.release_peer_leg(&peer).await;
        }
        #[cfg(test)]
        self.join_pause.at(JoinPoint::AfterRecord).await;
        if let Some(gone) = [&host, &lent]
            .into_iter()
            .find(|read| {
                self.calls
                    .get(&read.call_id)
                    .is_none_or(|call| call.instance != read.instance)
            })
            .map(|read| read.call_id.clone())
        {
            // A call ended after it was recorded: end the join as its end would have.
            if let Some((host_id, lender_id)) = self.joins.take_pair_claimed(call_id) {
                stopped.extend(
                    self.dissolve_locked(
                        &host_id,
                        &lender_id,
                        Some(&gone),
                        siphon_rtp_proto::JoinEndReason::PeerDeleted,
                    )
                    .await,
                );
            }
            return unknown_call(&gone);
        }
        tracing::info!(target: "siphon_rtp::media", call_id, lender = lender_id, "call legs joined");
        // Recorded: the claim goes while the interception lock is still held, so an end of the join
        // that waited on the lock finds the keys free.
        drop(claim.take());
        ok_empty()
    }

    /// The two-party relay of a join: A is the host's kept leg, B the lender's.
    fn build_join_relay(
        &self,
        host: &LegRead,
        lent: &LegRead,
        host_remote: std::net::SocketAddr,
        lent_remote: std::net::SocketAddr,
    ) -> Result<MediaCall, String> {
        let events_in = |read: &LegRead| {
            read.ingress.as_ref().map_or_else(
                || read.seat.telephone_event.map(|event| event.payload_type),
                |ingress| ingress.event_payload_type,
            )
        };
        let events_out = |read: &LegRead| read.seat.telephone_event.map(|event| event.payload_type);
        // A→B: decode what the host's party sends, encode for the lent one.
        let a_to_b = build_direction(
            host.seat.leg.rtp.id,
            SourceFilter::Closed,
            lent.seat.leg.rtp.id,
            lent_remote,
            &host.seat.codec,
            &lent.seat.codec,
            (events_in(host), None),
            events_out(lent),
            false,
            crate::media_pipeline::EchoProfile::default(),
            false,
            None,
        )?;
        let b_to_a = build_direction(
            lent.seat.leg.rtp.id,
            SourceFilter::Closed,
            host.seat.leg.rtp.id,
            host_remote,
            &lent.seat.codec,
            &host.seat.codec,
            (events_in(lent), None),
            events_out(host),
            false,
            crate::media_pipeline::EchoProfile::default(),
            false,
            None,
        )?;
        let mut call = MediaCall::new(
            host.call_id.clone(),
            host.tag.clone(),
            Some(lent.tag.clone()),
            a_to_b,
            b_to_a,
            true,
        )
        .with_leg_latch(!host.seat.latch_off, !lent.seat.latch_off)
        // The lent leg's key comes from its handshake's retained copy, once the flow is retargeted.
        .with_far_secure_pending()
        .with_egress_gates(host.receives, lent.receives);
        // A host keyed by its own DTLS handshake (RFC 5764 §4.2) is a second awaited key: the relay
        // opens only once both associations have delivered theirs (`PipelineKind::DtlsBothMedia`).
        if host.seat.keying.is_dtls() {
            call = call.with_caller_secure_pending();
        }
        // An ICE leg sends nowhere until a pair is selected (RFC 8445 §12).
        for read in [host, lent] {
            if read.ice {
                call = call.with_egress_awaiting_ice(read.seat.leg.rtp.id);
            }
        }
        call.set_ingress_audio_payload_types(
            host.ingress
                .as_ref()
                .map(|ingress| ingress.audio_payload_type),
            lent.ingress
                .as_ref()
                .map(|ingress| ingress.audio_payload_type),
        );
        Ok(call)
    }

    /// Stop `read`'s media owner and take the leg's state off it: its SRTP contexts, the source gate
    /// in force (an ICE selection narrows it inside the actor), the reply latch it learned, and the
    /// SSRC of the stream the party was receiving.
    async fn surrender_leg(&self, call_id: &str, read: &LegRead) -> Result<Surrendered, String> {
        #[cfg(test)]
        if self.join_pause.take_surrender_fault(call_id) {
            return Err("the media owner did not answer (injected)".to_string());
        }
        let taken = self
            .take_over_leg(call_id, Handover::Join, &read.seat)
            .await?;
        Ok(Surrendered {
            secure: taken.secure,
            gate: taken.accepted_source,
            latch: taken.latch,
            relayed_ssrc: taken.relayed_ssrc,
            dtmf_blocked: taken.attached.dtmf_blocked,
            dtmf_blocked_legs: taken.attached.dtmf_blocked_legs,
        })
    }

    /// Point the host's DTLS flow at the relay as its caller party A, delivering its key
    /// (RFC 5764 §4.2). Like the lender's, the association, gate and latch stay.
    fn retarget_host_flow(
        &self,
        host_call_id: &str,
        host: &LegRead,
        key: Arc<Mutex<SecureLeg>>,
    ) -> Result<(), &'static str> {
        #[cfg(test)]
        if self.join_pause.take_host_retarget_fault() {
            return Err("the host leg's DTLS flow could not be retargeted (injected)");
        }
        let target = PipelineTarget::Call {
            media: self.media.clone(),
            call_id: host_call_id.to_string(),
            party: KeyedParty::Caller,
        };
        self.dtls_bridge()
            .retarget(host.seat.leg.rtp.id, target, Some(key))
    }

    /// Point the lent leg's DTLS flow at the relay, delivering its key (RFC 5764 §4.2).
    fn retarget_lent_flow(
        &self,
        host_call_id: &str,
        lent: &LegRead,
        key: Arc<Mutex<SecureLeg>>,
    ) -> Result<(), &'static str> {
        #[cfg(test)]
        if self
            .join_retarget_fault
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            return Err("the lent leg's DTLS flow could not be retargeted (injected)");
        }
        let target = PipelineTarget::Call {
            media: self.media.clone(),
            call_id: host_call_id.to_string(),
            party: KeyedParty::Callee,
        };
        self.dtls_bridge()
            .retarget(lent.seat.leg.rtp.id, target, Some(key))
    }

    /// Record the join on both calls. `Err` names the call that is gone, or was created again under
    /// its id, and nothing is changed then. Neither call's guard is held while the other is looked up
    /// (the calls can share a shard of the table).
    fn record_join(
        &self,
        host: &LegRead,
        lent: &LegRead,
        host_key: Option<Arc<Mutex<SecureLeg>>>,
    ) -> Result<(), String> {
        // Each call is checked under its own guard, so a call created again under its id is never
        // marked. The lender goes first; if the host then turns out gone, the lender is put back.
        let previous = {
            let Some(mut lent_call) = self.calls.get_mut(&lent.call_id) else {
                return Err(lent.call_id.clone());
            };
            if lent_call.instance != lent.instance {
                return Err(lent.call_id.clone());
            }
            let previous = lent_call.pipeline;
            self.set_pipeline(&mut lent_call, PipelineKind::Lent);
            previous
        };
        let host_marked = match self.calls.get_mut(&host.call_id) {
            Some(mut host_call) if host_call.instance == host.instance => {
                collapse_to_kept_leg(&mut host_call, host);
                host_call.near_secure_key = host_key.map(NearSecureKey);
                self.set_pipeline(&mut host_call, PipelineKind::Joined);
                true
            }
            _ => false,
        };
        // (the match's guard is dropped here, before the lender is looked up again)
        if !host_marked {
            if let Some(mut lent_call) = self.calls.get_mut(&lent.call_id) {
                if lent_call.instance == lent.instance {
                    self.set_pipeline(&mut lent_call, previous);
                }
            }
            return Err(host.call_id.clone());
        }
        self.joins.record(&host.call_id, &lent.call_id);
        Ok(())
    }

    /// End the host's warrants whose target is the leg a two-leg host's join releases, with
    /// `target_left`: the call goes on with the other leg, which the warrant does not name, and the
    /// browser's audio must never be attributed to the departed target. A warrant on the kept leg is
    /// untouched. Run only once the join is recorded, so a join that fails ends nothing. The caller holds
    /// the interception sessions lock, and the host's taps are already off.
    async fn end_departed_warrants(&self, host_id: &str, host: &LegRead) {
        if host.seat.single_leg {
            return;
        }
        let departed: Vec<super::intercept::X3Session> = {
            let Some(mut sessions) = self.x3_sessions.get_mut(host_id) else {
                return;
            };
            let (departed, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut *sessions)
                .into_iter()
                .partition(|session| session.target_is_caller != host.kept_is_caller);
            *sessions = kept;
            departed
        };
        self.x3_sessions
            .remove_if(host_id, |_, sessions| sessions.is_empty());
        for session in departed {
            tracing::info!(target: "siphon_rtp::li", call_id = host_id, "the target's leg left the call in a join_leg; ending its delivery");
            self.finish_x3_session(host_id, session, siphon_rtp_proto::X3EndReason::TargetLeft)
                .await;
        }
        self.pump_all_events();
    }

    /// Every delivery of both calls, as the taps of the join's relay: party A's ingress, party B's.
    /// Each delivery keeps its own channel, Correlation ID and sequence. `host_kept_is_caller` states
    /// the host's warrants relative to the leg that stays when the join released the other (a copy:
    /// the sessions themselves are restated once the join is recorded).
    fn join_x3_taps(
        &self,
        host_id: &str,
        lender_id: &str,
        host_local: std::net::SocketAddr,
        lender_local: std::net::SocketAddr,
        host_kept_is_caller: Option<bool>,
    ) -> Option<(X3Taps, X3Taps)> {
        let mut host_sources = self.x3_tap_sources(host_id);
        if let Some(kept_is_caller) = host_kept_is_caller {
            // The warrants of the released leg do not ride the relay; the others are restated
            // relative to the leg that stays.
            host_sources.retain(|source| source.target_is_caller == kept_is_caller);
            for source in &mut host_sources {
                source.target_is_caller = true;
            }
        }
        join_taps_of(
            &host_sources,
            &self.x3_tap_sources(lender_id),
            host_local,
            lender_local,
        )
    }

    /// Re-state the host's warrants relative to the leg that stays, which is the one party of the
    /// call once the other is released: `target_is_caller` then reads "the target is the kept leg".
    fn normalise_host_warrants(&self, host_id: &str, kept_is_caller: bool) {
        if let Some(mut sessions) = self.x3_sessions.get_mut(host_id) {
            for session in sessions.iter_mut() {
                session.target_is_caller = session.target_is_caller == kept_is_caller;
            }
        }
    }
}

/// The taps of a join's relay for the two calls' sources: §5.2.6 is target-relative, so a warrant of
/// the host's call names its target by that call's legs (A's ingress is the target's own for it), and
/// B's ingress is the target's own for the lender's warrants.
fn join_taps_of(
    host_sources: &[X3TapSource],
    lender_sources: &[X3TapSource],
    host_local: std::net::SocketAddr,
    lender_local: std::net::SocketAddr,
) -> Option<(X3Taps, X3Taps)> {
    if host_sources.is_empty() && lender_sources.is_empty() {
        return None;
    }
    let (host_at_a, host_at_b) = tap_pairs(host_sources, host_local, lender_local);
    let (lender_at_b, lender_at_a) = tap_pairs(lender_sources, lender_local, host_local);
    Some((
        host_at_a.merged(&lender_at_a),
        host_at_b.merged(&lender_at_b),
    ))
}

/// The engine-local address a leg's party talks to, for an interception's stamp.
fn host_remote_local(read: &LegRead) -> std::net::SocketAddr {
    read.seat.leg.rtp.local_addr
}

/// Rewrite the host call as the join leaves it: one (near) leg, the kept one, which is what the
/// controller's summary, events and sweep read off a call. A single-leg host is left as it is.
fn collapse_to_kept_leg(call: &mut Call, host: &LegRead) {
    if host.seat.single_leg {
        return;
    }
    let plan = &host.seat;
    call.near = plan.leg;
    call.far = None;
    call.from_tag = host.tag.clone();
    call.to_tag = None;
    call.caller_media_leg = super::CallerMediaLeg::Near;
    call.near_codec = Some(plan.codec.clone());
    call.far_codec = None;
    call.near_telephone_event = plan.telephone_event;
    call.far_telephone_event = None;
    call.near_direction = plan.direction;
    call.far_direction = crate::sdp::MediaDirection::SendRecv;
    call.near_sip_call_id = plan.sip_call_id.clone();
    call.far_sip_call_id = None;
    call.near_media_started_at_unix_ms = plan.media_started_at_unix_ms;
    call.far_media_started_at_unix_ms = None;
    call.relay_flows.clear();
    call.promotion_reasons.clear();
    call.collapsed_kept_is_caller = Some(host.kept_is_caller);
    // The kept leg's SDES keys stay on the call, so its next re-offer re-presents them.
    if plan.party == Party::Far {
        call.near_local_crypto = call.far_local_crypto.take();
        call.near_remote_crypto = call.far_remote_crypto.take();
        call.near_remote_ice = call.far_remote_ice.take();
    }
    call.far_local_crypto = None;
    call.far_remote_crypto = None;
    call.far_remote_ice = None;
    call.near_dtls = None;
    call.far_dtls = false;
    call.near_secure = plan.keying.is_secure();
    call.local_answer = None;
    // The call's descriptions are the engine's own from here on. The session continues the one the
    // kept party was last handed (the other party's, which the relay passed through): the same
    // session id, the version raised by its next description (RFC 3264 §8).
    call.local_origin = match plan.party {
        Party::Near => call.relayed_origins.near,
        Party::Far => call.relayed_origins.far,
    };
    // The call's ICE credentials are one set for both legs; the kept leg keeps them only if it runs
    // ICE itself (RFC 8445 is per leg), else the credentials would outlive the leg they belong to.
    if !host.ice {
        call.ice = None;
    }
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// The taps of a joined call's last delivery going: they sit on the host's relay with the other
    /// call's, so nothing is cleared while the other has a delivery (they are installed again
    /// without this call's), and the relay's taps come off when none is left. `false` when the call
    /// is not joined. The caller holds the interception sessions lock.
    pub(super) async fn clear_joined_x3(&self, call_id: &str) -> bool {
        let Some((host_id, lender_id)) = self.joins.pair_of(call_id) else {
            return false;
        };
        let peer = if call_id == host_id {
            &lender_id
        } else {
            &host_id
        };
        if self.x3_sessions.contains_key(peer.as_str()) {
            if let Err(reason) = self.install_joined_x3(call_id, &[]).await {
                tracing::error!(target: "siphon_rtp::li", call_id, reason, "the other call's deliveries could not be installed again on the join's relay");
                Box::pin(self.end_x3_where(
                    peer,
                    |_| true,
                    |_| siphon_rtp_proto::X3EndReason::TransportError,
                ))
                .await;
                self.stop_actor_x3(&host_id).await;
            }
        } else {
            self.stop_actor_x3(&host_id).await;
        }
        true
    }

    /// Install every delivery of both calls of a join on the host's relay, as `attach_x3`, a
    /// detach and the carry across a rebuild do. `own` is the whole set of `call_id`'s deliveries
    /// as the caller is installing it (an attach is not in the sessions map yet, a detach is already
    /// out of it); the other call's come from its sessions. The caller holds the interception
    /// sessions lock.
    pub(super) async fn install_joined_x3(
        &self,
        call_id: &str,
        own: &[X3TapSource],
    ) -> Result<(), String> {
        let Some((host_id, lender_id)) = self.joins.pair_of(call_id) else {
            return Err("the call is not joined".to_string());
        };
        let local_of = |id: &str| {
            self.calls
                .get(id)
                .map(|call| call.caller_leg().rtp.local_addr)
        };
        let (Some(host_local), Some(lender_local)) = (local_of(&host_id), local_of(&lender_id))
        else {
            return Err("call no longer exists".to_string());
        };
        let (host_sources, lender_sources) = if call_id == host_id {
            (own.to_vec(), self.x3_tap_sources(&lender_id))
        } else {
            (self.x3_tap_sources(&host_id), own.to_vec())
        };
        let taps = join_taps_of(&host_sources, &lender_sources, host_local, lender_local)
            .unwrap_or_default();
        self.media
            .control_confirmed(&host_id, vec![MediaControl::StartX3(Box::new(taps))])
            .await
            .map_err(|error| format!("media actor unavailable: {error}"))
    }
}
