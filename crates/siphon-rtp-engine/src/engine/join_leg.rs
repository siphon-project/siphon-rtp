//! `join_leg`: join the single leg of one call (the **lender**, a browser's DTLS-SRTP `answer_local`
//! or `offer_local` call) with a leg of another (the **host**, a plain RTP or SDES call) in one
//! relay, without moving either call.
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
mod plan;
mod refusal;
pub(in crate::engine) mod unjoin;

pub(super) use plan::JoinRole;
use plan::{refused, LegRead};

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
    claims: DashMap<String, ()>,
    by_call: DashMap<String, JoinPeer>,
}

/// Holds both calls of a join in progress; frees them however the join ends.
struct JoinClaim<'a> {
    joins: &'a Joins,
    keys: [String; 2],
}

impl Drop for JoinClaim<'_> {
    fn drop(&mut self) {
        for key in &self.keys {
            self.joins.claims.remove(key);
        }
    }
}

impl Joins {
    /// Claim both calls, the lexically smaller key first, so two crossed joins contend on the same
    /// key and exactly one wins. `None` when either is already claimed or joined.
    fn claim<'a>(&'a self, first: &str, second: &str) -> Option<JoinClaim<'a>> {
        let mut keys = [first.to_string(), second.to_string()];
        keys.sort();
        let taken = |key: &str| self.claims.insert(key.to_string(), ()).is_some();
        if taken(&keys[0]) {
            return None;
        }
        let claim = JoinClaim { joins: self, keys };
        // The first key is ours now: a failure on the second drops the claim and frees it.
        if taken(&claim.keys[1]) {
            self.claims.remove(&claim.keys[0]);
            std::mem::forget(claim);
            return None;
        }
        Some(claim)
    }

    pub(super) fn peer_of(&self, call_id: &str) -> Option<JoinPeer> {
        self.by_call.get(call_id).map(|entry| entry.value().clone())
    }

    fn record(&self, host: &str, lender: &str) {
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
    fn take_pair(&self, call_id: &str) -> Option<(String, String)> {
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
        self.by_call.is_empty() && self.claims.is_empty()
    }

    /// How many calls are in a join (two for each join).
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.by_call.len() / 2
    }
}

/// What one party's previous media owner left for the relay.
struct Surrendered {
    secure: Option<SecureLeg>,
    gate: SourceFilter,
    latch: SymmetricLatch,
    /// The stream the party was receiving, for its RTCP `BYE` (RFC 3550 §6.3.7).
    relayed_ssrc: Option<u32>,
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
        let Some(_claim) = self.joins.claim(call_id, lender_id) else {
            return *refused("busy", "another join_leg is working on one of the calls");
        };
        let host = match self.read_join_leg(client, call_id, from_tag, JoinRole::Host) {
            Ok(read) => read,
            Err(result) => return *result,
        };
        let lent = match self.read_join_leg(client, lender_id, &lender.from_tag, JoinRole::Lender) {
            Ok(read) => read,
            Err(result) => return *result,
        };
        // RFC 5764 §4.2: no SRTP key before the DTLS handshake completes. A join that arrives while it
        // runs waits for it (bounded); both calls are read again afterwards, since either can be
        // deleted, or created again under the same id, while this command waits.
        if self.await_dtls_key(lent.seat.leg.rtp.id).await != crate::dtls_bridge::KeyWait::Keyed {
            if let Some(gone) = [call_id, lender_id]
                .into_iter()
                .find(|id| !self.calls.contains_key(*id))
            {
                return unknown_call(gone);
            }
            return *refused(
                "dtls-pending",
                "the lent leg's DTLS-SRTP handshake has not completed",
            );
        }
        let (host, lent) = match (
            self.read_join_leg(client, call_id, from_tag, JoinRole::Host),
            self.read_join_leg(client, lender_id, &lender.from_tag, JoinRole::Lender),
        ) {
            (Ok(host_again), Ok(lent_again)) => {
                if host_again.instance != host.instance || lent_again.instance != lent.instance {
                    return *refused(
                        "call-replaced",
                        "a call was deleted and created again while the join waited",
                    );
                }
                (host_again, lent_again)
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

        // The calls' lawful interceptions follow their legs (ETSI TS 103 221-2): a warrant is never
        // refused, since a refusal would tell the target. The set cannot change under the join.
        let _changing = self.x3_sessions.lock.lock().await;
        // A recording either call was added to cannot follow it into the relay.
        for id in [call_id, lender_id] {
            self.release_added_sources_for_call(
                id,
                siphon_rtp_proto::RecordingSourceRemovedReason::SourceReleased,
            )
            .await;
        }
        self.normalise_host_warrants(call_id, host.kept_is_caller);
        let taps = self.join_x3_taps(
            call_id,
            lender_id,
            host_remote_local(&host),
            host_remote_local(&lent),
        );

        // From here on nothing refuses. Stop each call's own media owner and take its legs' state.
        for id in [call_id, lender_id] {
            self.cancel_pending_fetches_for_call(id, siphon_rtp_proto::PlayEndReason::Stopped);
            self.media.control(id, MediaControl::StopPlay);
            self.stop_x3_call_taps(id).await;
        }
        let lent_taken = match self.surrender_leg(lender_id, &lent).await {
            Ok(taken) => taken,
            Err(reason) => {
                // The lender's owner did not answer: nothing else was touched.
                tracing::error!(target: "siphon_rtp::media", call_id = lender_id, reason, "join_leg: the lender's media owner did not hand its leg over");
                self.carry_x3_across_answer_locked(call_id).await;
                self.end_x3_of_stopped_call(lender_id).await;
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
                self.end_x3_of_stopped_call(call_id).await;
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
            host_remote,
            host_taken.relayed_ssrc,
            host_taken.secure.as_mut(),
        )
        .await;
        self.send_goodbye(
            &lent.seat.leg,
            lent_remote,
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
        let Some(lent_key) = lent_key else {
            return self
                .fail_commit(
                    "the lent leg's keys were not handed over",
                    (&host, host_key, &host_taken, host_remote),
                    (&lent, None, &lent_taken, lent_remote),
                )
                .await;
        };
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
        if let Some(key) = &host_key {
            media_call = media_call.with_near_secure_leg(key.clone());
        }
        if let Some((taps_a, taps_b)) = taps {
            media_call.start_x3((taps_a, taps_b));
        }
        let owner_events = self.event_sink(host.seat.owner);
        self.media
            .register(media_call, self.datapath.clone(), owner_events);
        // The host's endpoint redirects to the dispatcher, which routes it to the relay; the lender's
        // already redirects to its DTLS bridge, which keeps the association.
        if let Err(error) = self
            .datapath
            .install_flow(host.seat.leg.rtp.id, FlowAction::Redirect)
        {
            tracing::error!(target: "siphon_rtp::media", call_id, %error, "join_leg: redirect the host leg");
            self.media.deregister(call_id);
            return self
                .fail_commit(
                    "the host leg could not be redirected to the relay",
                    (&host, host_key, &host_taken, host_remote),
                    (&lent, Some(lent_key), &lent_taken, lent_remote),
                )
                .await;
        }
        // The lender's association keeps its flow; only the owner it keys and feeds changes. Never
        // `renegotiate`: that re-derives the gate from the signalled address (docs/security-and-nat.md).
        let retargeted = self.retarget_lent_flow(call_id, &lent, lent_key.clone());
        if let Err(reason) = retargeted {
            tracing::error!(target: "siphon_rtp::media", call_id, reason, "join_leg: retarget the lent leg");
            self.media.deregister(call_id);
            return self
                .fail_commit(
                    reason,
                    (&host, host_key, &host_taken, host_remote),
                    (&lent, Some(lent_key), &lent_taken, lent_remote),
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

        // Only now, with the join in, is the host's former peer released.
        if let Some(peer) = host.seat.peer {
            self.release_peer_leg(&peer).await;
        }
        let recorded = self.record_join(&host, &lent, host_key);
        if !recorded {
            // A call was deleted while the join moved: end the join so the survivor goes back.
            self.joins.record(call_id, lender_id);
            self.end_join_of(call_id, siphon_rtp_proto::JoinEndReason::PeerDeleted)
                .await;
            return unknown_call(call_id);
        }
        tracing::info!(target: "siphon_rtp::media", call_id, lender = lender_id, "call legs joined");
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
        let taken = self
            .take_over_leg(call_id, Handover::Join, &read.seat)
            .await?;
        Ok(Surrendered {
            secure: taken.secure,
            gate: taken.accepted_source,
            latch: taken.latch,
            relayed_ssrc: taken.relayed_ssrc,
        })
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

    /// Record the join on both calls. `false` when a call is gone.
    fn record_join(
        &self,
        host: &LegRead,
        lent: &LegRead,
        host_key: Option<Arc<Mutex<SecureLeg>>>,
    ) -> bool {
        let Some(mut host_call) = self.calls.get_mut(&host.call_id) else {
            return false;
        };
        if !self.calls.contains_key(&lent.call_id) {
            return false;
        }
        collapse_to_kept_leg(&mut host_call, host);
        host_call.near_secure_key = host_key.map(NearSecureKey);
        host_call.pipeline = PipelineKind::Joined;
        drop(host_call);
        let Some(mut lent_call) = self.calls.get_mut(&lent.call_id) else {
            return false;
        };
        lent_call.pipeline = PipelineKind::Lent;
        drop(lent_call);
        self.joins.record(&host.call_id, &lent.call_id);
        true
    }

    /// An internal failure after the commit point: put the calls back on their own pipelines from the
    /// legs already held, or say plainly which call has to be deleted.
    async fn fail_commit(
        &self,
        reason: &str,
        host: (
            &LegRead,
            Option<Arc<Mutex<SecureLeg>>>,
            &Surrendered,
            std::net::SocketAddr,
        ),
        lent: (
            &LegRead,
            Option<Arc<Mutex<SecureLeg>>>,
            &Surrendered,
            std::net::SocketAddr,
        ),
    ) -> CmdResult {
        let (host_read, host_key, host_taken, host_remote) = host;
        let (lent_read, lent_key, lent_taken, lent_remote) = lent;
        let lent_back = self
            .put_back_on_local_pipeline(
                &lent_read.call_id,
                &lent_read.seat.leg,
                unjoin::Restored {
                    secure: lent_key,
                    gate: lent_taken.gate,
                    latch: lent_taken.latch.clone(),
                    destination: lent_remote,
                },
            )
            .await;
        // A two-leg host's relay cannot be rebuilt from one leg: the call is deleted instead.
        let host_back = host_read.seat.single_leg
            && self
                .put_back_on_local_pipeline(
                    &host_read.call_id,
                    &host_read.seat.leg,
                    unjoin::Restored {
                        secure: host_key,
                        gate: host_taken.gate,
                        latch: host_taken.latch.clone(),
                        destination: host_remote,
                    },
                )
                .await;
        let undone = match (host_back, lent_back) {
            (true, true) => "both calls are back on their own pipelines".to_string(),
            (false, true) => format!(
                "the host call's media path is stopped, delete call {}",
                host_read.call_id
            ),
            (true, false) => format!(
                "the lent call's media path is stopped, delete call {}",
                lent_read.call_id
            ),
            (false, false) => "both calls' media paths are stopped, delete both calls".to_string(),
        };
        error_result("join_leg", &format!("internal: {reason}; {undone}"))
    }

    /// The lender after the host's owner failed to answer: back on its own pipeline from the leg held.
    async fn restore_lent_after_failure(
        &self,
        lender_id: &str,
        lent: &LegRead,
        taken: Surrendered,
        remote: std::net::SocketAddr,
    ) -> bool {
        self.put_back_on_local_pipeline(
            lender_id,
            &lent.seat.leg,
            unjoin::Restored {
                secure: taken.secure.map(|leg| Arc::new(Mutex::new(leg))),
                gate: taken.gate,
                latch: taken.latch,
                destination: remote,
            },
        )
        .await
    }

    /// Every delivery of both calls, as the taps of the join's relay: party A's ingress, party B's.
    /// Each delivery keeps its own channel, Correlation ID and sequence.
    fn join_x3_taps(
        &self,
        host_id: &str,
        lender_id: &str,
        host_local: std::net::SocketAddr,
        lender_local: std::net::SocketAddr,
    ) -> Option<(X3Taps, X3Taps)> {
        let host_sources: Vec<X3TapSource> = self.x3_tap_sources(host_id);
        let lender_sources: Vec<X3TapSource> = self.x3_tap_sources(lender_id);
        if host_sources.is_empty() && lender_sources.is_empty() {
            return None;
        }
        // §5.2.6 is target-relative: a warrant of the host's call names its target by that call's
        // legs, so A's ingress is the target's own for it, and B's ingress is the target's own for
        // the lender's warrants.
        let (host_at_a, host_at_b) = tap_pairs(&host_sources, host_local, lender_local);
        let (lender_at_b, lender_at_a) = tap_pairs(&lender_sources, lender_local, host_local);
        Some((
            host_at_a.merged(&lender_at_a),
            host_at_b.merged(&lender_at_b),
        ))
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
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Install every delivery of both calls of a join on the host's relay, as `attach_x3`, a
    /// detach and the carry across a rebuild do. The caller holds the interception sessions lock.
    pub(super) async fn install_joined_x3(&self, call_id: &str) -> Result<(), String> {
        let Some((host_id, lender_id)) = self.joins.pair_of(call_id) else {
            return Err("the call is not joined".to_string());
        };
        let local_of = |id: &str| self.calls.get(id).map(|call| call.near.rtp.local_addr);
        let (Some(host_local), Some(lender_local)) = (local_of(&host_id), local_of(&lender_id))
        else {
            return Err("call no longer exists".to_string());
        };
        let taps = self
            .join_x3_taps(&host_id, &lender_id, host_local, lender_local)
            .unwrap_or_default();
        self.media
            .control_confirmed(&host_id, vec![MediaControl::StartX3(Box::new(taps))])
            .await
            .map_err(|error| format!("media actor unavailable: {error}"))
    }
}
