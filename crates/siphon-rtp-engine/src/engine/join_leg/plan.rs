//! Reading a call for `join_leg`: every refusal the verb has, settled while both calls still relay
//! as they did. Nothing here changes a call; a refusal is a named token, `join-leg-<token>`.

use siphon_rtp_datapath::Datapath;
use siphon_rtp_proto::CmdResult;

use super::super::offer_local::LocalIngress;
use super::super::promote::party_keying::Keying;
use super::super::seat_call::SeatPlan;
use super::super::{
    error_result, unknown_call, CallerMediaLeg, ClientId, Engine, Party, PipelineKind,
    PromotionReason,
};
use crate::sdp;

/// Which end of the join a call is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::engine) enum JoinRole {
    /// The call whose actor carries the relay; its kept leg is party A.
    Host,
    /// The single-leg call whose leg is lent to the host's relay; party B.
    Lender,
}

/// One refusal of `join_leg`: `join_leg: join-leg-<token>: <reason>`.
pub(super) fn refused(token: &str, reason: &str) -> Box<CmdResult> {
    Box::new(error_result(
        "join_leg",
        &format!("join-leg-{token}: {reason}"),
    ))
}

/// Everything read off one call before anything changes.
pub(in crate::engine) struct LegRead {
    pub(super) call_id: String,
    pub(super) tag: String,
    pub(super) instance: u64,
    pub(super) seat: SeatPlan,
    /// The numbering an answered `offer_local` call receives on, when it is one.
    pub(super) ingress: Option<LocalIngress>,
    /// The leg runs ICE: its egress waits for a validated pair (RFC 8445 §12).
    pub(super) ice: bool,
    /// Whether the party receives media at all (its negotiated direction, RFC 3264 §5.1).
    pub(super) receives: bool,
    /// The kept leg is its call's near (caller) leg.
    pub(super) kept_is_caller: bool,
    /// The call is a two-leg relay in the kernel (or XDP) datapath, owned by no media actor: its
    /// flows can be installed again, so a commit that fails can still hand it back.
    pub(super) kernel_relay: bool,
    /// Where the leg's own RTCP port is, when it keeps one: its last real signalled RTCP address
    /// (RFC 3605) with the call's `received-from` hint applied, as the kernel's RTCP rule aims it.
    /// `None` when the leg multiplexes, or signalled none that names a place.
    pub(super) rtcp_destination: Option<std::net::SocketAddr>,
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// The first feature attached to the call's media owner that the join's relay cannot carry,
    /// named for the refusal. What it carries (and so what is not named here): the call's decoded
    /// recordings, which go on into the same file (a two-party host's with the layout rule in
    /// [`super::taps`]), its WebSocket tees, which go on over the same connection, its SIPREC
    /// subscriptions, its DTMF block, its pcap capture (the same file, see `capture_session/joined.rs`),
    /// its interceptions (`join_x3_taps`) and the holds that only say a prompt played.
    ///
    /// A recording, a tee or a capture that taps a crypto bridge sits on the bridge, which the join
    /// replaces, so none of them can follow.
    fn join_blocking_attachment(
        &self,
        call_id: &str,
        promotion_reasons: &std::collections::HashSet<PromotionReason>,
    ) -> Option<&'static str> {
        if let Some(attached) = self.blocking_attachment(call_id, promotion_reasons, true, true) {
            return Some(attached);
        }
        if self.tee_on_bridge(call_id) {
            return Some("a WebSocket tee on a secure bridge (attach_ws_tee)");
        }
        if self.capture_on_bridge(call_id) {
            return Some("a pcap capture on a secure bridge (start_capture)");
        }
        self.recordings
            .iter()
            .any(|entry| entry.value().call_id == call_id && !entry.value().on_media_actor())
            .then_some("a decoded recording on a secure bridge (start_recording)")
    }

    /// Wait for every DTLS handshake the join depends on (RFC 5764 §4.2: no SRTP key before it
    /// completes): the lent leg, a host's kept leg when it is DTLS, and the leg a host bridged between
    /// two DTLS associations releases (its move into the decoding actor takes both legs whole,
    /// `promote/dtls_both_hold.rs`). All of them share ONE DTLS key wait, started here, so a join
    /// never holds its command longer than a single-leg command would. `false` when one is not keyed
    /// within it (or its call went away).
    pub(super) async fn await_join_keys(&self, host: &LegRead, lent: &LegRead) -> bool {
        let deadline = tokio::time::Instant::now() + self.dtls_key_wait();
        let mut endpoints = vec![lent.seat.leg.rtp.id];
        if host.seat.keying.is_dtls() {
            endpoints.push(host.seat.leg.rtp.id);
        }
        if host.seat.pipeline == PipelineKind::DtlsBoth {
            endpoints.extend(host.seat.peer.map(|peer| peer.rtp.id));
        }
        for endpoint in endpoints {
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if self.dtls_bridge().wait_for_key(endpoint, remaining).await
                != crate::dtls_bridge::KeyWait::Keyed
            {
                return false;
            }
        }
        true
    }

    /// Why the host's own take-over would refuse, as a `join_leg` token and reason, decided while
    /// both calls still relay: the host's leg is taken over after the lender has been surrendered
    /// (`take_over_leg`), where a refusal can no longer leave both calls as they were. A host whose
    /// media actor already owns its legs is asked at the commit instead (it answers or it does not).
    /// What this cannot decide is what a concurrent teardown does.
    pub(in crate::engine) fn host_takeover_refusal(
        &self,
        host: &LegRead,
    ) -> Option<(&'static str, String)> {
        let plan = &host.seat;
        if plan.single_leg || self.media.is_media_call(&host.call_id) {
            return None;
        }
        let dtls = self.dtls_bridge();
        match plan.pipeline {
            // Moved into the actor with both legs whole, the released one included.
            PipelineKind::DtlsBoth => self.dtls_both_join_refusal(&host.call_id),
            PipelineKind::Dtls
            | PipelineKind::DtlsOfferer
            | PipelineKind::DtlsOffererTranscrypt
            | PipelineKind::DtlsTranscrypt => {
                if dtls.accepted_source(plan.leg.rtp.id).is_none() {
                    return Some((
                        "busy",
                        "the call's DTLS bridge has no flow on the kept leg".to_string(),
                    ));
                }
                if plan.keying.is_dtls() {
                    // The DTLS party's key moves out of its flow into the relay.
                    return dtls
                        .hand_over_refusal(plan.leg.rtp.id)
                        .map(|reason| ("dtls-pending", reason.to_string()));
                }
                // The kept SDES party of a transcrypted call takes its own leg with it, read off the
                // released DTLS party's flow.
                let needs_sdes_leg = matches!(
                    plan.pipeline,
                    PipelineKind::DtlsOffererTranscrypt | PipelineKind::DtlsTranscrypt
                );
                (needs_sdes_leg
                    && plan
                        .peer
                        .and_then(|peer| dtls.plain_leg(peer.rtp.id))
                        .is_none())
                .then(|| {
                    (
                        "busy",
                        "the transcrypted call's bridge holds no SDES leg for the kept party"
                            .to_string(),
                    )
                })
            }
            _ => None,
        }
    }

    /// Read call `call_id` as the `role` of a join, naming its leg `from_tag`, refusing a call that
    /// cannot take part in one.
    #[allow(clippy::too_many_lines)]
    pub(in crate::engine) fn read_join_leg(
        &self,
        client: ClientId,
        call_id: &str,
        from_tag: &str,
        role: JoinRole,
    ) -> Result<LegRead, Box<CmdResult>> {
        let Some(call) = self.calls.get(call_id) else {
            return Err(Box::new(unknown_call(call_id)));
        };
        if !call.admits(client, call_id) {
            return Err(Box::new(unknown_call(call_id)));
        }
        if call.seating || call.seat.is_some() || self.joins.peer_of(call_id).is_some() {
            return Err(refused(
                "busy",
                "the call is already joined, lent, or seated in a conference room",
            ));
        }
        match call.pipeline {
            PipelineKind::Seated | PipelineKind::Joined | PipelineKind::Lent => {
                return Err(refused("busy", "the call's leg is held by another relay"))
            }
            PipelineKind::Ws => {
                return Err(refused(
                    "ws-takeover",
                    "the call's leg is bridged to a media server; detach the bridge first",
                ))
            }
            PipelineKind::DataOnly => {
                return Err(refused(
                    "data-only",
                    "a data-only call carries no audio to join",
                ))
            }
            _ => {}
        }
        // A bot that holds the call (a takeover, a split, or a join, #678) owns the media path the relay
        // would rebuild: refused by name, whichever of the two calls it is on.
        if self.ws_bridges.contains_key(call_id)
            || self.ws_actor_takeovers.contains_key(call_id)
            || self.ws_joins.contains_key(call_id)
            || call.promotion_reasons.contains(&PromotionReason::WsJoin)
            || call.promotion_reasons.contains(&PromotionReason::WsSplit)
            || call
                .promotion_reasons
                .contains(&PromotionReason::WsTakeover)
        {
            return Err(refused(
                "ws-takeover",
                "the call's leg is bridged to a media server; detach the bridge first",
            ));
        }
        if self.associations.by_phone.contains_key(call_id) {
            return Err(refused(
                "association-call",
                "the phone call's WebRTC leg is the data-only call's transport, which an \
                 established association cannot hand to a relay; end the phone call first",
            ));
        }
        if call.far_offer_pending() || call.pending_local_offer().is_some() {
            return Err(refused(
                "not-single-leg",
                "a far offer or an offer_local is still waiting for its answer",
            ));
        }
        if call.fax_passthrough
            || call.near.image.is_some()
            || call.far.is_some_and(|far| far.image.is_some())
        {
            return Err(refused(
                "fax",
                "the call is a fax call, which a decoding relay would not carry",
            ));
        }
        let extra_media = |leg: &super::super::Leg| {
            leg.text.is_some() || leg.video.is_some() || leg.floor.is_some()
        };
        if extra_media(&call.near)
            || call.far.as_ref().is_some_and(extra_media)
            || self
                .call_floor_channels
                .iter()
                .any(|entry| entry.key().0 == call_id)
        {
            return Err(refused(
                "media-kinds",
                "the call carries text, video, a floor or a data channel besides its audio",
            ));
        }

        // Which leg stays, and what the call records of it.
        let single = call.is_single_leg();
        let (party, peer) = match role {
            JoinRole::Lender => {
                if !single {
                    return Err(refused(
                        "not-single-leg",
                        "the lent call must be a single-leg call (a two-party call cannot lend one \
                         of its legs)",
                    ));
                }
                if call.from_tag != from_tag {
                    return Err(refused(
                        "leg-unknown",
                        &format!("from-tag {from_tag} is not this call's leg"),
                    ));
                }
                (Party::Near, None)
            }
            JoinRole::Host if single => {
                if call.from_tag != from_tag {
                    return Err(refused(
                        "leg-unknown",
                        &format!("from-tag {from_tag} is not this call's leg"),
                    ));
                }
                (Party::Near, None)
            }
            JoinRole::Host => {
                let Some(far) = call.far else {
                    return Err(refused("not-single-leg", "the call has no second leg"));
                };
                if call.from_tag == from_tag {
                    (Party::Near, Some(far))
                } else if call.to_tag.as_deref() == Some(from_tag) {
                    (Party::Far, Some(call.near))
                } else {
                    return Err(refused(
                        "leg-unknown",
                        &format!("from-tag {from_tag} names neither leg of this call"),
                    ));
                }
            }
        };
        let (leg, codec, telephone_event, direction, sip_call_id, keying, started) = match party {
            Party::Near => {
                // A single-leg call's caller reaches the socket its answer advertised.
                let mut leg = if single {
                    *call.caller_leg()
                } else {
                    call.near
                };
                if single && call.caller_media_leg == CallerMediaLeg::Far {
                    leg.remote_rtp = call.near.remote_rtp;
                }
                (
                    leg,
                    call.near_codec.clone(),
                    call.near_telephone_event,
                    call.near_direction,
                    call.near_sip_call_id.clone(),
                    Keying::of_leg(
                        call.near_local_crypto.is_some() && call.near_remote_crypto.is_some(),
                        call.near_dtls.is_some(),
                    ),
                    call.near_media_started_at_unix_ms,
                )
            }
            Party::Far => (
                call.far.unwrap_or(call.near),
                call.far_codec.clone(),
                call.far_telephone_event
                    .map(|payload_type| sdp::TelephoneEvent {
                        payload_type,
                        clock_rate_hz: sdp::TelephoneEvent::DEFAULT_CLOCK_RATE_HZ,
                    }),
                call.far_direction,
                call.far_sip_call_id.clone(),
                Keying::of_leg(
                    call.far_local_crypto.is_some() && call.far_remote_crypto.is_some(),
                    call.far_dtls,
                ),
                call.far_media_started_at_unix_ms,
            ),
        };
        // A single-leg call's DTLS handshake (answer_local / offer_local, RFC 5764) is registered with
        // the bridge for the leg's endpoint, not recorded on the call.
        let bridge_dtls = single && self.dtls_bridge().awaits_handshake(leg.rtp.id);
        let keying = if bridge_dtls { Keying::Dtls } else { keying };
        match (role, keying) {
            // RFC 8834 §5.1.1 / RFC 5761: a browser multiplexes its RTCP onto its RTP port, so the
            // lent leg is refused if it is found with a port of its own. (The relay carries it to
            // the browser as SRTCP on the one port.)
            (JoinRole::Lender, Keying::Dtls) if leg.rtcp.is_some() => {
                return Err(refused(
                    "rtcp-not-muxed",
                    "the lent leg keeps a separate RTCP port, but a browser multiplexes RTCP onto \
                     its RTP port (RFC 8834 §5.1.1)",
                ))
            }
            (JoinRole::Lender, Keying::Dtls) => {}
            (JoinRole::Lender, _) => {
                return Err(refused(
                    "lender-not-dtls",
                    "the lent leg must be a DTLS-SRTP leg (a browser's)",
                ))
            }
            // A host whose kept leg is DTLS-SRTP too: the relay keys each party from its own
            // association (RFC 5764 §4.2), and neither association is touched by the join. A host
            // that does not multiplex keeps its RTCP on the port it signalled (RFC 5761 §5.1.1),
            // which the relay carries as its RTCP translator (RFC 3550 §7, `with_host_rtcp`).
            // RFC 5764 §4.2 and RFC 8842 §5.5 key a DTLS-SRTP leg on one association, which WebRTC
            // runs with RTCP multiplexed (RFC 8834 §5.1.1): a DTLS host that keeps a port of its
            // own is not one the relay can key, and is refused rather than relayed unkeyed.
            (JoinRole::Host, Keying::Dtls) if leg.rtcp.is_some() => {
                return Err(refused(
                    "dtls-rtcp-not-muxed",
                    "the DTLS-SRTP host leg keeps a separate RTCP port, but its association \
                     multiplexes RTCP onto the RTP port (RFC 5764, RFC 8834 §5.1.1)",
                ))
            }
            (JoinRole::Host, _) => {}
        }
        // An SRTP the engine relays end to end without a key could only be mixed as ciphertext.
        if party == Party::Near
            && call.near_secure
            && call.near_local_crypto.is_none()
            && call.near_dtls.is_none()
            && !bridge_dtls
        {
            return Err(refused(
                "attachment",
                "the call's SRTP runs end to end between the parties; the engine holds no key to \
                 decrypt the leg",
            ));
        }
        let Some(codec) = codec else {
            return Err(refused(
                "no-transcode",
                "the leg has no negotiated codec to decode",
            ));
        };
        if let Some(attached) = self.join_blocking_attachment(call_id, &call.promotion_reasons) {
            return Err(refused(
                "attachment",
                &format!(
                    "{attached} is attached to the call; stop it first (the relay would drop it)"
                ),
            ));
        }
        // ICE runs per leg, not per call (RFC 8445): a call carries one set of credentials, but only
        // the leg the engine gates on ICE waits for a validated pair. The released leg's ICE never
        // blocks a join of the kept leg.
        let ice = self.runs_ice(leg.rtp.id);
        if ice && self.datapath.ice_validated_source(leg.rtp.id).is_none() {
            return Err(refused(
                "ice-pending",
                "the leg runs ICE and no connectivity check has validated a pair yet",
            ));
        }
        let rtcp_destination = match party {
            // A hold names no place for the port (`0.0.0.0`, RFC 3264 §8.4): the last real one stays.
            Party::Near => leg
                .remote_rtcp
                .filter(super::super::reoffer::is_real_address)
                .or(call.near_last_real_remote_rtcp)
                .map(|address| (address, call.offer_received_from)),
            // The far leg of a relayed call keeps no last real address: a host held at `0.0.0.0`
            // before the join has no RTCP destination until its own RTCP arrives, and its RTCP
            // direction drops meanwhile (nothing is guessed). The kernel's latched RTCP source is
            // not carried over.
            Party::Far => leg
                .remote_rtcp
                .filter(super::super::reoffer::is_real_address)
                .map(|address| (address, call.far_received_from)),
        }
        .and_then(|(address, received_from)| {
            super::super::negotiate::apply_received_from(Some(address), received_from)
        })
        .filter(|_| leg.rtcp.is_some());
        let latch_off = call.latch_off.of(party);
        let kept_is_caller = party == Party::Near;
        Ok(LegRead {
            call_id: call_id.to_string(),
            tag: from_tag.to_string(),
            instance: call.instance,
            ingress: call.local_ingress(),
            ice,
            receives: self.leg_receives(direction, leg.remote_rtp, leg.rtp.id),
            kept_is_caller,
            rtcp_destination,
            kernel_relay: !single
                && matches!(call.pipeline, PipelineKind::Passthrough | PipelineKind::Media)
                && !call.relay_flows.is_empty()
                // Held in userspace only for what is given again after the flows are back: an
                // interception (the engine's own hold, which never changes the outcome), a DTMF
                // block (restored from the actor's own state), and the attachments a relay-only
                // actor is built with again (decoded recordings, WebSocket tees, SIPREC
                // subscriptions, a pcap capture of the audio: `carry_relay_restore`). None depends
                // on another.
                && (!self.media.is_media_call(call_id)
                    || ((!call.promotion_reasons.is_empty()
                        || self.subscriptions.get(call_id).is_some_and(|list| !list.is_empty()))
                        && call.promotion_reasons.iter().all(|reason| {
                            matches!(
                                reason,
                                PromotionReason::X3
                                    | PromotionReason::DtmfBlock
                                    | PromotionReason::AudioRecording
                                    | PromotionReason::WsTee
                            ) || (*reason == PromotionReason::Capture
                                && self.capture_restorable(call_id))
                        }))),
            seat: SeatPlan {
                owner: call.owner,
                leg,
                peer,
                party,
                pipeline: call.pipeline,
                relay_flows: call.relay_flows.clone(),
                codec,
                telephone_event,
                direction,
                sip_call_id,
                keying,
                media_started_at_unix_ms: started,
                reseat: None,
                latch_off,
                single_leg: single,
            },
        })
    }
}
