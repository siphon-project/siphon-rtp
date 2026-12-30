//! A running pcap capture across a `join_leg`.
//!
//! A capture is a file per call (or per party of a call), fed by taps on the media actor that
//! carries the call's leg. A join replaces the two calls' actors with one relay in the host's actor,
//! so the relay carries both calls' taps: party A is the host's kept leg and party B the lender's,
//! and each call's file keeps receiving exactly its own leg's packets, both ways.
//!
//! * **What a file holds** is what it held before the join, by the same taps ([`CaptureTap`]): the
//!   datagrams the relay accepted from the call's party after authentication and decryption (RTP and
//!   RTCP, RFC 3550), and what the relay sends the party, as plaintext RTP before SRTP protection
//!   (RFC 3711 §3.3), stamped with the engine address the party reaches. A datagram the engine
//!   refuses (an unsignalled source, a replay) is in no file. The other call's packets are in the
//!   other call's file only.
//! * **Atomic with the join**: the taps are put on the pending relay before it registers
//!   ([`Engine::join_relay_capture`]), and on each call's own actor as the end of the join builds it
//!   ([`Engine::capture_to_carry`]), so the first packet after either already feeds the same file.
//!   The files, their writers and their sinks are never touched.
//! * **Started or stopped while joined**, the relay's taps are built again from both calls' files
//!   ([`Engine::tap_joined_relay`], [`Engine::restamp_joined_capture`]), so one call's capture verb
//!   never replaces the other call's taps.
//! * **A two-party host** keeps one leg: its captures are restated in the collapsed call's terms
//!   ([`Engine::restate_captures_after_collapse`]). The file of the kept leg is the call's one leg
//!   file ([`LegRole::Kept`]): the party's packets and the engine's own toward it, on the relay and on
//!   the call's own actor after the unjoin. A file of the released leg alone is finalized at the
//!   join, as if that leg's call had ended: the leg is gone, so it could never receive another packet.
//! * **A failed join** puts a captured two-party host back on a relay-only actor that already carries
//!   its taps ([`Engine::capture_restorable`], [`Engine::capture_to_carry`]): the flows redirect to it
//!   only once it is up with the capture, never to a `Forward` rule around it.
//!
//! A capture of a call carried by a crypto bridge taps the bridge, which the join replaces: the join
//! is refused for it ([`Engine::capture_on_bridge`]).

use std::net::SocketAddr;

use siphon_rtp_datapath::EndpointId;

use super::*;

/// One call of a join, as the relay's party: where it is reached.
struct RelayEnd {
    endpoint: EndpointId,
    local: SocketAddr,
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// The sink of the capture that covers `party` of `call_id`, if one runs.
    fn joined_leg_sink(&self, call_id: &str, party: Party) -> Option<Arc<CaptureSink>> {
        let call = self.captures.sessions.get(call_id)?;
        let sinks = PartySinks::of_legs(&call.legs);
        match party {
            Party::A => sinks.a,
            Party::B => sinks.b,
        }
    }

    /// Where a joined call's leg is reached: the endpoint and the engine address of its one leg.
    fn relay_end_of(&self, call_id: &str) -> Option<RelayEnd> {
        let call = self.calls.get(call_id)?;
        let leg = call.caller_leg();
        Some(RelayEnd {
            endpoint: leg.rtp.id,
            local: leg.rtp.local_addr,
        })
    }

    /// Whether the call's capture taps a crypto bridge, which a join replaces: it cannot follow.
    pub(in crate::engine) fn capture_on_bridge(&self, call_id: &str) -> bool {
        self.captures
            .sessions
            .get(call_id)
            .is_some_and(|call| !call.installed.bridge.is_empty())
    }

    /// The taps of a join's relay for the two calls' captures: party A the host's leg, party B the
    /// lender's. `host_party` is the party of the host's call that stays (a single-leg host's one
    /// party is A). `None` when neither call is captured.
    pub(in crate::engine) fn join_relay_capture(
        &self,
        host: (&str, Party, EndpointId, SocketAddr),
        lender: (&str, EndpointId, SocketAddr),
    ) -> Option<ActorCapture> {
        relay_capture_of(
            self.joined_leg_sink(host.0, host.1),
            self.joined_leg_sink(lender.0, Party::A),
            &RelayEnd {
                endpoint: host.2,
                local: host.3,
            },
            &RelayEnd {
                endpoint: lender.1,
                local: lender.2,
            },
        )
    }

    /// Restate a two-party host's captures as the collapsed call's, once the join kept one leg: the
    /// kept leg is the call's party A now (a swap when the kept leg was the callee's), so a
    /// `stop_capture` naming the kept leg reaches its file, and its file is marked [`LegRole::Kept`]:
    /// it takes the engine's own packets toward that leg too, which a single-leg actor sends as its
    /// second party. A whole-call file is the kept leg's.
    ///
    /// The file of the leg the join released is finalized here, as if that leg's call had ended
    /// ([`CaptureEndReason::CallDeleted`]): the leg is gone, so nothing would ever be written to it, and
    /// a file left open would keep a writer, a descriptor and a hold, and block a whole-call capture
    /// of the collapsed call. Its tag names no party any more, so no verb could stop it later. Idempotent:
    /// a call already restated is left as it is.
    pub(in crate::engine) async fn restate_captures_after_collapse(
        &self,
        call_id: &str,
        kept_is_caller: bool,
    ) {
        self.changing_captures(async {
            let Some((_, call)) = self.captures.sessions.remove(call_id) else {
                return;
            };
            let CallCapture { legs, installed } = call;
            // Already restated: its files are the kept leg's, marked so.
            if legs.iter().any(|leg| leg.role == LegRole::Kept) {
                self.captures
                    .sessions
                    .insert(call_id.to_string(), CallCapture { legs, installed });
                return;
            }
            let (kept, released): (Vec<_>, Vec<_>) = legs.into_iter().partition(|leg| {
                // RFC 3550 §3: the kept party's own file; a whole-call file is the kept leg's.
                leg.coverage == CaptureCoverage::Call || (leg.party == Party::A) == kept_is_caller
            });
            let mut kept = kept;
            for leg in &mut kept {
                leg.role = LegRole::Kept;
                if !kept_is_caller {
                    leg.party = match leg.party {
                        Party::A => Party::B,
                        Party::B => Party::A,
                    };
                }
            }
            // The relay was built with the kept leg's file alone (the released one is on no actor),
            // so what is installed stays right for what is left.
            for leg in &released {
                leg.sink.close();
            }
            if kept.is_empty() {
                // Nothing left to tap: the hold the files took goes with them.
                self.remove_installed(call_id, installed, true).await;
            } else {
                self.captures.sessions.insert(
                    call_id.to_string(),
                    CallCapture {
                        legs: kept,
                        installed,
                    },
                );
                // The relay's taps are restamped onto what is kept: a released sink must not stay on
                // it (a reap between the collapse and here would have left it there).
                self.restamp_joined_capture(call_id);
            }
            for leg in released {
                self.finish_writer(call_id, leg, CaptureEndReason::CallDeleted)
                    .await;
            }
        })
        .await;
    }

    /// Whether a captured call can be put back after a failed join as it was: its capture is the
    /// audio taps alone, which a rebuilt relay-only actor takes before it registers.
    ///
    /// A join refuses a call with a separate RTCP port or a text stream before it touches anything
    /// (`rtcp-not-muxed`, `media-kinds`), so a capture that took either to userspace cannot reach a
    /// restore; the check stays as a defence, reporting such a host stopped rather than restoring it
    /// without what its capture needs.
    pub(in crate::engine) fn capture_restorable(&self, call_id: &str) -> bool {
        self.captures.sessions.get(call_id).is_some_and(|call| {
            call.installed.rtcp.is_empty()
                && !call.installed.text
                && call.installed.bridge.is_empty()
        })
    }

    /// The taps a call's own actor starts with when an ended join (or a failed one) builds it: its
    /// own files only, by the taps a capture started on the call would install. `None` when the
    /// call is not captured. The caller records [`Self::note_capture_carried`] once the actor is built.
    ///
    /// Read under `captures.change`, as a reap of a failed writer is: the files it sees are the ones
    /// that are left, so a host is never taken for uncarriable (or built with no taps) by a reap that
    /// runs meanwhile.
    pub(in crate::engine) async fn capture_to_carry(&self, call_id: &str) -> Option<ActorCapture> {
        let _changing = self.captures.change.lock().await;
        let sinks = {
            let call = self.captures.sessions.get(call_id)?;
            PartySinks::of_legs(&call.legs)
        };
        let facts = self.owned_call_internal(call_id, CallFacts::of)?;
        let (leg_a, leg_b) = audio_taps(&sinks, &facts);
        Some(ActorCapture {
            leg_a,
            leg_b,
            companion_relays: Vec::new(),
            companion_parties: Vec::new(),
            endpoint_locals: endpoint_locals(&facts),
        })
    }

    /// The call's running capture was put on the actor an ended join built: the answer carry that
    /// follows leaves it where it is ([`Self::carry_capture_locked`]). Cleared by [`Self::forget_capture_carried`].
    pub(in crate::engine) fn note_capture_carried(&self, call_id: &str) {
        if self.captures.sessions.contains_key(call_id) {
            self.captures.carried_by_join.insert(call_id.to_string());
        }
    }

    /// Forget [`Self::note_capture_carried`], whether the carry that follows consumed it or not.
    pub(in crate::engine) fn forget_capture_carried(&self, call_id: &str) {
        self.captures.carried_by_join.remove(call_id);
    }

    /// Carry the call's interceptions across an answer under a join's claim, leaving its capture
    /// where it is: the actor already has the taps (the call's own, untouched, or the one a restore
    /// or an ended join built with them). Taking them off and putting them on again would need a hold
    /// the join's claim refuses, and would close the files for it.
    pub(in crate::engine) async fn carry_x3_keeping_capture_locked(&self, call_id: &str) {
        self.note_capture_carried(call_id);
        self.carry_x3_across_answer_locked(call_id).await;
        self.forget_capture_carried(call_id);
    }

    /// Put the taps of both calls' files on the host's relay, for a capture started on `call_id` (or
    /// carried onto a rebuilt path) while it is joined. Holds `captures.change`.
    pub(super) async fn tap_joined_relay(
        &self,
        call_id: &str,
        host_id: &str,
        lender_id: &str,
        own: &PartySinks,
    ) -> Result<Installed, String> {
        let (Some(host_end), Some(lender_end)) =
            (self.relay_end_of(host_id), self.relay_end_of(lender_id))
        else {
            return Err("the call no longer exists".to_string());
        };
        // A joined call is one leg, party A of its own terms (a two-party host was restated).
        let (host_sink, lender_sink) = if call_id == host_id {
            (own.a.clone(), self.joined_leg_sink(lender_id, Party::A))
        } else {
            (self.joined_leg_sink(host_id, Party::A), own.a.clone())
        };
        // The join's relay is held in userspace by its own actor, whatever the calls say.
        let newly_held = self
            .calls
            .get_mut(call_id)
            .is_some_and(|mut call| call.promotion_reasons.insert(PromotionReason::Capture));
        let installed = Installed {
            audio_held: true,
            ..Installed::default()
        };
        let Some(capture) = relay_capture_of(host_sink, lender_sink, &host_end, &lender_end) else {
            self.media.control(host_id, MediaControl::StopCapture);
            return Ok(installed);
        };
        if let Err(error) = self
            .media
            .control_confirmed(host_id, vec![MediaControl::StartCapture(Box::new(capture))])
            .await
        {
            // The capture is not on the relay: the hold it took is given back, not left behind.
            if newly_held {
                if let Some(mut call) = self.calls.get_mut(call_id) {
                    call.promotion_reasons.remove(&PromotionReason::Capture);
                }
            }
            return Err(format!("media actor unavailable: {error}"));
        }
        Ok(installed)
    }

    /// A joined call's taps came off (its file ended, or is about to be put on again): the relay is
    /// told the taps of what is left, which are the other call's, or none. `false` when `call_id`
    /// is not joined, which the caller then stops on its own actor.
    ///
    /// A call a join is working on (claimed, and not recorded yet or no longer) answers `true` without
    /// telling anything: its actor may be the join's relay, which carries the other call's taps, and the
    /// join builds the actors from the files that are left (a call that ended closed its sink, so its
    /// taps write nothing meanwhile).
    pub(super) fn restamp_joined_capture(&self, call_id: &str) -> bool {
        let Some((host_id, lender_id)) = self.joins.pair_of(call_id) else {
            return self.joins.is_claimed(call_id);
        };
        let capture = match (self.relay_end_of(&host_id), self.relay_end_of(&lender_id)) {
            (Some(host_end), Some(lender_end)) => relay_capture_of(
                self.joined_leg_sink(&host_id, Party::A),
                self.joined_leg_sink(&lender_id, Party::A),
                &host_end,
                &lender_end,
            ),
            _ => None,
        };
        let control = match capture {
            Some(capture) => MediaControl::StartCapture(Box::new(capture)),
            None => MediaControl::StopCapture,
        };
        self.media.control(&host_id, control);
        true
    }
}

/// The relay's capture: each call's sink as the tap of its own party. The relay's two directions
/// then give each file its party's ingress and what is sent to that party.
fn relay_capture_of(
    host_sink: Option<Arc<CaptureSink>>,
    lender_sink: Option<Arc<CaptureSink>>,
    host: &RelayEnd,
    lender: &RelayEnd,
) -> Option<ActorCapture> {
    if host_sink.is_none() && lender_sink.is_none() {
        return None;
    }
    Some(ActorCapture {
        leg_a: host_sink.map(|sink| CaptureTap::audio(sink, host.local)),
        leg_b: lender_sink.map(|sink| CaptureTap::audio(sink, lender.local)),
        companion_relays: Vec::new(),
        companion_parties: Vec::new(),
        endpoint_locals: vec![(host.endpoint, host.local), (lender.endpoint, lender.local)],
    })
}
