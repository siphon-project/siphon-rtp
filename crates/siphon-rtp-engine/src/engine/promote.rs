//! Moving a call between the in-kernel relay and the userspace media pipeline.

use siphon_rtp_datapath::{Datapath, EndpointId, FlowAction, ForwardRule, LatchPolicy};

use crate::media_pipeline::{CarriedAttachments, MediaCall, MediaControl, RelayConfig};
use crate::text_pipeline::{TextCall, TextDirectionConfig};

use super::negotiate::{apply_received_from, build_direction};
use super::{Engine, PipelineKind, PromoteMode, PromotionReason};

mod dtls_both_hold;
pub(in crate::engine) mod held_parties;
pub(in crate::engine) mod party_keying;
pub(in crate::engine) mod secure_hold;
pub(in crate::engine) mod secure_release;

/// The holds a crypto bridge serves itself (its own taps), so they never keep a held call on the
/// decoding actor once the takeover or split that held it is gone.
const BRIDGE_CARRIED_HOLDS: [PromotionReason; 2] = [PromotionReason::X3, PromotionReason::Capture];

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Promote a plain passthrough relay (the in-kernel `FlowAction::Forward` fast path) to a
    /// userspace **relay-only** [`MediaCall`], so a SIPREC raw tee has an actor to attach to. The
    /// in-kernel `Forward` path has no userspace tap; here we switch each RTP endpoint from `Forward`
    /// to `Redirect`, and run a lightweight raw relay that re-enforces the exact same source gate +
    /// symmetric latch the `Forward` rule did (RTPBleed defence — `Redirect` bypasses the datapath
    /// gate, docs/security-and-nat.md §4) and forwards each packet verbatim to the original peer, plus
    /// the raw tee. Reconstructs both relay directions from the call's stored `relay_flows`.
    pub(super) async fn promote_passthrough(&self, call_id: &str) -> Result<(), String> {
        // Read the two RTP forward rules + leg identity out of the stored relay flows. `relay_flows`
        // for a passthrough call is [near.rtp, far.rtp, (near.rtcp, far.rtcp)] — we tee/relay only RTP.
        // Also carry each leg's negotiated telephone-event PT so a later `block DTMF` can gate it on
        // this promoted (still untranscoded) relay: leg A's ingress uses `near_telephone_event`, leg
        // B's uses `far_telephone_event`.
        let Some((
            from_tag,
            to_tag,
            relay_flows,
            near_telephone_event,
            far_telephone_event,
            near_codec,
            far_codec,
            payload_type_map,
        )) = self.owned_call_internal(call_id, |call| {
            (
                call.from_tag.clone(),
                call.to_tag.clone(),
                call.relay_flows.clone(),
                call.near_telephone_event.map(|event| event.payload_type),
                call.far_telephone_event,
                call.near_codec.clone(),
                call.far_codec.clone(),
                // RFC 3264 §8.3.2: a relay that carries two numberings is built carrying them.
                call.payload_type_map.entries(),
            )
        })
        else {
            return Err("call no longer exists".to_string());
        };

        // Reconstruct the per-direction wiring from the stored `Forward` rules (near then far).
        // `near_rule` is installed on near.rtp: it gates A's source and forwards toward far/out_dst (B).
        // Build the relay-only directions: A→B forwards out far's endpoint to B; B→A out near's to A.
        let layout = relay_layout_from_flows(&relay_flows)?;
        let a_to_b = RelayConfig {
            ingress_endpoint: layout.near_endpoint,
            accepted_source: layout.near_rule.accepted_source,
            egress_endpoint: layout.near_rule.out_endpoint,
            egress_dst: layout.b_dst,
            telephone_event: near_telephone_event, // leg A's ingress
            tap_codec: near_codec,
            payload_type_map: payload_type_map.0,
        };
        let b_to_a = RelayConfig {
            ingress_endpoint: layout.far_endpoint,
            accepted_source: layout.far_rule.accepted_source,
            egress_endpoint: layout.far_rule.out_endpoint,
            egress_dst: layout.a_dst,
            telephone_event: far_telephone_event, // leg B's ingress
            tap_codec: far_codec,
            payload_type_map: payload_type_map.1,
        };

        let call = MediaCall::new_relay(
            call_id.to_string(),
            from_tag,
            to_tag,
            a_to_b,
            b_to_a,
            layout.latch.0 || layout.latch.1,
        )
        .with_leg_latch(layout.latch.0, layout.latch.1);
        let mut call = call.with_app_events(self.call_app_queue(call_id));
        // An intercepted relay is tapped before it can take its first packet.
        self.pretap_relay(call_id, &mut call);
        // What a join put back carries (a two-party host's blocks, gate and latch) is on it too.
        self.apply_join_carry(call_id, &mut call);
        self.media.register(call, self.datapath.clone(), None);
        // Switch both RTP endpoints to Redirect so the dispatcher routes them to the media actor,
        // which is registered first: the first redirected datagram must find it, not be dropped.
        for endpoint in [layout.near_endpoint, layout.far_endpoint] {
            if let Err(error) = self.datapath.install_flow(endpoint, FlowAction::Redirect) {
                self.media.deregister(call_id);
                return Err(format!("install relay redirect: {error}"));
            }
        }
        // Built from the relay's rules, which aim at an ICE party's `c=` and latch nothing on its leg.
        self.follow_actor_ice(call_id, [layout.near_endpoint, layout.far_endpoint]);

        // Record the promotion on the Call so demotion can restore the in-kernel Forward rules.
        if let Some(mut call) = self.calls.get_mut(call_id) {
            self.set_pipeline(&mut call, PipelineKind::Media);
        }
        Ok(())
    }

    /// Promote a plain passthrough relay (the in-kernel `Forward` fast path) to a userspace
    /// **processing** [`MediaCall`] (decode → re-encode), so echo has a real reflect path: a relay-only
    /// promotion forwards opaque payloads to the peer and cannot loop a party's audio back to itself.
    /// The reflect path takes one of two shapes, decided by whether the call was answered:
    ///
    /// * **offer + answer** (both codecs known) → a **2-leg** echo: build A→B and B→A over the same
    ///   endpoints / source gates / egress targets the stored `Forward` rules used, so each party hears
    ///   itself. A passthrough relay always shares one codec across both legs (a codec *mismatch*
    ///   answers as a transcode call, not a relay), so the near/far codecs are the same here.
    /// * **offer only** (no `answer` — a UAS IVR/echo that never dials a B leg, so `far_codec` is
    ///   `None`) → a **single-leg** self-echo: decode the caller's ingress (`near_codec`) and re-encode
    ///   it back out the *same* endpoint the caller reaches (`near_codec` on both sides). The caller
    ///   sends to the engine's far socket — the offer's rewritten SDP advertises the far leg and the UAS
    ///   put that SDP in its 200 OK — so the reflect runs on that socket; the never-advertised near
    ///   socket stays idle. No `Forward` rule was ever installed on it (an offer-only endpoint drops
    ///   inbound media, having no negotiated peer), so a `Drop` restore is recorded in `relay_flows` for
    ///   demotion to return it to that state.
    ///
    /// Either way the RTPBleed defence is unchanged (`Redirect` bypasses the datapath gate, so the
    /// directions re-enforce the exact same per-leg source filter, docs/security-and-nat.md §4);
    /// building errors only if a codec has no encoder (e.g. AMR-WB without the `amr` build feature). The
    /// owner's event sink is wired so DTMF still surfaces (the SBC ends the echo test on `#`).
    ///
    /// `echo` builds the actor with echo-test mode already on, for a promotion the `echo` verb asked
    /// for; see the construction below for why that cannot be left to a control message.
    pub(super) async fn promote_to_processing(
        &self,
        call_id: &str,
        echo: bool,
    ) -> Result<(), String> {
        let Some((
            owner,
            from_tag,
            to_tag,
            relay_flows,
            near_codec,
            far_codec,
            near_te,
            far_te,
            (near_ingress_cn, far_ingress_cn),
            caller_facing_endpoint,
            caller_signalled_rtp,
            offer_received_from,
            comfort_noise_pt,
            near_secure,
            caller_source_posture,
            local_ingress,
            latch_off,
        )) = self.owned_call_internal(call_id, |call| {
            (
                call.owner,
                call.from_tag.clone(),
                call.to_tag.clone(),
                call.relay_flows.clone(),
                call.near_codec.clone(),
                call.far_codec.clone(),
                call.near_telephone_event.map(|event| event.payload_type),
                call.far_telephone_event,
                // RFC 3389 §2: the comfort-noise type each party's pauses arrive on, so a 2-leg
                // promotion tells them from speech. RFC 3264 §6.1 / §7: a party sends on the payload
                // types of the SDP it **received**, so A's ingress is the type B answered with (the
                // answer A got) and B's is the type A offered (the offer B got).
                (call.far_comfort_noise, call.near_comfort_noise()),
                // The engine socket the caller reaches for a single-leg (offer-only) echo — recorded on
                // the call when its legs were allocated, because only the verb that wrote the SDP knows
                // which socket it advertised (see [`CallerMediaLeg`]). Unused by the 2-leg arm.
                call.caller_leg().rtp.id,
                // The caller's own signalled RTP address (the near/offerer leg's remote) — what the
                // single-leg source gate keys on and reflects back toward.
                call.near.remote_rtp,
                call.offer_received_from,
                // The negotiated RFC 3389 CN egress payload type for a single-leg local answer (`None`
                // for the echo/play promote paths and 2-leg calls). Wires the comfort-idle egress.
                call.comfort_noise_payload_type,
                // Whether the offerer's own media is secure. The actor must start **gated** in that
                // case — see the `with_near_secure_pending` call below.
                call.near_secure,
                call.caller_source_posture,
                // What an answered `offer_local` call receives on, in the numbering of its offer
                // (the answer renumbers what the engine sends).
                call.local_ingress(),
                call.latch_off,
            )
        })
        else {
            return Err("call no longer exists".to_string());
        };
        let Some(near_codec) = near_codec else {
            return Err(
                "call has no negotiated codec to echo (offer/answer not complete)".to_string(),
            );
        };

        // Two echo shapes, chosen by whether the call was answered (see the doc comment): a 2-leg echo
        // (far codec known) or an offer-only single-leg self-echo. Each builds its directions, the RTP
        // endpoints it must `Redirect`, the latch flag, and — for the single-leg case only — a `Drop`
        // restore recorded in `relay_flows` (the offer-only caller-facing endpoint had no `Forward`
        // rule, so it dropped inbound media; demotion returns it there, and a non-empty `relay_flows` is
        // what makes `demote_if_idle` tear the single-leg actor down when `echo enabled=false`).
        let (a_to_b, b_to_a, redirect_endpoints, latch, offer_only_restore) = match far_codec {
            Some(far_codec) => {
                // 2-leg echo: reconstruct the wiring from the answer-installed `Forward` rules and cross
                // the codecs the way `answer`'s Media arm does — A→B decodes A's codec / encodes B's,
                // B→A decodes B's / encodes A's — so each party's echo (decode on its ingress, re-encode
                // on the reverse egress that faces it) round-trips in that party's own codec.
                // `build_direction` gives each egress a fresh random SSRC + real timestamp increment
                // (RFC 3550 §5.1 / §8), so the reflected stream is well-formed — which a relay-only
                // direction's zeroed egress params are not.
                let layout = relay_layout_from_flows(&relay_flows)?;
                let a_to_b = build_direction(
                    layout.near_endpoint,
                    layout.near_rule.accepted_source,
                    layout.near_rule.out_endpoint,
                    layout.b_dst,
                    &near_codec,
                    &far_codec,
                    (near_te, near_ingress_cn),
                    far_te,
                    // Echo promotion is a runtime control action, not an offer/answer profile, so
                    // neither NS nor beep detection is armed here. An already-armed *transcoding* call
                    // switched into echo mode with `MediaControl::Echo` keeps its detector — that path
                    // reuses the existing directions rather than rebuilding them.
                    false,                                         // noise_suppression
                    crate::media_pipeline::EchoProfile::default(), // echo (a reflect path wants the echo)
                    false, // beep_detection (the echo verb carries no offer/answer profile)
                    None,  // beep_cadence_guard_ms
                )?;
                let b_to_a = build_direction(
                    layout.far_endpoint,
                    layout.far_rule.accepted_source,
                    layout.far_rule.out_endpoint,
                    layout.a_dst,
                    &far_codec,
                    &near_codec,
                    (far_te, far_ingress_cn),
                    near_te,
                    false,                                         // noise_suppression
                    crate::media_pipeline::EchoProfile::default(), // echo (a reflect path wants the echo)
                    false, // beep_detection (the echo verb carries no offer/answer profile)
                    None,  // beep_cadence_guard_ms
                )?;
                (
                    a_to_b,
                    b_to_a,
                    vec![layout.near_endpoint, layout.far_endpoint],
                    layout.latch,
                    None,
                )
            }
            None => {
                // Single-leg self-echo (offer only, no B): reflect the caller's audio back out the very
                // endpoint it reaches — the caller-facing (far) socket the offer's rewritten SDP
                // advertised, which the UAS put in its 200 OK. Both directions face the caller on that
                // one endpoint — `a_to_b` decodes the caller's ingress, `b_to_a` re-encodes it home
                // (`MediaCall::process` routes the packet through `a_to_b.echo_into(b_to_a)`; the shared
                // ingress means the `b_to_a` arm is shadowed and never processes a packet twice). There
                // is no B leg — the near (A-facing) socket the offer never advertised stays unused.
                //
                // Gate ingress to the caller's real source IP (RTPBleed defence, docs §4 layer 2): the
                // offer's `received-from` public IP when the SIP proxy supplied one, else the signalled
                // `c=` address. The initial egress destination is that same address; the `SignalledOnly`
                // latch (default on, below) then refines it to the caller's observed source (symmetric
                // RTP), so the loop follows a NATed caller.
                let Some(caller) = apply_received_from(caller_signalled_rtp, offer_received_from)
                else {
                    return Err(
                        "echo: offer-only call has no signalled caller address to reflect to"
                            .to_string(),
                    );
                };
                // The posture the caller's leg was set up with: `symmetric` / `subnet-source` mean the
                // same here as on every two-leg path. An exact gate on a NATed UA's private `c=` would
                // refuse every packet it sends.
                let accepted_source = caller_source_posture.gate(caller);
                // The caller sends events on the offer's number and the engine on the answer's.
                let near_te_in =
                    local_ingress.map_or(near_te, |ingress| ingress.event_payload_type);
                let a_to_b = build_direction(
                    caller_facing_endpoint,
                    accepted_source,
                    caller_facing_endpoint,
                    caller,
                    &near_codec,
                    &near_codec,
                    (near_te_in, None),
                    near_te,
                    false,                                         // noise_suppression
                    crate::media_pipeline::EchoProfile::default(), // echo (a reflect path wants the echo)
                    false, // beep_detection (the echo verb carries no offer/answer profile)
                    None,  // beep_cadence_guard_ms
                )?;
                let b_to_a = build_direction(
                    caller_facing_endpoint,
                    accepted_source,
                    caller_facing_endpoint,
                    caller,
                    &near_codec,
                    &near_codec,
                    (near_te_in, None),
                    near_te,
                    false,                                         // noise_suppression
                    crate::media_pipeline::EchoProfile::default(), // echo (a reflect path wants the echo)
                    false, // beep_detection (the echo verb carries no offer/answer profile)
                    None,  // beep_cadence_guard_ms
                )?;
                (
                    a_to_b,
                    b_to_a,
                    vec![caller_facing_endpoint],
                    // The caller (party A) is the one leg of a single-leg echo.
                    (!latch_off.near, !latch_off.near),
                    Some(vec![(caller_facing_endpoint, FlowAction::Drop)]),
                )
            }
        };

        let owner_events = self.event_sink(owner);
        let call = MediaCall::new(
            call_id.to_string(),
            from_tag,
            to_tag,
            a_to_b,
            b_to_a,
            latch.0 || latch.1,
        )
        .with_leg_latch(latch.0, latch.1);
        // Single-leg local answer / IVR (`offer_only_restore.is_some()` is the single-leg discriminator
        // — the 2-leg echo arm leaves it `None`): its idle egress is a continuous comfort-noise stream,
        // never the caller's own audio looped back (self-echo). CN packets on the negotiated PT when
        // the caller offered CN, else audio-encoded low-level noise. The `echo` verb still reflects.
        let call = if offer_only_restore.is_some() {
            call.with_comfort_idle(comfort_noise_pt)
        } else {
            call
        };
        // A secure offerer's actor starts **gated**, before it is registered and can tick.
        //
        // `answer_local` keys this leg by sending `AttachNearSecureLeg` *after* the promote returns,
        // and the actor is already running by then — so its comfort-idle playout tick could emit a
        // frame in the window before the key lands, and on a secure leg that frame would go out in
        // the clear. Which is exactly the leak the whole secure-offerer path exists to prevent, and
        // it is not a theoretical window: it is what a parallel test run actually caught.
        //
        // Gating here rather than with a control message is what closes it completely — a message
        // would race the very tick it is meant to beat.
        let call = if near_secure {
            call.with_near_secure_pending()
        } else {
            call
        };
        // An ICE caller has no address the pipeline may send to until its agent selects a pair
        // (RFC 8445 §12): gated from the start for the same reason, lifted by `IceSelected`.
        let mut call = if caller_source_posture == super::negotiate::SourcePosture::Ice {
            call.with_egress_awaiting_ice(caller_facing_endpoint)
        } else {
            call
        };
        // The same race for the `echo` verb: the actor's playout tick fires the moment it runs, and on
        // a comfort-idle single-leg call it emits comfort noise unless echo is on. Echo turned on by a
        // control message after this returns would send the caller that noise ahead of its own
        // reflected audio, so the actor starts in echo mode instead.
        if echo {
            call.set_echo(true);
        }
        // An intercepted call is tapped before the actor can take its first packet (ETSI TS 103 221-2
        // §5.2): an intercepted caller (a bot handing the leg back to the engine) on its own, an
        // intercepted two-party call on both of its legs.
        if offer_only_restore.is_some() {
            // One decoder: audio on another payload type than the one offered is refused (RFC 3264
            // §6.1 lets an answer list several formats the caller may then send).
            if let Some(ingress) = local_ingress {
                call.set_ingress_audio_payload_type(Some(ingress.audio_payload_type));
            }
            // A caller that only sends (`sendonly`, `inactive`) is sent nothing (RFC 3264 §6.1). The
            // actor's first playout tick fires the moment it is registered, so a control message sent
            // after the promotion can lose the race and let one comfort-noise frame out: the actor
            // starts in the withheld state instead.
            if self.calls.get(call_id).is_some_and(|stored| {
                !self.leg_receives(
                    stored.near_direction,
                    stored.caller_leg().remote_rtp,
                    stored.caller_leg().rtp.id,
                )
            }) {
                call.set_peer_receives(false);
            }
            self.pretap_single_leg(call_id, &mut call);
        } else {
            self.pretap_relay(call_id, &mut call);
        }
        // A call put back on its own pipeline by the end of a join keeps the gate, latch and
        // destination the join's relay had in force: installed before the actor can take a packet,
        // never derived again from the signalled address (RFC 3550 §8, docs/security-and-nat.md).
        self.apply_join_carry(call_id, &mut call);
        self.media
            .register(call, self.datapath.clone(), owner_events);
        // Switch the RTP endpoint(s) to Redirect so the dispatcher routes them to the media actor,
        // which is registered first: the first redirected datagram must find it, not be dropped.
        for endpoint in &redirect_endpoints {
            #[cfg(test)]
            if *self
                .redirect_fault
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                == Some(*endpoint)
            {
                self.media.deregister(call_id);
                return Err("install processing redirect: the datapath refused (test)".to_string());
            }
            if let Err(error) = self.datapath.install_flow(*endpoint, FlowAction::Redirect) {
                self.media.deregister(call_id);
                return Err(format!("install processing redirect: {error}"));
            }
        }
        // A single-leg call's leg already has its follower (`answer_local`); a 2-leg one's gets one here.
        if offer_only_restore.is_none() {
            self.follow_actor_ice(call_id, redirect_endpoints.iter().copied());
        }

        // Record the promotion on the Call so demotion can restore the pre-promote datapath state: the
        // 2-leg case keeps its answer-installed `Forward` rules (already in `relay_flows`); the
        // single-leg case records a `Drop` restore for its lone caller-facing endpoint.
        if let Some(mut call) = self.calls.get_mut(call_id) {
            self.set_pipeline(&mut call, PipelineKind::Media);
            if let Some(restore) = offer_only_restore {
                call.relay_flows = restore;
            }
        }
        Ok(())
    }

    /// Whether every hold a call has left is one a crypto bridge carries natively
    /// ([`BRIDGE_CARRIED_HOLDS`]), with no SIPREC subscription behind it, and at least one is there.
    fn only_bridge_carried_holds(&self, call_id: &str) -> bool {
        let no_subscription = self
            .subscriptions
            .get(call_id)
            .is_none_or(|list| list.is_empty());
        no_subscription
            && self.calls.get(call_id).is_some_and(|call| {
                !call.promotion_reasons.is_empty()
                    && call
                        .promotion_reasons
                        .iter()
                        .all(|reason| BRIDGE_CARRIED_HOLDS.contains(reason))
            })
    }

    /// Carry the interception and the capture of a call that is back on its bridge. No interception
    /// is left when this is entered from the release of the last one, which holds the interception
    /// lock, so only a call that still has sessions takes the lock again.
    async fn carry_bridge_holds_after_release(&self, call_id: &str) {
        if self.x3_sessions.contains_key(call_id) {
            self.carry_x3_across_answer(call_id).await;
        } else {
            self.carry_capture_across_answer(call_id).await;
        }
    }

    /// Demote a *promoted passthrough* relay back to the in-kernel `FlowAction::Forward` fast path once
    /// nothing holds it in userspace: deregister the [`MediaCall`] actor (relay-only or processing) and
    /// reinstall the stored `Forward` rules (the same ones promotion redirected away from). Best-effort
    /// — on any install error the call is left redirected (still relaying through the actor), which is
    /// correct if slower, and logged.
    async fn demote_to_passthrough(&self, call_id: &str) {
        if !self.calls.contains_key(call_id) {
            return;
        }
        #[cfg(test)]
        self.join_pause
            .at(super::join_leg::JoinPoint::BeforeDeregister)
            .await;
        // Read first: a `subscriptions` read is never nested inside a `calls` guard.
        let has_subscription = self
            .subscriptions
            .get(call_id)
            .is_some_and(|list| !list.is_empty());
        // Tear down the relay-only actor (drops its routes), restore the kernel Forward rules and
        // write the pipeline under ONE guard, re-checked first: an interception attached since the
        // caller looked inserts its reason before it promotes, and its actor is not ours to drop.
        let Some(mut call) = self.calls.get_mut(call_id) else {
            return;
        };
        if !call.promotion_reasons.is_empty() || has_subscription {
            return;
        }
        self.media.deregister(call_id);
        for (endpoint, action) in &call.relay_flows {
            if let Err(error) = self.datapath.install_flow(*endpoint, *action) {
                tracing::warn!(%error, call_id, "demote: failed to reinstall Forward rule; leg stays redirected");
                return;
            }
        }
        self.set_pipeline(&mut call, PipelineKind::Passthrough);
    }

    /// Ensure `call_id` runs in the userspace media pipeline so a per-packet feature (pcap recording,
    /// DTMF block, echo) can attach to it: promote a plain passthrough relay off the in-kernel `Forward`
    /// fast path if it is not already promoted, and record `reason` so the relay is not demoted while
    /// the feature is active. `mode` selects the promotion — [`PromoteMode::RelayOnly`] (verbatim
    /// forward, for recording / DTMF-block) or [`PromoteMode::Processing`] (decode → re-encode, for
    /// echo). A call set up as a transcoding/secure Media call already has an actor — no promotion
    /// happens, but the reason is still recorded (harmlessly; demotion is gated on the presence of
    /// stored `relay_flows`, so a genuine media call is never demoted). Ownership must already be
    /// validated.
    ///
    /// Who owns the pipeline (the one choke point for every hold): a call a `join_leg` is working on
    /// or has joined belongs to the join's relay, and a hold would promote, rebuild or re-register
    /// the actor under it. So a hold takes the join verb guard for its whole run: it is refused
    /// `call-joined` when the call is claimed or joined, and a join that arrives meanwhile answers
    /// `join-leg-busy` instead of interleaving. The interception's hold is the exception: a warrant
    /// follows its leg onto the join's relay and is never refused (ETSI TS 103 221-2).
    pub(super) async fn hold_in_userspace(
        &self,
        call_id: &str,
        reason: PromotionReason,
        mode: PromoteMode,
    ) -> Result<(), String> {
        if reason == PromotionReason::X3 {
            // Recorded before the promotion, so a demote that looks meanwhile sees the hold and
            // leaves the actor alone (`demote_to_passthrough` re-checks under the call's guard);
            // taken back if the promotion fails and the hold was not there before.
            let was_held = self
                .calls
                .get_mut(call_id)
                .is_none_or(|mut call| !call.promotion_reasons.insert(PromotionReason::X3));
            let held = Box::pin(self.hold_in_userspace_owned(call_id, reason, mode)).await;
            if held.is_err() && !was_held {
                if let Some(mut call) = self.calls.get_mut(call_id) {
                    call.promotion_reasons.remove(&PromotionReason::X3);
                }
            }
            return held;
        }
        // A call a join carries is held by the relay, which decodes already and is never demoted
        // while the join stands: the verbs a joined call answers (a decoded recording, a DTMF
        // block, a WebSocket tee) only record why, under the join's claim that the dispatcher holds.
        if matches!(
            reason,
            PromotionReason::AudioRecording | PromotionReason::DtmfBlock | PromotionReason::WsTee
        ) && self.joins.peer_of(call_id).is_some()
            && self.joins.is_claimed(call_id)
        {
            if let Some(mut call) = self.calls.get_mut(call_id) {
                call.promotion_reasons.insert(reason);
                return Ok(());
            }
            return Err("call no longer exists".to_string());
        }
        let _join_hold = self.join_verb_guard(call_id)?;
        Box::pin(self.hold_in_userspace_owned(call_id, reason, mode)).await
    }

    /// [`Self::hold_in_userspace`] for the caller that owns the call's pipeline: the join's own
    /// restore, which holds the claim, and the interception.
    pub(super) async fn hold_in_userspace_owned(
        &self,
        call_id: &str,
        reason: PromotionReason,
        mode: PromoteMode,
    ) -> Result<(), String> {
        let (pipeline, fax_passthrough) = self
            .owned_call_internal(call_id, |call| (call.pipeline, call.fax_passthrough))
            .ok_or_else(|| "call no longer exists".to_string())?;
        match reason {
            PromotionReason::WsSplit => self.ws_split_refusal(call_id)?,
            PromotionReason::WsTakeover => self.ws_takeover_refusal(call_id)?,
            PromotionReason::WsJoin => self.ws_takeover_refusal(call_id)?,
            _ => {}
        }
        // A call pinned to opaque relay (`fax_passthrough`) cannot host a feature that decodes it.
        // The offer/answer refused the profile-driven ones; this is the mid-call half of the same
        // rule, and it has to live here rather than in each verb because every one of them funnels
        // through this function. `PromoteMode::RelayOnly` — pcap recording, `block DTMF`, X3 — stays
        // allowed: it forwards the payload verbatim, which is exactly what the pin asserts.
        // A tee and a decoded recording decode a copy beside a relay-only actor, which leaves the
        // payload as it arrived, but they are still features that decode the call: the pin keeps
        // refusing them, as it refuses them in the profile.
        let decodes = mode == PromoteMode::Processing
            || matches!(
                reason,
                PromotionReason::WsTee | PromotionReason::AudioRecording
            );
        if fax_passthrough && decodes {
            return Err(
                "fax-passthrough-needs-decoded-audio: this call is pinned to opaque relay \
                 (fax_passthrough), so it cannot be promoted to the processing pipeline — a fax \
                 does not survive a decode/re-encode cycle"
                    .to_string(),
            );
        }
        // Recorded before the promotion, so a demote that looks meanwhile sees the hold and leaves
        // the actor alone; taken back if the promotion fails and the hold was not there before.
        let was_held = self
            .calls
            .get_mut(call_id)
            .is_none_or(|mut call| !call.promotion_reasons.insert(reason));
        let promoted = self.promote_for_hold(call_id, reason, mode, pipeline).await;
        if promoted.is_err() && !was_held {
            if let Some(mut call) = self.calls.get_mut(call_id) {
                call.promotion_reasons.remove(&reason);
            }
        }
        promoted?;
        #[cfg(test)]
        self.join_pause.at(super::join_leg::JoinPoint::InHold).await;
        Ok(())
    }

    /// The promotion a hold calls for (see [`Self::hold_in_userspace_owned`]).
    async fn promote_for_hold(
        &self,
        call_id: &str,
        reason: PromotionReason,
        mode: PromoteMode,
        pipeline: PipelineKind,
    ) -> Result<(), String> {
        // Mirror `subscribe_request`'s guard: promote only a plain relay not already in the pipeline.
        // After promotion the call's pipeline is `Media`, so a second hold skips this and just records.
        if matches!(
            reason,
            PromotionReason::WsSplit | PromotionReason::WsTakeover | PromotionReason::WsJoin
        ) && pipeline.is_crypto_bridge()
        {
            // A crypto bridge relays ciphertext it cannot decode: its legs move into the actor, keys and
            // stream positions with them (promote/secure_hold.rs). Other reasons keep their refusals.
            self.hold_secure(call_id).await?;
        } else if pipeline == PipelineKind::Passthrough && !self.media.is_media_call(call_id) {
            match mode {
                PromoteMode::RelayOnly => self.promote_passthrough(call_id).await?,
                PromoteMode::Processing => {
                    self.promote_to_processing(call_id, matches!(reason, PromotionReason::Echo))
                        .await?;
                }
            }
        } else if mode == PromoteMode::Processing && self.media.is_relay_call(call_id) {
            // A relay-only actor is already up (a tee, a recording, a SIPREC fork, a DTMF block, an
            // interception), but echo and a prompt need a decode → re-encode path it cannot provide.
            // Rebuild it as a processing actor, carrying everything attached to it.
            self.upgrade_relay_to_processing(call_id, matches!(reason, PromotionReason::Echo))
                .await?;
        }
        Ok(())
    }

    /// Rebuild a promoted passthrough relay that runs on a **processing** actor as a relay-only one,
    /// carrying everything attached, when none of the holds left needs a decode and re-encode
    /// (`Echo`, `MediaOp`, `WsSplit`, `WsTakeover` do). The inverse of
    /// [`Self::upgrade_relay_to_processing`]; on a failure to rebuild, the processing actor is put
    /// back so the call is left as it was.
    pub(super) async fn downgrade_to_relay_if_only_relay_holds(&self, call_id: &str) {
        // Holds that need the decode and re-encode: with any of them left, nothing is downgraded.
        let needs_processing = |engine: &Self| {
            engine.calls.get(call_id).is_none_or(|call| {
                call.promotion_reasons.iter().any(|reason| {
                    matches!(
                        reason,
                        PromotionReason::Echo
                            | PromotionReason::MediaOp
                            | PromotionReason::WsSplit
                            | PromotionReason::WsTakeover
                            | PromotionReason::WsJoin
                    )
                })
            })
        };
        // A two-leg relay promoted from passthrough: a single-leg call (an offer-only echo call
        // stores a drop rule in its flows) has no relay to go back to.
        let promoted_two_leg_relay = self
            .owned_call_internal(call_id, |call| {
                !call.relay_flows.is_empty() && !call.is_single_leg()
            })
            .unwrap_or(false);
        if needs_processing(self)
            || !promoted_two_leg_relay
            || self.media.is_split_marked(call_id)
            || !self.media.is_media_call(call_id)
            || self.media.is_relay_call(call_id)
            || self.is_secure_held(call_id)
        {
            return;
        }
        let (reply, carried) = tokio::sync::oneshot::channel();
        if !self
            .media
            .control(call_id, MediaControl::TakeAttachments { reply })
        {
            tracing::error!(target: "siphon_rtp::media", call_id, "the processing actor's mailbox is gone; the call stays on it");
            return;
        }
        let Ok(attachments) = crate::mailbox::actor_reply(carried).await else {
            tracing::error!(target: "siphon_rtp::media", call_id, "the processing actor did not hand over its attachments; the call stays on it");
            return;
        };
        // The await above let the call change: a hold that needs the processing actor, or a split,
        // arrived. The actor is still registered, so what it handed over goes straight back.
        if needs_processing(self) || self.media.is_split_marked(call_id) {
            self.restore_attachments(call_id, attachments);
            return;
        }
        // …or the last hold ended and the call was demoted meanwhile: nothing is left to hold the
        // call, and what the actor handed over belongs to holds that are gone, so it is dropped
        // rather than re-promoting a call with no hold and an orphan sink.
        if !self.call_has_userspace_hold(call_id) || !self.media.is_media_call(call_id) {
            tracing::error!(target: "siphon_rtp::media", call_id, "the call is no longer held in userspace or on a media actor after the actor handed over its attachments; they are dropped");
            return;
        }
        self.media.deregister(call_id);
        if let Err(reason) = self.promote_passthrough(call_id).await {
            tracing::error!(target: "siphon_rtp::media", call_id, reason, "relay-only actor could not be rebuilt after the processing hold ended");
            if let Err(restore) = self.promote_to_processing(call_id, false).await {
                tracing::error!(target: "siphon_rtp::media", call_id, restore, "processing actor could not be put back either");
            }
        }
        self.restore_attachments(call_id, attachments);
        self.reattach_subscription_raw_tees(call_id);
        // A running pcap capture follows the call onto the actor that replaced the one it tapped.
        self.carry_capture_onto_replaced_actor(call_id).await;
    }

    /// Rebuild a **relay-only** promoted call as a **processing** one (decode → re-encode), for echo
    /// or a prompt, carrying everything attached to the old actor: the tee and recording sinks, a
    /// pcap capture, a DTMF block, and every answered SIPREC subscription's raw tee. Nothing a
    /// controller attached is lost to the rebuild. An interception is not carried but rebuilt: the
    /// new actor is registered already tapped ([`Self::pretap_relay`]) and the old one keeps its taps
    /// until it stops, so there is no instant at which a packet leaves untapped (ETSI TS 103 221-2
    /// §5.2).
    ///
    /// If the processing actor cannot be built, the relay-only one is put back with its
    /// attachments, so a refused prompt leaves the call as it was.
    pub(super) async fn upgrade_relay_to_processing(
        &self,
        call_id: &str,
        echo: bool,
    ) -> Result<(), String> {
        let (reply, carried) = tokio::sync::oneshot::channel();
        if !self
            .media
            .control(call_id, MediaControl::TakeAttachments { reply })
        {
            return Err("media actor unavailable".to_string());
        }
        // Bounded (`crate::mailbox`): past the bound nothing was deregistered yet, so the call is
        // left exactly as it was and the upgrade is refused.
        let attachments = crate::mailbox::actor_reply(carried)
            .await
            .map_err(|error| format!("media actor unavailable ({error})"))?;
        self.media.deregister(call_id);
        let rebuilt = match self.promote_to_processing(call_id, echo).await {
            Ok(()) => Ok(()),
            Err(reason) => match self.promote_passthrough(call_id).await {
                Ok(()) => Err(reason),
                Err(restore) => {
                    tracing::error!(
                        target: "siphon_rtp::media",
                        call_id,
                        reason,
                        restore,
                        "relay could not be rebuilt for processing nor restored"
                    );
                    return Err(reason);
                }
            },
        };
        self.restore_attachments(call_id, attachments);
        self.reattach_subscription_raw_tees(call_id);
        rebuilt
    }

    /// Put what [`MediaControl::TakeAttachments`] moved out of an actor onto the call's new one.
    fn restore_attachments(&self, call_id: &str, attachments: CarriedAttachments) {
        let CarriedAttachments {
            forks,
            egress_taps,
            capture,
            dtmf_blocked,
        } = attachments;
        for (leg_a, sinks) in [true, false].into_iter().zip(forks) {
            for sink in sinks {
                self.media.control(
                    call_id,
                    MediaControl::AddFork {
                        source_a: leg_a,
                        sink,
                    },
                );
            }
        }
        for (toward_a, sinks) in [true, false].into_iter().zip(egress_taps) {
            for sink in sinks {
                self.media
                    .control(call_id, MediaControl::AddEgressFork { toward_a, sink });
            }
        }
        if let Some(capture) = capture {
            self.media
                .control(call_id, MediaControl::StartRecording { capture });
        }
        for (source_a, blocked) in [true, false].into_iter().zip(dtmf_blocked) {
            if blocked {
                self.media
                    .control(call_id, MediaControl::BlockDtmf { source_a, blocked });
            }
        }
    }

    /// What follows an installed answer's media path, once the call records it.
    ///
    /// An answer that completes a renegotiation (`answered_before`) re-installed the path, so what was
    /// attached to the one it replaced — a tee, a SIPREC fork, echo — is carried onto this one
    /// ([`Self::carry_holds_across_answer`]).
    ///
    /// Text observability trigger: if the controller asked for control-plane text events and a
    /// plaintext text stream was negotiated, promote ONLY the text stream to the userspace text
    /// processor now (the audio relay/transcode/SRTP path is untouched). Recording promotes text
    /// independently at `start recording`. Best-effort — a promotion failure is logged and the call
    /// still relays text in-kernel (PR-1 behaviour).
    ///
    /// `pinned` is `Some` for the answer to a re-offer, holding the call's running recordings open
    /// across the install (see [`Self::pin_call_recordings`]); they are re-tapped onto the new path
    /// here and released once they are. The `record_call` streams start here too, once the media
    /// actor is up.
    ///
    /// # Errors
    /// The reason when the answer's payload-type translation could not be put on the media path
    /// ([`Self::sync_payload_type_map`]).
    pub(super) async fn settle_answered_media(
        &self,
        call_id: &str,
        pinned: Option<super::record_call::PinnedRecordings>,
        profile: &siphon_rtp_proto::ProfileFlags,
    ) -> Result<(), String> {
        if let Some(pinned) = pinned {
            self.carry_holds_across_answer(call_id).await;
            drop(pinned);
        }
        // After the carry, which puts a stranded actor back using the map the answer just recorded.
        let numbering = self.sync_payload_type_map(call_id).await;
        // A lawful interception belongs to the call: put its taps on the path just installed.
        self.carry_x3_across_answer(call_id).await;
        self.clear_hold_carry(call_id);
        self.start_record_call_streams(call_id, profile).await;
        self.maybe_promote_text_for_events(call_id).await;
        numbering
    }

    /// Carry what holds a call in userspace across an answer that **re-installed** its media path —
    /// the answer to a re-offer (RFC 3264 §8), a hold, a resume, a codec change.
    ///
    /// The answer installs the path the new SDP calls for from scratch. On a plain relay that is the
    /// in-kernel `Forward` rule, written over the `Redirect` an earlier promotion took, so the media
    /// actor that promotion stood up stays registered and is never fed again: every tee, fork and
    /// echo on it goes silent while it still looks attached. On a transcoding path the answer
    /// registers a fresh actor, which replaces the old one and everything attached to it. Either way
    /// the features the controller attached are still asked for, so they are put back here: a
    /// stranded actor is retired and the relay promoted again (processing or relay-only, as the
    /// holds require), every answered SIPREC subscription's raw tee is re-attached to the actor now
    /// carrying the call, and the WebSocket tee is re-tapped onto the new path.
    ///
    /// The caller is an answer, which holds the call's join verb guard from the dispatcher to its
    /// end (see the table in `join_leg.rs`), so no join can commit on the call here. A transient
    /// claim (a join that took the keys and is about to find the verb guard and answer busy) is
    /// not a join and does not stop the carry. A call found joined is a bug: it is logged with its
    /// context and the carry is skipped.
    pub(super) async fn carry_holds_across_answer(&self, call_id: &str) {
        if self.joins.peer_of(call_id).is_some() {
            tracing::error!(
                call_id,
                "carry across an answer reached a joined call; the verb guard should have excluded it"
            );
            return;
        }
        self.carry_holds_across_answer_owned(call_id).await;
    }

    /// [`Self::carry_holds_across_answer`] for the owner of the call's pipeline: the answer's carry
    /// and the release of a secure hold (which holds the call).
    pub(super) async fn carry_holds_across_answer_owned(&self, call_id: &str) {
        let Some((pipeline, reasons)) = self.owned_call_internal(call_id, |call| {
            (call.pipeline, call.promotion_reasons.clone())
        }) else {
            return;
        };
        if pipeline == PipelineKind::Passthrough && self.media.is_media_call(call_id) {
            // Nothing reaches this actor any more: the answer's `Forward` rule took its endpoints.
            self.media.deregister(call_id);
            if self.call_has_userspace_hold(call_id) {
                // A tee and a decoded recording decode beside a relay-only actor; only echo and a
                // prompt need the call itself decoded and re-encoded.
                let processing = reasons.iter().any(|reason| {
                    matches!(
                        reason,
                        PromotionReason::Echo
                            | PromotionReason::MediaOp
                            | PromotionReason::WsSplit
                            | PromotionReason::WsTakeover
                            | PromotionReason::WsJoin
                    )
                });
                let promoted = if processing {
                    self.promote_to_processing(call_id, reasons.contains(&PromotionReason::Echo))
                        .await
                } else {
                    self.promote_passthrough(call_id).await
                };
                if let Err(reason) = promoted {
                    tracing::warn!(
                        target: "siphon_rtp::media",
                        call_id,
                        reason,
                        "renegotiated relay could not be held in userspace again"
                    );
                }
            }
        }
        if self.media.is_media_call(call_id) {
            self.reattach_subscription_raw_tees(call_id);
        }
        if self.ws_tees.contains_key(call_id) {
            self.retap_ws_tee(call_id).await;
        }
        // …and the split bridge, onto the actor the answer registered (already isolated).
        if self.ws_splits.contains_key(call_id) {
            self.retap_ws_split(call_id).await;
        }
        // …and a takeover bot, the same way: its sink and its queue move, the party keeps its bot.
        if self.ws_actor_takeovers.contains_key(call_id) {
            self.retap_actor_takeover(call_id).await;
        }
        // …and a joined bot: its forks and its beds go on the new actor, or the join ends and the
        // relay is restored when the new media path cannot carry it.
        if self.ws_joins.contains_key(call_id) {
            self.retap_ws_join(call_id).await;
        }
        // Decoded recordings, the same way: their sinks lived on the actor the answer replaced.
        // `answer` pinned their assemblers before it installed, so the files are still open here.
        self.retap_call_recordings(call_id).await;
        // …and the streams fed by this call and others (SIPREC): only this source's sink moves.
        self.retap_multi_source(call_id).await;
        // …and the recordings this call was added to, which keep it as a source.
        self.retap_added_sources(call_id).await;
    }

    /// Release a userspace hold taken by [`Self::hold_in_userspace`] and demote the relay back to the
    /// `Forward` fast path if nothing else holds it up. Safe on a genuine Media call: demotion is gated
    /// on the presence of stored `relay_flows`, so only a promoted passthrough relay is ever demoted.
    pub(super) async fn release_userspace_hold(&self, call_id: &str, reason: PromotionReason) {
        if let Some(mut call) = self.calls.get_mut(call_id) {
            call.promotion_reasons.remove(&reason);
        }
        if reason == PromotionReason::X3 {
            // An interception's release runs under the interception lock, which already orders it
            // against a join's commit: it takes no guard (a join arriving meanwhile must wait on the
            // lock as it would with no interception, never answer busy), and leaves a call a join
            // owns to the join.
            if !self.join_claimed(call_id) {
                Box::pin(self.demote_if_idle_owned(call_id)).await;
            }
            return;
        }
        self.demote_if_idle(call_id).await;
    }

    /// Whether a promoted passthrough relay must stay in the userspace media pipeline — it has at
    /// least one active hold: a SIPREC subscription, a recording, or a DTMF block.
    pub(super) fn call_has_userspace_hold(&self, call_id: &str) -> bool {
        let has_subscription = self
            .subscriptions
            .get(call_id)
            .is_some_and(|list| !list.is_empty());
        let has_reason = self
            .calls
            .get(call_id)
            .is_some_and(|call| !call.promotion_reasons.is_empty());
        has_subscription || has_reason
    }

    /// Demote a *promoted passthrough* relay back to the in-kernel `Forward` fast path once no reason
    /// (subscription, recording, DTMF block, echo) holds it in userspace any more. A promoted relay is
    /// identified by its stored `relay_flows` (non-empty only for a passthrough; empty for a genuine
    /// transcoding/secure `Media` call, which must never be demoted) — not by `is_relay_call`, because
    /// echo promotes to a **processing** (non-relay-only) actor that must still demote when it clears.
    ///
    /// A call a join has claimed or joined is the join's: its pipeline is not this release's to
    /// demote, deregister or re-register, so the release only drops its reason (the caller did) and
    /// leaves the media alone. The join settles the call itself when it ends
    /// ([`Self::demote_if_idle_owned`]). The guard keeps a join from starting while this runs.
    pub(super) async fn demote_if_idle(&self, call_id: &str) {
        let Ok(_join_hold) = self.join_verb_guard(call_id) else {
            return;
        };
        Box::pin(self.demote_if_idle_owned(call_id)).await;
    }

    /// [`Self::demote_if_idle`] for the owner of the call's pipeline (the join that has just put the
    /// call back on its own).
    pub(super) async fn demote_if_idle_owned(&self, call_id: &str) {
        #[cfg(test)]
        self.join_pause
            .at(super::join_leg::JoinPoint::InDemote)
            .await;
        // A crypto-bridged call a takeover held on the actor: an interception or a pcap capture
        // attached to it is carried by the bridge itself, so once nothing else needs the decoded
        // audio the call goes back to its bridge and they follow it (ETSI TS 103 221-2 §5.2: an
        // interception never changes what a party receives, and the bridge relays the peer's own
        // stream). Their reasons are dropped here and their taps re-installed on the bridge.
        if self.is_secure_held(call_id) && self.only_bridge_carried_holds(call_id) {
            // Dropped before the release so the re-tap sees a call that holds nothing, and put back
            // if the release leaves the call held: the hold is then still what they are for.
            let mut dropped = Vec::new();
            if let Some(mut call) = self.calls.get_mut(call_id) {
                for reason in BRIDGE_CARRIED_HOLDS {
                    if call.promotion_reasons.remove(&reason) {
                        dropped.push(reason);
                    }
                }
            }
            // Boxed: the release re-taps the call's tees, whose own teardown can release a hold.
            let released = Box::pin(self.release_secure_hold(call_id)).await;
            if let Err(reason) = &released {
                tracing::error!(target: "siphon_rtp::media", call_id, reason, "held call could not go back to its bridge");
            }
            if self.is_secure_held(call_id) {
                // Still held, whatever the release returned: the holds are what it is held for. Not
                // when another release is under way, which owns the call's outcome: a hold put back
                // here would outlive its success.
                // Only those still asked for: an interception that ended, or a capture that
                // stopped, while the release ran must not leave a hold that keeps the call on the
                // actor.
                if !matches!(released, Ok(secure_release::Released::InFlight)) {
                    // Computed before the write guard: no map read nests inside it.
                    let kept: Vec<PromotionReason> = dropped
                        .into_iter()
                        .filter(|reason| match reason {
                            PromotionReason::X3 => self.x3_sessions.contains_key(call_id),
                            PromotionReason::Capture => self.is_capturing(call_id),
                            _ => false,
                        })
                        .collect();
                    if let Some(mut call) = self.calls.get_mut(call_id) {
                        call.promotion_reasons.extend(kept);
                    }
                }
                return;
            }
            // Back on its bridge, whatever the release reported (its last step can fail after the
            // call is already there): the interception and the capture follow it.
            Box::pin(self.carry_bridge_holds_after_release(call_id)).await;
            return;
        }
        if self.call_has_userspace_hold(call_id) {
            // What is left may need only a verbatim relay (an interception, a recording, a tee, a
            // capture, a SIPREC fork): the call must then behave as the same call without them, on
            // a relay-only actor, not stay on the processing one a takeover or a prompt built
            // (docs/security-and-nat.md: an interception never changes what a party receives).
            Box::pin(self.downgrade_to_relay_if_only_relay_holds(call_id)).await;
            return;
        }
        if self.is_secure_held(call_id) {
            // Boxed: the release re-taps the call's tees, whose own teardown can release a hold.
            if let Err(reason) = Box::pin(self.release_secure_hold(call_id)).await {
                tracing::error!(target: "siphon_rtp::media", call_id, reason, "held call could not go back to its bridge");
            }
            // An interception or a capture can still be running with no reason left on the call
            // (their holds were dropped by an earlier release that failed): once the call is back
            // on its bridge they follow it.
            if !self.is_secure_held(call_id) {
                Box::pin(self.carry_bridge_holds_after_release(call_id)).await;
            }
            return;
        }
        let promoted_from_passthrough = self.media.is_media_call(call_id)
            && self
                .owned_call_internal(call_id, |call| !call.relay_flows.is_empty())
                .unwrap_or(false);
        if promoted_from_passthrough {
            self.demote_to_passthrough(call_id).await;
        }
    }

    // ---- RFC 4103 text-observability promotion (parallel to the audio hold machinery above) ----
    //
    // A call's `m=text` stream defaults to the in-kernel `Forward` relay (PR 1). A text-observability
    // feature — control-plane `text_events`, or a runtime recording — promotes ONLY the text endpoints
    // to the userspace [`crate::text_pipeline`], leaving the audio relay/transcode/SRTP path exactly as
    // it was (the maintainer's hard constraint). These functions never touch the audio flows.

    /// Promote a call's text stream for control-plane events if the controller asked for them
    /// (`ProfileFlags.text_events`) and a plaintext text stream was negotiated. Called at the end of
    /// `answer()`. A no-op when text was not negotiated, `text_events` is unset, or the owner has no
    /// event sink (nothing to deliver to). Best-effort — a promotion failure is logged; the text stream
    /// keeps relaying in-kernel (PR-1 behaviour).
    pub(super) async fn maybe_promote_text_for_events(&self, call_id: &str) {
        let Some((wants_events, has_text)) = self.owned_call_internal(call_id, |call| {
            (call.text_events, !call.text_relay_flows.is_empty())
        }) else {
            return;
        };
        if !wants_events || !has_text {
            return;
        }
        if let Err(reason) = self
            .hold_text_in_userspace(call_id, PromotionReason::TextEvents)
            .await
        {
            tracing::warn!(
                target: "siphon_rtp::text",
                call_id,
                reason,
                "failed to promote the text stream for events; it stays on the in-kernel relay"
            );
        }
    }

    /// Ensure `call_id`'s text stream runs in the userspace text processor so a text-observability
    /// feature (`text_events` or recording) can attach, and record `reason` so it is not demoted while
    /// the feature is active. Idempotent — a second hold on an already-promoted text stream just records
    /// the reason. A no-op (with the reason still recorded) when the call negotiated no text stream.
    pub(super) async fn hold_text_in_userspace(
        &self,
        call_id: &str,
        reason: PromotionReason,
    ) -> Result<(), String> {
        let has_text = self
            .owned_call_internal(call_id, |call| !call.text_relay_flows.is_empty())
            .ok_or_else(|| "call no longer exists".to_string())?;
        if has_text && !self.text.is_text_call(call_id) {
            self.promote_text_to_userspace(call_id).await?;
        }
        if let Some(mut call) = self.calls.get_mut(call_id) {
            call.text_promotion_reasons.insert(reason);
        }
        Ok(())
    }

    /// Release a text hold taken by [`Self::hold_text_in_userspace`] and demote the text stream back to
    /// the in-kernel `Forward` relay if nothing else holds it (no remaining `text_promotion_reasons`).
    pub(super) async fn release_text_hold(&self, call_id: &str, reason: PromotionReason) {
        if let Some(mut call) = self.calls.get_mut(call_id) {
            call.text_promotion_reasons.remove(&reason);
        }
        self.demote_text_if_idle(call_id).await;
    }

    /// Demote the text stream to the in-kernel relay if no text hold is left.
    pub(super) async fn demote_text_if_idle(&self, call_id: &str) {
        let idle = self
            .owned_call_internal(call_id, |call| call.text_promotion_reasons.is_empty())
            .unwrap_or(true);
        if idle {
            self.demote_text_to_kernel(call_id).await;
        }
    }

    /// Promote the text stream off the in-kernel `Forward` relay to the userspace text processor: switch
    /// both text endpoints from `Forward` to `Redirect`, reconstruct the two userspace [`TextDirection`]s
    /// from the stored text `Forward` rules (the exact same RTPBleed source-gate + symmetric latch —
    /// `Redirect` bypasses the datapath gate, docs/security-and-nat.md §4), and register the text actor
    /// with the owner's event sink. The audio relay is untouched.
    async fn promote_text_to_userspace(&self, call_id: &str) -> Result<(), String> {
        let Some((owner, from_tag, to_tag, text_relay_flows, t140_pt, red_pt)) = self
            .owned_call_internal(call_id, |call| {
                (
                    call.owner,
                    call.from_tag.clone(),
                    call.to_tag.clone(),
                    call.text_relay_flows.clone(),
                    call.text_t140_payload_type,
                    call.text_red_payload_type,
                )
            })
        else {
            return Err("call no longer exists".to_string());
        };
        // Reconstruct the A→B and B→A wiring from the two stored text `Forward` rules (near then far),
        // exactly as the audio promotion does from `relay_flows`.
        let layout = relay_layout_from_flows(&text_relay_flows)?;
        let a_to_b = TextDirectionConfig {
            ingress_endpoint: layout.near_endpoint,
            accepted_source: layout.near_rule.accepted_source,
            egress_endpoint: layout.near_rule.out_endpoint,
            egress_dst: layout.b_dst,
            t140_payload_type: t140_pt,
            red_payload_type: red_pt,
            // Plaintext promotion (from an in-kernel `Forward` relay) — no SRTP on either side.
            secure_ingress: None,
            secure_egress: None,
        };
        let b_to_a = TextDirectionConfig {
            ingress_endpoint: layout.far_endpoint,
            accepted_source: layout.far_rule.accepted_source,
            egress_endpoint: layout.far_rule.out_endpoint,
            egress_dst: layout.a_dst,
            t140_payload_type: t140_pt,
            red_payload_type: red_pt,
            secure_ingress: None,
            secure_egress: None,
        };
        let call = TextCall::new(
            call_id,
            from_tag,
            to_tag,
            a_to_b,
            b_to_a,
            layout.latch.0 || layout.latch.1,
        )
        .with_leg_latch(layout.latch.0, layout.latch.1);
        let owner_events = self.event_sink(owner);
        self.text
            .register(call, self.datapath.clone(), owner_events);
        // Switch both text endpoints to Redirect so the dispatcher routes them to the text actor,
        // registered first so the first redirected datagram finds it.
        for endpoint in [layout.near_endpoint, layout.far_endpoint] {
            if let Err(error) = self.datapath.install_flow(endpoint, FlowAction::Redirect) {
                self.text.deregister(call_id);
                return Err(format!("install text redirect: {error}"));
            }
        }
        Ok(())
    }

    /// Demote a promoted text stream back to the in-kernel `Forward` relay once no text-observability
    /// feature holds it: deregister the text actor (drops its routes) and reinstall the two stored text
    /// `Forward` rules (the ones promotion redirected away from). Best-effort — on an install error the
    /// text leg is left redirected (still relaying + observing through the actor), which is correct if
    /// heavier, and logged.
    async fn demote_text_to_kernel(&self, call_id: &str) {
        if !self.text.is_text_call(call_id) {
            return;
        }
        // A secure (SDES-SRTP) text stream can never run in-kernel (SRTP is terminated in userspace), so
        // it is never demoted — it has no `text_relay_flows` to reinstall and its `SecureLeg`s live in
        // the text actor. Bail rather than deregister the actor and strand the redirected endpoints.
        if self
            .owned_call_internal(call_id, |call| call.text_secure)
            .unwrap_or(false)
        {
            return;
        }
        let Some(text_relay_flows) =
            self.owned_call_internal(call_id, |call| call.text_relay_flows.clone())
        else {
            return;
        };
        self.text.deregister(call_id);
        for (endpoint, action) in &text_relay_flows {
            if let Err(error) = self.datapath.install_flow(*endpoint, *action) {
                tracing::warn!(
                    target: "siphon_rtp::text",
                    %error,
                    call_id,
                    "demote text: failed to reinstall Forward rule; text leg stays redirected"
                );
                return;
            }
        }
    }
}

/// The per-direction endpoints, source gates, egress targets and latch reconstructed from a promoted
/// passthrough relay's stored `Forward` rules (`Call::relay_flows`). Shared by the relay-only promote
/// ([`Engine::promote_passthrough`]) and the processing promote ([`Engine::promote_to_processing`]) so
/// both derive the datapath wiring from the exact same rules the in-kernel fast path installed.
struct PassthroughRelayLayout {
    /// The A-facing (near) RTP endpoint and its `Forward` rule (gates A's source, forwards toward B).
    near_endpoint: EndpointId,
    near_rule: ForwardRule,
    /// The B-facing (far) RTP endpoint and its `Forward` rule (gates B's source, forwards toward A).
    far_endpoint: EndpointId,
    far_rule: ForwardRule,
    /// Egress destination toward B (`near_rule.out_dst`) and toward A (`far_rule.out_dst`).
    b_dst: std::net::SocketAddr,
    a_dst: std::net::SocketAddr,
    /// Whether each side's rule latches, near then far (the passthrough default is
    /// SignalledOnly/Symmetric; an `asymmetric` leg's rule is Off).
    latch: (bool, bool),
}

/// Reconstruct a promoted passthrough relay's [`PassthroughRelayLayout`] from its stored `relay_flows`
/// (the two installed RTP `Forward` rules — near then far, per `answer`'s passthrough arm; any
/// companion RTCP rules are ignored, RTCP is not transcoded/relayed on the promote path). Errors — never
/// panics — if the two RTP rules or their egress destinations are missing.
fn relay_layout_from_flows(
    relay_flows: &[(EndpointId, FlowAction)],
) -> Result<PassthroughRelayLayout, String> {
    let rtp_flows: Vec<(EndpointId, ForwardRule)> = relay_flows
        .iter()
        .filter_map(|(endpoint, action)| match action {
            FlowAction::Forward(rule) => Some((*endpoint, *rule)),
            _ => None,
        })
        .collect();
    let (Some((near_endpoint, near_rule)), Some((far_endpoint, far_rule))) =
        (rtp_flows.first().copied(), rtp_flows.get(1).copied())
    else {
        return Err("passthrough call has no installed RTP relay flows".to_string());
    };
    let Some(b_dst) = near_rule.out_dst else {
        return Err("passthrough relay has no destination toward B".to_string());
    };
    let Some(a_dst) = far_rule.out_dst else {
        return Err("passthrough relay has no destination toward A".to_string());
    };
    // Each side latches as its own rule says (the passthrough default is SignalledOnly/Symmetric).
    let latch = (
        near_rule.latch != LatchPolicy::Off,
        far_rule.latch != LatchPolicy::Off,
    );
    Ok(PassthroughRelayLayout {
        near_endpoint,
        near_rule,
        far_endpoint,
        far_rule,
        b_dst,
        a_dst,
        latch,
    })
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Install the gate, latch and destination an ended join carried for `call_id`, if any. Kept out
    /// of the (debug build) frame of the promotion that calls it.
    #[inline(never)]
    fn apply_join_carry(&self, call_id: &str, call: &mut crate::media_pipeline::MediaCall) {
        if let Some((_, carried)) = self.join_carry.remove(call_id) {
            call.carry_ingress(
                carried.endpoint,
                carried.gate,
                &carried.latch,
                Some(carried.destination),
            );
            // A block of the leg's telephone-events (`block_dtmf`) is in force from the actor's
            // first packet: the party's ingress is party A of a single-leg pipeline.
            call.set_dtmf_blocked(true, carried.dtmf_blocked);
            if carried.peer_dtmf_blocked {
                call.set_dtmf_blocked(false, true);
            }
            // The recordings of the call go on: the sinks are on the actor from its first packet.
            let sinks = carried
                .sinks
                .into_inner()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            for (is_ingress, source_a, sink) in sinks {
                if is_ingress {
                    call.add_fork(source_a, sink);
                } else {
                    call.add_egress_fork(source_a, sink);
                }
            }
            // …and the SIPREC raw tees, from the same first packet.
            for (source_a, tee) in carried.raw_tees {
                call.add_raw_tee(source_a, tee);
            }
            // …and the pcap capture, into the same files.
            let capture = carried
                .capture
                .into_inner()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(capture) = capture {
                call.start_capture(capture);
            }
        }
    }
}
