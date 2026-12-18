//! The DTLS-SRTP pipelines an answer installs: the crypto bridges for a DTLS callee or caller, and
//! their transcode twins, where the bridge keeps the RFC 7983 demux and the handshake and a media
//! actor owns the crypto once the handshake keys it (RFC 5764).

use siphon_rtp_datapath::{Datapath, SourceFilter};
use siphon_rtp_dtls::{DtlsCertificate, DtlsRole, Fingerprint as DtlsFingerprint};
use siphon_rtp_proto::{CmdResult, Event};
use siphon_rtp_srtp::leg::SecureLeg;
use siphon_rtp_srtp::sdes::CryptoAttribute;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use crate::dtls_bridge::DtlsCallPlan;
use crate::media_pipeline::{RtcpRelay, SecureSide};
use crate::sdp;

use super::super::negotiate::{bridge_source_filter, build_transcode_pair, RtcpKeying};
use super::super::{boxed_error_result, Engine};
use super::AnswerWiring;

impl AnswerWiring<'_> {
    /// The DTLS-SRTP plan for the far (B) leg: A's side stays plaintext, B's is keyed by the handshake
    /// the engine runs in its negotiated role against B's certificate fingerprint (RFC 5763 §5).
    pub(super) fn dtls_call_plan(
        &self,
        a_rtp: SocketAddr,
        certificate: DtlsCertificate,
        peer_fingerprint: sdp::Fingerprint,
        ice_validated: Option<tokio::sync::watch::Receiver<Option<SocketAddr>>>,
    ) -> DtlsCallPlan {
        DtlsCallPlan {
            // B's `a=tls-id` from its answer (or its re-offer); the engine signals none toward B.
            tls_ids: crate::dtls_bridge::SessionTlsIds {
                peer: self.info.tls_id.clone(),
                local: None,
            },
            plain_endpoint: self.near.rtp.id,
            plain_source: bridge_source_filter(
                self.profile,
                self.near_gate_rtp.unwrap_or(a_rtp),
                self.latch_off.near,
            ),
            plain_dst: self.near_media_dst.unwrap_or(a_rtp),
            secure_endpoint: self.far.rtp.id,
            secure_source: ice_bridge_source(
                ice_validated.as_ref(),
                self.far_gate(self.far_gate_rtp),
            ),
            secure_dst: self.far_media_dst,
            secure_local: self.far.rtp.local_addr,
            certificate,
            role: self.dtls_role,
            peer_fingerprint: DtlsFingerprint::new(
                peer_fingerprint.hash_function,
                peer_fingerprint.bytes,
            ),
            // Hold the handshake on an ICE-gated leg, for a full agent's selection or for the first
            // check the ice-lite responder validates (RFC 8445 §12, §12.1.1). A leg without ICE, or on
            // a backend that cannot publish the validated source, starts at its signalled address:
            // nothing would ever release the wait.
            gate_on_ice: ice_validated.is_some() || self.agent_endpoints.contains(&self.far.rtp.id),
            ice_validated,
            latch_off: self.latch_off.far,
            // A's separate RTCP port when A does not multiplex, gated to A's effective RTCP source
            // like the RTP side. B, the DTLS peer, multiplexes (see `PlainRtcp`).
            plain_rtcp: self.near_plain_rtcp(),
        }
    }

    /// A's separate RTCP port, when A does not multiplex, gated to A's effective RTCP source and
    /// aimed at the address this answer settled. Read by the plan above and by a held call's
    /// re-offer, which takes its RTCP routing from the new answer.
    pub(super) fn near_plain_rtcp(&self) -> Option<crate::dtls_bridge::PlainRtcp> {
        self.near
            .rtcp
            .zip(self.near.remote_rtcp)
            .map(|(endpoint, a_rtcp)| crate::dtls_bridge::PlainRtcp {
                endpoint: endpoint.id,
                source: bridge_source_filter(
                    self.profile,
                    self.near_gate_rtcp.unwrap_or(a_rtcp),
                    self.latch_off.near,
                ),
                dst: self.near_rtcp_dst.unwrap_or(a_rtcp),
            })
    }

    /// B's separate RTCP port, when B does not multiplex: [`Self::near_plain_rtcp`]'s twin.
    pub(super) fn far_plain_rtcp(&self) -> Option<crate::dtls_bridge::PlainRtcp> {
        self.far.rtcp.map(|endpoint| crate::dtls_bridge::PlainRtcp {
            endpoint: endpoint.id,
            source: bridge_source_filter(self.profile, self.far_gate_rtcp, self.latch_off.far),
            dst: self.far_rtcp_dst,
        })
    }

    /// The DTLS-SRTP plan for a terminated DTLS **offerer**: A's leg is keyed by the handshake the
    /// engine runs in the role it answered A with, against A's certificate fingerprint (RFC 5763 §5),
    /// and B's stays plaintext. The mirror of [`Self::dtls_call_plan`] with the sides swapped: the
    /// secure endpoint faces A, the plain one faces B, and B's separate RTCP port, when B does not
    /// multiplex, rides the plain side (A, the DTLS peer, multiplexes).
    pub(super) fn offerer_dtls_call_plan(
        &self,
        a_rtp: SocketAddr,
        certificate: DtlsCertificate,
        peer_fingerprint: &sdp::Fingerprint,
        role: DtlsRole,
        ice_validated: Option<tokio::sync::watch::Receiver<Option<SocketAddr>>>,
    ) -> DtlsCallPlan {
        DtlsCallPlan {
            // A's `a=tls-id` and the one the engine answered it with (RFC 8842 §5.3).
            tls_ids: self
                .near_dtls
                .map(|(_, _, tls_ids)| tls_ids.clone())
                .unwrap_or_default(),
            plain_endpoint: self.far.rtp.id,
            plain_source: bridge_source_filter(self.profile, self.far_gate_rtp, self.latch_off.far),
            plain_dst: self.far_media_dst,
            secure_endpoint: self.near.rtp.id,
            secure_source: ice_bridge_source(
                ice_validated.as_ref(),
                self.near_gate(self.near_gate_rtp.unwrap_or(a_rtp)),
            ),
            secure_dst: self.near_media_dst.unwrap_or(a_rtp),
            secure_local: self.near.rtp.local_addr,
            certificate,
            role,
            peer_fingerprint: DtlsFingerprint::new(
                peer_fingerprint.hash_function.clone(),
                peer_fingerprint.bytes.clone(),
            ),
            // As on the far leg: hold the handshake wherever A's leg is ICE-gated (RFC 8445 §12,
            // §12.1.1).
            gate_on_ice: ice_validated.is_some()
                || self.agent_endpoints.contains(&self.near.rtp.id),
            ice_validated,
            latch_off: self.latch_off.near,
            plain_rtcp: self.far_plain_rtcp(),
        }
    }
}

/// A DTLS bridge's own source gate on its secure endpoint. On an ICE-gated endpoint it runs open, as
/// every redirected ICE consumer's does: the datapath's layer-4 gate already admits only the source a
/// connectivity check authenticated, and that source legitimately need not be the signalled address
/// (RFC 8445 §7.3.1.3), so gating on the address too would drop a NATed peer's handshake
/// (docs/security-and-nat.md §4 layer 4). Anywhere else, the signalled-source gate.
fn ice_bridge_source(
    ice_validated: Option<&tokio::sync::watch::Receiver<Option<SocketAddr>>>,
    signalled: SourceFilter,
) -> SourceFilter {
    if ice_validated.is_some() {
        SourceFilter::Any
    } else {
        signalled
    }
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Take back the DTLS registrations an install made. A near leg that borrows its transport never
    /// owned the association on its endpoint, so it is never deregistered: the data-only call's flow,
    /// retained key and channels stay, and the media goes back to it.
    ///
    /// The associations in `kept` were kept by this install (RFC 8842 §5.5) and stay registered with
    /// their keys: the install did not start them, and a retried answer re-attaches them.
    pub(super) fn rollback_dtls(
        &self,
        wiring: &AnswerWiring<'_>,
        endpoints: impl IntoIterator<Item = siphon_rtp_datapath::EndpointId>,
        kept: &[siphon_rtp_datapath::EndpointId],
    ) {
        let borrowed = if wiring.near.borrowed {
            Some(wiring.near.rtp.id)
        } else {
            wiring.far.borrowed.then_some(wiring.far.rtp.id)
        };
        self.dtls_bridge().deregister(
            endpoints
                .into_iter()
                .filter(|endpoint| Some(*endpoint) != borrowed && !kept.contains(endpoint)),
        );
        if let Some(endpoint) = borrowed {
            self.dtls_bridge()
                .set_media_owner(endpoint, crate::dtls_bridge::PipelineTarget::DataOnly);
        }
    }

    /// Keep the association `plan` describes, re-pointed, when it is the one running on its endpoint
    /// ([`crate::dtls_bridge::DtlsBridge::renegotiate`]): every endpoint whose flow belongs to it
    /// when kept (the secure flow and the plain flows relaying toward it), so a rollback leaves the
    /// kept association exactly as it was; nothing when the install must register a new one.
    pub(super) fn keep_association(
        &self,
        plan: &DtlsCallPlan,
    ) -> Vec<siphon_rtp_datapath::EndpointId> {
        if self.dtls_bridge().renegotiate(plan) {
            self.dtls_bridge()
                .association_endpoints(plan.secure_endpoint)
        } else {
            Vec::new()
        }
    }

    /// Register the actor a DTLS media install built, with the call's associations made ready for it
    /// first. Shared by every install whose DTLS keys go to a media actor (`DtlsMedia`,
    /// `DtlsOffererMedia`, the transcrypt twins, `DtlsBothMedia`):
    ///
    /// * A plan on a leg that rides a data-only call's association takes that association's
    ///   `a=tls-id` values: the identity is the association's, negotiated by the data-only exchange
    ///   and kept by this one (RFC 8842 §5.5), so the install keeps it rather than replace it.
    /// * Every association a plan no longer describes (RFC 8842 §3.1) is retired **before** the new
    ///   actor exists, so its handshake, still running or completing on another worker, can never
    ///   key the new actor with keys the peer has left. A kept association is untouched: its key, or
    ///   its handshake's, belongs to the new actor.
    pub(super) fn register_dtls_actor(
        &self,
        wiring: &AnswerWiring<'_>,
        plans: &mut [&mut DtlsCallPlan],
        call: crate::media_pipeline::MediaCall,
        owner_events: Option<flume::Sender<Event>>,
    ) {
        let bridge = self.dtls_bridge();
        for plan in plans.iter_mut() {
            let borrowed = (wiring.near.borrowed && plan.secure_endpoint == wiring.near.rtp.id)
                || (wiring.far.borrowed && plan.secure_endpoint == wiring.far.rtp.id);
            if let Some(tls_ids) = borrowed
                .then(|| bridge.association_tls_ids(plan.secure_endpoint))
                .flatten()
            {
                plan.tls_ids = tls_ids;
            }
            bridge.retire_unless_kept(plan);
        }
        let call = self.await_lite_ice(wiring, call);
        self.media
            .register(call, self.datapath.clone(), owner_events);
        #[cfg(test)]
        if let Some(hook) = self
            .dtls_actor_registered
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
        {
            hook();
        }
    }
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Hand A's data channel plan to the bridge before A's association is registered (both offerer
    /// installs below). A kept association (a re-answer) keeps its channel, so a second plan is never
    /// attached.
    pub(super) fn attach_offerer_data_channel(&self, wiring: &AnswerWiring<'_>) {
        let key = (wiring.call_id.to_string(), wiring.from_tag.to_string());
        if !wiring.near_data_channel || self.call_floor_channels.contains_key(&key) {
            return;
        }
        let Some(owner) = self.owned_call_internal(wiring.call_id, |call| call.owner) else {
            return;
        };
        let plan =
            self.new_call_floor_channel(wiring.call_id, wiring.from_tag, owner, wiring.profile);
        self.dtls_bridge()
            .attach_floor_channel(wiring.near.rtp.id, plan);
    }

    /// DTLS-SRTP far (B) leg → userspace DTLS bridge: the handshake keys the leg, then SRTP/SRTCP is
    /// terminated on B and plaintext relayed on A. B's answer must carry its certificate fingerprint
    /// (RFC 5763 §5) to authenticate the handshake; the engine takes the DTLS role opposite the peer's
    /// `a=setup`. B multiplexes RTCP, as WebRTC requires; when A does not, A's separate RTCP port is
    /// bridged as well, carried as SRTCP on B's leg (RFC 5761 §5.1.1).
    pub(super) fn install_dtls_bridge(
        &self,
        wiring: &AnswerWiring<'_>,
    ) -> Result<(), Box<CmdResult>> {
        let Some(certificate) = self.dtls_certificate.clone() else {
            return Err(boxed_error_result(
                "DTLS-SRTP answer",
                &"engine has no DTLS certificate",
            ));
        };
        let Some(peer_fingerprint) = wiring.info.fingerprint.clone() else {
            return Err(boxed_error_result(
                "DTLS-SRTP answer",
                &"missing a=fingerprint in the answer",
            ));
        };
        let Some(a_rtp) = wiring.near.remote_rtp else {
            return Err(boxed_error_result(
                "DTLS bridge",
                &"near leg has no signalled address",
            ));
        };
        let plan = wiring.dtls_call_plan(
            a_rtp,
            certificate,
            peer_fingerprint,
            self.datapath.watch_ice_validated(wiring.far.rtp.id),
        );
        let redirected: Vec<siphon_rtp_datapath::EndpointId> =
            [wiring.near.rtp.id, wiring.far.rtp.id]
                .into_iter()
                .chain(plan.plain_rtcp.map(|rtcp| rtcp.endpoint))
                .collect();
        // On a renegotiation of a live call, keep the association already running and just re-point
        // it: B keeps its own (RFC 8842 §5.5 — the fingerprint did not change), so a fresh
        // registration would wait for a handshake that never comes.
        // A kept association outlives a failed install below: its keys are the party's, and a
        // retried answer re-attaches them (the party never handshakes again, RFC 8842 §5.5).
        let kept = self.keep_association(&plan);
        if kept.is_empty() {
            self.dtls_bridge().register(plan);
        }
        // Registered first: the first redirected datagram must find its association.
        self.redirect_registered(
            redirected.iter().copied(),
            "install DTLS bridge redirect",
            || {
                self.rollback_dtls(wiring, redirected.iter().copied(), &kept);
            },
        )
    }

    /// A terminated DTLS-SRTP **offerer** (A) toward a plain callee → the same userspace DTLS bridge
    /// with the sides swapped: the handshake keys A's leg in the role the engine answered A with,
    /// authenticated against the fingerprint A offered (RFC 5763 §5), and B's leg stays plaintext. A
    /// multiplexes RTCP (the offer refuses one that does not); when B does not, B's separate RTCP port
    /// is bridged as well (RFC 5761 §5.1.1).
    pub(super) fn install_dtls_offerer_bridge(
        &self,
        wiring: &AnswerWiring<'_>,
    ) -> Result<(), Box<CmdResult>> {
        let Some(certificate) = self.dtls_certificate.clone() else {
            return Err(boxed_error_result(
                "DTLS-SRTP offerer",
                &"engine has no DTLS certificate",
            ));
        };
        // `answer` sets this exactly when it resolved `DtlsOfferer`, so its absence is an internal
        // invariant; refuse rather than install a bridge with nothing to authenticate the peer against.
        let Some((peer_fingerprint, role, _)) = wiring.near_dtls else {
            return Err(boxed_error_result(
                "DTLS-SRTP offerer",
                &"no stored keying for the offerer (internal)",
            ));
        };
        let Some(a_rtp) = wiring.near.remote_rtp else {
            return Err(boxed_error_result(
                "DTLS bridge",
                &"near leg has no signalled address",
            ));
        };
        self.attach_offerer_data_channel(wiring);
        let plan = wiring.offerer_dtls_call_plan(
            a_rtp,
            certificate,
            peer_fingerprint,
            role,
            self.datapath.watch_ice_validated(wiring.near.rtp.id),
        );
        let redirected: Vec<siphon_rtp_datapath::EndpointId> =
            [wiring.near.rtp.id, wiring.far.rtp.id]
                .into_iter()
                .chain(plan.plain_rtcp.map(|rtcp| rtcp.endpoint))
                .collect();
        // As for a DTLS far leg: a renegotiation that keeps A's association re-points it rather than
        // waiting for a handshake A will never start again (RFC 8842 §5.5).
        // A kept association outlives a failed install below: its keys are the party's, and a
        // retried answer re-attaches them (the party never handshakes again, RFC 8842 §5.5).
        let kept = self.keep_association(&plan);
        if kept.is_empty() {
            self.dtls_bridge().register(plan);
        }
        // Registered first: the first redirected datagram must find its association.
        self.redirect_registered(
            redirected.iter().copied(),
            "install DTLS offerer bridge redirect",
            || self.rollback_dtls(wiring, redirected.iter().copied(), &kept),
        )
    }

    /// DTLS-SRTP far (B) leg whose media the pipeline must actually see — a different codec per side,
    /// or recording / NS / AEC. The DTLS analogue of `SrtpMedia`, with one difference that shapes the
    /// whole arm: the `SecureLeg` does not exist yet. SDES hands the key over in the answer; DTLS
    /// produces it only when the RFC 5764 handshake finishes, which is after this control command has
    /// returned.
    ///
    /// So the actor is built **pending**: both directions facing B drop media until the handshake
    /// delivers the key over `MediaControl::AttachSecureLeg`. The `DtlsBridge` keeps B's endpoint for
    /// the RFC 7983 demux (STUN → ICE, DTLS → handshake) and forwards accepted media to the actor
    /// still encrypted, so the actor stays the single owner of the crypto exactly as it is for SDES.
    pub(super) fn install_dtls_media(
        &self,
        wiring: &AnswerWiring<'_>,
        owner_events: Option<flume::Sender<Event>>,
    ) -> Result<(), Box<CmdResult>> {
        let AnswerWiring { near, far, .. } = *wiring;
        let Some(certificate) = self.dtls_certificate.clone() else {
            return Err(boxed_error_result(
                "DTLS media pipeline",
                &"engine has no DTLS certificate",
            ));
        };
        let Some(peer_fingerprint) = wiring.info.fingerprint.clone() else {
            return Err(boxed_error_result(
                "DTLS media pipeline",
                &"missing a=fingerprint in the answer",
            ));
        };
        let inputs = wiring.transcode_inputs("DTLS media pipeline")?;
        let directions = build_transcode_pair(&wiring.transcode_pair(&inputs)).map_err(
            |(direction, reason)| {
                boxed_error_result(&format!("DTLS media pipeline ({direction})"), &reason)
            },
        )?;
        // Both endpoints go to `Redirect`, last, once the actor and the bridge own them. The dispatcher
        // checks the bridge first, so B's datagrams reach the DTLS demux; A's fall through to the
        // media registry.
        let mut redirected = vec![near.rtp.id, far.rtp.id];
        // Non-muxed companion RTCP, keyed with the same deferred leg (RFC 3711 SRTCP on its own port,
        // RFC 5761). Pending until the handshake lands, like the RTP directions.
        let mut rtcp_relays = Vec::new();
        if let (Some(near_rtcp), Some(far_rtcp), Some(a_rtcp)) =
            (near.rtcp, far.rtcp, near.remote_rtcp)
        {
            redirected.extend([near_rtcp.id, far_rtcp.id]);
            rtcp_relays =
                wiring.rtcp_relays(near_rtcp.id, far_rtcp.id, a_rtcp, &RtcpKeying::Pending);
        }
        let call = wiring
            .media_call(directions)
            .with_far_secure_pending()
            .with_rtcp_relays(rtcp_relays);
        // A call held for a split carries its stream positions, taps and plain RTCP port across.
        let call = self.apply_hold_carry(
            wiring.call_id,
            call,
            Some((
                far.rtp.id,
                wiring.far_media_dst,
                false,
                wiring.near_plain_rtcp(),
            )),
            (wiring.near.remote_rtp, Some(wiring.info.remote_rtp)),
        );
        // A rebuilt actor on an intercepted call is tapped before it can take its first packet, not
        // once the carry that follows the answer puts the taps back (ETSI TS 103 221-2 §5.2).
        let mut call = call;
        self.pretap_relay(wiring.call_id, &mut call);
        // Now the handshake half: the bridge owns B's endpoint for the demux and keys the actor when
        // it completes. As on the bridge path, a renegotiation keeps the live association, which also
        // re-keys the actor this answer just rebuilt (it starts pending, and the handshake that would
        // key it already happened).
        let mut plan = wiring.dtls_call_plan(
            inputs.a_rtp,
            certificate,
            peer_fingerprint,
            self.datapath.watch_ice_validated(far.rtp.id),
        );
        self.register_dtls_actor(wiring, &mut [&mut plan], call, owner_events);
        // A kept association outlives a failed install below: its keys are the party's, and a
        // retried answer re-attaches them (the party never handshakes again, RFC 8842 §5.5).
        let kept = self.keep_association(&plan);
        if kept.is_empty() {
            self.dtls_bridge().register_for_pipeline(
                plan,
                crate::dtls_bridge::PipelineTarget::Call {
                    media: self.media.clone(),
                    call_id: wiring.call_id.to_string(),
                    party: crate::dtls_bridge::KeyedParty::Callee,
                },
            );
        }
        self.redirect_registered(
            redirected.iter().copied(),
            "install DTLS media redirect",
            || {
                self.media.deregister(wiring.call_id);
                self.rollback_dtls(wiring, redirected.iter().copied(), &kept);
            },
        )
    }

    /// A terminated DTLS-SRTP **offerer** toward a plain callee whose call needs the decoded audio
    /// (`PipelineKind::DtlsOffererMedia`): [`Self::install_dtls_media`] with the sides swapped. The
    /// actor is built pending on A's directions; the bridge keeps A's endpoint for the RFC 7983 demux
    /// and the handshake, which it runs in the role the engine answered A with against A's offered
    /// fingerprint (RFC 5763 §5), and keys the actor when it completes. A multiplexes RTCP (the offer
    /// refuses a DTLS caller that does not), so A's SRTCP rides the RTP directions.
    pub(super) fn install_dtls_offerer_media(
        &self,
        wiring: &AnswerWiring<'_>,
        owner_events: Option<flume::Sender<Event>>,
    ) -> Result<(), Box<CmdResult>> {
        let AnswerWiring { near, far, .. } = *wiring;
        let Some(certificate) = self.dtls_certificate.clone() else {
            return Err(boxed_error_result(
                "DTLS-SRTP offerer transcode",
                &"engine has no DTLS certificate",
            ));
        };
        // `answer` sets this whenever it resolved a DTLS offerer; its absence is an internal
        // invariant, refused rather than keyed against nothing.
        let Some((peer_fingerprint, role, _)) = wiring.near_dtls else {
            return Err(boxed_error_result(
                "DTLS-SRTP offerer transcode",
                &"no stored keying for the offerer (internal)",
            ));
        };
        let inputs = wiring.transcode_inputs("DTLS-SRTP offerer transcode")?;
        let directions = build_transcode_pair(&wiring.transcode_pair(&inputs)).map_err(
            |(direction, reason)| {
                boxed_error_result(
                    &format!("DTLS-SRTP offerer transcode ({direction})"),
                    &reason,
                )
            },
        )?;
        // Both endpoints go to `Redirect`, last, once the actor and the bridge own them. The dispatcher
        // checks the bridge first, so A's datagrams reach the DTLS demux; B's fall through to the media
        // registry.
        let redirected = [near.rtp.id, far.rtp.id];
        let call = wiring.media_call(directions).with_caller_secure_pending();
        let call = self.apply_hold_carry(
            wiring.call_id,
            call,
            Some((
                near.rtp.id,
                wiring.near_media_dst.unwrap_or(inputs.a_rtp),
                true,
                wiring.far_plain_rtcp(),
            )),
            (wiring.near.remote_rtp, Some(wiring.info.remote_rtp)),
        );
        // A rebuilt actor on an intercepted call is tapped before it can take its first packet, not
        // once the carry that follows the answer puts the taps back (ETSI TS 103 221-2 §5.2).
        let mut call = call;
        self.pretap_relay(wiring.call_id, &mut call);
        let mut plan = wiring.offerer_dtls_call_plan(
            inputs.a_rtp,
            certificate,
            peer_fingerprint,
            role,
            self.datapath.watch_ice_validated(near.rtp.id),
        );
        self.register_dtls_actor(wiring, &mut [&mut plan], call, owner_events);
        self.attach_offerer_data_channel(wiring);
        // A renegotiation that keeps A's association re-keys the actor this answer just rebuilt,
        // rather than waiting for a handshake A will never start again (RFC 8842 §5.5).
        // A kept association outlives a failed install below: its keys are the party's, and a
        // retried answer re-attaches them (the party never handshakes again, RFC 8842 §5.5).
        let kept = self.keep_association(&plan);
        if kept.is_empty() {
            self.dtls_bridge().register_for_pipeline(
                plan,
                crate::dtls_bridge::PipelineTarget::Call {
                    media: self.media.clone(),
                    call_id: wiring.call_id.to_string(),
                    party: crate::dtls_bridge::KeyedParty::Caller,
                },
            );
        }
        self.redirect_registered(
            redirected,
            "install DTLS offerer transcode redirect",
            || {
                self.media.deregister(wiring.call_id);
                self.rollback_dtls(wiring, redirected, &kept);
            },
        )
    }

    /// The engine's SDES-SRTP leg toward one party of a transcoding call (`far`: B, else A): the live
    /// actor's own when the answer repeats its keys (so its send window survives, RFC 3711 §9.1),
    /// adopted in place for a key that changed, the leg a held call handed over, or a new one seeded
    /// with the rollover of whatever ran before (RFC 3711 §3.3.1: a renegotiation must not restart
    /// either counter at 0).
    pub(super) fn media_sdes_leg(
        &self,
        wiring: &AnswerWiring<'_>,
        far: bool,
        local: &CryptoAttribute,
        remote: &CryptoAttribute,
    ) -> Arc<Mutex<SecureLeg>> {
        // A call held for a split hands its live leg to the replacement (promote/secure_release.rs).
        self.carried_sdes_leg(wiring.call_id, far, (local, remote))
            .or_else(|| {
                let (near_live, far_live) = self.media.secure_legs(wiring.call_id);
                let live = if far { far_live } else { near_live }?;
                live.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .adopt(Some(&local.key), Some(&remote.key));
                Some(live)
            })
            .unwrap_or_else(|| {
                let mut secure_leg = SecureLeg::new(&local.key, &remote.key);
                let rollover = if far {
                    self.media.rollover_snapshot(wiring.call_id)
                } else {
                    self.media.near_rollover_snapshot(wiring.call_id)
                };
                if let Some(rollover) = rollover {
                    secure_leg.seed_rollover(&rollover);
                }
                Arc::new(Mutex::new(secure_leg))
            })
    }

    /// The SDES keys of the party that is **not** keyed by DTLS on a transcrypted call, as
    /// `(engine key toward it, its own key)` (RFC 4568): B's on a DTLS caller toward an SDES callee
    /// (the key minted at the offer and the one B answered), A's on an SDES caller toward a DTLS
    /// callee (the key the engine answered A with and the one A offered). The refusal is under
    /// `context`.
    pub(super) fn transcrypt_sdes_keys(
        wiring: &AnswerWiring<'_>,
        secure_is_near: bool,
        (far_local, near_local, near_remote): (
            Option<CryptoAttribute>,
            Option<CryptoAttribute>,
            Option<CryptoAttribute>,
        ),
        context: &str,
    ) -> Result<(CryptoAttribute, CryptoAttribute), Box<CmdResult>> {
        // `resolve_pipeline_kind` only yields a transcrypt kind when the SDES party has a key of the
        // engine's own, so its absence is an internal invariant: refuse rather than key against nothing.
        let (local, remote) = if secure_is_near {
            (far_local, wiring.info.crypto.first().copied())
        } else {
            (near_local, near_remote)
        };
        let Some(local) = local else {
            return Err(boxed_error_result(
                context,
                &"the SDES party has no engine key (internal)",
            ));
        };
        let Some(remote) = remote else {
            return Err(boxed_error_result(
                "SAVP answer",
                &"missing a=crypto in the answer",
            ));
        };
        Ok((local, remote))
    }

    /// The DTLS party's call plan and secure endpoint on a transcrypted call: A's terminated
    /// association (`secure_is_near`, a DTLS offerer: the engine's role against A's offered
    /// fingerprint, RFC 5763 §5) or B's (the role B's answer settled against B's answered
    /// fingerprint). The plan's plain side is the SDES party, and its separate RTCP port, when it has
    /// one, rides the plain side (RFC 5761 §5.1.1).
    fn transcrypt_dtls_plan(
        &self,
        wiring: &AnswerWiring<'_>,
        secure_is_near: bool,
        a_rtp: SocketAddr,
        context: &str,
    ) -> Result<(DtlsCallPlan, siphon_rtp_datapath::EndpointId), Box<CmdResult>> {
        let Some(certificate) = self.dtls_certificate.clone() else {
            return Err(boxed_error_result(
                context,
                &"engine has no DTLS certificate",
            ));
        };
        if secure_is_near {
            // `answer` sets this whenever it resolved a DTLS offerer; its absence is an internal
            // invariant, refused rather than keyed against nothing.
            let Some((peer_fingerprint, role, _)) = wiring.near_dtls else {
                return Err(boxed_error_result(
                    context,
                    &"no stored keying for the offerer (internal)",
                ));
            };
            let secure_endpoint = wiring.near.rtp.id;
            let plan = wiring.offerer_dtls_call_plan(
                a_rtp,
                certificate,
                peer_fingerprint,
                role,
                self.datapath.watch_ice_validated(secure_endpoint),
            );
            return Ok((plan, secure_endpoint));
        }
        let Some(peer_fingerprint) = wiring.info.fingerprint.clone() else {
            return Err(boxed_error_result(
                context,
                &"missing a=fingerprint in the answer",
            ));
        };
        let secure_endpoint = wiring.far.rtp.id;
        let plan = wiring.dtls_call_plan(
            a_rtp,
            certificate,
            peer_fingerprint,
            self.datapath.watch_ice_validated(secure_endpoint),
        );
        Ok((plan, secure_endpoint))
    }

    /// A DTLS-SRTP party bridged to an SDES-SRTP one → the DTLS bridge whose plain side is re-keyed by
    /// the SDES party's leg: `PipelineKind::DtlsOffererTranscrypt` (`secure_is_near`: a browser
    /// calling a desk phone) and `PipelineKind::DtlsTranscrypt` (a desk phone calling a browser). The
    /// handshake keys the DTLS party's leg as for [`Self::install_dtls_offerer_bridge`] or
    /// [`Self::install_dtls_bridge`], and the SDES leg (RFC 4568) is installed on the association so
    /// each datagram is unprotected under one keying and protected under the other (RFC 3711), the
    /// plaintext between them seen only by the taps. The SDES party's separate RTCP port, when it
    /// does not multiplex, is bridged on the same leg (RFC 5761 §5.1.1).
    pub(super) fn install_transcrypt_bridge(
        &self,
        wiring: &AnswerWiring<'_>,
        secure_is_near: bool,
        (local, remote): (CryptoAttribute, CryptoAttribute),
    ) -> Result<(), Box<CmdResult>> {
        const CONTEXT: &str = "DTLS-SRTP transcrypt";
        let Some(a_rtp) = wiring.near.remote_rtp else {
            return Err(boxed_error_result(
                "DTLS bridge",
                &"near leg has no signalled address",
            ));
        };
        if secure_is_near {
            self.attach_offerer_data_channel(wiring);
        }
        let (plan, secure_endpoint) =
            self.transcrypt_dtls_plan(wiring, secure_is_near, a_rtp, CONTEXT)?;
        let redirected: Vec<siphon_rtp_datapath::EndpointId> =
            [wiring.near.rtp.id, wiring.far.rtp.id]
                .into_iter()
                .chain(plan.plain_rtcp.map(|rtcp| rtcp.endpoint))
                .collect();
        // The SDES leg belongs to the call, not to one association: a re-answer that repeats its keys
        // keeps the live leg and with it its send window and rollover (RFC 3711 §3.3.1, §9.1), and only
        // a key that changed is replaced, in place. It is read before the association is registered,
        // which rebuilds the flows but carries the leg.
        let leg = match self.dtls_bridge().plain_leg(secure_endpoint) {
            Some(live) => {
                // Key identity, not the whole `a=crypto` line: the replay state belongs to the key
                // (RFC 3711 §3.3.2, §3.4), so the same master key and salt under another tag, or with
                // another MKI, keeps its contexts and only a changed key is replaced.
                live.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .adopt(Some(&local.key), Some(&remote.key));
                live
            }
            None => Arc::new(Mutex::new(SecureLeg::new(&local.key, &remote.key))),
        };
        // A renegotiation that keeps the DTLS peer's association re-points it rather than waiting for
        // a handshake the peer will never start again (RFC 8842 §5.5).
        // A kept association outlives a failed install below: its keys are the party's, and a
        // retried answer re-attaches them (the party never handshakes again, RFC 8842 §5.5).
        let kept = self.keep_association(&plan);
        if kept.is_empty() {
            self.dtls_bridge().register(plan);
        }
        // Before the redirect: a datagram relayed without the SDES party's transform would reach it in
        // the clear (or the DTLS peer as its ciphertext).
        if !self.dtls_bridge().set_plain_leg(secure_endpoint, leg) {
            self.rollback_dtls(wiring, redirected.iter().copied(), &kept);
            return Err(boxed_error_result(
                CONTEXT,
                &"the association did not take the SDES leg (internal)",
            ));
        }
        self.redirect_registered(
            redirected.iter().copied(),
            "install DTLS transcrypt redirect",
            || self.rollback_dtls(wiring, redirected.iter().copied(), &kept),
        )
    }

    /// The transcode twin of [`Self::install_transcrypt_bridge`]
    /// (`PipelineKind::DtlsOffererTranscryptMedia`, `PipelineKind::DtlsTranscryptMedia`):
    /// [`Self::install_dtls_offerer_media`] or [`Self::install_dtls_media`] with the SDES party's leg
    /// held by the actor from the start. The DTLS party's directions stay pending until the handshake
    /// delivers its leg; the SDES leg is keyed already, so its ingress is decrypted from the first
    /// packet but nothing is relayed either way before the DTLS party is keyed (RFC 5764: no key, no
    /// traffic).
    ///
    /// The SDES party's separate RTCP port, when it does not multiplex, is relayed here too: its SRTCP
    /// is opened under its key and sealed for the DTLS party once that leg arrives, and the DTLS
    /// party's multiplexed RTCP is sent to that port (RFC 5761 §5.1.1), which the plain-peer twins
    /// leave to a held call's carry.
    pub(super) fn install_transcrypt_media(
        &self,
        wiring: &AnswerWiring<'_>,
        secure_is_near: bool,
        (local, remote): (CryptoAttribute, CryptoAttribute),
        owner_events: Option<flume::Sender<Event>>,
    ) -> Result<(), Box<CmdResult>> {
        const CONTEXT: &str = "DTLS-SRTP transcrypt transcode";
        let AnswerWiring { near, far, .. } = *wiring;
        let inputs = wiring.transcode_inputs(CONTEXT)?;
        let (mut plan, secure_endpoint) =
            self.transcrypt_dtls_plan(wiring, secure_is_near, inputs.a_rtp, CONTEXT)?;
        let directions = build_transcode_pair(&wiring.transcode_pair(&inputs)).map_err(
            |(direction, reason)| boxed_error_result(&format!("{CONTEXT} ({direction})"), &reason),
        )?;
        let mut redirected = vec![near.rtp.id, far.rtp.id];
        // Where the DTLS party is, and the SDES party's own RTCP port.
        let (secure_destination, plain_rtcp) = if secure_is_near {
            (
                wiring.near_media_dst.unwrap_or(inputs.a_rtp),
                wiring.far_plain_rtcp(),
            )
        } else {
            (wiring.far_media_dst, wiring.near_plain_rtcp())
        };
        let sdes_leg = self.media_sdes_leg(wiring, secure_is_near, &local, &remote);
        // One builder chain, not a rebuild per step: `MediaCall` is moved by value through each
        // `with_*`, and in a debug build every step is a copy on this (test or worker) thread's stack.
        let mut relays = Vec::new();
        if let Some(plain_rtcp) = plain_rtcp {
            redirected.push(plain_rtcp.endpoint);
            relays.push(
                RtcpRelay::new(
                    plain_rtcp.endpoint,
                    plain_rtcp.source,
                    secure_endpoint,
                    secure_destination,
                )
                .with_secure_ingress(sdes_leg.clone())
                .with_pending_secure(SecureSide::Egress),
            );
        }
        let call = wiring.media_call(directions);
        let call = if secure_is_near {
            call.with_far_secure_leg(sdes_leg)
                .with_caller_secure_pending()
        } else {
            call.with_near_secure_leg(sdes_leg)
                .with_far_secure_pending()
        }
        .with_rtcp_relays(relays)
        .with_plain_rtcp_port(
            secure_is_near,
            plain_rtcp.map(|rtcp| (rtcp.endpoint, rtcp.dst)),
        );
        let call = self.apply_hold_carry(
            wiring.call_id,
            call,
            Some((
                secure_endpoint,
                secure_destination,
                secure_is_near,
                plain_rtcp,
            )),
            (wiring.near.remote_rtp, Some(wiring.info.remote_rtp)),
        );
        // A rebuilt actor on an intercepted call is tapped before it can take its first packet, not
        // once the carry that follows the answer puts the taps back (ETSI TS 103 221-2 §5.2).
        let mut call = call;
        self.pretap_relay(wiring.call_id, &mut call);
        self.register_dtls_actor(wiring, &mut [&mut plan], call, owner_events);
        if secure_is_near {
            self.attach_offerer_data_channel(wiring);
        }
        // A renegotiation that keeps the DTLS party's association re-keys the actor this answer just
        // rebuilt, rather than waiting for a handshake it will never start again (RFC 8842 §5.5).
        // A kept association outlives a failed install below: its keys are the party's, and a
        // retried answer re-attaches them (the party never handshakes again, RFC 8842 §5.5).
        let kept = self.keep_association(&plan);
        if kept.is_empty() {
            self.dtls_bridge().register_for_pipeline(
                plan,
                crate::dtls_bridge::PipelineTarget::Call {
                    media: self.media.clone(),
                    call_id: wiring.call_id.to_string(),
                    party: if secure_is_near {
                        crate::dtls_bridge::KeyedParty::Caller
                    } else {
                        crate::dtls_bridge::KeyedParty::Callee
                    },
                },
            );
        }
        self.redirect_registered(
            redirected.clone(),
            "install DTLS transcrypt transcode redirect",
            || {
                self.media.deregister(wiring.call_id);
                self.rollback_dtls(wiring, redirected.iter().copied(), &kept);
            },
        )
    }
}
