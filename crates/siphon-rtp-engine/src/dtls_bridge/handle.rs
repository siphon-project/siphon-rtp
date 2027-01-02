//! Per-packet handling for the DTLS-SRTP bridge.

use std::sync::Arc;

use siphon_rtp_datapath::{
    classify, rtp_media_ssrc, Datapath, EndpointId, ObservedRtcp, PacketClass, RxPacket,
};
use siphon_rtp_srtp::leg::{is_rtcp, PacketKind};

use crate::egress_track::{
    continue_in_place_with, continue_stream, translate_report, translate_report_keeping_original,
    EgressTrack, ReportCommit,
};
use crate::ingress::{Refusal, RefusalContext, RefusalLog};
use crate::payload_type_retag::RetagTable;
use crate::plain_tap::{BridgeHop, PlainTaps};
use crate::srtp_bridge::Scratch;

use super::latch::Admission;
use super::{Direction, DtlsBridge, PeerLeg, SharedSecureLeg, VideoRoute, VideoSsrcs};

/// The track that relayed an RTCP compound, with what its Sender Reports recorded (see
/// [`ReportCommit`]), to be committed once the compound leaves.
type PendingReport = (Arc<EgressTrack>, Option<ReportCommit>);

impl<D: Datapath + Clone + 'static> DtlsBridge<D> {
    /// The records of what a flow relaying RTCP does to RTP, for translating it (RFC 3550 §7.1): the
    /// one of the stream the RTCP's sender sends (`track`, or the RTP flow's when the RTCP has a port
    /// of its own) and the ones of the streams going the other way, which it reports on: the flow
    /// relaying into `out_endpoint`, and that of a bundled leg's video relaying into `video_endpoint`.
    #[allow(clippy::type_complexity)]
    fn rtcp_tracks(
        &self,
        track: &Arc<EgressTrack>,
        rtcp_of: Option<EndpointId>,
        out_endpoint: EndpointId,
        video_endpoint: Option<EndpointId>,
    ) -> (Arc<EgressTrack>, [Option<Arc<EgressTrack>>; 2]) {
        let (forward, toward) = rtcp_of
            .and_then(|media| {
                self.flows
                    .get(&media)
                    .map(|flow| (flow.track.clone(), flow.out_endpoint))
            })
            .unwrap_or_else(|| (track.clone(), out_endpoint));
        let reverse_of =
            |endpoint: EndpointId| self.flows.get(&endpoint).map(|flow| flow.track.clone());
        (
            forward,
            [reverse_of(toward), video_endpoint.and_then(reverse_of)],
        )
    }

    /// What the plain peer sent, as the DTLS peer is to read it: RTCP translated (RFC 3550 §7.1) into
    /// `scratch` when the flow renumbers, else as it is, with what its Sender Reports recorded left
    /// in `pending` for when it has been sent; media carried on the DTLS peer's payload types
    /// (RFC 3264 §8.3.2). `None` when it cannot be translated and must not be relayed.
    fn toward_peer<'a>(
        &self,
        (track, rtcp_of, out_endpoint): (&Arc<EgressTrack>, Option<EndpointId>, EndpointId),
        datagram: &'a [u8],
        (scratch, payload_type_map, pending): (
            &'a mut Vec<u8>,
            &RetagTable,
            &mut Option<PendingReport>,
        ),
    ) -> Option<&'a [u8]> {
        if is_rtcp(datagram) {
            let (forward_track, reverse_tracks) =
                self.rtcp_tracks(track, rtcp_of, out_endpoint, None);
            let (translated, commit) = translate_report(
                Some(&forward_track),
                reverse_tracks[0].as_deref(),
                datagram,
                scratch,
            )?;
            *pending = Some((forward_track, commit));
            Some(translated)
        } else if payload_type_map.moves(datagram) {
            scratch.clear();
            scratch.extend_from_slice(datagram);
            payload_type_map.apply(scratch);
            Some(scratch.as_slice())
        } else {
            Some(datagram)
        }
    }

    /// RTCP the DTLS peer sent, decrypted into `out`, translated in place for the plain peer
    /// (RFC 3550 §7.1) when the flow renumbers: `Some(true)` with what the DTLS peer sent kept in
    /// `original` for the taps, `Some(false)` when nothing is renumbered, `None` when it cannot be
    /// translated and must not be relayed. A compound of a bundled leg may speak of its audio and its
    /// video at once, so each SSRC in it is mapped by the flow of its own stream: `media_endpoint` is
    /// the audio's, `video` the bundled video's route, if any.
    fn translated_decrypted(
        &self,
        track: &Arc<EgressTrack>,
        rtcp_of: Option<EndpointId>,
        (media_endpoint, video): (EndpointId, Option<&VideoRoute>),
        out: &mut Vec<u8>,
        original: &mut Vec<u8>,
        pending: &mut Option<PendingReport>,
    ) -> Option<bool> {
        let (forward_track, reverse_tracks) = self.rtcp_tracks(
            track,
            rtcp_of,
            media_endpoint,
            video.map(|route| route.out_endpoint),
        );
        let (translated, commit) = translate_report_keeping_original(
            Some(&forward_track),
            [reverse_tracks[0].as_deref(), reverse_tracks[1].as_deref()],
            out,
            original,
        )?;
        *pending = Some((forward_track, commit));
        Some(translated)
    }

    /// What a plain peer keyed by SDES (RFC 4568) sent, opened under its own key into `opened`.
    /// `None` when it is to be dropped: the DTLS peer is not keyed yet (checked before any crypto,
    /// so a packet that could not be relayed never advances the SDES leg's replay window), or the
    /// packet does not authenticate (RFC 3711 §3.3: never relayed).
    fn opened_from_plain_peer<'a>(
        leg: &PeerLeg,
        secure: &SharedSecureLeg,
        packet: &RxPacket,
        opened: &'a mut Vec<u8>,
        (refusals, context): (&RefusalLog, RefusalContext<'_>),
    ) -> Option<&'a [u8]> {
        if !secure.lock().is_ok_and(|guard| guard.is_some()) {
            return None;
        }
        // RFC 3711 §3.3 / RFC 4568: a packet that does not authenticate is never relayed.
        match leg.with(|leg| leg.unprotect(&packet.data, opened))? {
            Ok(_) => Some(opened.as_slice()),
            Err(error) => {
                refusals.log_undecryptable(&error, &packet.data, "plain", context);
                None
            }
        }
    }

    /// Seal what the DTLS peer sent for the peer that takes it protected (`leg`: SDES, or a second
    /// DTLS association) into `resealed`, and commit it to `track` as sent. `false` when that leg
    /// refuses it (a reused index, RFC 3711 §9.1; no key): the flow is told, and nothing is relayed.
    fn sealed_for_peer(
        leg: &PeerLeg,
        track: &EgressTrack,
        plaintext: &[u8],
        resealed: &mut Vec<u8>,
        peer_sent: impl FnOnce(u32) -> Option<u16>,
    ) -> bool {
        let Some(sealed) = leg.with(|leg| (leg.protect(plaintext, resealed), leg.reuse_refusals()))
        else {
            return false;
        };
        if let (Err(error), refused) = sealed {
            crate::egress_track::log_protect_failure(&error, "dtls-bridge", refused);
            track.refused(&error, peer_sent);
            return false;
        }
        track.commit();
        true
    }

    /// Offer the pcap capture one datagram of the flow `flow_endpoint` carries, and drop the capture
    /// from the flow when its consumer has gone. `hop_at` is the engine endpoint and the address on
    /// the other end of the hop.
    fn offer_capture(
        &self,
        (plain_taps, flow_endpoint): (&PlainTaps, EndpointId),
        hop: BridgeHop,
        (endpoint, peer): (EndpointId, std::net::SocketAddr),
        plaintext: &[u8],
    ) {
        if plain_taps.capturing() && plain_taps.offer_capture(hop, endpoint, peer, plaintext) {
            if let Some(mut flow) = self.flows.get_mut(&flow_endpoint) {
                flow.plain_taps.prune_closed();
            }
        }
    }

    /// Handle one redirected datagram: gate the source, then either feed the DTLS handshake or apply
    /// the flow's SRTP crypto and forward it. Anything unkeyed, un-gated, or un-decryptable is dropped.
    // One datagram's whole path, in the order the crypto, the latch and the taps must run in.
    #[allow(clippy::too_many_lines)]
    pub async fn handle(&self, packet: RxPacket) {
        let Some((
            direction,
            accepted_source,
            out_endpoint,
            out_dst,
            (secure, plain_leg),
            x3,
            plain_taps,
            rtcp_only,
            rtcp_out,
            refusals,
            (video, rtp_closed),
            (track, payload_type_map, latch, rtcp_of),
        )) = self.flows.get(&packet.endpoint).map(|flow| {
            (
                flow.direction.clone(),
                flow.accepted_source,
                flow.out_endpoint,
                // Toward the DTLS peer the destination follows ICE, so read the published one;
                // toward the plain peer it is the signalled address.
                flow.out_dst
                    .or_else(|| flow.secure_dst.as_ref().and_then(|dst| *dst.borrow())),
                (flow.secure.clone(), flow.plain_leg.clone()),
                flow.x3.clone(),
                flow.plain_taps.clone(),
                flow.rtcp_only,
                flow.rtcp_out,
                flow.refusals.clone(),
                (flow.video.clone(), flow.rtp_closed),
                (
                    flow.track.clone(),
                    flow.payload_type_map.clone(),
                    flow.latch.clone(),
                    flow.rtcp_of,
                ),
            )
        })
        else {
            return; // not a DTLS-bridge endpoint
        };
        // A relaying flow needs a destination; a pipeline flow forwards into the actor's mailbox and
        // has none. On a gated leg with no pair selected yet there is nowhere ICE has approved, and
        // the leg is unkeyed anyway (docs/security-and-nat.md §4 layer 4).
        //
        // A flow relaying toward a second DTLS association is the exception: its destination is the
        // *other* leg's, which waits for that leg's ICE, while its own handshake records must still
        // reach its own session (RFC 7983), or the first leg could not key before the second one has a
        // pair. Its media is dropped for the missing destination after the demux instead.
        let pipeline_mode = matches!(direction, Direction::Pipeline { .. });
        let toward_dtls = plain_leg.as_ref().is_some_and(PeerLeg::is_dtls);
        if out_dst.is_none() && !pipeline_mode && !toward_dtls {
            self.datapath.note_dropped(packet.endpoint);
            return;
        }
        // The plan carries no call id; the endpoint identifies the flow.
        let context = RefusalContext {
            component: "dtls-bridge",
            call_id: "",
            endpoint: packet.endpoint,
            source: packet.source,
            expected: accepted_source,
        };

        // RTPBleed gate: Redirect skips the datapath's source check, so re-enforce it here.
        if !accepted_source.accepts(packet.source.ip()) {
            refusals.log(Refusal::UnsignalledSource, context);
            self.datapath.note_dropped(packet.endpoint);
            return;
        }

        // On the secure endpoint a DTLS record (RFC 7983 §7: first byte 20..=63) drives the handshake,
        // never SRTP crypto. Both secure-side modes demux the same way — that is precisely what stays
        // in the bridge — and on a call whose both legs are DTLS each endpoint feeds its own session.
        match &direction {
            Direction::Decrypt { dtls_in } | Direction::Pipeline { dtls_in, .. }
                if classify(&packet.data) == PacketClass::Dtls =>
            {
                // Drop-newest on a full handshake mailbox → DTLS retransmits; never block the datapath.
                let _ = dtls_in.try_send(packet.data);
                return;
            }
            _ => {}
        }

        // Media path: only relay RTP/RTCP, and only once the handshake has keyed the leg.
        if classify(&packet.data) != PacketClass::Media {
            return;
        }
        // A plain peer's separate RTCP port relays RTCP only (RFC 5761 §4 packet-type demux), so it
        // cannot be used to inject RTP toward the DTLS peer.
        if rtcp_only && !is_rtcp(&packet.data) {
            self.datapath.note_dropped(packet.endpoint);
            return;
        }

        // RTP on a direction negotiated closed is dropped before any crypto (RFC 3264 §6.1); RTCP, which
        // carries receiver feedback against the media's direction, still flows. The video endpoint of
        // a bundled leg also learns the stream it sends, which the DTLS peer's RTCP will speak of.
        if matches!(direction, Direction::Encrypt) && !is_rtcp(&packet.data) {
            if rtp_closed {
                self.datapath.note_dropped(packet.endpoint);
                return;
            }
            if let Some(route) = &video {
                VideoSsrcs::learn(&route.ssrcs.egress, &packet.data);
            }
        }

        // Pipeline mode: hand the still-encrypted media to the per-call actor, which owns the
        // `SecureLeg` and decrypts it on its own `secure_ingress` — the same path SDES secure
        // transcode takes. Before the handshake keys it, drop (the actor could not decrypt anyway,
        // and its own `secure_pending` gate would drop it a second time).
        if let Direction::Pipeline { target, keyed, .. } = &direction {
            if !keyed.load(std::sync::atomic::Ordering::SeqCst) {
                // Handshake not complete — no key, drop the media, and say so in the CDR: a
                // pipeline leg's owner never sees it, so it cannot count it itself.
                self.count_drop(packet.endpoint, crate::ingress::DropReason::Unkeyed);
                return;
            }
            target.dispatch(packet);
            return;
        }
        let Some(out_dst) = out_dst else {
            self.datapath.note_dropped(packet.endpoint);
            return;
        };
        let mut scratch = self.scratch.take();
        let Scratch {
            decrypted: out,
            sealed: resealed,
            injected: opened,
            rewritten,
            retagged,
        } = &mut *scratch;
        // A plain peer keyed by SDES (RFC 4568) sends SRTP, which is opened under its own key before
        // the DTLS protect, and only once the DTLS peer is keyed: an unkeyed association drops before
        // any crypto, so a packet it could not relay never advances the SDES leg's replay window.
        let plaintext_in: &[u8] = match (&plain_leg, &direction) {
            (Some(leg), Direction::Encrypt) => {
                let Some(clear) = Self::opened_from_plain_peer(
                    leg,
                    &secure,
                    &packet,
                    opened,
                    (&refusals, context),
                ) else {
                    self.datapath.note_dropped(packet.endpoint);
                    return;
                };
                clear
            }
            _ => &packet.data,
        };
        // The stream toward the DTLS peer, continued across a hold in the decoding actor.
        // The sender's own record of a stream, asked only for one the flow is not following.
        let sent = |ssrc| secure.lock().ok()?.as_ref()?.highest_sent(ssrc);
        // What the RTCP just translated recorded moves only once it leaves, so a compound the leg
        // cannot seal (no key yet) or refuses is not counted as shown to the receiver.
        let mut report_commit: Option<PendingReport> = None;
        let toward_peer: &[u8] = if matches!(direction, Direction::Encrypt) {
            let Some(datagram) = continue_stream(&track, plaintext_in, rewritten, sent) else {
                self.datapath.note_dropped(packet.endpoint);
                return;
            };
            // RTCP describes the stream this flow renumbers, so it is renumbered with it (RFC 3550
            // §7.1), between the SRTCP unprotect above and the protect below (RFC 3711 §3.4); the
            // interception and telemetry below see what the plain peer sent. A compound that cannot be
            // translated is not forwarded as if it had been. The DTLS peer expects its own numbers for
            // what the plain peer sent (RFC 3264 §8.3.2); the taps below see the sender's.
            let Some(relayed) = self.toward_peer(
                (&track, rtcp_of, out_endpoint),
                datagram,
                (retagged, &payload_type_map, &mut report_commit),
            ) else {
                self.datapath.note_dropped(packet.endpoint);
                return;
            };
            relayed
        } else {
            &packet.data
        };
        // What the capture will record as sent when this flow seals it (a copy, only while captured:
        // the borrow of the scratch ends here).
        let sealed_plaintext: Option<Vec<u8>> = (plain_taps.capturing()
            && matches!(direction, Direction::Encrypt))
        .then(|| toward_peer.to_vec());
        // Toward a second DTLS association that has not keyed yet there is nothing to seal under
        // (RFC 5764 §4.2): dropped as pre-key, not as a stranger, and before this leg's own association
        // opens it, so a packet that cannot be relayed never advances its replay window (RFC 3711
        // §3.3.2).
        if matches!(direction, Direction::Decrypt { .. })
            && plain_leg.as_ref().is_some_and(|leg| !leg.is_keyed())
        {
            self.datapath.note_dropped(packet.endpoint);
            return;
        }
        let transformed = {
            let Ok(mut guard) = secure.lock() else {
                tracing::error!("DTLS secure-leg mutex poisoned; dropping packet");
                return;
            };
            let Some(leg) = guard.as_mut() else {
                // Handshake not complete yet — no key, drop the media.
                drop(guard);
                self.datapath.note_dropped(packet.endpoint);
                return;
            };
            match direction {
                Direction::Encrypt => (leg.protect(toward_peer, out), leg.reuse_refusals()),
                // `Pipeline` returned above; only the two relaying directions reach the crypto here.
                Direction::Decrypt { .. } | Direction::Pipeline { .. } => {
                    (leg.unprotect(&packet.data, out), 0)
                }
            }
        };
        let (transformed, refused) = transformed;
        let kind = match transformed {
            Ok(kind) => kind,
            Err(error) => {
                if matches!(direction, Direction::Decrypt { .. }) {
                    refusals.log_undecryptable(&error, &packet.data, "secure", context);
                } else {
                    crate::egress_track::log_protect_failure(&error, "dtls-bridge", refused);
                    track.refused(&error, sent);
                }
                self.datapath.note_dropped(packet.endpoint);
                return;
            }
        };
        // The symmetric latch of a both-DTLS leg, decided only now that the datagram authenticated
        // under the leg's own association (RFC 3711 §3.3), so a forged packet can move nothing, and
        // before anything consumes it. A second stream is dropped as the datapath's `Forward` path
        // drops it; the reply follows the latched source (RFC 3550 §8, RFC 4961;
        // docs/security-and-nat.md §4 layer 3).
        if let Some(latch) = &latch {
            let ssrc = rtp_media_ssrc(out.as_slice());
            if self.admit_to_latch(packet.endpoint, latch, packet.source, ssrc, packet.arrival)
                == Admission::Refused
            {
                refusals.log(Refusal::NewSource, context);
                self.datapath.note_dropped(packet.endpoint);
                return;
            }
        }
        // A bundled leg's video is told from its audio now that it is plaintext (RFC 8843 §9.2) and goes
        // out of the video endpoint. A closed direction drops the video RTP, not its RTCP.
        let mut is_video = false;
        let audio_endpoint = out_endpoint;
        let (out_endpoint, out_dst) = match video.as_deref().filter(|route| {
            matches!(direction, Direction::Decrypt { .. }) && route.claims(kind, out.as_slice())
        }) {
            Some(route) => {
                if kind == PacketKind::Rtp && !route.rtp_open {
                    self.datapath.note_dropped(packet.endpoint);
                    return;
                }
                is_video = true;
                (route.out_endpoint, route.out_dst)
            }
            None => (out_endpoint, out_dst),
        };
        // What the DTLS peer sent, continued toward the plain peer across a hold in the decoding actor,
        // or toward a peer that seals it (SDES, or a second DTLS association that outlived a re-key of
        // this one): a restarted stream is renumbered past what that peer's context already sent
        // (RFC 3550 §7.1; RFC 3711 §3.3.1 refuses a reused index). Asked of the sealing leg's record.
        let peer_sent = |ssrc| plain_leg.as_ref()?.with(|leg| leg.highest_sent(ssrc))?;
        let reseals = matches!(direction, Direction::Decrypt { .. }) && plain_leg.is_some();
        if matches!(direction, Direction::Decrypt { .. })
            && !is_video
            && kind == PacketKind::Rtp
            && !continue_in_place_with(&track, out.as_mut_slice(), peer_sent)
        {
            self.datapath.note_dropped(packet.endpoint);
            return;
        }
        // Sent as far as the sender is concerned: only now does it become the flow's high-water mark.
        // A packet another leg still seals is committed once that leg has protected it.
        if !reseals {
            track.commit();
        }
        // The same for a leg of an association of its own, whose direction was negotiated closed.
        if rtp_closed && kind == PacketKind::Rtp && matches!(direction, Direction::Decrypt { .. }) {
            self.datapath.note_dropped(packet.endpoint);
            return;
        }
        // Decrypted RTCP goes to the plain peer's separate RTCP port when it has one (RFC 5761
        // §5.1.1); RTP, and RTCP toward a multiplexing plain peer, go where the flow forwards.
        let (out_endpoint, out_dst) = match (kind, rtcp_out) {
            (PacketKind::Rtcp, Some(rtcp)) if !is_video => rtcp,
            _ => (out_endpoint, out_dst),
        };

        let mut sender_numbered = false;
        // The RTCP of what the DTLS peer sent, renumbered as the RTP of that stream was toward the
        // plain peer (RFC 3550 §7.1), and what the plain peer sent that the DTLS peer reports on
        // moved back into the plain peer's numbering. A bundled video stream is not renumbered on
        // this direction, so only the way back (its report blocks and feedback) is translated. The
        // taps and interception see what the DTLS peer sent, as they do for RTP.
        if matches!(direction, Direction::Decrypt { .. }) && kind == PacketKind::Rtcp {
            let Some(translated) = self.translated_decrypted(
                &track,
                rtcp_of,
                (audio_endpoint, video.as_deref()),
                out,
                retagged,
                &mut report_commit,
            ) else {
                self.datapath.note_dropped(packet.endpoint);
                return;
            };
            sender_numbered = translated;
        }
        // What the DTLS peer sent, carried on the numbers the plain peer expects (RFC 3264 §8.3.2). The
        // taps and interception see the sender's numbering, so they are handed the packet as it was.
        // The copy goes into the flow's scratch (unused on this direction), so a translating call
        // allocates nothing per packet.
        if matches!(direction, Direction::Decrypt { .. })
            && kind == PacketKind::Rtp
            && !is_video
            && payload_type_map.moves(out.as_slice())
        {
            retagged.clear();
            retagged.extend_from_slice(out.as_slice());
            sender_numbered = true;
            payload_type_map.apply(out.as_mut_slice());
        }

        // A plain peer keyed by SDES, or the peer of a second DTLS association, is sent what the DTLS
        // peer sent, protected under its own keys (RFC 3711 §3.3 for RTP, §3.4 for RTCP). After the
        // numbering was continued and the closed direction checked, so what is sealed is exactly what
        // is relayed, and before the taps and liveness stamp, so a packet that leg refuses (a reused
        // index, RFC 3711 §9.1) is neither delivered to an interception nor counted as carried.
        let mut sealed_for_plain = false;
        if let (Some(leg), Direction::Decrypt { .. }) = (&plain_leg, &direction) {
            if !Self::sealed_for_peer(leg, &track, out.as_slice(), resealed, peer_sent) {
                self.datapath.note_dropped(packet.endpoint);
                return;
            }
            sealed_for_plain = true;
        }

        // Accepted: past the source gate, past the keyed check and past the crypto. Stamp liveness for
        // the idle sweep, exactly as the SDES bridge does and for the same reason — a `Redirect` leg
        // gets no `last_seen` from the datapath (docs/security-and-nat.md §4 layer 6). `Pipeline`-mode
        // media returned above and is stamped by the per-call actor it was handed to.
        self.datapath.note_activity(packet.endpoint);

        // Lawful-interception content (ETSI TS 103 221-2 X3), taken from whichever side of the
        // transform is plaintext — the same placement as the SDES bridge. Reached only after the
        // source gate, after the leg is keyed, and after the crypto succeeded, so an unkeyed,
        // forged or replayed packet is never delivered.
        let plaintext = match direction {
            Direction::Encrypt => plaintext_in,
            Direction::Decrypt { .. } | Direction::Pipeline { .. } => {
                if sender_numbered {
                    retagged.as_slice()
                } else {
                    out.as_slice()
                }
            }
        };
        // Audio only: interception, a tee and a recording take the call's audio, and a bundled
        // video stream is none of it (docs/security-and-nat.md, "Video on a two-party call").
        if !is_video {
            x3.deliver(packet.source, plaintext);
            // A tee's or a recording's copy of the same plaintext (the SDES bridge taps identically).
            if !plain_taps.is_empty() && kind != PacketKind::Rtcp && plain_taps.offer(plaintext) {
                // A removed tap's consumer is gone; drop it from the flow (src/plain_tap.rs).
                if let Some(mut flow) = self.flows.get_mut(&packet.endpoint) {
                    flow.plain_taps.prune_closed();
                }
            }
            // The pcap capture's copy of what the peer sent, RTCP included.
            self.offer_capture(
                (&plain_taps, packet.endpoint),
                BridgeHop::Ingress,
                (packet.endpoint, packet.source),
                plaintext,
            );
        }
        // Telemetry: the plaintext RTCP either party sent, which the datapath's relay tap never sees
        // on a bridged leg.
        if kind == PacketKind::Rtcp {
            ObservedRtcp::offer(
                self.datapath.rtcp_tap().as_ref(),
                packet.endpoint,
                packet.source,
                out_dst,
                plaintext,
            );
        }

        let wire: &[u8] = if sealed_for_plain {
            resealed.as_slice()
        } else {
            out.as_slice()
        };
        // The pcap capture's copy of what is sent: the plaintext as relayed (renumbered, RTCP
        // translated), before the receiver's crypto, to the address it really goes to.
        if !is_video {
            self.offer_capture(
                (&plain_taps, packet.endpoint),
                BridgeHop::Egress,
                (out_endpoint, out_dst),
                sealed_plaintext.as_deref().unwrap_or(out.as_slice()),
            );
        }
        match self.datapath.send(out_endpoint, out_dst, wire).await {
            // Only a compound that was sent counts as shown to the receiver.
            Ok(_) => report_commit
                .into_iter()
                .for_each(|(track, commit)| track.commit_report(commit)),
            Err(error) => tracing::debug!(%error, "DTLS bridge forward send failed"),
        }
    }
}
