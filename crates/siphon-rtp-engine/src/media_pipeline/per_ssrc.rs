//! A leg that receives several sources on one stream (RFC 3550 §8): its reception figures are kept
//! per SSRC, and a decoded recording of it is the mix of the sources on the RTP timeline, as long
//! as the call.

use siphon_rtp_media::rtp::RtpPacket;
use siphon_rtp_media::ssrc_mix::MixError;

use super::{Direction, EchoReference, LegMeta, Outbound};
use siphon_rtp_proto::Event;

impl Direction {
    /// Hand the sinks the audio the mix still holds when the call, or their attachment, ends: the
    /// tail the quiet sources no longer hold back. Only the sinks under `tag` when one is named,
    /// every one otherwise. A direction that never mixed has nothing held.
    pub(super) fn flush_source_mix(&mut self, tag: Option<&str>) {
        let Self {
            source_mix,
            tap,
            forks,
            egress_taps,
            heard,
            ..
        } = self;
        // A sink standing in for the other party's voice (a takeover's heard label) is not offered it.
        let muted: &[String] = heard.tags();
        let mix = match (source_mix.as_mut(), tap.as_mut()) {
            (Some(mix), _) => mix,
            (None, Some(tap)) => &mut tap.mix,
            (None, None) => return,
        };
        let wants = |sink: &dyn siphon_rtp_media::fanout::MediaSink| {
            tag.is_none_or(|tag| sink.tag() == Some(tag))
                && sink
                    .tag()
                    .is_none_or(|own| !muted.iter().any(|heard| heard == own))
        };
        while let Some(pcm) = mix.flush() {
            for sink in forks.iter_mut().chain(egress_taps.iter_mut()) {
                if wants(sink.as_ref()) {
                    sink.write_pcm(pcm);
                }
            }
        }
    }

    /// The decode of an interleaved stream (several sources on one `m=` line, RFC 3550 §8): this
    /// packet goes to its source's own decoder and onto the shared timeline, and whatever the mix can
    /// now release runs through the same tail as any decoded frame. Nothing here is the one-source
    /// path's: the mixer owns the timeline, so a gap is silence the mix releases and no egress
    /// clock is carried (see [`siphon_rtp_media::ssrc_mix`]).
    #[allow(clippy::too_many_arguments)]
    pub(super) fn transcode_mixed(
        &mut self,
        scratch: &mut [i16],
        parsed: &RtpPacket<'_>,
        (stream_ssrc, arrival_micros): (u32, u64),
        mut echo_reference: Option<&mut EchoReference>,
        leg_meta: LegMeta<'_>,
        out: &mut Vec<Outbound>,
        events: &mut Vec<Event>,
    ) {
        // Taken for the packet, a pointer-sized move of the `Option`'s box-free front, so the tail
        // below can borrow `self`; put back before returning.
        let Some(mut mix) = self.source_mix.take() else {
            return;
        };
        match mix.push(
            stream_ssrc,
            parsed.timestamp,
            arrival_micros,
            parsed.payload,
        ) {
            Ok(()) => {
                let mut marker = parsed.marker;
                while let Some(chunk) = mix.drain() {
                    let samples = chunk.len().min(scratch.len());
                    scratch[..samples].copy_from_slice(&chunk[..samples]);
                    self.transcode_decoded(
                        scratch,
                        (samples, None),
                        std::mem::take(&mut marker),
                        echo_reference.as_deref_mut(),
                        leg_meta,
                        out,
                        events,
                    );
                }
            }
            Err(MixError::Undecodable(error)) => {
                self.note_undecodable(&error, parsed, stream_ssrc);
            }
            // A source past the mixer's cap: counted there, and it contributes nothing.
            Err(MixError::Ignored) => {}
        }
        self.source_mix = Some(mix);
    }

    /// Move the ingress clock on by a decoded frame and return the gap it left, except while a
    /// prompt / DTMF burst withholds this frame: the clock then stands still, so the first frame
    /// after the injection measures the whole stretch the injection spent on the egress clock.
    pub(super) fn advance_ingress_clock(
        &mut self,
        ssrc: u32,
        timestamp: u32,
        samples: usize,
    ) -> Option<u32> {
        if self.ingress_yields_to_injection() {
            return None;
        }
        self.ingress_clock.advance(ssrc, timestamp, samples)
    }

    /// An ingress frame that failed to decode is a real loss of audio, not a no-op: log it (first
    /// occurrence at `error!`, the rest at `debug!` so a hostile stream cannot flood the log) and
    /// count it. Still an authentic stream member, so the latch still applies.
    pub(super) fn note_undecodable(
        &mut self,
        error: &dyn std::fmt::Display,
        parsed: &RtpPacket<'_>,
        stream_ssrc: u32,
    ) {
        self.decode_errors += 1;
        if self.decode_errors == 1 {
            tracing::error!(
                target: "siphon_rtp::media",
                %error,
                payload_type = parsed.payload_type,
                payload_len = parsed.payload.len(),
                ssrc = stream_ssrc,
                "ingress frame failed to decode — audio dropped (further failures at debug)"
            );
        } else {
            tracing::debug!(
                target: "siphon_rtp::media",
                %error,
                payload_type = parsed.payload_type,
                payload_len = parsed.payload.len(),
                ssrc = stream_ssrc,
                decode_errors = self.decode_errors,
                "ingress frame failed to decode — audio dropped"
            );
        }
        // The forks missed this frame too; a WS tee counts it in its `frames_dropped`.
        for fork in &mut self.forks {
            fork.frame_undecodable();
        }
    }

    /// The noise-suppress → echo-cancel → record-tone → fork → resample → repacketize tail of
    /// [`Direction::handle`], run on `decoded[..samples]` (mono, at the ingress codec's rate).
    /// `carried_gap` is the egress clock the sender left unfilled before this frame (`None` where the
    /// ingress clock could not measure it), `marker` the
    /// RTP marker to carry to the first egress packet.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn transcode_decoded(
        &mut self,
        decoded: &mut [i16],
        (samples, carried_gap): (usize, Option<u32>),
        marker: bool,
        echo_reference: Option<&mut EchoReference>,
        leg_meta: LegMeta<'_>,
        out: &mut Vec<Outbound>,
        events: &mut Vec<Event>,
    ) {
        // Suppress noise in place first, so the forks (SIPREC, recordings) and the peer all receive the
        // cleaned audio. Streaming/WOLA — one ingress frame in, the same count out (delayed).
        if let Some(suppressor) = self.noise_suppressor.as_mut() {
            suppressor.process(&mut decoded[..samples]);
        }
        // Post-decode / post-NS echo cancellation, in the ingress codec's native-rate domain (pre-
        // resample, pre-encode). The far-end reference is the *opposite* direction's egress toward this
        // party — the audio the engine sent this party, whose echo returns on this uplink — handed in as
        // `echo_reference`. Reference and near-end share the party's negotiated codec rate by
        // construction (offer/answer: a party sends and receives in one codec), so no rate alignment is
        // needed; `cancel` echo-subtracts in place with zero per-frame heap. A partially-filled
        // reference frame is zero-padded by `read_into` (a silent far-end ⇒ nothing to cancel).
        if let (Some(canceller), Some(reference)) = (self.echo_canceller.as_mut(), echo_reference) {
            debug_assert_eq!(
                reference.sample_rate_hz,
                canceller.sample_rate_hz(),
                "far-end reference and near-end must share the party's codec rate"
            );
            // The preallocated far-end frame is the same length as the decode scratch the near-end came
            // from, so this read is always in bounds; nothing is allocated or zeroed per packet.
            let far_end = &mut self.echo_scratch[..samples];
            reference.read_into(far_end);
            canceller.cancel(&mut decoded[..samples], far_end);
            // What the bulk-delay estimator concluded, if it concluded anything this frame. Drained
            // here rather than polled anywhere else because this is the only place that holds both
            // the canceller and the leg's identity; it is an edge, so a converged leg pays one
            // `Option` check per frame and logs nothing for the rest of the call. Without this the
            // canceller's own failure is unobservable — see `siphon_rtp_media::echo`.
            if let Some(report) = canceller.take_delay_report() {
                siphon_rtp_media::echo::log_delay_report(
                    &report,
                    leg_meta.call_id,
                    leg_meta.near_tag,
                );
            }
        }
        // Answering-machine record-tone detection, on the same post-decode / post-NS / post-AEC PCM
        // the forks (SIPREC, recordings) are about to see — i.e. what this leg actually said, and
        // pre-silence/hold so a `block`ed egress does not blind the detector. It reads the frame and
        // never modifies it, so nothing downstream changes when a leg is armed.
        self.detect_record_tone(&decoded[..samples], leg_meta, events);
        self.detect_fax_tone(&decoded[..samples], leg_meta, events);
        let decoded = &decoded[..samples];
        // Fork sinks: SIPREC / monitor subscribers re-encoding toward their SRS, and the decoded
        // recordings (`start_recording`, `record_call`). Fed the raw decoded audio (pre-silence,
        // pre-resample) so a fork captures what
        // the leg actually said, independent of hold/mute state on the A↔B path (RFC 7866 §6). A full
        // or disconnected subscriber drops the frame inside the sink — it never stalls the transcode.
        self.write_forks(decoded);

        // Single-leg local-answer / IVR leg (RFC 3264 §6.1 single m-line): both directions face the
        // caller, so re-encoding the decoded ingress back out this egress would loop the caller's own
        // audio to it (self-echo). The decode above still fed the forks (SIPREC, recordings) / DTMF
        // detector / reception stats, and the stream still latches (`Some(stream_ssrc)`); the idle
        // egress is a continuous comfort-noise stream driven by the playout tick instead (see
        // `tick_egress`). A player overrides it; the `echo` verb reflects via `echo_into`.
        // A split bridge isolates the parties the same way: what was decoded fed the forks above and
        // goes no further; the party hears the bot on the playout tick (media_pipeline/split.rs).
        if self.comfort.is_some() {
            return;
        }
        // While a prompt / DTMF burst plays toward this party, its transcoded audio is withheld so
        // the injection is heard cleanly (the playout clock drives the egress instead — see
        // `tick_injection`). Only the transmit is withheld: everything above (noise suppression,
        // echo cancel, record-tone detection, the forks, recordings and tees) saw what the other
        // party said. Nothing below runs, so the resampler and repacketizer keep the state they had
        // when the prompt began. The egress clock is not touched either: the ingress clock stood
        // still (see `transcode_frame`), what the injection spends accumulates, and the first frame
        // after it settles the whole stretch in `net_carried_gap`, as it always has.
        if self.ingress_yields_to_injection() {
            return;
        }
        if self.split.is_some() {
            self.feed_split_taps(decoded);
            return;
        }

        let silence;
        let pre_resample: &[i16] = if self.silenced {
            silence = vec![0i16; samples];
            &silence
        } else {
            decoded
        };

        let resampled;
        let egress_pcm: &[i16] = match self.resampler.as_mut() {
            Some(resampler) => {
                let mut buffer = Vec::new();
                resampler.process(pre_resample, &mut buffer);
                resampled = buffer;
                &resampled
            }
            None => pre_resample,
        };

        // Re-frame to the egress ptime: accumulate in the egress sample domain (post-resample) and
        // emit one RTP packet per full egress frame. Resample **then** accumulate — the resampler is
        // stateful (holds filter history across frames) so it must see the continuous per-ingress-frame
        // stream, and accumulating in the egress domain makes the drain quantum exactly the encoder's
        // frame size.
        // The stretch the sender did not fill is skipped on the egress clock too, so this frame is
        // stamped where its audio belongs. With an egress ptime other than the ingress one a partial
        // egress frame may be waiting in the repacketizer; it rides the moved clock, off by at most
        // that partial frame for one packet.
        // The tick already put its own frames on that stretch (a bot-only frame, an overlay), so only
        // what it did not cover is left to carry.
        let carried_gap = self.net_carried_gap(carried_gap);
        self.egress_timestamp = self.egress_timestamp.wrapping_add(carried_gap);
        self.repacketize(egress_pcm, marker, out);
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use bytes::Bytes;
    use siphon_rtp_codec::factory::{decoder_for, encoder_for, CodecSpec};
    use siphon_rtp_datapath::{EndpointId, RxPacket, SourceFilter};
    use siphon_rtp_media::fanout::MediaSink;
    use siphon_rtp_media::rtp::{write_packet, RtpHeader};

    use crate::media_pipeline::{DirectionConfig, EchoProfile, MediaCall, Outbound, RelayConfig};

    const CALLER: &str = "192.0.2.10:5000";
    const FIRST: u32 = 0x0A0A_0A0A;
    const SECOND: u32 = 0x0B0B_0B0B;
    const FRAME: usize = 160;

    fn spec() -> CodecSpec {
        CodecSpec::new(0, "PCMU", 8000, 1, 20)
    }

    fn direction(with_codec: bool) -> DirectionConfig {
        DirectionConfig {
            ingress_endpoint: EndpointId(1),
            accepted_source: SourceFilter::Exact(
                CALLER.parse::<std::net::SocketAddr>().expect("addr").ip(),
            ),
            egress_endpoint: EndpointId(1),
            egress_dst: CALLER.parse().expect("addr"),
            decoder: decoder_for(&spec()).expect("decoder"),
            encoder: encoder_for(&spec()).expect("encoder"),
            egress_ssrc: 0xE0E0_0001,
            egress_payload_type: 0,
            telephone_event_in: None,
            comfort_noise_in: None,
            telephone_event_out: None,
            noise_suppression: false,
            echo: EchoProfile::default(),
            beep_detection: false,
            beep_cadence_guard_ms: None,
            produce_echo_reference: false,
            ingress_mos_codec: siphon_rtp_hep::mos::Codec::G711,
            ingress_codec: with_codec.then(spec),
        }
    }

    /// A single-leg call (a locally answered or recorded leg): both directions face the caller.
    fn single_leg_call(with_codec: bool) -> MediaCall {
        MediaCall::new(
            "single",
            "tag-a",
            None,
            direction(with_codec),
            direction(with_codec),
            true,
        )
        .with_comfort_idle(None)
    }

    /// One 20 ms µ-law packet of `source` carrying a flat `level`.
    fn packet(ssrc: u32, sequence: u16, timestamp: u32, level: i16) -> Vec<u8> {
        let mut encoder = encoder_for(&spec()).expect("encoder");
        let mut payload = [0u8; FRAME];
        let written = encoder
            .encode(&[level; FRAME], &mut payload)
            .expect("encode");
        let header = RtpHeader {
            marker: false,
            payload_type: 0,
            sequence,
            timestamp,
            ssrc,
        };
        let mut buffer = vec![0u8; 12 + written];
        let length = write_packet(&header, &payload[..written], &mut buffer).expect("write");
        buffer.truncate(length);
        buffer
    }

    fn deliver(call: &mut MediaCall, arrival: u64, data: Vec<u8>) {
        call.process(
            &RxPacket {
                endpoint: EndpointId(1),
                source: CALLER.parse().expect("addr"),
                arrival,
                data: Bytes::from(data),
            },
            &mut Vec::<Outbound>::new(),
            &mut Vec::new(),
        );
    }

    /// Two sources on the stream, each with its own contiguous sequence space and clock, a frame
    /// of each every 20 ms: the first speaks (`first_level`) for the first half, the second
    /// (`second_level`) for the second half, and each sends silence the rest of the time.
    fn feed_two_sources(call: &mut MediaCall, frames: usize, first_level: i16, second_level: i16) {
        for index in 0..frames {
            let arrival = index as u64 * 20_000;
            let half = index < frames / 2;
            deliver(
                call,
                arrival,
                packet(
                    FIRST,
                    1_000 + index as u16,
                    (50_000 + index * FRAME) as u32,
                    if half { first_level } else { 0 },
                ),
            );
            deliver(
                call,
                arrival + 1_000,
                packet(
                    SECOND,
                    40_000 + index as u16,
                    (9_000_000 + index * FRAME) as u32,
                    if half { 0 } else { second_level },
                ),
            );
        }
    }

    /// Everything a sink was handed, in order.
    #[derive(Default)]
    struct Collected {
        pcm: Vec<i16>,
    }

    struct CollectingSink(Arc<Mutex<Collected>>);

    impl MediaSink for CollectingSink {
        fn write_pcm(&mut self, pcm: &[i16]) {
            self.0.lock().expect("collected").pcm.extend_from_slice(pcm);
        }
    }

    fn recorded(call: &mut MediaCall) -> Arc<Mutex<Collected>> {
        let collected = Arc::new(Mutex::new(Collected::default()));
        call.add_fork(true, Box::new(CollectingSink(collected.clone())));
        collected
    }

    fn mean_abs(pcm: &[i16]) -> i64 {
        pcm.iter()
            .map(|&sample| i64::from(sample).abs())
            .sum::<i64>()
            / pcm.len().max(1) as i64
    }

    /// The decoded recording is the call's length, with each source heard where it spoke.
    #[test]
    fn a_decoded_recording_of_two_interleaved_sources_is_the_length_of_the_call() {
        let mut call = single_leg_call(true);
        let collected = recorded(&mut call);
        let frames = 100;
        feed_two_sources(&mut call, frames, 3_000, -2_000);
        let pcm = collected.lock().expect("collected").pcm.clone();
        let call_samples = frames * FRAME;
        assert!(
            pcm.len() + FRAME >= call_samples && pcm.len() <= call_samples + FRAME,
            "recorded {} samples for a {call_samples}-sample call (one after another would be {})",
            pcm.len(),
            2 * call_samples
        );
        // The first source speaks in the first half, the second in the second: both are heard, at
        // their own time, at their own level (G.711 is lossy, hence the tolerance).
        let early = mean_abs(&pcm[call_samples / 5..call_samples * 2 / 5]);
        let late = mean_abs(&pcm[call_samples * 3 / 5..call_samples * 4 / 5]);
        assert!(
            (early - 3_000).abs() < 300,
            "first source at its time: {early}"
        );
        assert!(
            (late - 2_000).abs() < 300,
            "second source at its time: {late}"
        );
    }

    #[test]
    fn the_recording_of_interleaved_sources_is_deterministic() {
        let run = || {
            let mut call = single_leg_call(true);
            let collected = recorded(&mut call);
            feed_two_sources(&mut call, 60, 3_000, -2_000);
            let pcm = collected.lock().expect("collected").pcm.clone();
            pcm
        };
        assert_eq!(run(), run());
    }

    /// Reception figures are per source (RFC 3550 §6.4.1, A.1, A.3): interleaving two sources whose
    /// sequence spaces are unrelated loses nothing.
    #[test]
    fn a_leg_receiving_two_interleaved_sources_reports_no_loss() {
        let mut call = single_leg_call(true);
        feed_two_sources(&mut call, 150, 3_000, -2_000);
        let quality = call.final_quality().a_to_b;
        assert_eq!(quality.packets_lost, 0, "{quality:?}");
        assert_eq!(quality.loss_percent, 0.0, "{quality:?}");
        assert_eq!(
            quality.packets_received, 150,
            "the primary source's own count"
        );
        assert_eq!(quality.packets_expected, 150);
    }

    /// The sender that changed SSRC mid-call (the old one stopped) is not a gap either.
    #[test]
    fn an_ssrc_change_mid_call_is_not_loss() {
        let mut call = single_leg_call(true);
        for index in 0..60u16 {
            deliver(
                &mut call,
                u64::from(index) * 20_000,
                packet(FIRST, 500 + index, u32::from(index) * 160, 1_000),
            );
        }
        for index in 0..60u16 {
            deliver(
                &mut call,
                (60 + u64::from(index)) * 20_000,
                packet(
                    SECOND,
                    9_000 + index,
                    70_000 + u32::from(index) * 160,
                    1_000,
                ),
            );
        }
        let quality = call.final_quality().a_to_b;
        assert_eq!(quality.packets_lost, 0, "{quality:?}");
        assert_eq!(quality.loss_percent, 0.0);
    }

    /// A real gap on one source is still that source's loss, while the other source is clean.
    #[test]
    fn a_real_gap_in_the_primary_source_is_still_reported() {
        let mut call = single_leg_call(true);
        for index in 0..100u16 {
            let arrival = u64::from(index) * 20_000;
            if !(40..50).contains(&index) {
                deliver(
                    &mut call,
                    arrival,
                    packet(FIRST, 1_000 + index, u32::from(index) * 160, 1_000),
                );
            }
            // A short-lived second source, well under half the first one's packets.
            if index < 20 {
                deliver(
                    &mut call,
                    arrival + 500,
                    packet(
                        SECOND,
                        40_000 + index,
                        9_000_000 + u32::from(index) * 160,
                        500,
                    ),
                );
            }
        }
        let quality = call.final_quality().a_to_b;
        assert_eq!(quality.ssrc, Some(FIRST));
        assert_eq!(quality.packets_lost, 10, "{quality:?}");
        assert_eq!(quality.packets_expected, 100);
    }

    /// A plain relay held in userspace for a recording decodes a copy for its sinks: the same two
    /// interleaved sources make a recording of the call's length there too.
    #[test]
    fn a_relayed_leg_recorded_with_two_interleaved_sources_is_the_length_of_the_call() {
        let config = |ingress: u64, egress: u64| RelayConfig {
            ingress_endpoint: EndpointId(ingress),
            accepted_source: SourceFilter::Exact(
                CALLER.parse::<std::net::SocketAddr>().expect("addr").ip(),
            ),
            egress_endpoint: EndpointId(egress),
            egress_dst: CALLER.parse().expect("addr"),
            telephone_event: None,
            tap_codec: Some(spec()),
            payload_type_map: Vec::new(),
        };
        let mut call = MediaCall::new_relay(
            "relay",
            "tag-a",
            Some("tag-b".into()),
            config(1, 2),
            config(2, 1),
            true,
        );
        let collected = recorded(&mut call);
        let frames = 100;
        feed_two_sources(&mut call, frames, 3_000, -2_000);
        let pcm = collected.lock().expect("collected").pcm.clone();
        let call_samples = frames * FRAME;
        assert!(
            pcm.len() + FRAME >= call_samples && pcm.len() <= call_samples + FRAME,
            "recorded {} samples for a {call_samples}-sample call",
            pcm.len()
        );
        let early = mean_abs(&pcm[call_samples / 5..call_samples * 2 / 5]);
        let late = mean_abs(&pcm[call_samples * 3 / 5..call_samples * 4 / 5]);
        assert!(
            (early - 3_000).abs() < 300,
            "first source at its time: {early}"
        );
        assert!(
            (late - 2_000).abs() < 300,
            "second source at its time: {late}"
        );
    }

    /// The snapshot keeps its figures about one source and says what the others did.
    #[test]
    fn the_snapshot_describes_the_primary_source_and_lists_every_source() {
        let mut call = single_leg_call(true);
        feed_two_sources(&mut call, 40, 3_000, -2_000);
        let quality = call.final_quality().a_to_b;
        assert_eq!(quality.sources.len(), 2, "{quality:?}");
        assert!(quality.sources.iter().all(|source| source.lost == 0));
        assert!(quality
            .sources
            .iter()
            .any(|source| source.ssrc == FIRST && source.received == 40));
        assert!(quality
            .sources
            .iter()
            .any(|source| source.ssrc == SECOND && source.received == 40));
        assert_eq!(quality.ssrc, Some(FIRST), "the earlier source wins a tie");
        assert_eq!(quality.ignored_source_packets, 0);
    }

    #[test]
    fn an_ordinary_single_source_leg_lists_no_extra_sources() {
        let mut call = single_leg_call(true);
        for index in 0..30u16 {
            deliver(
                &mut call,
                u64::from(index) * 20_000,
                packet(FIRST, index, u32::from(index) * 160, 1_000),
            );
        }
        let quality = call.final_quality().a_to_b;
        assert!(quality.sources.is_empty());
        assert_eq!(quality.packets_received, 30);
        assert_eq!(quality.packets_lost, 0);
    }

    /// A source past the cap is ignored and counted, here and in the mix alike, and the primary
    /// source keeps reporting.
    #[test]
    fn a_source_past_the_cap_is_counted_and_the_primary_keeps_reporting() {
        let mut call = single_leg_call(true);
        let cap = siphon_rtp_media::ingress::MAX_RECEIVE_SOURCES as u32;
        for index in 0..30u16 {
            let arrival = u64::from(index) * 20_000;
            for source in 0..cap {
                deliver(
                    &mut call,
                    arrival + u64::from(source) * 100,
                    packet(
                        0x1000 + source,
                        5_000 * source as u16 + index,
                        u32::from(index) * 160,
                        500,
                    ),
                );
            }
        }
        // One more source than the stream tracks.
        for index in 0..4u16 {
            deliver(
                &mut call,
                700_000 + u64::from(index) * 20_000,
                packet(0xDEAD, 60_000 + index, u32::from(index) * 160, 500),
            );
        }
        let quality = call.final_quality().a_to_b;
        assert_eq!(quality.ignored_source_packets, 4, "{quality:?}");
        assert_eq!(quality.sources.len(), cap as usize);
        assert_eq!(quality.packets_lost, 0);
    }

    /// The last audio a source delivered is not held back for sources that have since gone quiet:
    /// detaching the recording flushes the mix to the end of the call.
    #[test]
    fn detaching_the_recording_flushes_the_tail_of_the_mix() {
        let mut call = single_leg_call(true);
        let collected = recorded(&mut call);
        // The first source stops after 50 frames, the second runs on to 55.
        for index in 0..55usize {
            let arrival = index as u64 * 20_000;
            if index < 50 {
                deliver(
                    &mut call,
                    arrival,
                    packet(FIRST, 1_000 + index as u16, (index * FRAME) as u32, 3_000),
                );
            }
            deliver(
                &mut call,
                arrival + 1_000,
                packet(SECOND, 40_000 + index as u16, (index * FRAME) as u32, 3_000),
            );
        }
        call.remove_forks(true);
        let length = collected.lock().expect("collected").pcm.len();
        assert!(
            length + FRAME >= 55 * FRAME,
            "{length} samples recorded for a 55-frame call"
        );
    }

    /// Two interleaved AMR-WB sources that each send every frame again in the next packet
    /// (RFC 4867 §4.3.2 `max-red`): each source's decoder decodes a frame once, so the mix is
    /// exactly that of the same frames each sent once. Decoding the repeat again would add the
    /// frame a second time on the timeline and advance the decoder's state past the stream's.
    #[cfg(feature = "amr")]
    #[test]
    fn a_mixed_source_that_repeats_its_frames_mixes_each_frame_once() {
        use siphon_rtp_media::ssrc_mix::SsrcMixer;
        const TICKS: u32 = 320;
        let spec = CodecSpec::new(104, "AMR-WB", 16_000, 1, 20).with_amr_params(Some(
            siphon_rtp_codec::factory::AmrParams {
                octet_align: Some(true),
                max_red: Some(40),
                ..Default::default()
            },
        ));
        // RFC 4867 §4.4 octet-aligned AMR-WB mode 0: 17 octets of speech bits a frame.
        let bits = |seed: u8| -> Vec<u8> {
            let mut state = u32::from(seed).wrapping_mul(2_654_435_761).wrapping_add(1);
            (0..17)
                .map(|_| {
                    state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    (state >> 24) as u8
                })
                .collect()
        };
        // CMR octet, a ToC octet a frame (F set on all but the last, FT = 0, Q = 1), the frames.
        let payload = |frames: &[Vec<u8>]| -> Vec<u8> {
            let mut payload = vec![0xF0];
            for index in 0..frames.len() {
                payload.push(if index + 1 < frames.len() { 0x84 } else { 0x04 });
            }
            for frame in frames {
                payload.extend_from_slice(frame);
            }
            payload
        };
        let run = |repeat: bool| -> Vec<i16> {
            let mut mixer = SsrcMixer::new(spec.clone()).expect("mixer");
            let mut output = Vec::new();
            for index in 0..60u32 {
                let arrival = u64::from(index) * 20_000;
                for (offset, ssrc, base) in [(0u64, FIRST, 50_000u32), (1_000, SECOND, 9_000_000)] {
                    let seed = |frame: u32| (frame as u8).wrapping_add(ssrc as u8);
                    // packet n repeats frame n - 1 ahead of frame n, at the first frame's timestamp
                    let (timestamp, frames) = if repeat && index > 0 {
                        (
                            base + (index - 1) * TICKS,
                            vec![bits(seed(index - 1)), bits(seed(index))],
                        )
                    } else {
                        (base + index * TICKS, vec![bits(seed(index))])
                    };
                    mixer
                        .push(ssrc, timestamp, arrival + offset, &payload(&frames))
                        .expect("push");
                    while let Some(chunk) = mixer.drain() {
                        output.extend_from_slice(chunk);
                    }
                }
            }
            while let Some(chunk) = mixer.flush() {
                output.extend_from_slice(chunk);
            }
            output
        };
        let once = run(false);
        assert!(
            once.iter().any(|&sample| sample != 0),
            "the frames decode to audio"
        );
        assert_eq!(run(true), once, "each repeated frame mixed once");
    }

    /// Three sources taking turns: every one is seen again after two others.
    #[test]
    fn a_recording_of_three_round_robin_sources_is_the_length_of_the_call() {
        let mut call = single_leg_call(true);
        let collected = recorded(&mut call);
        let frames = 60usize;
        for index in 0..frames {
            for source in 0..3u32 {
                deliver(
                    &mut call,
                    index as u64 * 20_000 + u64::from(source) * 1_000,
                    packet(
                        0x7000 + source,
                        (10_000 * source) as u16 + index as u16,
                        (index * FRAME) as u32,
                        1_000,
                    ),
                );
            }
        }
        let length = collected.lock().expect("collected").pcm.len();
        let call_samples = frames * FRAME;
        // The packets heard before the stream shows it is interleaved (one frame per source, the
        // first of each) are decoded the plain way, so the recording runs at most one frame per
        // other source over the call, never the sum of the sources.
        assert!(
            length <= call_samples + 2 * FRAME && length + FRAME >= call_samples,
            "{length} samples for a {call_samples}-sample call"
        );
    }
}
