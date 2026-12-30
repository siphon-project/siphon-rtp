//! A prompt or DTMF burst played toward a party silences the transcoded audio that party would
//! hear, and nothing else: the decode of the stream it yields to keeps feeding the recordings,
//! forks, tees and detectors with what the other party says.

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use bytes::Bytes;
    use siphon_rtp_codec::g711::G711;
    use siphon_rtp_codec::{Decoder, Encoder};
    use siphon_rtp_datapath::{EndpointId, RxPacket, SourceFilter};
    use siphon_rtp_media::fanout::MediaSink;
    use siphon_rtp_media::player::{PcmPlayer, PcmRepeat, WavSource};
    use siphon_rtp_media::rtp::{write_packet, RtpHeader};
    use siphon_rtp_media::wav::WavRecorder;

    use crate::media_pipeline::{
        DirectionConfig, EchoProfile, MediaCall, Outbound, PlayDtmfOutcome,
    };

    const A_ADDR: &str = "192.0.2.10:5000";
    const B_ADDR: &str = "192.0.2.11:6000";
    const FRAME: usize = 160;
    const CALLER_LEVEL: i16 = 3000;
    const PROMPT_LEVEL: i16 = 2000;

    fn config(
        ingress: u64,
        source: &str,
        egress: u64,
        destination: &str,
        ssrc: u32,
    ) -> DirectionConfig {
        DirectionConfig {
            ingress_endpoint: EndpointId(ingress),
            accepted_source: SourceFilter::Exact(
                source.parse::<std::net::SocketAddr>().expect("addr").ip(),
            ),
            egress_endpoint: EndpointId(egress),
            egress_dst: destination.parse().expect("addr"),
            decoder: Box::new(G711::ulaw()),
            encoder: Box::new(G711::ulaw()),
            egress_ssrc: ssrc,
            egress_payload_type: 0,
            telephone_event_in: Some(101),
            comfort_noise_in: None,
            telephone_event_out: Some(101),
            noise_suppression: false,
            echo: EchoProfile::default(),
            beep_detection: false,
            beep_cadence_guard_ms: None,
            produce_echo_reference: false,
            ingress_mos_codec: siphon_rtp_hep::mos::Codec::G711,
            ingress_codec: None,
        }
    }

    /// A single-leg call: both directions face the caller.
    fn single_leg() -> MediaCall {
        MediaCall::new(
            "single",
            "tag-a",
            None,
            config(1, A_ADDR, 1, A_ADDR, 0xA000_0001),
            config(1, A_ADDR, 1, A_ADDR, 0xA000_0002),
            true,
        )
        .with_comfort_idle(None)
    }

    /// A two-party call: A on endpoint 1, B on endpoint 2.
    fn two_party() -> MediaCall {
        MediaCall::new(
            "two",
            "tag-a",
            Some("tag-b".into()),
            config(1, A_ADDR, 2, B_ADDR, 0xB000_0001),
            config(2, B_ADDR, 1, A_ADDR, 0xA000_0001),
            true,
        )
    }

    fn packet(sequence: u16, level: i16) -> Vec<u8> {
        let mut payload = [0u8; FRAME];
        let written = G711::ulaw()
            .encode(&[level; FRAME], &mut payload)
            .expect("encode");
        let header = RtpHeader {
            marker: false,
            payload_type: 0,
            sequence,
            timestamp: u32::from(sequence) * FRAME as u32,
            ssrc: 0x0C0C_0C0C,
        };
        let mut buffer = vec![0u8; 12 + written];
        let length = write_packet(&header, &payload[..written], &mut buffer).expect("write");
        buffer.truncate(length);
        buffer
    }

    /// Frame `sequence` of the party on `endpoint`, sent from `source`, carrying `level`.
    fn deliver(
        call: &mut MediaCall,
        (endpoint, source): (u64, &str),
        sequence: u16,
        level: i16,
        out: &mut Vec<Outbound>,
    ) {
        call.process(
            &RxPacket {
                endpoint: EndpointId(endpoint),
                source: source.parse().expect("addr"),
                arrival: u64::from(sequence) * 20_000,
                data: Bytes::from(packet(sequence, level)),
            },
            out,
            &mut Vec::new(),
        );
    }

    #[derive(Default)]
    struct Collected {
        pcm: Vec<i16>,
    }

    struct Collector(Arc<Mutex<Collected>>);

    impl MediaSink for Collector {
        fn write_pcm(&mut self, pcm: &[i16]) {
            self.0.lock().expect("collected").pcm.extend_from_slice(pcm);
        }
    }

    fn fork(call: &mut MediaCall, source_a: bool) -> Arc<Mutex<Collected>> {
        let collected = Arc::new(Mutex::new(Collected::default()));
        call.add_fork(source_a, Box::new(Collector(collected.clone())));
        collected
    }

    fn prompt(frames: usize) -> PcmPlayer {
        let mut recorder = WavRecorder::new(8000, 1);
        recorder.write_pcm(&vec![PROMPT_LEVEL; FRAME * frames]);
        let wav = recorder.into_wav();
        let source = WavSource::parse(&wav).expect("wav");
        PcmPlayer::new(&source, PcmRepeat::Times(1), 0)
    }

    fn mean_abs(pcm: &[i16]) -> i64 {
        pcm.iter()
            .map(|&sample| i64::from(sample).abs())
            .sum::<i64>()
            / pcm.len().max(1) as i64
    }

    /// Decode what a transcoded egress packet carries.
    fn decoded_level(outbound: &Outbound) -> i64 {
        let parsed = siphon_rtp_media::rtp::RtpPacket::parse(&outbound.data).expect("parse");
        let mut pcm = [0i16; FRAME];
        let samples = G711::ulaw()
            .decode(parsed.payload, &mut pcm)
            .expect("decode");
        mean_abs(&pcm[..samples])
    }

    /// The caller speaks through a prompt on a single-leg call: the decoded recording holds every
    /// frame of the caller, the prompt window included.
    #[test]
    fn a_single_leg_recording_keeps_the_caller_while_a_prompt_plays() {
        let mut call = single_leg();
        let recorded = fork(&mut call, true);
        call.start_prompt(false, prompt(50), 1, &mut Vec::new());
        assert!(call.has_injection(), "the prompt is playing");
        for sequence in 0..20u16 {
            deliver(
                &mut call,
                (1, A_ADDR),
                sequence,
                CALLER_LEVEL,
                &mut Vec::new(),
            );
            call.tick(&mut Vec::new(), &mut Vec::new());
        }
        let pcm = recorded.lock().expect("collected").pcm.clone();
        assert_eq!(pcm.len(), 20 * FRAME, "every caller frame is recorded");
        let level = mean_abs(&pcm);
        assert!(
            (level - 3000).abs() < 300,
            "the caller, not silence: {level}"
        );
    }

    /// A two-party call: B keeps being recorded (the fork on B's ingress)
    /// while a prompt plays toward A, and A hears the prompt alone.
    #[test]
    fn the_party_not_hearing_the_prompt_is_still_recorded() {
        let mut call = two_party();
        let recorded = fork(&mut call, false);
        call.start_prompt(true, prompt(50), 1, &mut Vec::new());
        let mut heard_by_a = Vec::new();
        for sequence in 0..20u16 {
            deliver(
                &mut call,
                (2, B_ADDR),
                sequence,
                CALLER_LEVEL,
                &mut heard_by_a,
            );
            call.tick(&mut heard_by_a, &mut Vec::new());
        }
        let pcm = recorded.lock().expect("collected").pcm.clone();
        assert_eq!(pcm.len(), 20 * FRAME, "every frame of B is recorded");
        assert!((mean_abs(&pcm) - 3000).abs() < 300);
        // The suppression is kept: only the prompt frames, one per tick, reach A.
        assert_eq!(
            heard_by_a.len(),
            20,
            "one prompt packet per tick, no transcode"
        );
        for outbound in &heard_by_a {
            let level = decoded_level(outbound);
            assert!(
                (level - 2000).abs() < 300,
                "A hears the prompt, not B: {level}"
            );
        }
    }

    fn header(outbound: &Outbound) -> (u16, u32, u8) {
        let parsed = siphon_rtp_media::rtp::RtpPacket::parse(&outbound.data).expect("parse");
        (parsed.sequence, parsed.timestamp, parsed.payload_type)
    }

    /// B talks all the way through: two frames, a prompt toward A, then B again. The transcoded
    /// audio is back right after the prompt, continuing the stream the prompt took over: the next
    /// sequence after the prompt's last packet, and a timestamp that is B's own timeline (one frame
    /// per 160 ticks of what B sent), not where the prompt left the clock.
    #[test]
    fn the_transcoded_audio_resumes_when_the_prompt_ends() {
        let mut call = two_party();
        let mut out = Vec::new();
        for sequence in 0..2u16 {
            deliver(&mut call, (2, B_ADDR), sequence, CALLER_LEVEL, &mut out);
        }
        let (_, last_before, _) = header(out.last().expect("transcoded before the prompt"));
        call.start_prompt(true, prompt(2), 1, &mut Vec::new());
        let mut during = Vec::new();
        let mut next = 2u16;
        while call.has_injection() {
            deliver(&mut call, (2, B_ADDR), next, CALLER_LEVEL, &mut during);
            next += 1;
            call.tick(&mut during, &mut Vec::new());
        }
        assert_eq!(during.len(), 2, "only the prompt's two frames went out");
        let (last_prompt_sequence, _, _) = header(during.last().expect("prompt"));
        out.clear();
        deliver(&mut call, (2, B_ADDR), next, CALLER_LEVEL, &mut out);
        assert_eq!(out.len(), 1, "B reaches A again");
        assert!((decoded_level(&out[0]) - 3000).abs() < 300);
        let (sequence, timestamp, _) = header(&out[0]);
        assert_eq!(sequence, last_prompt_sequence.wrapping_add(1));
        assert_eq!(
            timestamp,
            last_before.wrapping_add(160 * u32::from(next - 1)),
            "the clock follows what B sent, prompt or not"
        );
    }

    /// A DTMF burst yields the same way a prompt does: B is recorded through it, the events go to
    /// A with no transcoded frame next to them, and the stream's clock is B's own afterwards.
    #[test]
    fn a_dtmf_burst_keeps_the_other_party_recorded_and_withheld() {
        let mut call = two_party();
        let recorded = fork(&mut call, false);
        let mut out = Vec::new();
        for sequence in 0..2u16 {
            deliver(&mut call, (2, B_ADDR), sequence, CALLER_LEVEL, &mut out);
        }
        let (_, last_before, _) = header(out.last().expect("transcoded before the burst"));
        assert_eq!(
            call.start_play_dtmf(true, "5", 100, 10, 40, &mut Vec::new()),
            PlayDtmfOutcome::Started
        );
        let mut during = Vec::new();
        let mut next = 2u16;
        while call.has_injection() {
            deliver(&mut call, (2, B_ADDR), next, CALLER_LEVEL, &mut during);
            next += 1;
            call.tick(&mut during, &mut Vec::new());
        }
        assert!(!during.is_empty(), "the burst's events were sent");
        assert!(
            during.iter().all(|outbound| header(outbound).2 == 101),
            "only telephone-events went out next to the withheld frames"
        );
        let pcm = recorded.lock().expect("collected").pcm.clone();
        assert_eq!(pcm.len(), usize::from(next) * FRAME, "every frame of B");
        assert!((mean_abs(&pcm) - 3000).abs() < 300);
        out.clear();
        deliver(&mut call, (2, B_ADDR), next, CALLER_LEVEL, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(
            header(&out[0]).1,
            last_before.wrapping_add(160 * u32::from(next - 1)),
            "the clock follows what B sent, burst or not"
        );
    }

    /// The egress recording of the party hearing the prompt is the prompt, once.
    #[test]
    fn the_egress_tap_records_the_prompt_once_not_the_suppressed_transcode() {
        let mut call = two_party();
        let heard = Arc::new(Mutex::new(Collected::default()));
        call.add_egress_fork(true, Box::new(Collector(heard.clone())));
        call.start_prompt(true, prompt(50), 1, &mut Vec::new());
        for sequence in 0..10u16 {
            deliver(
                &mut call,
                (2, B_ADDR),
                sequence,
                CALLER_LEVEL,
                &mut Vec::new(),
            );
            call.tick(&mut Vec::new(), &mut Vec::new());
        }
        let pcm = heard.lock().expect("collected").pcm.clone();
        assert_eq!(
            pcm.len(),
            10 * FRAME,
            "one prompt frame per tick, nothing else"
        );
        assert!((mean_abs(&pcm) - 2000).abs() < 300);
    }
}
