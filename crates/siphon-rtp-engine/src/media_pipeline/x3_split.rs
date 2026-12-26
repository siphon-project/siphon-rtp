//! Lawful interception (ETSI TS 103 221-2 X3) of a **split** or a **joined** call: deliver what is on
//! each wire.
//!
//! On a two-party relay what the target hears *is* the other party's ingress, so the ingress taps of
//! the two directions cover both directions of the call and no egress tap is needed
//! ([`crate::x3::ingress_directions`]). A split breaks that identity: the other party's audio is
//! isolated ([`super::split`]) and the target hears what the bot plays it, rendered on the playout
//! tick and sent from the direction that faces the target. A join breaks it differently: the target
//! hears the other party **and** a bot mixed into it ([`super::join`]), so the other party's ingress
//! is no longer what the target hears either. X3 carries content as it crossed the network
//! (TS 103 221-2 §5.3), so while a split or a join holds a direction:
//!
//! * `from_target` stays the target's own ingress, untouched;
//! * `to_target` is taken from the **egress** of the direction that faces the target
//!   ([`Direction::push_egress`], the choke point every datagram the target is sent passes, on the
//!   plaintext just sealed): the bot's audio, the party's audio with the bot in it, the silence the
//!   playout clock sends when the bot is quiet or gone, and whatever else the engine puts on that
//!   wire; and
//! * the other party's own voice, which the target no longer hears bare, is **not** delivered as
//!   audio the target heard. It stays in the recordings and on the uplink forks, which are the
//!   parties' own voices and nothing the interception speaks for.
//!
//! The choice between the two sources is a single predicate per direction, read at both tap sites by
//! the one actor that also flips it. A split's is `Direction::split` being present, flipped in the
//! step that isolates or lifts ([`MediaCall::attach_split`], [`MediaCall::end_split`],
//! [`MediaCall::begin_split`]). A join's is `JoinState::x3_egress`, flipped by
//! [`Direction::settle_join_boundary`] only at a frame boundary, when the repacketizer holds no
//! audio (a party that stops mid-frame has the half frame padded and sent first): a leg that
//! re-frames (20 ms in, 40 ms out) holds party audio across a flip otherwise, and it would be
//! delivered twice (the ingress copy, then the egress frame it went into) or never. A
//! packet is therefore delivered by exactly one source: none is delivered twice and none is skipped
//! at either boundary, with no message between the change and the tap that could land in between.

use std::net::SocketAddr;

use super::{Direction, MediaCall};

impl Direction {
    /// Whether this direction's ingress taps that carry what the target hears give way to its egress
    /// (the split isolates it and a delivery is taking that audio from its egress instead).
    fn x3_ingress_yields_to_egress(&self) -> bool {
        (self.split.is_some() || self.join.x3_egress) && !self.x3_toward.is_empty()
    }

    /// Deliver one accepted ingress datagram to the interception, as `Direction::handle` takes it.
    pub(super) fn deliver_x3_ingress(&self, source: SocketAddr, data: &[u8]) {
        if self.x3.is_empty() {
            return;
        }
        if self.x3_ingress_yields_to_egress() {
            self.x3.deliver_from_target(source, data);
        } else {
            self.x3.deliver(source, data);
        }
    }

    /// Deliver one datagram this direction is sending its party, while the call is split: what the
    /// party hears. A no-op otherwise, when the other party's ingress tap carries it.
    pub(super) fn deliver_x3_toward(&self, plaintext: &[u8]) {
        if self.x3_ingress_yields_to_egress() {
            self.x3_toward.deliver_egress(self.egress_dst, plaintext);
        }
    }
}

impl MediaCall {
    /// Work out each direction's split egress taps from the ingress taps now installed: the
    /// `to_target` taps of a direction's ingress, re-stamped with the engine-local address of the
    /// leg that direction's egress sends from, which is where the other direction's ingress tap of
    /// the same delivery sits. Called wherever the ingress sets change.
    pub(super) fn derive_x3_toward(&mut self) {
        self.a_to_b.x3_toward = self.a_to_b.x3.toward_target_egress(&self.b_to_a.x3);
        self.b_to_a.x3_toward = self.b_to_a.x3.toward_target_egress(&self.a_to_b.x3);
    }
}

#[cfg(test)]
mod tests {
    use super::super::split::SplitAttach;
    use super::super::tests::ulaw_alaw_call;
    use super::*;
    use crate::media_pipeline::Outbound;
    use crate::x3::X3Taps;
    use bytes::Bytes;
    use siphon_rtp_datapath::{EndpointId, RxPacket};
    use siphon_rtp_li::PayloadDirection;
    use siphon_rtp_media::bridge::split::playout;
    use std::sync::Arc;

    const A_SOURCE: &str = "127.0.0.2:5000";
    const B_SOURCE: &str = "127.0.0.3:6000";
    const A_ENGINE: &str = "198.51.100.1:20000";
    const B_ENGINE: &str = "198.51.100.1:20002";

    fn addr(text: &str) -> SocketAddr {
        text.parse().expect("addr")
    }

    fn epoch() -> Arc<std::sync::atomic::AtomicU64> {
        Arc::default()
    }

    fn voice(sequence: u16, byte: u8) -> Vec<u8> {
        let mut packet = vec![0x80, 0x00];
        packet.extend_from_slice(&sequence.to_be_bytes());
        packet.extend_from_slice(&(u32::from(sequence) * 160).to_be_bytes());
        packet.extend_from_slice(&0x0A0A_0A0Au32.to_be_bytes());
        packet.extend_from_slice(&[byte; 160]);
        packet
    }

    /// Taps for one delivery, the way `tap_pairs` builds them.
    fn intercept(call: &mut MediaCall, target_is_caller: bool) -> crate::x3::X3Delivery {
        let (factory, delivery) = crate::x3::x3_channel(256);
        let (direction_a, direction_b) = crate::x3::ingress_directions(target_is_caller);
        call.start_x3((
            factory.tap(addr(A_ENGINE), direction_a).into(),
            factory.tap(addr(B_ENGINE), direction_b).into(),
        ));
        delivery
    }

    fn split(call: &mut MediaCall) -> siphon_rtp_media::bridge::PlayoutWriter {
        let (writer, [first, second]) = playout(8_000);
        call.attach_split(SplitAttach::stereo(
            (first, second),
            8_000,
            [false, false],
            epoch(),
        ));
        writer
    }

    fn from(call: &mut MediaCall, source: &str, endpoint: u64, packet: Vec<u8>) -> Vec<Outbound> {
        let mut out = Vec::new();
        call.process(
            &RxPacket {
                endpoint: EndpointId(endpoint),
                source: addr(source),
                arrival: 0,
                data: Bytes::from(packet),
            },
            &mut out,
            &mut Vec::new(),
        );
        out
    }

    fn drained(delivery: &crate::x3::X3Delivery) -> Vec<crate::x3::X3Packet> {
        delivery.packets.try_iter().collect()
    }

    #[test]
    fn an_unsplit_call_delivers_the_two_ingress_taps_and_nothing_from_the_egress() {
        let mut call = ulaw_alaw_call();
        let delivery = intercept(&mut call, true);
        let a = voice(1, 0xD5);
        let b = voice(1, 0x55);
        let _ = from(&mut call, A_SOURCE, 1, a.clone());
        let _ = from(&mut call, B_SOURCE, 2, b.clone());
        let delivered = drained(&delivery);
        assert_eq!(
            delivered.len(),
            2,
            "once each, no egress copy: {delivered:?}"
        );
        assert_eq!(delivered[0].direction, PayloadDirection::FromTarget);
        assert_eq!(delivered[0].payload, a);
        assert_eq!(delivered[1].direction, PayloadDirection::ToTarget);
        assert_eq!(delivered[1].payload, b);
    }

    #[test]
    fn a_split_call_delivers_what_the_target_hears_not_what_the_other_party_says() {
        for target_is_caller in [true, false] {
            let mut call = ulaw_alaw_call();
            let delivery = intercept(&mut call, target_is_caller);
            let mut writer = split(&mut call);
            // The playout of 20 ms of a flat tone for each party: A hears +, B hears -.
            let mut wire = Vec::new();
            for _ in 0..160 {
                wire.extend_from_slice(&8_000i16.to_le_bytes());
                wire.extend_from_slice(&(-8_000i16).to_le_bytes());
            }
            writer.push_wire(&wire);
            let _ = from(&mut call, A_SOURCE, 1, voice(1, 0xD5));
            let _ = from(&mut call, B_SOURCE, 2, voice(1, 0x55));
            let (mut toward_b, mut toward_a) = (Vec::new(), Vec::new());
            call.a_to_b.tick_split(&mut toward_b);
            call.b_to_a.tick_split(&mut toward_a);

            let delivered = drained(&delivery);
            let (heard_by_target, target_engine, target_peer) = if target_is_caller {
                (&toward_a, A_ENGINE, A_SOURCE)
            } else {
                (&toward_b, B_ENGINE, B_SOURCE)
            };
            let own_voice = if target_is_caller { 0xD5 } else { 0x55 };
            let from_target: Vec<_> = delivered
                .iter()
                .filter(|packet| packet.direction == PayloadDirection::FromTarget)
                .collect();
            let to_target: Vec<_> = delivered
                .iter()
                .filter(|packet| packet.direction == PayloadDirection::ToTarget)
                .collect();
            assert_eq!(from_target.len(), 1, "the target's own voice, once");
            assert_eq!(from_target[0].payload[12], own_voice);
            assert_eq!(
                to_target.len(),
                1,
                "exactly the one packet the target was sent (target_is_caller {target_is_caller})"
            );
            assert_eq!(
                to_target[0].payload,
                heard_by_target[0].data.to_vec(),
                "byte for byte what was sent to the target"
            );
            assert_eq!(to_target[0].source, addr(target_engine));
            assert_eq!(to_target[0].destination, addr(target_peer));
            assert_ne!(
                to_target[0].payload[12],
                if target_is_caller { 0x55 } else { 0xD5 },
                "never the other party's own voice"
            );
        }
    }

    #[test]
    fn detaching_the_split_returns_the_other_partys_ingress_with_no_gap_and_no_duplicate() {
        let mut call = ulaw_alaw_call();
        let delivery = intercept(&mut call, true);
        let _writer = split(&mut call);
        let mut toward_a = Vec::new();
        call.b_to_a.tick_split(&mut toward_a);
        let _ = from(&mut call, B_SOURCE, 2, voice(1, 0x55));
        let during = drained(&delivery);
        assert_eq!(
            during
                .iter()
                .filter(|packet| packet.direction == PayloadDirection::ToTarget)
                .count(),
            1,
            "while split: the one playout packet, not B's ingress"
        );
        assert_eq!(
            during
                .iter()
                .find(|packet| packet.direction == PayloadDirection::ToTarget)
                .map(|packet| packet.payload.clone()),
            Some(toward_a[0].data.to_vec()),
            "and it is what was sent to A"
        );

        assert!(matches!(
            call.end_split(0, "split"),
            super::super::split::DetachOutcome::Lifted
        ));
        let relayed = from(&mut call, B_SOURCE, 2, voice(2, 0x55));
        assert_eq!(relayed.len(), 1, "B is relayed to A again");
        let after = drained(&delivery);
        assert_eq!(
            after.len(),
            1,
            "after the detach: B's ingress once, and no egress copy of the relay: {after:?}"
        );
        assert_eq!(after[0].direction, PayloadDirection::ToTarget);
        assert_eq!(after[0].payload[12], 0x55);
        let mut idle = Vec::new();
        call.b_to_a.tick_split(&mut idle);
        assert!(idle.is_empty() && drained(&delivery).is_empty());
    }

    #[test]
    fn every_delivery_gets_its_own_target_side() {
        let mut call = ulaw_alaw_call();
        // Two warrants on one call: one targets the caller, the other the callee.
        let (factory_one, one) = crate::x3::x3_channel(64);
        let (factory_two, two) = crate::x3::x3_channel(64);
        let (one_a, one_b) = crate::x3::ingress_directions(true);
        let (two_a, two_b) = crate::x3::ingress_directions(false);
        call.start_x3((
            X3Taps::new(vec![
                factory_one.tap(addr(A_ENGINE), one_a),
                factory_two.tap(addr(A_ENGINE), two_a),
            ]),
            X3Taps::new(vec![
                factory_one.tap(addr(B_ENGINE), one_b),
                factory_two.tap(addr(B_ENGINE), two_b),
            ]),
        ));
        let _writer = split(&mut call);
        let (mut toward_b, mut toward_a) = (Vec::new(), Vec::new());
        call.a_to_b.tick_split(&mut toward_b);
        call.b_to_a.tick_split(&mut toward_a);
        let one = drained(&one);
        let two = drained(&two);
        assert_eq!(one.len(), 1);
        assert_eq!(
            one[0].payload,
            toward_a[0].data.to_vec(),
            "warrant one hears A's wire"
        );
        assert_eq!(two.len(), 1);
        assert_eq!(
            two[0].payload,
            toward_b[0].data.to_vec(),
            "warrant two hears B's wire"
        );
    }

    #[test]
    fn taps_handed_back_to_a_bridge_and_resumed_from_one_split_the_same_way() {
        use super::super::secure_hold::HeldResume;
        let mut call = ulaw_alaw_call();
        let delivery = intercept(&mut call, false);
        let [held_a, held_b] = call.held_back();
        assert!(!call.is_intercepted(), "the bridge has the taps");
        assert!(call.a_to_b.x3_toward.is_empty() && call.b_to_a.x3_toward.is_empty());

        call.resume_held(HeldResume {
            toward_a: Default::default(),
            toward_b: Default::default(),
            taps_a: held_a.taps,
            taps_b: held_b.taps,
            ungate: true,
        });
        let _writer = split(&mut call);
        let mut toward_b = Vec::new();
        call.a_to_b.tick_split(&mut toward_b);
        let delivered = drained(&delivery);
        assert_eq!(delivered.len(), 1, "target B hears the playout on its wire");
        assert_eq!(delivered[0].payload, toward_b[0].data.to_vec());
        assert_eq!(delivered[0].source, addr(B_ENGINE));
    }

    /// A bot joined to the party that faces A (and to B too when `both`), with a frame buffered.
    fn join(
        call: &mut MediaCall,
        both: bool,
    ) -> (
        siphon_rtp_media::bridge::join::JoinPlayoutWriter,
        Arc<std::sync::atomic::AtomicU64>,
    ) {
        use siphon_rtp_media::bridge::join::{JoinBed, JoinPlayoutWriter};
        let generation = epoch();
        let (mut writer, reader_a, reader_b) =
            JoinPlayoutWriter::new(8_000, 8_000, both.then_some(8_000)).expect("rate");
        writer.push_frame(&[3_000; 160]);
        writer.push_frame(&[3_000; 160]);
        call.attach_join(super::super::join::JoinAttach {
            toward_a: Some(JoinBed::new(8_000, reader_a)),
            toward_b: reader_b.map(|reader| JoinBed::new(8_000, reader)),
            epoch: generation.clone(),
            issued: 0,
            rejected: Arc::default(),
        });
        (writer, generation)
    }

    #[test]
    fn a_joined_call_delivers_what_the_target_hears_and_returns_without_gap_or_duplicate() {
        let mut call = ulaw_alaw_call();
        let delivery = intercept(&mut call, true);
        // Before the join: the other party's ingress, once.
        let _ = from(&mut call, B_SOURCE, 2, voice(1, 0x55));
        let before = drained(&delivery);
        assert_eq!(
            before
                .iter()
                .filter(|packet| packet.direction == PayloadDirection::ToTarget)
                .count(),
            1
        );
        let (_writer, _generation) = join(&mut call, true);
        let mut toward_a = Vec::new();
        call.tick(&mut toward_a, &mut Vec::new());
        let sent = from(&mut call, B_SOURCE, 2, voice(2, 0x55));
        let during = drained(&delivery);
        let to_target: Vec<_> = during
            .iter()
            .filter(|packet| packet.direction == PayloadDirection::ToTarget)
            .collect();
        assert_eq!(to_target.len(), 1, "exactly the one packet A was sent");
        assert_eq!(
            to_target[0].payload,
            sent[0].data.to_vec(),
            "byte for byte what A hears, the bot included"
        );
        assert_ne!(to_target[0].payload[12], 0x55, "never B's bare ingress");
        assert_eq!(to_target[0].source, addr(A_ENGINE));
        assert_eq!(to_target[0].destination, addr(A_SOURCE));

        assert!(matches!(
            call.end_join(0),
            super::super::split::DetachOutcome::Lifted
        ));
        let relayed = from(&mut call, B_SOURCE, 2, voice(3, 0x55));
        assert_eq!(relayed.len(), 1);
        let after = drained(&delivery);
        assert_eq!(
            after.len(),
            1,
            "B's ingress once, no egress copy: {after:?}"
        );
        assert_eq!(after[0].direction, PayloadDirection::ToTarget);
        assert_eq!(after[0].payload[12], 0x55);
    }

    #[test]
    fn a_bot_only_frame_reaches_the_target_once() {
        let mut call = ulaw_alaw_call();
        let delivery = intercept(&mut call, true);
        let (_writer, _generation) = join(&mut call, true);
        let mut sent = Vec::new();
        for _ in 0..10 {
            call.tick(&mut sent, &mut Vec::new());
        }
        let toward_target: Vec<_> = sent
            .iter()
            .filter(|packet| packet.endpoint == EndpointId(1))
            .collect();
        assert!(!toward_target.is_empty(), "the bot is sent to A");
        let delivered: Vec<_> = drained(&delivery)
            .into_iter()
            .filter(|packet| packet.direction == PayloadDirection::ToTarget)
            .collect();
        assert_eq!(delivered.len(), toward_target.len());
        for (delivered, sent) in delivered.iter().zip(&toward_target) {
            assert_eq!(delivered.payload, sent.data.to_vec());
        }
    }

    #[test]
    fn a_whisper_to_the_other_party_leaves_the_targets_delivery_on_the_ingress() {
        use siphon_rtp_media::bridge::join::{JoinBed, JoinPlayoutWriter};
        let mut call = ulaw_alaw_call();
        let delivery = intercept(&mut call, true);
        // Whispered to B only: A hears the plain relay, so A's delivery stays the ingress tap.
        let (mut writer, reader_b, _) = JoinPlayoutWriter::new(8_000, 8_000, None).expect("rate");
        writer.push_frame(&[3_000; 160]);
        call.attach_join(super::super::join::JoinAttach {
            toward_a: None,
            toward_b: Some(JoinBed::new(8_000, reader_b)),
            epoch: epoch(),
            issued: 0,
            rejected: Arc::default(),
        });
        let _ = from(&mut call, B_SOURCE, 2, voice(1, 0x55));
        let delivered = drained(&delivery);
        assert_eq!(delivered.len(), 1);
        assert_eq!(delivered[0].direction, PayloadDirection::ToTarget);
        assert_eq!(delivered[0].payload[12], 0x55, "B's ingress, as A hears it");
    }

    /// What the target B heard, as X3 delivered it, against what B was sent: the ms of the other
    /// party's audio delivered, by either source, and the egress frames delivered.
    struct Delivered {
        audio_ms: u64,
        egress_frames: Vec<Vec<u8>>,
        /// For each party packet (from 1), how many times its audio was delivered.
        coverage: Vec<u32>,
    }

    /// How a join ends in the middle of a frame.
    #[derive(Clone, Copy, Debug)]
    enum Ending {
        Detach,
        StaleThenCurrent,
        WriterGone,
    }

    /// A leg re-framing 20 ms packets into `ptime_ms` frames toward B, the target. The bot joins B
    /// after packet `attach_after` and ends after packet `end_after` (counted from 1, each in the
    /// middle of a frame); `packets` is a whole number of frames.
    fn boundary_case(ptime_ms: u8, attach_after: u32, end_after: u32, ending: Ending) -> Delivered {
        use siphon_rtp_media::bridge::join::{JoinBed, JoinPlayoutWriter};
        let ratio = u32::from(ptime_ms) / 20;
        let packets = 8 * ratio;
        let mut call = super::super::tests::ulaw_to_alaw_egress_ptime(ptime_ms);
        let delivery = intercept(&mut call, false);
        let frame = call.a_to_b.egress_frame_samples as usize;
        let (mut writer, reader, _) = JoinPlayoutWriter::new(8_000, 8_000, None).expect("rate");
        let mut reader = Some(reader);
        let mut writer_alive = true;
        let mut sent_to_b = Vec::new();
        for k in 1..=packets {
            if writer_alive {
                writer.push_frame(&[3_000; 160]);
            }
            let mut ticked = Vec::new();
            call.tick(&mut ticked, &mut Vec::new());
            sent_to_b.extend(ticked);
            sent_to_b.extend(from(&mut call, A_SOURCE, 1, voice(k as u16, k as u8)));
            if k == attach_after {
                call.attach_join(super::super::join::JoinAttach {
                    toward_a: None,
                    toward_b: reader
                        .take()
                        .map(|reader| JoinBed::for_frame(8_000, frame, reader)),
                    epoch: epoch(),
                    issued: 0,
                    rejected: Arc::default(),
                });
            }
            if k == end_after {
                match ending {
                    Ending::Detach => {
                        let _ = call.end_join(0);
                    }
                    Ending::StaleThenCurrent => {
                        let _ = call.end_join(7);
                        let _ = call.end_join(0);
                    }
                    Ending::WriterGone => {
                        writer_alive = false;
                        // The writer is dropped by the bot's task; the actor sees it on its tick.
                        let mut gone = JoinPlayoutWriter::new(8_000, 8_000, None).expect("rate").0;
                        std::mem::swap(&mut writer, &mut gone);
                        drop(gone);
                        let mut ticked = Vec::new();
                        call.tick(&mut ticked, &mut Vec::new());
                        sent_to_b.extend(ticked);
                    }
                }
            }
        }
        let sent_frames: Vec<Vec<u8>> = sent_to_b
            .iter()
            .filter(|packet| packet.endpoint == EndpointId(2))
            .map(|packet| packet.data.to_vec())
            .collect();
        let mut delivered = Delivered {
            audio_ms: 0,
            egress_frames: Vec::new(),
            coverage: vec![0; packets as usize + 1],
        };
        let first_sequence = sent_frames
            .first()
            .map_or(0, |frame| u16::from_be_bytes([frame[2], frame[3]]));
        for packet in drained(&delivery) {
            if packet.direction != PayloadDirection::ToTarget {
                continue;
            }
            if packet.payload[1] & 0x7f == 0 {
                // The other party's ingress packet: 20 ms of µ-law, numbered by its first byte.
                delivered.audio_ms += 20;
                delivered.coverage[usize::from(packet.payload[12])] += 1;
            } else {
                // A frame B was sent: one byte of A-law per 125 µs.
                delivered.audio_ms += (packet.payload.len() as u64 - 12) / 8;
                assert!(
                    sent_frames.contains(&packet.payload),
                    "an egress delivery is byte for byte a frame B was sent"
                );
                // Frame n of B's stream is the party's packets n * ratio + 1 ..= (n + 1) * ratio.
                let frame = usize::from(
                    u16::from_be_bytes([packet.payload[2], packet.payload[3]])
                        .wrapping_sub(first_sequence),
                );
                let first = frame * ratio as usize + 1;
                for times in &mut delivered.coverage[first..first + ratio as usize] {
                    *times += 1;
                }
                delivered.egress_frames.push(packet.payload);
            }
        }
        delivered
    }

    #[test]
    fn a_join_that_starts_or_ends_inside_a_frame_delivers_each_party_packet_exactly_once() {
        for ptime_ms in [40u8, 60] {
            let ratio = u32::from(ptime_ms) / 20;
            let total_ms = u64::from(8 * ratio) * 20;
            for ending in [Ending::Detach, Ending::StaleThenCurrent, Ending::WriterGone] {
                // Attach after the first packet of the second frame, end after the first of the fifth.
                let delivered = boundary_case(ptime_ms, ratio + 1, 4 * ratio + 1, ending);
                assert_eq!(
                    delivered.audio_ms, total_ms,
                    "ptime {ptime_ms}, {ending:?}: every ms of the other party's audio is delivered \
                     once, no gap and no duplicate"
                );
                assert!(
                    delivered.coverage[1..].iter().all(|&times| times == 1),
                    "ptime {ptime_ms}, {ending:?}: each party packet delivered once, got {:?}",
                    &delivered.coverage[1..]
                );
                let unique: std::collections::HashSet<_> = delivered.egress_frames.iter().collect();
                assert_eq!(unique.len(), delivered.egress_frames.len());
                assert!(
                    !delivered.egress_frames.is_empty(),
                    "ptime {ptime_ms}, {ending:?}: the joined stretch is delivered from the egress"
                );
            }
        }
    }

    /// Where in a pause a join changes.
    #[derive(Clone, Copy, Debug)]
    enum InPause {
        /// The bot joins the quiet party.
        Attach,
        /// The bot, joined before the party spoke, leaves.
        Detach,
    }

    /// The party sends packets `1..=stopped_after`, stops (a pause of 12 ticks, the join changing in
    /// it after two), and sends four more frames. Every packet is a distinct byte and the
    /// bot is quiet, so each unit of a frame B was sent says which packet it is. Returns how many
    /// times each packet reached the interception, by either source.
    fn pause_case(ptime_ms: u8, stopped_after: u32, change: InPause) -> Vec<u32> {
        use siphon_rtp_codec::g711::G711;
        use siphon_rtp_codec::{Decoder, Encoder};
        use siphon_rtp_media::bridge::join::{JoinBed, JoinPlayoutWriter};
        let ratio = u32::from(ptime_ms) / 20;
        // What the party sends once it resumes is whole frames, so nothing is stranded at the end.
        let packets = stopped_after + 4 * ratio;
        let mut call = super::super::tests::ulaw_to_alaw_egress_ptime(ptime_ms);
        let delivery = intercept(&mut call, false);
        let frame = call.a_to_b.egress_frame_samples as usize;
        let (_writer, reader, _) = JoinPlayoutWriter::new(8_000, 8_000, None).expect("rate");
        let mut reader = Some(reader);
        let mut attach = |call: &mut MediaCall| {
            call.attach_join(super::super::join::JoinAttach {
                toward_a: None,
                toward_b: reader
                    .take()
                    .map(|reader| JoinBed::for_frame(8_000, frame, reader)),
                epoch: epoch(),
                issued: 0,
                rejected: Arc::default(),
            });
        };
        if matches!(change, InPause::Detach) {
            attach(&mut call);
        }
        let mut sent_to_b = Vec::new();
        let schedule: Vec<Option<u32>> = (1..=stopped_after)
            .map(Some)
            .chain(std::iter::repeat_n(None, 12))
            .chain((stopped_after + 1..=packets).map(Some))
            .collect();
        for (step, packet) in schedule.iter().enumerate() {
            let mut ticked = Vec::new();
            call.tick(&mut ticked, &mut Vec::new());
            sent_to_b.extend(ticked);
            if let Some(k) = packet {
                sent_to_b.extend(from(
                    &mut call,
                    A_SOURCE,
                    1,
                    voice(*k as u16, (*k * 8) as u8),
                ));
            }
            if step == stopped_after as usize + 1 {
                match change {
                    InPause::Attach => attach(&mut call),
                    InPause::Detach => {
                        let _ = call.end_join(0);
                    }
                }
            }
        }
        // The A-law byte each packet of µ-law byte `k` is sent as.
        let sent_as = |k: u32| {
            let mut pcm = [0i16; 160];
            G711::ulaw()
                .decode(&[(k * 8) as u8; 160], &mut pcm)
                .expect("decode");
            let mut out = [0u8; 160];
            G711::alaw().encode(&pcm, &mut out).expect("encode");
            out[0]
        };
        let table: Vec<u8> = (0..=packets).map(sent_as).collect();
        let distinct: std::collections::HashSet<_> = table[1..].iter().collect();
        assert_eq!(
            distinct.len(),
            packets as usize,
            "each packet is told apart on the wire"
        );
        let sent_frames: Vec<Vec<u8>> = sent_to_b
            .iter()
            .filter(|packet| packet.endpoint == EndpointId(2))
            .map(|packet| packet.data.to_vec())
            .collect();
        let mut coverage = vec![0u32; packets as usize + 1];
        for packet in drained(&delivery) {
            if packet.direction != PayloadDirection::ToTarget {
                continue;
            }
            if packet.payload[1] & 0x7f == 0 {
                coverage[usize::from(packet.payload[12] / 8)] += 1;
            } else {
                assert!(
                    sent_frames.contains(&packet.payload),
                    "{change:?} at ptime {ptime_ms}: an egress delivery is byte for byte a frame B \
                     was sent"
                );
                for unit in packet.payload[12..].chunks(160) {
                    if let Some(k) = (1..=packets).find(|k| table[*k as usize] == unit[0]) {
                        coverage[k as usize] += 1;
                    }
                }
            }
        }
        coverage
    }

    /// A party that stops in the middle of a frame leaves it stranded in the repacketizer. The join
    /// changing in that pause must not deliver the stranded packets twice (the ingress copy, then the
    /// frame they go out in) or not at all.
    #[test]
    fn a_join_that_changes_in_a_pause_after_a_half_frame_delivers_each_packet_once() {
        for ptime_ms in [40u8, 60] {
            let ratio = u32::from(ptime_ms) / 20;
            for stopped_after in [ratio + 1, 3 * ratio - 1] {
                for change in [InPause::Attach, InPause::Detach] {
                    let coverage = pause_case(ptime_ms, stopped_after, change);
                    assert!(
                        coverage[1..].iter().all(|&times| times == 1),
                        "ptime {ptime_ms}, stopped after {stopped_after}, {change:?}: each party \
                         packet delivered once, got {:?}",
                        &coverage[1..]
                    );
                }
            }
        }
    }
}
