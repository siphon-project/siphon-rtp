//! A crypto-bridged call's plaintext taps: their decoders, and taking them off again wherever they
//! are now.
//!
//! A tee or a decoded recording on a crypto bridge puts a tap on each bridge flow it decodes, and
//! spawns a decoder for it. The tap does not stay put: holding the call in the decoding actor (a WS
//! split, `hold_in_userspace`) moves each flow's taps into the actor (`DtlsBridge::hold`,
//! `SrtpBridge::hold`), and releasing it hands them back. A removal that asked only the bridge found
//! nothing while the call was held, and a decoder that ended only once every sender of its tap was
//! gone was then awaited for ever: a `delete` never answered, and the call's actor, bridge state and
//! sockets were never released.
//!
//! So a removal does three things. It takes the tap off the bridge and, confirmed, off the actor,
//! which stops the copying where the tap is. And it **stops the decoder** outright, whoever still
//! holds a sender: the decoder drains what is queued and drops its receiver. That last step is what
//! makes a removal final. A tap in transit between owners (the release has registered the bridge's
//! flows and is waiting for the actor's surrender, which already left the registry) is missed by
//! the first two and handed back afterwards, by any client's command on a scoped call, since
//! commands are serialized per connection and not per call. Handed back, it is a dead sender: it
//! delivers nothing, and the set it lands in drops it ([`crate::plain_tap::PlainTaps::live`] at
//! every hand-over, `prune_closed` when an offer finds it). Recording the removed tags instead
//! would need the record consulted at every hand-over, held under each owner's own lock, and kept
//! for the life of the call; killing the consumer needs none of that.

use std::time::Duration;

use siphon_rtp_datapath::{Datapath, EndpointId};
use siphon_rtp_media::bridge::tee::WsTeeSink;

use crate::media_pipeline::{ConfirmError, MediaControl};

use super::super::Engine;

/// How long a removal waits for a tap's decoder to finish once it is told to stop. A decoder drains
/// at most [`super::BRIDGE_TAP_QUEUE`] packets and exits, so this bound is only reached by a decoder
/// that does not get to run.
pub(in crate::engine) const TAP_DECODER_CLOSE_TIMEOUT: Duration = Duration::from_secs(2);

/// One bridged tap: the endpoint whose plaintext it copies and the task decoding it. Dropping it
/// stops the decoder, which drains what it has queued and exits.
pub(in crate::engine) struct BridgeTap {
    endpoint: EndpointId,
    task: tokio::task::JoinHandle<()>,
    /// Dropped (or sent) to stop the decoder whoever still holds a sender of its tap.
    stop: tokio::sync::oneshot::Sender<()>,
}

impl BridgeTap {
    /// Start decoding `packets`, the copies of `endpoint`'s plaintext, into `sink`.
    pub(in crate::engine) fn spawn(
        endpoint: EndpointId,
        packets: flume::Receiver<bytes::Bytes>,
        decoder: Box<dyn siphon_rtp_codec::Decoder>,
        payload_type: u8,
        sink: WsTeeSink,
    ) -> Self {
        let (stop, stopped) = tokio::sync::oneshot::channel();
        let task = tokio::spawn(run_bridge_tap_decoder(
            packets,
            stopped,
            TapDecoder::new(decoder, payload_type, sink),
        ));
        Self {
            endpoint,
            task,
            stop,
        }
    }
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Remove the plaintext taps labelled `tag` from `call_id`, on the bridge and in the media actor,
    /// then stop each decoder in `taps` and wait for it, each no longer than
    /// [`TAP_DECODER_CLOSE_TIMEOUT`].
    ///
    /// The actor's removal is confirmed ([`crate::media_pipeline::MediaRegistry::control_confirmed`])
    /// rather than sent with `try_send`, which can lose it on a full mailbox and leave the tap live.
    pub(in crate::engine) async fn remove_bridge_taps(
        &self,
        call_id: &str,
        tag: &str,
        taps: Vec<BridgeTap>,
    ) {
        if taps.is_empty() {
            return;
        }
        for tap in &taps {
            self.bridge.remove_plain_tap(tap.endpoint, tag);
        }
        self.remove_held_plain_tap(call_id, tag).await;
        for tap in taps {
            let _ = tap.stop.send(());
            settle_tap_decoder(tap.task, call_id, tag).await;
        }
    }

    /// Remove the plaintext taps labelled `tag` from the call's media actor, where a hold moved
    /// them. Nothing to do when the call has no actor.
    async fn remove_held_plain_tap(&self, call_id: &str, tag: &str) {
        let removal = vec![MediaControl::RemovePlainTap {
            tag: tag.to_string(),
        }];
        match self.media.control_confirmed(call_id, removal).await {
            Ok(()) | Err(ConfirmError::NoActor | ConfirmError::Gone) => {}
            Err(error) => tracing::error!(
                target: "siphon_rtp::media",
                call_id,
                tag,
                %error,
                "the media actor did not confirm the removal of a plaintext tap"
            ),
        }
    }
}

/// Wait for a stopped tap's decoder, but not past [`TAP_DECODER_CLOSE_TIMEOUT`]. Past it the decoder
/// is aborted: that drops its sink, so the recording or tee it fed can still close, and the teardown
/// goes on. Never silent: the abort is an error, because the decoder's last audio is lost.
async fn settle_tap_decoder(mut task: tokio::task::JoinHandle<()>, call_id: &str, tag: &str) {
    if tokio::time::timeout(TAP_DECODER_CLOSE_TIMEOUT, &mut task)
        .await
        .is_ok()
    {
        return;
    }
    task.abort();
    tracing::error!(
        target: "siphon_rtp::media",
        call_id,
        tag,
        "a bridged tap's decoder did not finish after it was stopped; aborted it"
    );
    let _ = tokio::time::timeout(TAP_DECODER_CLOSE_TIMEOUT, task).await;
}

/// A tap's decode state: the leg's decoder, the one payload type it takes, and where the audio goes.
struct TapDecoder {
    decoder: Box<dyn siphon_rtp_codec::Decoder>,
    payload_type: u8,
    sink: WsTeeSink,
    channels: u8,
    /// Interleaved 48 kHz × 120 ms stereo: the largest frame any supported decoder produces.
    decoded: Vec<i16>,
    decoded_ssrc: Option<u32>,
}

impl TapDecoder {
    fn new(decoder: Box<dyn siphon_rtp_codec::Decoder>, payload_type: u8, sink: WsTeeSink) -> Self {
        let channels = decoder.params().channels.max(1);
        Self {
            decoder,
            payload_type,
            sink,
            channels,
            decoded: vec![0i16; 48 * 120 * 2],
            decoded_ssrc: None,
        }
    }

    /// Decode one datagram into the sink. Only the leg's audio payload type is decoded:
    /// telephone-events and comfort noise are not audio to tap.
    fn decode(&mut self, packet: &[u8]) {
        use siphon_rtp_media::fanout::MediaSink;
        let Ok(parsed) = siphon_rtp_media::rtp::RtpPacket::parse(packet) else {
            return;
        };
        if parsed.payload_type != self.payload_type {
            return;
        }
        // RFC 3550 §8.2: a new SSRC is a new stream; none of its timestamps repeats the old one's.
        if self.decoded_ssrc.is_some_and(|ssrc| ssrc != parsed.ssrc) {
            self.decoder.restart_repeat_tracking();
        }
        self.decoded_ssrc = Some(parsed.ssrc);
        match self
            .decoder
            .decode_at(parsed.timestamp, parsed.payload, &mut self.decoded)
        {
            // every frame was already decoded from an earlier payload that carried it again
            Ok(0) if self.decoder.last_skipped_ticks() > 0 => {}
            Ok(samples) => {
                let mono =
                    siphon_rtp_codec::downmix_to_mono(&mut self.decoded[..samples], self.channels);
                self.sink.write_pcm(&self.decoded[..mono]);
            }
            Err(error) => {
                tracing::debug!(%error, "bridged tap dropped an undecodable frame");
                self.sink.frame_undecodable();
            }
        }
    }
}

/// Decode a crypto bridge's plaintext RTP for a tee or a decoded recording. The bridge relays without
/// decoding, so this is the consumer's own decode of the leg and costs the relay nothing. Each packet
/// is decoded as it arrives, as the pipeline's fan-out does; a lost packet is a gap.
///
/// Ends when told to stop (or its [`BridgeTap`] is dropped), after decoding what is already queued,
/// or when every sender of its tap is gone. Either way the receiver goes with it, so a sender still
/// held anywhere is dead from then on.
async fn run_bridge_tap_decoder(
    packets: flume::Receiver<bytes::Bytes>,
    mut stop: tokio::sync::oneshot::Receiver<()>,
    mut tap: TapDecoder,
) {
    use siphon_rtp_media::fanout::MediaSink;
    loop {
        tokio::select! {
            // The stop first, so a decoder kept busy by a steady feed still sees it.
            biased;
            _ = &mut stop => {
                for packet in packets.drain() {
                    tap.decode(&packet);
                }
                break;
            }
            // flume's receive is cancellation-safe: losing the race to the stop takes nothing.
            packet = packets.recv_async() => match packet {
                Ok(packet) => tap.decode(&packet),
                Err(_) => break,
            },
        }
    }
    drop(packets);
    tap.sink.finish();
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A 20 ms PCMU packet (RFC 3551 payload type 0) of `byte`.
    fn pcmu(sequence: u16, byte: u8) -> bytes::Bytes {
        let mut packet = vec![0x80, 0x00];
        packet.extend_from_slice(&sequence.to_be_bytes());
        packet.extend_from_slice(&(u32::from(sequence) * 160).to_be_bytes());
        packet.extend_from_slice(&0x0A0A_0A0Au32.to_be_bytes());
        packet.extend_from_slice(&[byte; 160]);
        bytes::Bytes::from(packet)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stopped_decoder_drains_its_queue_and_leaves_every_other_sender_dead() {
        use siphon_rtp_media::bridge::protocol::{Encoding, Endianness, MediaFormat};
        use siphon_rtp_media::bridge::tee::{plan_ws_tee, TeeChannel};
        let plan = plan_ws_tee(
            MediaFormat {
                encoding: Encoding::L16,
                sample_rate: 8_000,
                channels: 1,
                bit_depth: 16,
                endianness: Endianness::Little,
                ptime: 20,
            },
            false,
            false,
        );
        let sink = WsTeeSink::new(TeeChannel::Caller, plan.mixer.clone(), "rec-1", None);
        let (on_the_bridge, packets) = flume::bounded(8);
        // The copy a hand-over put back somewhere the removal did not look.
        let handed_back = on_the_bridge.clone();
        let tap = BridgeTap::spawn(
            EndpointId(7),
            packets,
            Box::new(siphon_rtp_codec::g711::G711::ulaw()),
            0,
            sink,
        );
        // Queued, never yet read: the stop must still decode them.
        for sequence in 0..3 {
            on_the_bridge
                .try_send(pcmu(sequence, 0x10))
                .expect("queued");
        }
        let BridgeTap { task, stop, .. } = tap;
        stop.send(()).expect("the decoder is running");
        tokio::time::timeout(TAP_DECODER_CLOSE_TIMEOUT, task)
            .await
            .expect("a stopped decoder ends although senders are held")
            .expect("it did not panic");
        assert!(
            handed_back.is_disconnected(),
            "a sender anywhere else is dead now: it can deliver nothing"
        );
        drop(plan.mixer);
        let frames = plan.frames.try_iter().count();
        assert!(
            frames >= 3,
            "the queued audio was decoded first: {frames} frames"
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_decoder_whose_tap_is_gone_is_awaited_to_its_end() {
        let (sender, packets) = flume::bounded::<bytes::Bytes>(1);
        let task = tokio::spawn(async move { while packets.recv_async().await.is_ok() {} });
        drop(sender);
        settle_tap_decoder(task, "call-1", "rec-1").await;
    }

    #[tokio::test(start_paused = true)]
    async fn a_decoder_still_running_is_aborted_after_the_bound_and_drops_what_it_held() {
        let (sender, packets) = flume::bounded::<bytes::Bytes>(1);
        let (held, sink) = flume::bounded::<()>(1);
        let task = tokio::spawn(async move {
            let _sink = held;
            while packets.recv_async().await.is_ok() {}
        });
        let started = tokio::time::Instant::now();
        settle_tap_decoder(task, "call-1", "rec-1").await;
        assert!(started.elapsed() >= TAP_DECODER_CLOSE_TIMEOUT);
        assert!(
            sink.is_disconnected(),
            "the aborted decoder dropped its sink, so what it fed can close"
        );
        drop(sender);
    }
}
