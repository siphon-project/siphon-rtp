//! One negotiated EVS stream as the engine's [`Decoder`]: an RTP payload in, PCM out. The other
//! direction is [`EvsRtpEncoder`] (in [`encoder`]), built by [`crate::factory::encoder_for`].
//!
//! # What a received frame becomes
//!
//! Every frame of a payload yields 20 ms of PCM, and the decoder is told what the sender said:
//!
//! - A speech frame is decoded, whatever its bit rate or mode, and a switch between the EVS primary
//!   and the AMR-WB interoperable modes needs nothing from the caller.
//! - An AMR-WB IO frame with its `Q` bit clear is damaged in transit, and concealed.
//! - SPEECH_LOST and NO_DATA are concealed, or, inside a silence period, comfort noise goes on
//!   (TS 26.445 A.2.2, TS 26.442 `read_indices_mime`).
//! - A SID frame starts or updates comfort noise.
//!
//! A payload that is not EVS (see [`super::rtp::PayloadError`]) is an error and no audio, and does not disturb
//! the decoder.

use super::com::bitstream_rtp::ReceivedFrame;
use super::decoder::EvsDecoder;
use super::error::EvsError;
use super::rtp::{Cmr, FrameType, Packet};
use crate::evs_fmtp::EvsParams;
use crate::{CodecError, CodecParams, Decoder};

pub use encoder::EvsRtpEncoder;

pub mod encoder;

/// Samples of one 20 ms EVS frame at 8, 16, 32 and 48 kHz are 160, 320, 640 and 960.
const FRAME_MS: u8 = 20;

/// The most speech bits one frame has, 128 kbit/s for 20 ms.
const MAX_FRAME_BITS: usize = 2560;

/// RTP timestamp ticks of one frame: 20 ms at the 16000 Hz clock of `EVS/16000` (TS 26.445 A.3).
const FRAME_TICKS: u32 = 320;

/// How far behind the decoded stream a payload may start and still be read as a repeat of frames
/// already decoded: one second. Our own limit: the registration leaves the repeat distance to the
/// peer's `max-red` (RFC 4867 §8.1), which may be absent (no limit), and a timestamp further back
/// than a second is a stream that restarted, which must be decoded, not discarded.
const REPEAT_WINDOW_TICKS: u32 = 50 * FRAME_TICKS;

/// An EVS decoder for one negotiated stream.
pub struct EvsRtpDecoder {
    decoder: EvsDecoder,
    params: CodecParams,
    header_full_only: bool,
    last_cmr: Option<Cmr>,
    /// The RTP timestamp of the frame that follows the last one decoded by [`Decoder::decode_at`]:
    /// the frames before it are already in the decoder's state.
    next_timestamp: Option<u32>,
    /// Ticks of the leading frames the last `decode_at` skipped.
    skipped_ticks: u32,
}

impl EvsRtpDecoder {
    /// A decoder for a stream negotiated with `params` (the peer's `a=fmtp`) and `ptime_ms`.
    ///
    /// The output rate is the one that carries the widest bandwidth the peer may send
    /// ([`EvsParams::send_bandwidth_ceiling`]): 48 kHz with no `bw` at all, because the
    /// registration's default is every bandwidth. A narrower stream is decoded at a lower rate,
    /// which is cheaper downstream and loses nothing.
    ///
    /// # Errors
    /// [`CodecError::Unsupported`] for a configuration the engine does not carry
    /// ([`EvsParams::unsupported`]).
    pub fn negotiated(params: &EvsParams, ptime_ms: u8) -> Result<Self, CodecError> {
        if let Some(reason) = params.unsupported() {
            return Err(CodecError::Unsupported(reason));
        }
        let rate = params.send_bandwidth_ceiling().sample_rate_hz();
        let decoder = EvsDecoder::new_streaming(rate).map_err(codec_error)?;
        // frames are 20 ms: a ptime that is not a multiple of that is the nearest below, at least one
        let frames = (ptime_ms / FRAME_MS).max(1);
        Ok(Self {
            decoder,
            params: CodecParams {
                sample_rate_hz: rate,
                channels: 1,
                ptime_ms: frames * FRAME_MS,
            },
            header_full_only: params.header_full_only(),
            last_cmr: None,
            next_timestamp: None,
            skipped_ticks: 0,
        })
    }

    /// The codec mode request in the last payload decoded, `None` if it had none. It is addressed
    /// to the encoder of the stream sent back ([`EvsRtpEncoder::request_cmr`]).
    #[must_use]
    pub fn last_cmr(&self) -> Option<Cmr> {
        self.last_cmr
    }

    /// Samples of one 20 ms frame at the stream's output rate.
    fn frame_len(&self) -> usize {
        self.decoder.frame_samples()
    }

    /// Replace a decoder that failed: after an error the reference decoder must be discarded, and
    /// the next packet then starts a fresh stream rather than running on corrupt state.
    fn reset(&mut self) {
        if let Ok(decoder) = EvsDecoder::new_streaming(self.params.sample_rate_hz) {
            self.decoder = decoder;
        }
        self.next_timestamp = None;
    }

    /// How many leading frames of a payload of `frames` frames starting at `rtp_timestamp` the
    /// decoder already has, because a later packet repeats them.
    ///
    /// The registration refers to RFC 4867 for `max-red`: a peer that declares it may send a frame
    /// again in a later packet, as an ordinary frame of that packet, and the RTP timestamp is that
    /// of the packet's first frame (RFC 3550 §5.1), so frame `k` is at `timestamp + k * 320`. A
    /// frame is a repeat when it ends at or before the end of what was decoded. Everything else
    /// (ahead of the stream, a gap, a wrap of the 32-bit range, or more than
    /// [`REPEAT_WINDOW_TICKS`] behind it) is new.
    fn repeated_frames(&self, rtp_timestamp: u32, frames: usize) -> usize {
        let Some(next) = self.next_timestamp else {
            return 0;
        };
        let behind = next.wrapping_sub(rtp_timestamp);
        if behind == 0 || behind > REPEAT_WINDOW_TICKS {
            return 0;
        }
        ((behind / FRAME_TICKS) as usize).min(frames)
    }

    /// Decode the frames of `packet` after the first `skip`, into the start of `out`.
    fn decode_frames(
        &mut self,
        packet: &Packet<'_>,
        skip: usize,
        out: &mut [i16],
    ) -> Result<usize, CodecError> {
        let frame_len = self.frame_len();
        let needed = (packet.frame_count() - skip) * frame_len;
        let have = out.len();
        let out = out
            .get_mut(..needed)
            .ok_or(CodecError::OutputTooSmall { needed, have })?;
        let mut bits = [0u8; MAX_FRAME_BITS];
        for (frame, pcm) in packet.frames().skip(skip).zip(out.chunks_mut(frame_len)) {
            let count = frame.decoder_bits(&mut bits);
            let received = ReceivedFrame {
                amr_wb_io: frame.frame_type.is_amr_wb_io(),
                frame_type_index: frame.frame_type.frame_type_index(),
                quality_ok: frame.quality_ok,
                speech_lost: matches!(frame.frame_type, FrameType::SpeechLost { .. }),
                no_data: matches!(frame.frame_type, FrameType::NoData { .. }),
                sid_update: frame.sid_update(),
                bits: &bits[..count],
            };
            if let Err(error) = self.decoder.decode_received(&received, pcm) {
                self.reset();
                return Err(codec_error(error));
            }
        }
        Ok(needed)
    }
}

fn codec_error(error: EvsError) -> CodecError {
    match error {
        EvsError::Malformed(reason) => CodecError::Malformed(reason),
        EvsError::OutputTooSmall { needed, have } => CodecError::OutputTooSmall { needed, have },
    }
}

impl Decoder for EvsRtpDecoder {
    fn params(&self) -> CodecParams {
        self.params
    }

    fn frame_samples(&self) -> usize {
        self.params.frame_samples()
    }

    /// 16000 Hz whatever the output rate: the RTP clock of `EVS/16000` (TS 26.445 A.3) does not
    /// follow the bandwidth the decoder is run at.
    fn rtp_clock_rate_hz(&self) -> u32 {
        crate::factory::EVS_CLOCK_RATE_HZ
    }

    /// The header-full CMR octet (`H` bit included) of the last payload decoded, for the opposite
    /// direction's [`crate::Encoder::request_mode`]; `None` when it had no CMR, "no request", or the
    /// compact format's 3-bit field, which is not interpreted ([`Cmr::AmrWbIoCompact`]).
    fn last_mode_request(&self) -> Option<u8> {
        match self.last_cmr? {
            Cmr::NoRequest | Cmr::AmrWbIoCompact(_) | Cmr::Unassigned(_) => None,
            request => request.to_octet(),
        }
    }

    /// 3GPP TS 26.445 Annex A.2: every frame of the payload is a SID or NO_DATA frame, told by the
    /// payload size in the compact format (A.2.1.3: the 48-bit primary SID) and by the frame type
    /// of each table-of-contents entry in the header-full format (A.2.2: the primary and the
    /// AMR-WB IO SID, `FT` 15). A payload with one speech frame is speech.
    fn is_silence_payload(&self, payload: &[u8]) -> bool {
        Packet::parse(payload, self.header_full_only).is_ok_and(|packet| {
            packet.frames().all(|frame| {
                matches!(
                    frame.frame_type,
                    FrameType::PrimarySid | FrameType::AmrWbIoSid | FrameType::NoData { .. }
                )
            })
        })
    }

    fn last_skipped_ticks(&self) -> u32 {
        self.skipped_ticks
    }

    fn restart_repeat_tracking(&mut self) {
        self.next_timestamp = None;
        self.skipped_ticks = 0;
    }

    /// Decode one EVS RTP payload in either format, every frame it carries.
    fn decode(&mut self, payload: &[u8], out: &mut [i16]) -> Result<usize, CodecError> {
        let packet = Packet::parse(payload, self.header_full_only).map_err(CodecError::from)?;
        self.last_cmr = packet.cmr();
        self.skipped_ticks = 0;
        self.decode_frames(&packet, 0, out)
    }

    /// [`Self::decode`] that decodes a frame once however many packets carry it: the frames of a
    /// payload that a packet before it already carried are skipped (see
    /// `EvsRtpDecoder::repeated_frames`), and a payload with nothing new gives 0 values and leaves
    /// the codec mode request of the last new payload standing.
    fn decode_at(
        &mut self,
        rtp_timestamp: u32,
        payload: &[u8],
        out: &mut [i16],
    ) -> Result<usize, CodecError> {
        let packet = Packet::parse(payload, self.header_full_only).map_err(CodecError::from)?;
        let frames = packet.frame_count();
        let skip = self.repeated_frames(rtp_timestamp, frames);
        self.skipped_ticks = skip as u32 * FRAME_TICKS;
        if skip == frames {
            return Ok(0);
        }
        self.last_cmr = packet.cmr();
        let written = self.decode_frames(&packet, skip, out)?;
        let end = rtp_timestamp.wrapping_add(frames as u32 * FRAME_TICKS);
        self.next_timestamp = Some(end);
        Ok(written)
    }

    /// Conceal one lost packet: one SPEECH_LOST frame per 20 ms of the packetization interval.
    /// In a silence period the decoder keeps producing comfort noise instead.
    fn conceal(&mut self, out: &mut [i16]) -> Result<usize, CodecError> {
        let frame_len = self.frame_len();
        let needed = self.params.frame_samples();
        let have = out.len();
        let out = out
            .get_mut(..needed)
            .ok_or(CodecError::OutputTooSmall { needed, have })?;
        for pcm in out.chunks_mut(frame_len) {
            let lost = ReceivedFrame {
                amr_wb_io: self.decoder.is_amr_wb_io(),
                frame_type_index: 14,
                quality_ok: true,
                speech_lost: true,
                no_data: false,
                sid_update: None,
                bits: &[],
            };
            if let Err(error) = self.decoder.decode_received(&lost, pcm) {
                self.reset();
                return Err(codec_error(error));
            }
        }
        // the lost packet's time is passed: a later repeat of its frames is not one to skip
        if let Some(next) = self.next_timestamp {
            let frames = (needed / frame_len) as u32;
            self.next_timestamp = Some(next.wrapping_add(frames * FRAME_TICKS));
        }
        Ok(needed)
    }
}

#[cfg(test)]
mod tests;
