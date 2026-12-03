//! One negotiated EVS stream as the engine's [`Encoder`]: PCM in, one RTP payload out per
//! packetization interval, in either payload format of TS 26.445 Annex A.
//!
//! The codec is the bit-exact port of the TS 26.442 encoder ([`crate::evs::enc`]); this module is
//! `encoder.c`'s frame loop (how the reference sets the bit rate, bandwidth, channel-aware mode and
//! AMR-WB IO mode before each frame) driven by the peer's `a=fmtp` ([`SendConfig`]) and its codec
//! mode requests, plus the payload writer ([`crate::evs::rtp::pack`]).
//!
//! # From the peer's parameters to the encoder
//!
//! | parameter | what it does here |
//! |---|---|
//! | `br-recv` / `br` | the range the send bit rate is clamped to, also for a CMR |
//! | `bw-recv` / `bw` | the widest bandwidth coded, and the input sampling rate (8, 16, 32, 48 kHz); the narrowest is a floor the coded bandwidth never drops below, even for narrowband input |
//! | `dtx-recv` / `dtx` | the reference encoder's DTX (SID updates, NO_DATA between them) |
//! | `ch-aw-recv` | channel-aware mode at 13.2 kbit/s from the start (2, 3, 5, 7), or only on a CMR (0), or never (-1) |
//! | `hf-only` | every payload header-full and unpadded (A.2.3.2) |
//! | `cmr` | -1 no CMR octet and requests ignored, 1 a CMR octet in every payload |
//! | `evs-mode-switch`, `mode-set` | start in the AMR-WB IO mode, among those modes, and follow CMRs between it and the primary mode |
//!
//! `max-red` (RFC 4867) bounds how long after its first transmission a frame may be sent again;
//! this encoder never sends a frame twice (the channel-aware partial copy is part of the next
//! frame's own bits), which satisfies any value. `br-send` and `bw-send` describe the peer's
//! sending, which is the decoder's side. See [`SendConfig::from_params`] for what is refused.
//!
//! # DTX and the payload
//!
//! A frame the encoder does not send (NO_DATA) is not sent: a packet whose frames are all NO_DATA
//! is not produced, [`Encoder::encode`] returns 0 octets for it, as the G.729 encoder does for a
//! frame Annex B leaves out. In a packet of several frames a NO_DATA frame keeps its table of
//! contents entry so the other frames stay at their place in time (A.2.2).

use super::super::com::bitstream::{indices_to_serial, write_indices};
use super::super::enc::amr_wb_enc::amr_wb_enc;
use super::super::enc::enc_gen_voic_rf::reset_rf_indices;
use super::super::enc::evs_enc::{evs_enc, EvsEncWorkspace};
use super::super::enc::init_enc::init_encoder;
use super::super::enc::state::EncoderState;
use super::super::rtp::cmr::Cmr;
use super::super::rtp::pack::{write_payload, FrameToWrite, PayloadStyle, COMPACT_IO_NO_REQUEST};
use super::super::rtp::payload::{FrameType, MAX_FRAMES_PER_PACKET};
use super::super::rtp::send::{bandwidth_for_rate, CmrPolicy, SendCoding, SendConfig, SendMode};
use crate::evs::cnst::{ACELP_13K20, ACELP_24K40, FIXED_SID_RATE, MODE1, MODE2, NB, WB};
use crate::evs_fmtp::{EvsBandwidth, EvsParams};
use crate::{CodecError, CodecParams, Encoder};

/// Samples of a 20 ms EVS frame are 160, 320, 640 and 960 at 8, 16, 32 and 48 kHz.
const FRAME_MS: u8 = 20;

/// The most octets one frame occupies in storage form: the table-of-contents octet and 2560 bits.
const STAGED_OCTETS: usize = 1 + 320;

/// The AMR-WB IO bit rate of modes 0 to 8, in bit/s.
const IO_RATES: [i32; 9] = [6600, 8850, 12650, 14250, 15850, 18250, 19850, 23050, 23850];

/// `ACELP_5k90`: the source-controlled VBR mode, signalled to the codec as 7.2 kbit/s plus a flag.
const SC_VBR_RATE: u32 = 5_900;

/// `ACELP_7k20`.
const RATE_7K20: i32 = 7_200;

fn bandwidth_index(bandwidth: EvsBandwidth) -> i16 {
    match bandwidth {
        EvsBandwidth::Narrowband => NB,
        EvsBandwidth::Wideband => WB,
        EvsBandwidth::SuperWideband => crate::evs::cnst::SWB,
        EvsBandwidth::Fullband => crate::evs::cnst::FB,
    }
}

/// The codec mode of a primary bit rate (`io_ini_enc_fx`, `read_next_brate_fx`).
fn codec_mode_of(total_brate: i32) -> i16 {
    match total_brate {
        9600 | 16400 | 24400 | 48000 | 96000 | 128000 => MODE2,
        _ => MODE1,
    }
}

/// An EVS encoder for one negotiated stream.
pub struct EvsRtpEncoder {
    state: Box<EncoderState>,
    workspace: Box<EvsEncWorkspace>,
    config: SendConfig,
    mode: SendMode,
    params: CodecParams,
    frames_per_packet: usize,
    input_bandwidth: EvsBandwidth,
    /// `Opt_RF_ON_loc` and `rf_fec_offset_loc` of `encoder.c`: the channel-aware setting the
    /// stream wants, before the per-frame rules (13.2 kbit/s, wideband or wider) are applied.
    rf_wanted: bool,
    rf_offset_wanted: i16,
    /// The CMR octet this side asks the peer for in its payloads (`H` bit not included).
    outgoing_request: Option<u8>,
    staged: Box<[[u8; STAGED_OCTETS]; MAX_FRAMES_PER_PACKET]>,
    staged_types: [FrameType; MAX_FRAMES_PER_PACKET],
    serial: Box<[u8; 336]>,
}

impl EvsRtpEncoder {
    /// An encoder for a stream negotiated with `params` (the peer's `a=fmtp`) and `ptime_ms`.
    ///
    /// The input rate is the one that carries the widest bandwidth the peer accepts
    /// ([`SendConfig::bandwidth_ceiling`]); a ptime that is not a multiple of 20 ms is the nearest
    /// below, at least one frame and at most [`MAX_FRAMES_PER_PACKET`].
    ///
    /// # Errors
    /// [`CodecError::Unsupported`] for a configuration the encoder cannot honour
    /// ([`EvsParams::unsupported`], [`SendConfig::from_params`]).
    pub fn negotiated(params: &EvsParams, ptime_ms: u8) -> Result<Self, CodecError> {
        if let Some(reason) = params.unsupported() {
            return Err(CodecError::Unsupported(reason));
        }
        let config = SendConfig::from_params(params).map_err(CodecError::Unsupported)?;
        let rate = config.bandwidth_ceiling.sample_rate_hz();
        let frames_per_packet =
            usize::from((ptime_ms / FRAME_MS).max(1)).min(MAX_FRAMES_PER_PACKET);
        let input_bandwidth = bandwidth_for_rate(rate);
        let mode = config.initial;
        let (rf_wanted, rf_offset_wanted) = rf_of(mode);
        Ok(Self {
            state: build_state(&config, mode, rate, input_bandwidth),
            workspace: EvsEncWorkspace::new(),
            config,
            mode,
            params: CodecParams {
                sample_rate_hz: rate,
                channels: 1,
                ptime_ms: u8::try_from(frames_per_packet * usize::from(FRAME_MS))
                    .unwrap_or(FRAME_MS),
            },
            frames_per_packet,
            input_bandwidth,
            rf_wanted,
            rf_offset_wanted,
            outgoing_request: None,
            staged: Box::new([[0; STAGED_OCTETS]; MAX_FRAMES_PER_PACKET]),
            staged_types: [FrameType::NoData { amr_wb_io: false }; MAX_FRAMES_PER_PACKET],
            serial: Box::new([0; 336]),
        })
    }

    /// The mode the encoder is running in.
    #[must_use]
    pub fn send_mode(&self) -> SendMode {
        self.mode
    }

    /// What the peer's parameters let this encoder send.
    #[must_use]
    pub fn send_config(&self) -> &SendConfig {
        &self.config
    }

    /// Act on a codec mode request the peer sent (TS 26.445 A.2.2.1.1), from the next frame on.
    /// The request is clamped to the peer's `br`, `bw` and `mode-set`, and ignored when the
    /// stream cannot follow it ([`SendConfig::mode_for_request`]). Returns whether the mode
    /// changed.
    pub fn request_cmr(&mut self, request: Cmr) -> bool {
        match self.config.mode_for_request(request) {
            Some(mode) if mode != self.mode => {
                self.set_mode(mode);
                true
            }
            _ => false,
        }
    }

    fn set_mode(&mut self, mode: SendMode) {
        (self.rf_wanted, self.rf_offset_wanted) = rf_of(mode);
        if let Some(setting) = mode.channel_aware {
            self.state.rf_fec_indicator = i16::from(setting.high_criticality);
        }
        self.mode = mode;
    }

    /// Ask the peer for a mode: the CMR goes into the payloads from the next packet until it is
    /// replaced or withdrawn with `None`. Returns `false` and does nothing when the `cmr`
    /// parameter disabled the field, or the request has no octet ([`Cmr::to_octet`]).
    pub fn set_outgoing_request(&mut self, request: Option<Cmr>) -> bool {
        if self.config.cmr_policy == CmrPolicy::Disabled {
            return false;
        }
        match request {
            None => {
                self.outgoing_request = None;
                true
            }
            Some(request) => match request.to_octet() {
                Some(octet) => {
                    self.outgoing_request = Some(octet);
                    true
                }
                None => false,
            },
        }
    }

    /// The per-frame steps of `encoder.c` before it calls the encoder: the mode's rate and
    /// bandwidth, the channel-aware rules and the 24.4 kbit/s limit of narrowband and 8 kHz.
    fn prepare(&mut self) {
        let floor = self.config.bandwidth_floor;
        let st = &mut *self.state;
        apply_mode(st, self.mode, self.input_bandwidth, floor);
        let acelp_13k20 = i32::from(ACELP_13K20);
        if let Some(setting) = self.mode.channel_aware {
            st.rf_fec_indicator = i16::from(setting.high_criticality);
            st.rf_fec_offset = i16::from(setting.offset);
        }
        if (st.opt_rf_on != 0
            && (st.total_brate != acelp_13k20 || st.input_fs == 8000 || st.max_bwidth == NB))
            || st.rf_fec_offset == 0
        {
            if st.total_brate == acelp_13k20 {
                st.codec_mode = MODE1;
                reset_rf_indices(st);
            }
            st.opt_rf_on = 0;
            st.rf_fec_offset = 0;
        }
        if self.rf_wanted
            && self.rf_offset_wanted != 0
            && st.total_brate == acelp_13k20
            && st.input_fs != 8000
            && st.max_bwidth != NB
        {
            st.codec_mode = MODE2;
            if st.opt_rf_on == 0 {
                reset_rf_indices(st);
            }
            st.opt_rf_on = 1;
            st.rf_fec_offset = self.rf_offset_wanted;
        }
        // 8 kHz input or narrowband: at most 24.4 kbit/s
        if (st.input_fs == 8000 || st.max_bwidth == NB) && st.total_brate > i32::from(ACELP_24K40) {
            st.total_brate = i32::from(ACELP_24K40);
            st.codec_mode = MODE2;
        }
    }

    /// Encode one 20 ms frame into the staging slot `index`, as the table-of-contents octet and the
    /// frame's octets, and record what it is.
    fn encode_frame(&mut self, pcm: &[i16], index: usize) -> Result<(), CodecError> {
        self.prepare();
        let length = i16::try_from(pcm.len()).map_err(|_| CodecError::BadFrameSize {
            expected: self.params.frame_samples() / self.frames_per_packet,
            got: pcm.len(),
        })?;
        let st = &mut *self.state;
        let result = if st.opt_amr_wb == 0 {
            evs_enc(st, &mut self.workspace, pcm, length)
        } else {
            amr_wb_enc(st, pcm, length)
        };
        if let Err(error) = result {
            self.reset();
            return Err(error);
        }
        let mut size = 0i16;
        indices_to_serial(&self.state, &mut self.serial[..], &mut size);
        let slot = &mut self.staged[index];
        let capacity = slot.len();
        let mut cursor: &mut [u8] = &mut slot[..];
        write_indices(&mut self.state, &mut cursor, &self.serial[..], size).map_err(|_| {
            CodecError::Malformed("the EVS encoder produced a frame that does not fit")
        })?;
        let written = capacity - cursor.len();
        let toc = slot[0];
        let frame_type = FrameType::from_toc(toc & 0x20 != 0, toc & 0x0F)
            .filter(|frame_type| 1 + frame_type.stored_bits().div_ceil(8) == written)
            .ok_or(CodecError::Malformed(
                "the EVS encoder produced a frame of a size no frame type has",
            ))?;
        if let Some(slot_type) = self.staged_types.get_mut(index) {
            *slot_type = frame_type;
        }
        Ok(())
    }

    /// Replace a state an error left unusable: the next packet starts a fresh stream.
    fn reset(&mut self) {
        self.state = build_state(
            &self.config,
            self.mode,
            self.params.sample_rate_hz,
            self.input_bandwidth,
        );
    }
}

/// `Opt_RF_ON_loc` and `rf_fec_offset_loc` for a mode.
fn rf_of(mode: SendMode) -> (bool, i16) {
    (
        mode.channel_aware.is_some(),
        mode.channel_aware
            .map_or(0, |setting| i16::from(setting.offset)),
    )
}

/// The encoder state `io_ini_enc_fx` and `encoder.c` leave before the first frame, for the
/// stream's start mode, then `init_encoder_fx`.
fn build_state(
    config: &SendConfig,
    mode: SendMode,
    rate: u32,
    input_bandwidth: EvsBandwidth,
) -> Box<EncoderState> {
    let mut state = Box::new(EncoderState::zeroed());
    let st = &mut *state;
    st.input_fs = i32::try_from(rate).unwrap_or(16_000);
    st.input_frame = i16::try_from(rate / 50).unwrap_or(320);
    st.opt_he_sad_on = 0;
    st.opt_dtx_on = i16::from(config.dtx);
    // `-dtx` without an interval is a fixed SID update rate of 8 frames
    st.var_sid_rate_flag = i16::from(!config.dtx);
    st.interval_sid = FIXED_SID_RATE;
    // MIME storage form: a table-of-contents octet and the frame, which is what a header-full
    // payload of one frame is (TS 26.445 A.2.6)
    st.bitstreamformat = 1;
    st.rf_fec_indicator = mode
        .channel_aware
        .map_or(1, |setting| i16::from(setting.high_criticality));
    let (rf_wanted, rf_offset) = rf_of(mode);
    st.opt_rf_on = i16::from(rf_wanted);
    st.rf_fec_offset = rf_offset;
    apply_mode(st, mode, input_bandwidth, config.bandwidth_floor);
    st.last_opt_sc_vbr = st.opt_sc_vbr;
    // `io_ini_enc_fx`: channel-aware is off for an 8 kHz input or a rate other than 13.2 kbit/s
    if st.opt_rf_on != 0 && (st.input_fs == 8000 || st.total_brate != i32::from(ACELP_13K20)) {
        st.opt_rf_on = 0;
        st.rf_fec_offset = 0;
    }
    if st.total_brate == i32::from(ACELP_13K20) && st.opt_rf_on != 0 {
        st.codec_mode = MODE2;
    }
    st.last_codec_mode = st.codec_mode;
    let _ = init_encoder(st);
    state
}

/// The part of `encoder.c`'s per-frame setup that follows from the mode: `total_brate`,
/// `Opt_AMR_WB`, `Opt_SC_VBR`, `codec_mode` and `max_bwidth`, plus `min_bwidth`, the stream's
/// bandwidth floor (not in the reference encoder, see `bw_detect`).
fn apply_mode(
    st: &mut EncoderState,
    mode: SendMode,
    input_bandwidth: EvsBandwidth,
    floor: EvsBandwidth,
) {
    let mut sc_vbr = false;
    match mode.coding {
        SendCoding::Primary(rate) => {
            sc_vbr = rate == SC_VBR_RATE;
            st.total_brate = if sc_vbr {
                RATE_7K20
            } else {
                i32::try_from(rate).unwrap_or(RATE_7K20)
            };
            st.opt_amr_wb = 0;
            st.codec_mode = codec_mode_of(st.total_brate);
        }
        SendCoding::AmrWbIo(io_mode) => {
            st.total_brate = IO_RATES
                .get(usize::from(io_mode.index()))
                .copied()
                .unwrap_or(IO_RATES[2]);
            st.opt_amr_wb = 1;
            st.codec_mode = MODE1;
        }
    }
    st.opt_sc_vbr = i16::from(sc_vbr);
    // the input rate carries `input_bandwidth` at most (`io_ini_enc_fx`: Fs / 2)
    let mut bandwidth = bandwidth_index(mode.bandwidth.min(input_bandwidth));
    if sc_vbr && bandwidth != NB {
        // `io_ini_enc_fx`: the 5.9 kbit/s mode is at most wideband
        bandwidth = WB;
    }
    st.max_bwidth = bandwidth;
    st.min_bwidth = bandwidth_index(floor);
}

impl Encoder for EvsRtpEncoder {
    fn params(&self) -> CodecParams {
        self.params
    }

    fn frame_samples(&self) -> usize {
        self.params.frame_samples()
    }

    /// 16000 Hz whatever the input rate: the RTP clock of `EVS/16000` (TS 26.445 A.3).
    fn rtp_clock_rate_hz(&self) -> u32 {
        crate::factory::EVS_CLOCK_RATE_HZ
    }

    /// Take a peer's codec mode request as the engine hands it over: the header-full CMR octet
    /// ([`Cmr::from_octet`]), `H` bit included, or [`crate::NO_MODE_REQUEST`] (15) for none.
    fn request_mode(&mut self, mode: u8) {
        let request = if mode == crate::NO_MODE_REQUEST {
            Cmr::NoRequest
        } else if mode & 0x80 != 0 {
            Cmr::from_octet(mode)
        } else {
            return;
        };
        self.request_cmr(request);
    }

    fn encode(&mut self, pcm: &[i16], out: &mut [u8]) -> Result<usize, CodecError> {
        let expected = self.params.frame_samples();
        if pcm.len() != expected {
            return Err(CodecError::BadFrameSize {
                expected,
                got: pcm.len(),
            });
        }
        let frame_len = expected / self.frames_per_packet;
        let mut sendable = false;
        for (index, frame) in pcm.chunks_exact(frame_len).enumerate() {
            self.encode_frame(frame, index)?;
            sendable |= !matches!(self.staged_types[index], FrameType::NoData { .. });
        }
        if !sendable {
            // DTX: nothing between SID updates is sent
            return Ok(0);
        }
        let frames: [FrameToWrite<'_>; MAX_FRAMES_PER_PACKET] =
            std::array::from_fn(|index| FrameToWrite {
                frame_type: self.staged_types[index],
                bits: &self.staged[index][1..],
            });
        let cmr_octet = match self.config.cmr_policy {
            CmrPolicy::Disabled => None,
            CmrPolicy::WhenRequested => self.outgoing_request,
            CmrPolicy::Always => Some(self.outgoing_request.unwrap_or(0xFF)),
        };
        let style = PayloadStyle {
            header_full_only: self.config.header_full_only,
            cmr_octet,
            compact_io_cmr: COMPACT_IO_NO_REQUEST,
        };
        write_payload(&frames[..self.frames_per_packet], style, out)
    }
}

#[cfg(test)]
mod tests;
