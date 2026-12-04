//! SDP payload-type → codec construction.
//!
//! Maps a negotiated SDP codec (encoding name + clock rate, from `a=rtpmap` or the RFC 3551 static
//! payload-type table) onto a concrete [`Decoder`]/[`Encoder`] pair. The media slow path resolves a
//! leg's codec here once, at call setup, then runs the returned trait objects per frame.

#[cfg(feature = "amr")]
use crate::amr::{AmrNb, AmrWb, PayloadFormat, RtpConfig};
use crate::cn::Cn;
#[cfg(feature = "evs")]
use crate::evs::codec::{EvsRtpDecoder, EvsRtpEncoder};
pub use crate::evs_fmtp::EvsParams;
use crate::g711::{Variant, G711};
use crate::g722::G722;
use crate::g726::{Rate, G726};
#[cfg(feature = "g729")]
use crate::g729::G729;
use crate::gsm_fr::GsmFr;
use crate::l16::L16;
use crate::opus::codec::OpusCodec;
use crate::{CodecError, Decoder, Encoder};

/// Map an SDP encoding name to a G.726 bit rate (RFC 3551 §4.5.4 names `G726-16/24/32/40`; `G721`
/// is the deprecated alias for `G726-32`). Returns `None` for any non-G.726 name.
fn g726_rate(encoding_name: &str) -> Option<Rate> {
    match encoding_name {
        "G726-16" => Some(Rate::R16),
        "G726-24" => Some(Rate::R24),
        "G726-32" | "G721" => Some(Rate::R32),
        "G726-40" => Some(Rate::R40),
        _ => None,
    }
}

/// The SDP encoding name of Opus (RFC 7587 §6.1 registers the media subtype `opus`), uppercased to
/// match [`CodecSpec::encoding_name`]'s normalisation.
pub const OPUS_ENCODING_NAME: &str = "OPUS";

/// The SDP encoding name of EVS (3GPP TS 26.445 A.3 registers the media subtype `EVS`).
pub const EVS_ENCODING_NAME: &str = "EVS";

/// The one RTP clock rate EVS signals, in Hz (`a=rtpmap:<pt> EVS/16000`, TS 26.445 A.3). The codec's
/// own output rate is 8, 16, 32 or 48 kHz by bandwidth; the RTP clock is independent of it.
pub const EVS_CLOCK_RATE_HZ: u32 = 16_000;

/// The one RTP clock rate Opus signals, in Hz. RFC 7587 §4.1: "the RTP timestamp is incremented with
/// a 48000 Hz clock rate for all modes of Opus and all sampling rates", and §7.1 repeats it for SDP —
/// "Opus supports several clock rates. For signaling purposes, only the highest, i.e., 48000, is
/// used." A peer that signals anything else is signalling a rate Opus does not clock at.
pub const OPUS_CLOCK_RATE_HZ: u32 = 48_000;

/// The RTP channel count Opus signals in `a=rtpmap`. RFC 7587 §7: the number of channels "MUST be 2"
/// — always, including for a mono stream, because it names the RTP channel count, not the audio
/// channel count. Mono/stereo is signalled by the `stereo` / `sprop-stereo` fmtp parameters instead
/// ([`OpusParams`]), which is why [`CodecSpec::decode_channels`] / [`CodecSpec::encode_channels`]
/// exist and `channels` alone must never be read as "this stream is stereo".
pub const OPUS_RTPMAP_CHANNELS: u8 = 2;

/// The RFC 7587 §6.1 Opus `a=fmtp` parameters negotiated with one peer.
///
/// Every field is **unidirectional and declarative** (RFC 7587 §7.1) — there is no negotiation, each
/// side simply states its own posture — so the direction each one applies in is fixed by the spec and
/// noted per field. As received from a peer's SDP:
///
/// - the *receive-only* parameters (`maxaveragebitrate`, `maxplaybackrate`, `stereo`, `cbr`,
///   `useinbandfec`, `usedtx`, `maxptime`) are that peer's limits on what the engine may **send** it;
/// - the *sender-only* parameters (`sprop-stereo`) describe what the peer will **send** the engine.
///
/// [`Default`] is the RFC 7587 §6.1 default for every parameter, so `OpusParams::default()` is
/// exactly "the peer sent no `a=fmtp`" and a consumer never has to know the defaults itself.
///
/// `sprop-maxcapturerate` is deliberately absent: nothing in the engine consumes it, and a parameter
/// that is parsed but never read is indistinguishable from one that is honoured.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpusParams {
    /// `maxaveragebitrate` (RFC 7587 §6.1): the peer's maximum average **receive** bitrate in bit/s,
    /// valid 6000..=510000. `None` when unstated — the RFC default is mode-dependent, not a number.
    /// Consumed by [`encoder_for`] as the Opus encoder's target bitrate (`OPUS_SET_BITRATE`), which
    /// sets the packet size and, through the rate-driven decisions, the coded mode and bandwidth.
    pub max_average_bitrate: Option<u32>,
    /// `maxplaybackrate` (RFC 7587 §6.1): the maximum output sampling rate the peer can render, in
    /// Hz, valid 8000..=48000, RFC default 48000. Consumed by [`encoder_for`] as the Opus encoder's
    /// maximum coded bandwidth (`OPUS_SET_MAX_BANDWIDTH`, per the §3.1.1 rate↔bandwidth table), so
    /// the engine never spends bits on audio the peer cannot render.
    pub max_playback_rate_hz: u32,
    /// `maxptime` (RFC 7587 §6.1, carried in SDP as `a=maxptime` per §7): the longest packetization
    /// the peer accepts, in ms, RFC default 120. Consumed today — it clamps the leg's egress
    /// `ptime_ms`, so the engine never sends a packet longer than the peer will take.
    pub max_ptime_ms: u8,
    /// `stereo` (RFC 7587 §6.1, receive-only): whether the peer can **render** stereo, default 0.
    /// A ceiling, never an obligation — §7.1 only forbids sending stereo when it is 0. The engine's
    /// media path is mono, so it never sends stereo regardless; see [`CodecSpec::encode_channels`].
    pub stereo: bool,
    /// `sprop-stereo` (RFC 7587 §6.1, sender-only): whether the peer will **send** stereo, default 0.
    /// Consumed today — it is the ingress channel count ([`CodecSpec::decode_channels`]), so the
    /// decoder is built for the right layout and the media path folds it to mono.
    pub sprop_stereo: bool,
    /// `cbr` (RFC 7587 §6.1, receive-only): the peer asks for constant bitrate, default 0 (VBR).
    /// Consumed by [`encoder_for`] as the Opus encoder's rate-control mode (`OPUS_SET_VBR`): set, it
    /// pads every packet to one constant length; clear, the packet is whatever the frame needs.
    pub cbr: bool,
    /// `useinbandfec` (RFC 7587 §6.1, receive-only): the peer's decoder will use in-band FEC (LBRR),
    /// default 0. Consumed by [`encoder_for`], which turns on FEC generation *and* hands the encoder
    /// the loss figure libopus needs before it will spend bits on an LBRR copy, so each SILK/hybrid
    /// packet then carries a redundant copy of the previous frame.
    pub use_inband_fec: bool,
    /// `usedtx` (RFC 7587 §6.1, receive-only): the peer accepts discontinuous transmission, default
    /// 0. Consumed by [`encoder_for`] as the Opus encoder's DTX switch (`OPUS_SET_DTX`), which
    /// collapses a silent run to bare one-byte TOC packets.
    pub use_dtx: bool,
}

/// RFC 7587 §6.1 defaults: `maxplaybackrate` 48000 Hz, `maxptime` 120 ms, and 0 (off/mono) for every
/// flag. `maxaveragebitrate` has no fixed default (it is mode-dependent), hence `None`.
impl Default for OpusParams {
    fn default() -> Self {
        Self {
            max_average_bitrate: None,
            max_playback_rate_hz: OPUS_CLOCK_RATE_HZ,
            max_ptime_ms: OPUS_MAX_PTIME_MS,
            stereo: false,
            sprop_stereo: false,
            cbr: false,
            use_inband_fec: false,
            use_dtx: false,
        }
    }
}

/// Longest packetization Opus signals, in milliseconds — the RFC 7587 §6.1 `maxptime` default and its
/// hard ceiling ("a maximum value of 120"). Also the longest audio one RFC 6716 §3.2 packet can carry
/// (a code-3 packet of 48 × 2.5 ms frames), which a decoder must accept whatever ptime was negotiated.
pub const OPUS_MAX_PTIME_MS: u8 = 120;

/// Lowest `maxplaybackrate` / `sprop-maxcapturerate` RFC 7587 §6.1 permits, in Hz.
const OPUS_MIN_PLAYBACK_RATE_HZ: u32 = 8_000;
/// Lowest `maxaveragebitrate` RFC 7587 §6.1 permits, in bit/s.
const OPUS_MIN_AVERAGE_BITRATE: u32 = 6_000;
/// Highest `maxaveragebitrate` RFC 7587 §6.1 permits, in bit/s.
const OPUS_MAX_AVERAGE_BITRATE: u32 = 510_000;

impl OpusParams {
    /// Clamp a `maxplaybackrate` into the RFC 7587 §6.1 range (8000..=48000 Hz). A value outside it
    /// is out of spec; clamping keeps the nearest legal meaning rather than discarding the peer's
    /// intent (an under-range value still says "I am narrowband").
    #[must_use]
    pub fn clamp_playback_rate_hz(rate_hz: u32) -> u32 {
        rate_hz.clamp(OPUS_MIN_PLAYBACK_RATE_HZ, OPUS_CLOCK_RATE_HZ)
    }

    /// Clamp a `maxaveragebitrate` into the RFC 7587 §6.1 range (6000..=510000 bit/s).
    #[must_use]
    pub fn clamp_average_bitrate(bitrate: u32) -> u32 {
        bitrate.clamp(OPUS_MIN_AVERAGE_BITRATE, OPUS_MAX_AVERAGE_BITRATE)
    }

    /// Clamp a `ptime`/`maxptime` into the RFC 7587 §6.1 ceiling of 120 ms (0 is meaningless, so it
    /// floors at 1 — the same clamp [`CodecSpec::new`] applies to `ptime_ms`).
    #[must_use]
    pub fn clamp_ptime_ms(ptime_ms: u8) -> u8 {
        ptime_ms.clamp(1, OPUS_MAX_PTIME_MS)
    }
}

/// The RFC 4867 §8.1 / §8.2 `a=fmtp` parameters of one AMR or AMR-WB payload type, as the peer
/// wrote them. `mode-set` is not here: it is [`CodecSpec::allowed_modes`]. Every field is `None`
/// when the parameter was absent, which matters twice over: the RFC gives each its own default,
/// and an answer returns the payload format parameters "unmodified" (§8.3.1), so an absent one
/// stays absent and `octet-align=0` stays `octet-align=0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AmrParams {
    /// `octet-align`: "If 1, octet-aligned operation SHALL be used. If 0 or if not present,
    /// bandwidth-efficient operation is employed."
    pub octet_align: Option<bool>,
    /// `crc`: frame CRCs in the payload. Not implemented.
    pub crc: Option<bool>,
    /// `robust-sorting`: robust payload sorting. Not implemented.
    pub robust_sorting: Option<bool>,
    /// `interleaving`: its presence means frame-block interleaving is used. Not implemented.
    pub interleaving: Option<u16>,
    /// `mode-change-period`: what the peer requires of the stream it receives, 1 or 2.
    pub mode_change_period: Option<u8>,
    /// `mode-change-capability`: what the peer can do when it sends, 1 or 2.
    pub mode_change_capability: Option<u8>,
    /// `mode-change-neighbor`: the peer asks for mode changes to neighbouring modes only.
    pub mode_change_neighbor: Option<bool>,
    /// `max-red`: the peer's bound on redundancy, in milliseconds.
    pub max_red: Option<u16>,
    /// A parameter carried a value RFC 4867 does not permit for it (`octet-align=2`, a `mode-set`
    /// that is not a list of numbers, ...). The payload type is then not one the engine can
    /// promise to honour, and it is not selected.
    pub malformed: bool,
    /// The codec mode request the engine sends to the peer in every payload, `None` for 15 (no
    /// request). The engine's own setting, never a parameter of the peer.
    pub mode_request: Option<u8>,
}

impl AmrParams {
    /// Whether the stream is octet-aligned.
    #[must_use]
    pub fn octet_aligned(&self) -> bool {
        self.octet_align == Some(true)
    }

    /// Why the engine cannot send or receive this configuration, or `None` when it can.
    ///
    /// RFC 4867 §4.5 makes interleaving, robust sorting and frame CRCs "OPTIONAL to implement", and
    /// §8.3.1 has an answerer return each of these parameters unmodified "unless it removes the
    /// payload type", so a configuration that uses one is declined rather than answered and then
    /// sent in another bit pattern.
    #[must_use]
    pub fn unsupported(&self) -> Option<&'static str> {
        if self.malformed {
            Some("an AMR fmtp parameter has a value RFC 4867 does not permit")
        } else if self.crc == Some(true) {
            Some("AMR frame CRCs (crc=1) are not implemented")
        } else if self.robust_sorting == Some(true) {
            Some("AMR robust payload sorting (robust-sorting=1) is not implemented")
        } else if self.interleaving.is_some() {
            Some("AMR frame interleaving is not implemented")
        } else {
            None
        }
    }
}

/// A negotiated codec for one RTP stream: the wire payload type plus the encoding parameters needed
/// to build the codec. `encoding_name` is the `a=rtpmap` token (e.g. `"PCMU"`, `"L16"`, `"AMR-WB"`),
/// matched case-insensitively (SDP encoding names are case-insensitive — RFC 4566 §6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CodecSpec {
    /// RTP payload type (the number on the `m=` line).
    pub payload_type: u8,
    /// The `a=rtpmap` encoding name, uppercased on construction.
    pub encoding_name: String,
    /// RTP clock / native sample rate in Hz.
    pub clock_rate_hz: u32,
    /// Channel count (1 for telephony codecs).
    pub channels: u8,
    /// Packetization time in milliseconds.
    pub ptime_ms: u8,
    /// The egress mode an AMR or AMR-WB encoder prefers: it sends the highest mode of the mode set
    /// at or below this one while no codec mode request restricts it. `None` ⇒ the highest mode of
    /// the set (3GPP TS 26.114 §7.5.2.1.2.1). Honoured by [`encoder_for`]; ignored by decoders (the
    /// wire frame carries its own mode).
    pub encode_mode: Option<u8>,
    /// The AMR speech modes the SDP `mode-set` permits (RFC 4867 §8.1), in the order it listed them,
    /// empty when there was none. No other mode is sent, and a codec mode request for another is
    /// ignored. Distinct from `encode_mode` (the *preferred* mode).
    pub allowed_modes: Vec<u8>,
    /// The peer's remaining RFC 4867 `a=fmtp` parameters, when this spec names AMR or AMR-WB and the
    /// peer sent an `a=fmtp`. `None` reads as every RFC default: bandwidth-efficient, no CRC, no
    /// robust sorting, no interleaving, no mode change restriction.
    pub amr: Option<AmrParams>,
    /// The peer's RFC 7587 §6.1 Opus `a=fmtp` parameters, when this spec names Opus and the peer sent
    /// an `a=fmtp` (or an `a=maxptime`). `None` for every other codec, and for an Opus leg that
    /// declared nothing — a consumer reads [`OpusParams::default`] then, which *is* the RFC default
    /// set. Ignored by every non-Opus codec.
    pub opus: Option<OpusParams>,
    /// The peer's `audio/EVS` `a=fmtp` parameters (3GPP TS 26.445 A.3), when this spec names EVS and
    /// the peer sent an `a=fmtp`. `None` reads as every registration default: both payload formats,
    /// every bandwidth. Ignored by every other codec.
    pub evs: Option<EvsParams>,
    /// Whether G.729 Annex B (VAD / DTX / comfort noise) is in force on this stream — the SDP
    /// `a=fmtp:18 annexb=` parameter, RFC 3555 §4.1.13.
    ///
    /// **The default is `true`**, because the RFC's is: a peer that sends no `annexb=` at all is
    /// asking for Annex B. Treating the absent attribute as `no` is the mistake that leaves an
    /// engine unable to decode the two-octet descriptors such a peer then sends. Ignored by every
    /// other codec.
    pub annex_b: bool,
}

impl CodecSpec {
    /// Build a spec, normalising the encoding name to uppercase for case-insensitive matching.
    ///
    /// Opus is normalised to the two values RFC 7587 fixes for it, whatever the peer signalled: the
    /// clock rate to 48000 (§4.1 / §7.1 — Opus clocks RTP at 48 kHz in every mode, so believing a
    /// peer's `opus/16000` would mis-scale every timestamp and the RFC 3550 §6.4.1 jitter estimate)
    /// and the rtpmap channel count to 2 (§7 — "MUST be 2", even for mono). The *audio* channel count
    /// is a separate question answered by [`Self::decode_channels`] / [`Self::encode_channels`].
    #[must_use]
    pub fn new(
        payload_type: u8,
        encoding_name: &str,
        clock_rate_hz: u32,
        channels: u8,
        ptime_ms: u8,
    ) -> Self {
        let encoding_name = normalise_encoding_name(&encoding_name.to_ascii_uppercase());
        let is_opus = encoding_name == OPUS_ENCODING_NAME;
        Self {
            payload_type,
            clock_rate_hz: if is_opus {
                OPUS_CLOCK_RATE_HZ
            } else {
                clock_rate_hz
            },
            channels: if is_opus {
                OPUS_RTPMAP_CHANNELS
            } else {
                channels.max(1)
            },
            encoding_name,
            ptime_ms: ptime_ms.max(1),
            encode_mode: None,
            allowed_modes: Vec::new(),
            amr: None,
            opus: None,
            evs: None,
            // RFC 3555 §4.1.13: absent means yes.
            annex_b: true,
        }
    }

    /// Set the G.729 Annex B posture this stream negotiated.
    #[must_use]
    pub fn with_annex_b(mut self, enabled: bool) -> Self {
        self.annex_b = enabled;
        self
    }

    /// Whether this spec names Opus (RFC 7587).
    #[must_use]
    pub fn is_opus(&self) -> bool {
        self.encoding_name == OPUS_ENCODING_NAME
    }

    /// The peer's Opus parameters, or the RFC 7587 §6.1 default set when it declared none. Returns
    /// the defaults for a non-Opus spec too, so a caller that has already established the codec never
    /// has to unwrap an `Option`.
    #[must_use]
    pub fn opus_params(&self) -> OpusParams {
        self.opus.unwrap_or_default()
    }

    /// Audio channels in the PCM the engine **decodes** from this peer — the length unit
    /// [`Decoder::frame_samples`] is counted in, interleaved (see the crate-level channel contract).
    ///
    /// For Opus this is the peer's `sprop-stereo` (RFC 7587 §6.1, sender-only: what the peer will
    /// send), **not** the rtpmap channel count, which §7 pins at 2 for every Opus stream. For every
    /// other codec it is the rtpmap channel count.
    #[must_use]
    pub fn decode_channels(&self) -> u8 {
        if self.is_opus() {
            if self.opus_params().sprop_stereo {
                2
            } else {
                1
            }
        } else {
            self.channels.max(1)
        }
    }

    /// Audio channels in the PCM the engine **encodes** toward this peer.
    ///
    /// Always 1 for Opus today: the engine's media path is mono end to end (mixer, resampler, jitter,
    /// AEC/NS), so a stereo ingress is folded to mono at the trait boundary and there is no stereo
    /// PCM to encode. That is spec-clean — RFC 7587 §7.1 makes `stereo` a ceiling ("MUST NOT be sent
    /// stereo" when 0), never an obligation to use it — and the engine states it back as
    /// `sprop-stereo=0` so the peer's decoder knows exactly what it will receive. When the media path
    /// gains a multi-channel mode, this becomes the peer's `stereo` capability.
    #[must_use]
    pub fn encode_channels(&self) -> u8 {
        if self.is_opus() {
            1
        } else {
            self.channels.max(1)
        }
    }

    /// Set the egress encode mode (e.g. resolved from an SDP `mode-set`). Chainable on [`CodecSpec::new`].
    #[must_use]
    pub fn with_encode_mode(mut self, mode: Option<u8>) -> Self {
        self.encode_mode = mode;
        self
    }

    /// Set the speech modes an AMR `mode-set` permits. Chainable on [`CodecSpec::new`].
    #[must_use]
    pub fn with_allowed_modes(mut self, modes: Vec<u8>) -> Self {
        self.allowed_modes = modes;
        self
    }

    /// Whether this spec names EVS (3GPP TS 26.445).
    #[must_use]
    pub fn is_evs(&self) -> bool {
        self.encoding_name == EVS_ENCODING_NAME
    }

    /// Attach the peer's `audio/EVS` `a=fmtp` parameters. A spec for any other codec is left
    /// untouched.
    #[must_use]
    pub fn with_evs_params(mut self, params: Option<EvsParams>) -> Self {
        if self.is_evs() {
            self.evs = params;
        }
        self
    }

    /// Why the engine cannot carry this EVS configuration, or `None` when it can (and for every
    /// other codec): a parameter with a value the registration does not permit, a clock rate
    /// other than the 16000 Hz `EVS/16000` names, or more than one channel.
    #[must_use]
    pub fn evs_unsupported(&self) -> Option<&'static str> {
        if !self.is_evs() {
            return None;
        }
        if self.clock_rate_hz != EVS_CLOCK_RATE_HZ {
            return Some("EVS is signalled at a 16000 Hz RTP clock (EVS/16000)");
        }
        if self.channels > 1 {
            return Some("multi-channel EVS is not implemented");
        }
        self.evs.and_then(|params| params.unsupported())
    }

    /// Whether this spec names AMR or AMR-WB, the two codecs of the RFC 4867 payload format.
    #[must_use]
    pub fn is_amr(&self) -> bool {
        matches!(self.encoding_name.as_str(), "AMR" | "AMR-WB")
    }

    /// Attach the peer's RFC 4867 `a=fmtp` parameters. A spec for any other codec is left untouched.
    #[must_use]
    pub fn with_amr_params(mut self, params: Option<AmrParams>) -> Self {
        if self.is_amr() {
            self.amr = params;
        }
        self
    }

    /// Why the engine cannot carry this AMR configuration, or `None` when it can (and for every
    /// other codec). See [`AmrParams::unsupported`]; an AMR stream of more than one channel is the
    /// other configuration RFC 4867 defines and the engine does not implement.
    #[must_use]
    pub fn amr_unsupported(&self) -> Option<&'static str> {
        if !self.is_amr() {
            return None;
        }
        if self.channels > 1 {
            return Some("multi-channel AMR is not implemented");
        }
        // AMR has speech modes 0 to 7, AMR-WB 0 to 8 (3GPP TS 26.101 / TS 26.201 Table 1a).
        let highest_mode = if self.encoding_name == "AMR" { 7 } else { 8 };
        if self.allowed_modes.iter().any(|&mode| mode > highest_mode) {
            return Some("the AMR mode-set names a mode the codec does not have");
        }
        self.amr.and_then(|params| params.unsupported())
    }

    /// Attach the peer's RFC 7587 Opus `a=fmtp` parameters (the Opus counterpart of
    /// [`Self::with_allowed_modes`]). Chainable on [`CodecSpec::new`].
    ///
    /// Also applies the one parameter that constrains framing rather than the codec: `maxptime` caps
    /// this leg's egress `ptime_ms` (RFC 7587 §6.1 / §7 — the peer states the longest packet it will
    /// accept), so the encoder built from this spec never produces one the peer would drop. A
    /// non-Opus spec is left untouched.
    #[must_use]
    pub fn with_opus_params(mut self, params: Option<OpusParams>) -> Self {
        if !self.is_opus() {
            return self;
        }
        if let Some(params) = params {
            self.ptime_ms = self
                .ptime_ms
                .min(OpusParams::clamp_ptime_ms(params.max_ptime_ms.max(1)));
        }
        self.opus = params;
        self
    }

    /// Resolve a static (RFC 3551) payload type to a spec when no `a=rtpmap` is present.
    ///
    /// Covers the static audio types the engine can build a codec for; returns `None` for a dynamic
    /// type (96–127) with no rtpmap, or a static type outside this set.
    #[must_use]
    pub fn from_static_payload_type(payload_type: u8, ptime_ms: u8) -> Option<Self> {
        // RFC 3551 §6 audio payload types (clock rate, channels).
        let (name, clock, channels) = match payload_type {
            0 => ("PCMU", 8000, 1),
            3 => ("GSM", 8000, 1), // GSM 06.10 Full-Rate.
            8 => ("PCMA", 8000, 1),
            9 => ("G722", 8000, 1), // RTP clock is 8000 even though G.722 samples at 16 kHz.
            13 => ("CN", 8000, 1),  // RFC 3389 comfort noise.
            18 => ("G729", 8000, 1), // §4.5.6 — an `a=rtpmap` for it is optional, and often absent.
            _ => return None,
        };
        Some(Self::new(payload_type, name, clock, channels, ptime_ms))
    }

    /// Whether this spec names RFC 3389 comfort noise (PT 13 / `CN`). Like telephone-event, CN is a
    /// secondary payload type the media path recognizes mid-stream and decodes through a generator,
    /// rather than the leg's primary audio codec.
    #[must_use]
    pub fn is_comfort_noise(&self) -> bool {
        self.encoding_name == "CN"
    }

    /// Whether this spec names the RFC 4733 telephone-event "codec" (DTMF), which the media path
    /// handles out of band rather than as an audio codec.
    #[must_use]
    pub fn is_telephone_event(&self) -> bool {
        self.encoding_name == "TELEPHONE-EVENT"
    }
}

/// Every codec in this factory but Opus is mono by definition, so a spec asking one of them for more
/// than one channel cannot be honoured. Reject it rather than silently building a mono codec: a
/// stereo `L16/44100/2` stream decoded as mono would read interleaved pairs as consecutive samples
/// and play back at double speed with the channels smeared together — audible garbage, no error.
fn reject_multi_channel(channels: u8) -> Result<(), CodecError> {
    if channels > 1 {
        return Err(CodecError::Unsupported(
            "codec is mono-only; a multi-channel stream was negotiated for it",
        ));
    }
    Ok(())
}

/// Build a decoder for `spec`, or [`CodecError::Unsupported`] when the codec is not implemented.
pub fn decoder_for(spec: &CodecSpec) -> Result<Box<dyn Decoder>, CodecError> {
    // The ingress channel count is `decode_channels`, not the rtpmap `channels` — they differ for
    // Opus, whose rtpmap is always `/2` (RFC 7587 §7) while the stream may well be mono.
    if !spec.is_opus() {
        reject_multi_channel(spec.decode_channels())?;
    }
    if let Some(rate) = g726_rate(&spec.encoding_name) {
        return Ok(Box::new(G726::new(rate, spec.ptime_ms)));
    }
    match spec.encoding_name.as_str() {
        "PCMU" => Ok(Box::new(
            G711::new(Variant::Ulaw, spec.ptime_ms).with_concealment(),
        )),
        "PCMA" => Ok(Box::new(
            G711::new(Variant::Alaw, spec.ptime_ms).with_concealment(),
        )),
        "G722" => Ok(Box::new(G722::new(spec.ptime_ms))),
        "GSM" => Ok(Box::new(GsmFr::new())),
        "L16" => Ok(Box::new(L16::new(spec.clock_rate_hz, spec.ptime_ms))),
        // RFC 3389 comfort noise: a decode-side generator. There is no audio "encoder" — CN packets
        // are emitted by a VAD/DTX media-path policy, not by a per-frame encoder (see `encoder_for`).
        "CN" => Ok(Box::new(Cn::new(spec.clock_rate_hz, spec.ptime_ms))),
        // G.729 decode and encode are both bit-exact against the ITU-T reference vectors — each
        // `*.bit` reproduces its `*.pst` and each `*.in` its `*.bit`. Gated behind the `g729`
        // feature for the same reason as `amr`: the gate is on *transcoding* only, and relaying
        // G.729 never executes a codec, so a relayed call needs no feature at all. Annex B
        // (VAD/DTX/CNG) is not implemented, so a two-octet SID payload is refused rather than
        // decoded as a truncated speech frame — see docs/codec-licensing.md and docs/codecs.md.
        #[cfg(feature = "g729")]
        "G729" => Ok(Box::new(
            G729::new(spec.ptime_ms).with_annex_b(spec.annex_b),
        )),
        // AMR-WB decode + encode are bit-exact for all 9 modes (the RTP path un-/re-sorts the RFC 4867
        // payload), validated against the 3GPP TS 26.174 vectors. Gated behind the `amr` feature
        // (patent-encumbered transcoding — see docs/codec-licensing.md); AMR passthrough/relay does not
        // reach here and is always available.
        #[cfg(feature = "amr")]
        "AMR-WB" => Ok(Box::new(AmrWb::negotiated(&amr_rtp_config(spec)?)?)),
        // AMR-NB decode is bit-exact for all 8 speech modes (0..=7) against 3GPP TS 26.074, and so
        // is encode (see `encoder_for`), so AMR-NB transcodes in both directions. Same
        // `amr`-feature gate (patent-licensed, docs/codec-licensing.md). Both decoders read the
        // payload format the stream negotiated (RFC 4867 §8.1 `octet-align`), never a guess.
        #[cfg(feature = "amr")]
        "AMR" => Ok(Box::new(AmrNb::negotiated(&amr_rtp_config(spec)?)?)),
        // Opus decode is complete and conformant (RFC 6716 §4: SILK, CELT and Hybrid, every
        // bandwidth and frame duration, stereo, PLC and in-band FEC — gated on all 12 official
        // vectors plus exact per-packet `final_range`). Royalty-free, so no build feature.
        //
        // Three spec-driven inputs, and nothing else from the leg is decode-side: the output rate is
        // the clock rate RFC 7587 §4.1 pins at 48 kHz; the channel count is the peer's `sprop-stereo`
        // (§6.1, sender-only — *not* the rtpmap `/2`, which §7 mandates even for mono); and the
        // nominal frame is the negotiated ptime. Every other Opus fmtp parameter
        // (`maxaveragebitrate`, `maxplaybackrate`, `cbr`, `useinbandfec`, `usedtx`) constrains what
        // the engine *sends*, so it belongs to the encoder, not here.
        OPUS_ENCODING_NAME => Ok(Box::new(OpusCodec::new_decoder(
            spec.clock_rate_hz,
            spec.decode_channels(),
            spec.ptime_ms,
        )?)),
        // EVS **decode** is bit-exact for every TS 26.444 decoder sequence (primary modes 1 and 2
        // and the AMR-WB interoperable mode, clean, frame-erased, DTX, channel-aware and switching)
        // and reads both RTP payload formats of TS 26.445 Annex A. The encoder is the other arm of
        // `encoder_for`. Behind the `evs` feature like AMR, for the same reason.
        #[cfg(feature = "evs")]
        EVS_ENCODING_NAME => {
            if let Some(reason) = spec.evs_unsupported() {
                return Err(CodecError::Unsupported(reason));
            }
            Ok(Box::new(EvsRtpDecoder::negotiated(
                &spec.evs.unwrap_or_default(),
                spec.ptime_ms,
            )?))
        }
        _ => Err(CodecError::Unsupported(unsupported_name(
            &spec.encoding_name,
        ))),
    }
}

/// Build an encoder for `spec`, or [`CodecError::Unsupported`] when the codec is not implemented.
pub fn encoder_for(spec: &CodecSpec) -> Result<Box<dyn Encoder>, CodecError> {
    // Same guard as `decoder_for`, on the egress channel count (1 for Opus — see
    // [`CodecSpec::encode_channels`] — so the Opus arm is never rejected on channels).
    reject_multi_channel(spec.encode_channels())?;
    if let Some(rate) = g726_rate(&spec.encoding_name) {
        return Ok(Box::new(G726::new(rate, spec.ptime_ms)));
    }
    match spec.encoding_name.as_str() {
        "PCMU" => Ok(Box::new(G711::new(Variant::Ulaw, spec.ptime_ms))),
        "PCMA" => Ok(Box::new(G711::new(Variant::Alaw, spec.ptime_ms))),
        "G722" => Ok(Box::new(G722::new(spec.ptime_ms))),
        "GSM" => Ok(Box::new(GsmFr::new())),
        "L16" => Ok(Box::new(L16::new(spec.clock_rate_hz, spec.ptime_ms))),
        // G.729 encode is bit-exact against every ITU-T sequence that ships an input. The codec's
        // frame is 10 ms, so a packet carries `ptime/10` of them concatenated with no payload header
        // (RFC 3551 §4.5.6). Same `g729`-feature gate as decode.
        #[cfg(feature = "g729")]
        "G729" => Ok(Box::new(
            G729::new(spec.ptime_ms).with_annex_b(spec.annex_b),
        )),
        // AMR-WB encode is bit-exact (all 9 modes, 0..=8) against 3GPP TS 26.174, and AMR-NB encode
        // (all 8 modes) against TS 26.074, behind the same `amr`-feature gate as decode
        // (docs/codec-licensing.md). The stream is sent as it was negotiated: see `amr_rtp_config`.
        #[cfg(feature = "amr")]
        "AMR-WB" => Ok(Box::new(AmrWb::negotiated(&amr_rtp_config(spec)?)?)),
        #[cfg(feature = "amr")]
        "AMR" => Ok(Box::new(AmrNb::negotiated(&amr_rtp_config(spec)?)?)),
        // Opus encode is complete and conformant (RFC 6716: SILK, CELT and Hybrid, every bandwidth
        // and frame duration, mono and stereo, VBR/CVBR/CBR, LBRR/FEC and DTX — gated by encoding
        // the full configuration matrix and holding the result up to libopus' own decoder and
        // `opus_compare`). Royalty-free, so no build feature.
        //
        // Four spec-driven inputs: the PCM rate is the clock rate RFC 7587 §4.1 pins at 48 kHz; the
        // channel count is `encode_channels` (always 1 — the engine's media path is mono, and §7.1
        // makes the peer's `stereo` a ceiling, never an obligation); the frame is the negotiated
        // ptime, already clamped by the peer's `maxptime` in `with_opus_params` and snapped inside
        // the codec to a duration Opus can emit; and the peer's remaining §6.1 `a=fmtp` parameters
        // (`maxaveragebitrate`, `maxplaybackrate`, `cbr`, `useinbandfec`, `usedtx`) each become a
        // real encoder setting — see `OpusCodec::new_encoder` for the mapping and what each changes
        // on the wire. A leg that declared no fmtp reads the RFC 7587 §6.1 defaults.
        OPUS_ENCODING_NAME => Ok(Box::new(OpusCodec::new_encoder(
            spec.clock_rate_hz,
            spec.encode_channels(),
            spec.ptime_ms,
            spec.opus_params(),
        )?)),
        // EVS encode is bit-exact for every TS 26.444 encoder sequence (818: primary modes 1 and 2,
        // SC-VBR, channel-aware, DTX, rate and bandwidth switching, and the AMR-WB interoperable
        // mode), in either payload format of TS 26.445 Annex A. The stream is sent as the peer's
        // `a=fmtp` allows: see `EvsRtpEncoder::negotiated` and `SendConfig::from_params`.
        #[cfg(feature = "evs")]
        EVS_ENCODING_NAME => {
            if let Some(reason) = spec.evs_unsupported() {
                return Err(CodecError::Unsupported(reason));
            }
            Ok(Box::new(EvsRtpEncoder::negotiated(
                &spec.evs.unwrap_or_default(),
                spec.ptime_ms,
            )?))
        }
        _ => Err(CodecError::Unsupported(unsupported_name(
            &spec.encoding_name,
        ))),
    }
}

/// What an AMR or AMR-WB spec negotiated, as the codec acts on it, or
/// [`CodecError::Unsupported`] for a configuration the engine does not implement.
///
/// - **Payload format** from `octet-align` (RFC 4867 §8.1: bandwidth-efficient "if 0 or if not
///   present").
/// - **Modes** from `mode-set`, and the preferred one from [`CodecSpec::encode_mode`].
/// - **Mode changes** as the peer requires them of what it receives: `mode-change-period` and
///   `mode-change-neighbor` are declarative, each side stating what it wants sent to it (§8.3.1).
/// - **Frames per packet** from the negotiated `ptime`, at 20 ms a frame.
#[cfg(feature = "amr")]
pub(crate) fn amr_rtp_config(spec: &CodecSpec) -> Result<RtpConfig<'_>, CodecError> {
    if let Some(reason) = spec.amr_unsupported() {
        return Err(CodecError::Unsupported(reason));
    }
    let params = spec.amr.unwrap_or_default();
    Ok(RtpConfig {
        format: if params.octet_aligned() {
            PayloadFormat::OctetAligned
        } else {
            PayloadFormat::BandwidthEfficient
        },
        mode_set: &spec.allowed_modes,
        preferred_mode: spec.encode_mode,
        mode_change_period: params.mode_change_period.unwrap_or(1),
        mode_change_neighbor: params.mode_change_neighbor.unwrap_or(false),
        mode_request: params.mode_request,
        frames_per_packet: crate::amr::stream::frames_per_packet(spec.ptime_ms),
    })
}

/// One codec the factory knows by name: how it is advertised, and a spec that builds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KnownCodec {
    /// The name a capability list advertises it under.
    pub name: &'static str,
    /// The `a=rtpmap` encoding name [`decoder_for`] and [`encoder_for`] match on.
    pub encoding_name: &'static str,
    /// A clock rate the codec runs at.
    pub clock_rate_hz: u32,
    /// The rtpmap channel count of that spec.
    pub channels: u8,
    /// A generator with no encoder by design (comfort noise): having a decoder is all there is.
    pub decode_only: bool,
}

impl KnownCodec {
    const fn new(name: &'static str, encoding_name: &'static str, clock_rate_hz: u32) -> Self {
        Self {
            name,
            encoding_name,
            clock_rate_hz,
            channels: 1,
            decode_only: false,
        }
    }

    /// Whether this build serves the codec: the factory builds a decoder for it, and an encoder
    /// unless the codec has none by design. A codec behind a build feature that is off is not
    /// available, because the factory refuses it.
    #[must_use]
    pub fn is_available(&self) -> bool {
        let spec = CodecSpec::new(
            96,
            self.encoding_name,
            self.clock_rate_hz,
            self.channels,
            20,
        );
        decoder_for(&spec).is_ok() && (self.decode_only || encoder_for(&spec).is_ok())
    }
}

/// Every codec [`decoder_for`] and [`encoder_for`] have an arm for. This is the one list of them:
/// a capability advertisement is [`available_codecs`], which asks the factory about each entry, so
/// a codec the factory serves cannot be missing from it and one it refuses cannot be in it. A test
/// holds this list to the arms of the two functions, so a codec added to them is added here.
pub const KNOWN_CODECS: [KnownCodec; 12] = [
    KnownCodec::new("PCMU", "PCMU", 8000),
    KnownCodec::new("PCMA", "PCMA", 8000),
    KnownCodec::new("G722", "G722", 8000),
    // One name for the four rates (`G726-16` .. `G726-40`), probed at the common one.
    KnownCodec::new("G726", "G726-32", 8000),
    KnownCodec::new("GSM", "GSM", 8000),
    KnownCodec::new("G729", "G729", 8000),
    KnownCodec {
        decode_only: true,
        ..KnownCodec::new("CN", "CN", 8000)
    },
    KnownCodec::new("L16", "L16", 16000),
    KnownCodec::new("AMR-WB", "AMR-WB", 16000),
    KnownCodec::new("AMR", "AMR", 8000),
    // Decodes and encodes with the `evs` feature, so `is_available` is true for it then.
    KnownCodec::new("EVS", EVS_ENCODING_NAME, EVS_CLOCK_RATE_HZ),
    KnownCodec {
        channels: OPUS_RTPMAP_CHANNELS,
        ..KnownCodec::new("opus", OPUS_ENCODING_NAME, OPUS_CLOCK_RATE_HZ)
    },
];

/// The names of the codecs this build serves, in [`KNOWN_CODECS`] order.
#[must_use]
pub fn available_codecs() -> Vec<&'static str> {
    KNOWN_CODECS
        .iter()
        .filter(|codec| codec.is_available())
        .map(|codec| codec.name)
        .collect()
}

/// Fold the G.729 annex spellings onto the one registered encoding name.
///
/// `G729` is the only name IANA registers (RFC 3551 §6): Annex A, Annex B and their combination are
/// selected by `a=fmtp:18 annexb=` and by the encoder's own complexity, not by the rtpmap. Gateways
/// send `G729A` / `G729B` / `G729AB` anyway, and refusing them would decline a call the engine can
/// carry — ITU-T G.729 Annex A §A.1 makes the Annex A bitstream identical to the base codec's, so
/// the codec this resolves to is the right one for every spelling. Annex B is then decided by
/// `annexb=` as it always is.
fn normalise_encoding_name(uppercased: &str) -> String {
    match uppercased {
        "G729A" | "G729B" | "G729AB" => "G729".to_owned(),
        _ => uppercased.to_owned(),
    }
}

/// Map an encoding name to a stable `&'static str` for the `Unsupported` error (the error type holds
/// `&'static str`, so we can only name codecs we know about).
fn unsupported_name(encoding_name: &str) -> &'static str {
    match encoding_name {
        "CN" => "comfort-noise generation (DTX) is a media-path policy, not an audio encoder",
        #[cfg(not(feature = "amr"))]
        "AMR" | "AMR-WB" => {
            "AMR transcoding requires the `amr` build feature (patent-licensed — see \
             docs/codec-licensing.md); AMR passthrough/relay is always available"
        }
        // Opus is wired in *both* directions and carries no build feature (it is royalty-free), so
        // an Opus spec never reaches here from either `decoder_for` or `encoder_for` — there is
        // deliberately no entry for it.
        "TELEPHONE-EVENT" => "telephone-event is not an audio codec",
        // Planned but not implemented. Each names the Cargo feature it is *planned* behind rather than
        // claiming a flag exists that would fix the build today — there is no code to gate yet — and
        // each repeats the rule that matters to the operator reading this in a call trace: only
        // transcoding is missing, relaying the codec is always available (docs/codec-licensing.md).
        // G.729 is wired in both directions when the feature is on, so a supported spec never
        // reaches here; without it, transcoding is refused and relaying is unaffected.
        #[cfg(not(feature = "g729"))]
        "G729" => {
            "G.729 transcoding requires the `g729` build feature (patent-licensed — see \
             docs/codec-licensing.md); G.729 passthrough/relay is always available"
        }
        // `G729A` / `G729B` / `G729AB` never reach here: `CodecSpec::new` folds them onto the one
        // registered name, since they are the same bitstream family and Annex B is selected by
        // `annexb=` rather than by the rtpmap.
        "G723" => {
            "G.723.1 transcoding is not implemented (planned behind the `g729` build feature, \
             patent-licensed — see docs/codec-licensing.md); G.723.1 passthrough/relay is always \
             available"
        }
        // With the `evs` feature both halves are built, so a supported spec never reaches here.
        #[cfg(not(feature = "evs"))]
        "EVS" => {
            "EVS transcoding requires the `evs` build feature (patent-licensed — see \
             docs/codec-licensing.md); EVS passthrough/relay is always available"
        }
        "ILBC" | "SPEEX" => {
            "this codec is royalty-free but has no implementation in the engine; passthrough/relay is \
             always available"
        }
        _ => "unknown or unsupported codec",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::opus::packet::{Bandwidth, Mode, Toc};

    #[test]
    fn builds_g711_ulaw_from_static_payload_type() {
        let spec = CodecSpec::from_static_payload_type(0, 20).expect("PCMU is static PT 0");
        assert_eq!(spec.encoding_name, "PCMU");
        assert_eq!(spec.clock_rate_hz, 8000);
        let decoder = decoder_for(&spec).expect("ulaw decoder");
        assert_eq!(decoder.params().sample_rate_hz, 8000);
        assert!(encoder_for(&spec).is_ok());
    }

    #[test]
    fn g729_resolves_from_its_static_payload_type_without_an_rtpmap() {
        // RFC 3551 §6 assigns G.729 payload type 18, so `a=rtpmap:18 G729/8000` is optional and is
        // routinely left out. Without this the offer `m=audio 5004 RTP/AVP 18 8` resolves to
        // *PCMA* — the peer's second choice — because its first does not resolve at all, and an
        // offer of 18 alone resolves to nothing.
        let spec = CodecSpec::from_static_payload_type(18, 20).expect("G.729 is static PT 18");
        assert_eq!(spec.encoding_name, "G729");
        assert_eq!(spec.clock_rate_hz, 8000);
        assert_eq!(spec.channels, 1);
        assert!(spec.annex_b, "RFC 3555 §4.1.13: absent annexb means yes");
    }

    #[test]
    fn builds_g711_alaw_from_static_payload_type() {
        let spec = CodecSpec::from_static_payload_type(8, 20).expect("PCMA is static PT 8");
        assert_eq!(spec.encoding_name, "PCMA");
        assert!(decoder_for(&spec).is_ok());
        assert!(encoder_for(&spec).is_ok());
    }

    #[test]
    fn builds_g722_from_static_payload_type() {
        let spec = CodecSpec::from_static_payload_type(9, 20).expect("G722 is static PT 9");
        assert_eq!(spec.encoding_name, "G722");
        // RFC 3551 §4.5.2: the RTP clock is 8 kHz even though G.722 carries 16 kHz audio.
        assert_eq!(spec.clock_rate_hz, 8000);
        let decoder = decoder_for(&spec).expect("g722 decoder");
        assert_eq!(
            decoder.params().sample_rate_hz,
            16000,
            "native PCM rate is 16 kHz"
        );
        let encoder = encoder_for(&spec).expect("g722 encoder");
        assert_eq!(
            encoder.rtp_clock_rate_hz(),
            8000,
            "RTP timestamp clock stays 8 kHz"
        );
    }

    #[test]
    fn builds_gsm_fr_from_static_payload_type() {
        let spec = CodecSpec::from_static_payload_type(3, 20).expect("GSM is static PT 3");
        assert_eq!(spec.encoding_name, "GSM");
        assert_eq!(spec.clock_rate_hz, 8000);
        let decoder = decoder_for(&spec).expect("gsm decoder");
        assert_eq!(decoder.frame_samples(), 160);
        assert!(encoder_for(&spec).is_ok(), "gsm encoder");
    }

    #[test]
    fn builds_g726_all_rates_and_g721_alias() {
        // RFC 3551 §4.5.4 names + the deprecated G721 alias for G726-32; all 8 kHz, encode + decode.
        for name in ["G726-16", "G726-24", "G726-32", "G726-40", "G721"] {
            let spec = CodecSpec::new(96, name, 8000, 1, 20);
            let decoder = decoder_for(&spec).unwrap_or_else(|_| panic!("{name} decoder"));
            assert_eq!(decoder.params().sample_rate_hz, 8000, "{name}");
            assert!(encoder_for(&spec).is_ok(), "{name} encoder");
        }
    }

    #[test]
    fn comfort_noise_decodes_but_has_no_encoder() {
        // RFC 3389 CN (static PT 13): a decode-side generator only — the encode side is a DTX policy.
        let spec = CodecSpec::from_static_payload_type(13, 20).expect("CN is static PT 13");
        assert_eq!(spec.encoding_name, "CN");
        assert!(spec.is_comfort_noise());
        assert!(
            decoder_for(&spec).is_ok(),
            "CN generator builds as a decoder"
        );
        assert!(
            matches!(encoder_for(&spec), Err(CodecError::Unsupported(_))),
            "CN has no per-frame audio encoder"
        );
    }

    #[test]
    fn builds_l16_from_rtpmap_spec() {
        let spec = CodecSpec::new(96, "l16", 16000, 1, 20);
        assert_eq!(spec.encoding_name, "L16", "name is uppercased");
        let decoder = decoder_for(&spec).expect("l16 decoder");
        assert_eq!(decoder.params().sample_rate_hz, 16000);
        assert_eq!(decoder.frame_samples(), 320);
    }

    #[test]
    fn encoding_name_match_is_case_insensitive() {
        let spec = CodecSpec::new(0, "PcMu", 8000, 1, 20);
        assert!(decoder_for(&spec).is_ok());
    }

    #[test]
    fn dynamic_payload_type_without_rtpmap_is_none() {
        assert!(CodecSpec::from_static_payload_type(96, 20).is_none());
        assert!(CodecSpec::from_static_payload_type(101, 20).is_none());
    }

    /// Deterministic speech-like 48 kHz PCM: a pitch pulse train through a resonance plus noise, so
    /// the Opus encoder's mode / bandwidth / VAD decisions take realistic branches.
    fn opus_speech(samples: usize) -> Vec<i16> {
        let mut state = 24_680u32;
        let mut history = [0.0f32; 2];
        (0..samples)
            .map(|index| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let noise = ((state >> 20) as i32 - 2048) as f32 * 1.5;
                let pulse = if index % 240 == 0 { 6000.0 } else { 0.0 };
                let value = pulse + noise + 1.5 * history[0] - 0.85 * history[1];
                history[1] = history[0];
                history[0] = value;
                value.clamp(-24_000.0, 24_000.0) as i16
            })
            .collect()
    }

    /// Build an Opus encoder **through the factory** with `params` and run `frames` of `pcm` through
    /// it, returning the packets. The factory path is the point: it is what the media slow path,
    /// the WS bridge and the conference all call.
    fn opus_encode_frames(params: OpusParams, pcm: &[i16], frames: usize) -> Vec<Vec<u8>> {
        let spec = CodecSpec::new(111, "opus", 48_000, 2, 20).with_opus_params(Some(params));
        let mut encoder = encoder_for(&spec).expect("Opus encoder");
        let frame = encoder.frame_samples();
        let mut buffer = vec![0u8; 1500];
        (0..frames)
            .map(|index| {
                let written = encoder
                    .encode(&pcm[index * frame..(index + 1) * frame], &mut buffer)
                    .expect("encode");
                buffer[..written].to_vec()
            })
            .collect()
    }

    /// Mean packet length over `packets`, the coarsest observable of "the bitstream changed".
    fn mean_length(packets: &[Vec<u8>]) -> f64 {
        packets.iter().map(Vec::len).sum::<usize>() as f64 / packets.len() as f64
    }

    #[test]
    fn opus_builds_both_directions() {
        // Both halves of RFC 6716 are wired and Opus is royalty-free, so no build feature gates it:
        // Opus ↔ G.711 / AMR-WB transcode builds in either direction.
        let spec = CodecSpec::new(96, "opus", 48000, 2, 20);
        let decoder = decoder_for(&spec).expect("Opus decodes");
        let encoder = encoder_for(&spec).expect("Opus encodes");
        // RFC 7587 §4.1: Opus clocks RTP at 48 kHz in every mode, in both directions.
        assert_eq!(decoder.rtp_clock_rate_hz(), 48_000);
        assert_eq!(encoder.rtp_clock_rate_hz(), 48_000);
        assert_eq!(encoder.params().channels, 1, "the engine's egress is mono");
        assert_eq!(encoder.frame_samples(), 960, "48 kHz × 20 ms");
        // Opus is stateful in every layer, so the conference shared-encode fan-out must never take
        // its payload — see the trait docs and `opus::codec`'s own regression test.
        assert!(!encoder.is_stateless());
    }

    #[test]
    fn opus_maxaveragebitrate_sets_the_encoder_target_rate() {
        // RFC 7587 §6.1: `maxaveragebitrate` is the peer's maximum average receive bitrate, so it is
        // the rate the engine encodes at. It has to reach the bitstream, not just the struct.
        let pcm = opus_speech(960 * 30);
        let low = opus_encode_frames(
            OpusParams {
                max_average_bitrate: Some(12_000),
                ..OpusParams::default()
            },
            &pcm,
            25,
        );
        let high = opus_encode_frames(
            OpusParams {
                max_average_bitrate: Some(64_000),
                ..OpusParams::default()
            },
            &pcm,
            25,
        );
        // 12 kbit/s × 20 ms = 30 bytes/packet; 64 kbit/s × 20 ms = 160. Compare against the nominal
        // budget rather than against each other, so the test states the *rate*, not just "bigger".
        assert!(
            (mean_length(&low) - 30.0).abs() < 12.0,
            "12 kbit/s should average ≈30 bytes per 20 ms packet, got {:.1}",
            mean_length(&low)
        );
        assert!(
            (mean_length(&high) - 160.0).abs() < 45.0,
            "64 kbit/s should average ≈160 bytes per 20 ms packet, got {:.1}",
            mean_length(&high)
        );
        // The rate also drives the mode/bandwidth decision, which is coded in the TOC (RFC 6716
        // §3.1, Table 2): 12 kbit/s cannot afford fullband, 64 kbit/s does not need SILK.
        let low_toc = Toc::parse(low[20][0]);
        let high_toc = Toc::parse(high[20][0]);
        assert_eq!(low_toc.mode(), Mode::Silk, "12 kbit/s is a speech rate");
        assert!(
            matches!(
                low_toc.bandwidth(),
                Bandwidth::Narrowband | Bandwidth::Mediumband | Bandwidth::Wideband
            ),
            "12 kbit/s cannot afford SWB/FB, got {:?}",
            low_toc.bandwidth()
        );
        assert_eq!(high_toc.bandwidth(), Bandwidth::Fullband, "64 kbit/s is FB");
    }

    #[test]
    fn opus_maxplaybackrate_caps_the_coded_bandwidth() {
        // RFC 7587 §6.1 / §3.1.1: `maxplaybackrate` is the peer's maximum output sampling rate, so
        // it caps the audio bandwidth the engine spends bits on — and the bandwidth is coded in the
        // TOC byte (RFC 6716 §3.1, Table 2), so it is directly observable on the wire.
        let pcm = opus_speech(960 * 30);
        for (playback_rate, expected) in [
            (8_000u32, Bandwidth::Narrowband),
            (12_000, Bandwidth::Mediumband),
            (16_000, Bandwidth::Wideband),
        ] {
            let packets = opus_encode_frames(
                OpusParams {
                    max_playback_rate_hz: playback_rate,
                    ..OpusParams::default()
                },
                &pcm,
                25,
            );
            for (index, packet) in packets.iter().enumerate().skip(2) {
                assert_eq!(
                    Toc::parse(packet[0]).bandwidth(),
                    expected,
                    "maxplaybackrate={playback_rate} must cap the TOC bandwidth (packet {index})"
                );
            }
        }
        // The RFC 7587 §6.1 default (48000) leaves the encoder free to go fullband, which at the
        // default rate it does — so the cap above is a real change, not the encoder's own choice.
        let unlimited = opus_encode_frames(OpusParams::default(), &pcm, 25);
        assert_eq!(
            Toc::parse(unlimited[20][0]).bandwidth(),
            Bandwidth::Fullband,
            "an uncapped Opus leg codes fullband"
        );
    }

    #[test]
    fn opus_cbr_makes_every_packet_the_same_length() {
        // RFC 7587 §6.1 `cbr=1`: "the decoder prefers the use of ... constant bitrate". CBR pads
        // every packet to exactly the rate's byte budget; VBR (the default) does not.
        let pcm = opus_speech(960 * 30);
        let constant = opus_encode_frames(
            OpusParams {
                cbr: true,
                max_average_bitrate: Some(32_000),
                ..OpusParams::default()
            },
            &pcm,
            25,
        );
        let variable = opus_encode_frames(
            OpusParams {
                cbr: false,
                max_average_bitrate: Some(32_000),
                ..OpusParams::default()
            },
            &pcm,
            25,
        );
        let first = constant[0].len();
        assert!(
            constant.iter().all(|packet| packet.len() == first),
            "cbr=1 must pad every packet to one length, got {:?}",
            constant.iter().map(Vec::len).collect::<Vec<_>>()
        );
        // 32 kbit/s × 20 ms = 80 bytes.
        assert_eq!(first, 80, "the constant length is the rate's byte budget");
        // The default (VBR) genuinely varies, so the assertion above is not vacuous.
        assert!(
            variable
                .iter()
                .any(|packet| packet.len() != variable[0].len()),
            "cbr=0 must let the packet size follow the content, got {:?}",
            variable.iter().map(Vec::len).collect::<Vec<_>>()
        );
    }

    #[test]
    fn opus_useinbandfec_puts_a_recoverable_copy_of_the_previous_frame_in_each_packet() {
        // RFC 7587 §6.1 `useinbandfec=1`: the peer's decoder will use Opus in-band FEC, so the
        // engine must actually generate the LBRR copy (RFC 6716 §2.1.7 / §4.4). The proof is the
        // recovery itself: lose a packet, ask the *next* packet's FEC for the frame that was lost,
        // and see how close it lands to the frame the sender really encoded.
        const FRAMES: usize = 20;
        const LOST: usize = 12;
        let pcm = opus_speech(960 * (FRAMES + 2));

        /// Decode `packets` cleanly, then replay them with `LOST` dropped and recover it from the
        /// following packet's FEC. Returns (mean packet length, correlation of the recovered frame
        /// with the true one).
        fn recover(packets: &[Vec<u8>]) -> (f64, f64) {
            use crate::opus::decoder::{OpusDecoder, MAX_PACKET_SAMPLES};

            let mut scratch = vec![0i16; MAX_PACKET_SAMPLES];
            let mut truth = OpusDecoder::new(48_000, 1).expect("decoder");
            let mut lost_frame = Vec::new();
            for (index, packet) in packets.iter().enumerate() {
                let written = truth
                    .decode(Some(packet), &mut scratch, MAX_PACKET_SAMPLES, false)
                    .expect("decode");
                if index == LOST {
                    lost_frame = scratch[..written].to_vec();
                }
            }
            // The lossy receiver: everything up to the gap, then the packet after it, FEC-decoded.
            let mut lossy = OpusDecoder::new(48_000, 1).expect("decoder");
            for packet in packets.iter().take(LOST) {
                lossy
                    .decode(Some(packet), &mut scratch, MAX_PACKET_SAMPLES, false)
                    .expect("decode");
            }
            let written = lossy
                .decode(Some(&packets[LOST + 1]), &mut scratch, 960, true)
                .expect("fec decode");
            let recovered = &scratch[..written];

            let dot: f64 = recovered
                .iter()
                .zip(&lost_frame)
                .map(|(&x, &y)| f64::from(x) * f64::from(y))
                .sum();
            let energy =
                |frame: &[i16]| -> f64 { frame.iter().map(|&x| f64::from(x) * f64::from(x)).sum() };
            let (left, right) = (energy(recovered), energy(&lost_frame));
            let correlation = if left <= 0.0 || right <= 0.0 {
                0.0
            } else {
                dot / (left.sqrt() * right.sqrt())
            };
            (
                packets.iter().map(Vec::len).sum::<usize>() as f64 / packets.len() as f64,
                correlation,
            )
        }

        let (fec_bytes, fec_correlation) = recover(&opus_encode_frames(
            OpusParams {
                use_inband_fec: true,
                ..OpusParams::default()
            },
            &pcm,
            FRAMES + 2,
        ));
        let (plain_bytes, plain_correlation) =
            recover(&opus_encode_frames(OpusParams::default(), &pcm, FRAMES + 2));

        // With FEC the "lost" frame comes back recognisably; without it, all the decoder can do is
        // extrapolate, and the result bears no resemblance to what was actually sent.
        assert!(
            fec_correlation > 0.4,
            "useinbandfec=1 must let the next packet reconstruct the lost frame, correlation {fec_correlation:.3}"
        );
        assert!(
            plain_correlation < 0.25,
            "without FEC there is nothing to reconstruct from, yet correlation was {plain_correlation:.3} — the test is not measuring FEC"
        );
        // And the LBRR copy is paid for in bytes, which is the other half of the evidence.
        assert!(
            fec_bytes > plain_bytes * 1.05,
            "the LBRR copy must cost bits: {fec_bytes:.1} vs {plain_bytes:.1} bytes/packet"
        );
    }

    #[test]
    fn opus_usedtx_collapses_a_silent_run_to_bare_toc_packets() {
        // RFC 7587 §6.1 `usedtx=1`: the peer accepts discontinuous transmission. Fed digital
        // silence, the encoder must stop spending bits and emit the one-byte TOC RFC 6716 §3.1
        // defines as a frame with no compressed data — and must *not* when the peer did not ask.
        let silence = vec![0i16; 960 * 30];
        let with_dtx = opus_encode_frames(
            OpusParams {
                use_dtx: true,
                ..OpusParams::default()
            },
            &silence,
            25,
        );
        let without_dtx = opus_encode_frames(OpusParams::default(), &silence, 25);

        // libopus only enters DTX after ~10 frames of inactivity (`NB_SPEECH_FRAMES_BEFORE_DTX`),
        // so score the tail.
        assert!(
            with_dtx[15..].iter().all(|packet| packet.len() == 1),
            "usedtx=1 must collapse sustained silence to bare TOC packets, got {:?}",
            with_dtx.iter().map(Vec::len).collect::<Vec<_>>()
        );
        assert!(
            without_dtx.iter().all(|packet| packet.len() > 1),
            "usedtx=0 must keep sending real packets through silence, got {:?}",
            without_dtx.iter().map(Vec::len).collect::<Vec<_>>()
        );
        // A bare TOC is a legal packet, not a truncation: this crate's decoder reads it as "no data"
        // and conceals, exactly as the peer's will.
        let mut decoder =
            decoder_for(&CodecSpec::new(111, "opus", 48_000, 2, 20)).expect("decoder");
        let mut pcm = vec![0i16; 5760];
        assert_eq!(
            decoder.decode(&with_dtx[20], &mut pcm).expect("decode DTX"),
            960
        );
    }

    #[test]
    fn opus_fmtp_defaults_leave_the_encoder_at_the_rfc_7587_posture() {
        // No `a=fmtp` at all must behave exactly like the explicit RFC 7587 §6.1 default set — the
        // parameters are honoured through one path, not two.
        let pcm = opus_speech(960 * 12);
        let implicit = {
            let spec = CodecSpec::new(111, "opus", 48_000, 2, 20);
            assert!(spec.opus.is_none(), "no fmtp was attached");
            let mut encoder = encoder_for(&spec).expect("encoder");
            let mut buffer = vec![0u8; 1500];
            (0..10)
                .map(|index| {
                    let written = encoder
                        .encode(&pcm[index * 960..(index + 1) * 960], &mut buffer)
                        .expect("encode");
                    buffer[..written].to_vec()
                })
                .collect::<Vec<_>>()
        };
        let explicit = opus_encode_frames(OpusParams::default(), &pcm, 10);
        assert_eq!(implicit, explicit);
    }

    #[test]
    fn opus_decoder_follows_the_spec_rate_channels_and_ptime() {
        // Mono (no `sprop-stereo`), 20 ms: 48 kHz × 20 ms = 960 samples, 960 interleaved values.
        let mono = CodecSpec::new(111, "opus", 48_000, 2, 20);
        let decoder = decoder_for(&mono).expect("mono Opus decoder");
        assert_eq!(decoder.params().sample_rate_hz, 48_000);
        assert_eq!(decoder.params().channels, 1, "sprop-stereo defaults to 0");
        assert_eq!(decoder.params().ptime_ms, 20);
        assert_eq!(decoder.frame_samples(), 960);

        // RFC 7587 §6.1 `sprop-stereo=1`: the peer sends stereo, so the decoder is built for two
        // channels and one 20 ms frame is 1920 **interleaved** values (the crate channel contract).
        let stereo =
            CodecSpec::new(111, "opus", 48_000, 2, 20).with_opus_params(Some(OpusParams {
                sprop_stereo: true,
                ..OpusParams::default()
            }));
        let decoder = decoder_for(&stereo).expect("stereo Opus decoder");
        assert_eq!(decoder.params().channels, 2);
        assert_eq!(decoder.frame_samples(), 1920);
        assert_eq!(
            decoder.params().frame_samples(),
            960,
            "per channel, in time"
        );

        // A 60 ms leg (RFC 6716 §3.1 frame duration) scales the frame, not the rate.
        let long = CodecSpec::new(111, "opus", 48_000, 2, 60);
        let decoder = decoder_for(&long).expect("60 ms Opus decoder");
        assert_eq!(decoder.frame_samples(), 2880);
        assert_eq!(decoder.rtp_clock_rate_hz(), 48_000);
    }

    #[test]
    fn opus_spec_is_normalised_to_the_rfc_7587_clock_and_rtpmap_channels() {
        // RFC 7587 §4.1/§7.1: Opus always clocks RTP at 48 kHz. §7: the rtpmap channel count MUST be
        // 2. A peer signalling `opus/16000/1` is out of spec — the spec wins, so both are corrected.
        let spec = CodecSpec::new(111, "opus", 16_000, 1, 20);
        assert!(spec.is_opus());
        assert_eq!(spec.clock_rate_hz, 48_000);
        assert_eq!(spec.channels, 2);
        // The correction is Opus-only — every other codec keeps exactly what was signalled.
        let l16 = CodecSpec::new(96, "L16", 44_100, 2, 20);
        assert_eq!((l16.clock_rate_hz, l16.channels), (44_100, 2));
    }

    #[test]
    fn opus_params_default_to_the_rfc_7587_values() {
        // RFC 7587 §6.1 defaults: maxplaybackrate 48000, maxptime 120, every flag 0/mono, and no
        // fixed maxaveragebitrate (it is mode-dependent).
        let params = OpusParams::default();
        assert_eq!(params.max_playback_rate_hz, 48_000);
        assert_eq!(params.max_ptime_ms, 120);
        assert_eq!(params.max_average_bitrate, None);
        assert!(!params.stereo);
        assert!(!params.sprop_stereo);
        assert!(!params.cbr);
        assert!(!params.use_inband_fec);
        assert!(!params.use_dtx);
        // An Opus spec with no fmtp reads the same defaults through `opus_params()`.
        assert_eq!(
            CodecSpec::new(111, "opus", 48_000, 2, 20).opus_params(),
            params
        );
    }

    #[test]
    fn opus_channel_counts_come_from_fmtp_not_from_the_rtpmap() {
        // `channels` is pinned at 2 for every Opus stream (RFC 7587 §7), so reading it as the audio
        // channel count would make every mono Opus leg "stereo". The fmtp answers instead.
        let mono = CodecSpec::new(111, "opus", 48_000, 2, 20);
        assert_eq!(mono.decode_channels(), 1, "sprop-stereo defaults to 0");
        assert_eq!(mono.encode_channels(), 1);

        let stereo_in =
            CodecSpec::new(111, "opus", 48_000, 2, 20).with_opus_params(Some(OpusParams {
                sprop_stereo: true,
                ..OpusParams::default()
            }));
        assert_eq!(stereo_in.decode_channels(), 2, "the peer sends stereo");
        assert_eq!(
            stereo_in.encode_channels(),
            1,
            "the engine's media path is mono, so it never encodes stereo"
        );

        // `stereo=1` is a receive ceiling (RFC 7587 §7.1), not an obligation — egress stays mono.
        let stereo_out =
            CodecSpec::new(111, "opus", 48_000, 2, 20).with_opus_params(Some(OpusParams {
                stereo: true,
                ..OpusParams::default()
            }));
        assert_eq!(stereo_out.decode_channels(), 1);
        assert_eq!(stereo_out.encode_channels(), 1);
    }

    #[test]
    fn opus_maxptime_clamps_the_leg_ptime() {
        // RFC 7587 §6.1/§7: `maxptime` is the longest packet the peer will accept, so a negotiated
        // 60 ms ptime against `maxptime=40` must send 40 ms — the parameter is honoured, not stored.
        let clamped =
            CodecSpec::new(111, "opus", 48_000, 2, 60).with_opus_params(Some(OpusParams {
                max_ptime_ms: 40,
                ..OpusParams::default()
            }));
        assert_eq!(clamped.ptime_ms, 40);
        // A maxptime above the negotiated ptime does not raise it (it is a ceiling, not a target).
        let unclamped = CodecSpec::new(111, "opus", 48_000, 2, 20)
            .with_opus_params(Some(OpusParams::default()));
        assert_eq!(unclamped.ptime_ms, 20);
        // A degenerate `maxptime=0` cannot floor the ptime to zero (that would be a zero-length frame).
        let degenerate =
            CodecSpec::new(111, "opus", 48_000, 2, 20).with_opus_params(Some(OpusParams {
                max_ptime_ms: 0,
                ..OpusParams::default()
            }));
        assert_eq!(degenerate.ptime_ms, 1);
    }

    #[test]
    fn opus_params_are_ignored_on_a_non_opus_spec() {
        // The carrier is Opus-specific; attaching it to G.711 must not touch the spec (in particular
        // it must not clamp its ptime through an Opus `maxptime`).
        let spec = CodecSpec::new(0, "PCMU", 8000, 1, 60).with_opus_params(Some(OpusParams {
            max_ptime_ms: 20,
            ..OpusParams::default()
        }));
        assert_eq!(spec.ptime_ms, 60);
        assert!(spec.opus.is_none());
    }

    #[test]
    fn opus_fmtp_range_clamps_follow_rfc_7587() {
        // §6.1 ranges: maxplaybackrate 8000..=48000, maxaveragebitrate 6000..=510000, ptime ..=120.
        assert_eq!(OpusParams::clamp_playback_rate_hz(4000), 8000);
        assert_eq!(OpusParams::clamp_playback_rate_hz(96_000), 48_000);
        assert_eq!(OpusParams::clamp_playback_rate_hz(16_000), 16_000);
        assert_eq!(OpusParams::clamp_average_bitrate(1), 6000);
        assert_eq!(OpusParams::clamp_average_bitrate(1_000_000), 510_000);
        assert_eq!(OpusParams::clamp_average_bitrate(20_000), 20_000);
        assert_eq!(OpusParams::clamp_ptime_ms(0), 1);
        assert_eq!(OpusParams::clamp_ptime_ms(255), 120);
        assert_eq!(OpusParams::clamp_ptime_ms(60), 60);
    }

    #[test]
    fn mono_only_codecs_reject_a_multi_channel_spec() {
        // A stereo `L16/44100/2` decoded by the mono L16 codec would read interleaved pairs as
        // consecutive samples — double-speed, channels smeared. Reject instead of mis-decoding.
        for name in ["PCMU", "PCMA", "G722", "GSM", "L16", "G726-32"] {
            let spec = CodecSpec::new(96, name, 8000, 2, 20);
            assert!(
                matches!(decoder_for(&spec), Err(CodecError::Unsupported(_))),
                "{name} decoder must decline a stereo spec"
            );
            assert!(
                matches!(encoder_for(&spec), Err(CodecError::Unsupported(_))),
                "{name} encoder must decline a stereo spec"
            );
        }
        // Mono specs for the same codecs still build.
        for name in ["PCMU", "PCMA", "G722", "GSM", "L16", "G726-32"] {
            let spec = CodecSpec::new(96, name, 8000, 1, 20);
            assert!(decoder_for(&spec).is_ok(), "{name} mono decoder");
            assert!(encoder_for(&spec).is_ok(), "{name} mono encoder");
        }
    }

    #[test]
    fn an_unimplemented_codec_names_itself_and_says_relay_still_works() {
        // A codec trace that reads "unknown or unsupported codec" sends an operator to the source to
        // work out which codec the engine declined. The planned-but-unbuilt ones say what they are,
        // where they are planned, and that only *transcoding* is missing — the distinction that
        // decides whether a call had to fail at all (docs/codec-licensing.md).
        // G.729 has its own pair of tests below, because whether it is implemented depends on the
        // build and the message has to say which.
        {
            let (name, expected) = ("G723", "G.723.1 transcoding is not implemented");
            let spec = CodecSpec::new(18, name, 8000, 1, 20);
            let Err(CodecError::Unsupported(message)) = decoder_for(&spec) else {
                panic!("{name} has no decoder in this build");
            };
            assert!(message.contains(expected), "{name}: {message}");
            assert!(
                message.contains("passthrough/relay is always available"),
                "{name} must not read as if the call had to fail: {message}"
            );
            let Err(CodecError::Unsupported(message)) = encoder_for(&spec) else {
                panic!("{name} has no encoder in this build");
            };
            assert!(message.contains(expected), "{name}: {message}");
        }
    }

    #[cfg(not(feature = "evs"))]
    #[test]
    fn evs_transcoding_is_unsupported_without_the_evs_feature() {
        // Default build: EVS decoding is gated off (patent-licensed). Both directions name the
        // feature and say relaying is unaffected.
        let spec = CodecSpec::new(96, "EVS", 16_000, 1, 20);
        for result in [decoder_for(&spec).err(), encoder_for(&spec).err()] {
            let Some(CodecError::Unsupported(message)) = result else {
                panic!("EVS has neither half without the feature");
            };
            assert!(message.contains("`evs` build feature"), "{message}");
            assert!(
                message.contains("passthrough/relay is always available"),
                "{message}"
            );
        }
    }

    #[cfg(not(feature = "amr"))]
    #[test]
    fn amr_transcoding_is_unsupported_without_the_amr_feature() {
        // Default build: AMR transcoding is gated off (patent-encumbered). Both directions must
        // return Unsupported — never panic. (Passthrough/relay never reaches the factory.)
        for name in ["AMR", "AMR-WB"] {
            let spec = CodecSpec::new(96, name, 16000, 1, 20);
            assert!(
                matches!(decoder_for(&spec), Err(CodecError::Unsupported(_))),
                "{name}"
            );
            assert!(
                matches!(encoder_for(&spec), Err(CodecError::Unsupported(_))),
                "{name}"
            );
        }
    }

    #[cfg(not(feature = "g729"))]
    #[test]
    fn g729_transcoding_is_unsupported_without_the_g729_feature() {
        // Default build: G.729 transcoding is gated off (patent-licensed). Both directions return
        // Unsupported rather than panicking, and relaying never reaches the factory at all — which
        // is the distinction the error text has to make, because an operator reading it in a call
        // trace needs to know whether the call can be carried at all.
        let spec = CodecSpec::new(18, "G729", 8000, 1, 20);
        assert!(matches!(
            decoder_for(&spec),
            Err(CodecError::Unsupported(_))
        ));
        assert!(matches!(
            encoder_for(&spec),
            Err(CodecError::Unsupported(_))
        ));
    }

    #[cfg(feature = "g729")]
    #[test]
    fn g729_decodes_and_encodes_with_the_g729_feature() {
        // Both directions are bit-exact against the ITU-T vectors, so the factory offers both and a
        // G.729 leg can be transcoded either way.
        let spec = CodecSpec::new(18, "G729", 8000, 1, 20);
        let decoder = decoder_for(&spec).expect("g729 decoder");
        let encoder = encoder_for(&spec).expect("g729 encoder");
        assert_eq!(decoder.frame_samples(), 160);
        assert_eq!(encoder.frame_samples(), 160);
        assert_eq!(decoder.rtp_clock_rate_hz(), 8_000);
        assert!(
            !encoder.is_stateless(),
            "every stage carries state across frames"
        );
    }

    #[cfg(feature = "g729")]
    #[test]
    fn the_g729_annex_b_posture_comes_from_the_spec() {
        // RFC 3555 §4.1.13 makes Annex B the default, so a spec built from an offer that said
        // nothing arrives here with it on and the factory must not quietly turn it off.
        let spec = CodecSpec::new(18, "G729", 8000, 1, 20);
        assert!(spec.annex_b, "the RFC default reaches the factory");
        assert!(encoder_for(&spec).is_ok());
        assert!(encoder_for(&spec.clone().with_annex_b(false)).is_ok());
        assert!(decoder_for(&spec.with_annex_b(false)).is_ok());
    }

    #[test]
    fn the_g729_annex_spellings_resolve_to_the_one_registered_codec() {
        // `G729` is the only registered encoding name (RFC 3551 §6); the annex spellings are what
        // gateways send anyway. They are the same bitstream family — ITU-T G.729 Annex A §A.1 makes
        // the Annex A bitstream identical to the base codec's — so refusing them would decline a
        // call the engine can carry, and Annex B is selected by `annexb=` rather than by the name.
        for name in ["G729", "G729A", "G729B", "G729AB", "g729a"] {
            let spec = CodecSpec::new(18, name, 8000, 1, 20);
            assert_eq!(spec.encoding_name, "G729", "{name}");
        }
        // Nothing else beginning the same way is folded in: G.723.1 is a different codec.
        assert_eq!(CodecSpec::new(4, "G723", 8000, 1, 20).encoding_name, "G723");
    }

    #[cfg(feature = "amr")]
    #[test]
    fn amr_wb_decodes_and_encodes_with_the_amr_feature() {
        // With the `amr` feature, AMR-WB builds in both directions (bit-exact, 3GPP TS 26.174) — so
        // it can be a conference egress codec.
        let wb = CodecSpec::new(96, "AMR-WB", 16000, 1, 20);
        assert!(decoder_for(&wb).is_ok(), "AMR-WB decoder");
        assert!(encoder_for(&wb).is_ok(), "AMR-WB encoder");
    }

    /// The frame type of a single-frame bandwidth-efficient payload (RFC 4867 §4.3): a 4-bit CMR,
    /// then the ToC entry F, FT (4 bits), Q. FT straddles the first two octets.
    #[cfg(feature = "amr")]
    fn bandwidth_efficient_frame_type(payload: &[u8]) -> u8 {
        ((payload[0] & 0x07) << 1) | (payload[1] >> 7)
    }

    #[cfg(feature = "amr")]
    fn octet_aligned(spec: CodecSpec) -> CodecSpec {
        spec.with_amr_params(Some(AmrParams {
            octet_align: Some(true),
            ..AmrParams::default()
        }))
    }

    #[cfg(feature = "amr")]
    #[test]
    fn amr_wb_encoder_honours_the_spec_encode_mode() {
        // `encode_mode` is the preferred egress mode. A spec with no fmtp is bandwidth-efficient
        // (RFC 4867 §8.1: "If 0 or if not present, bandwidth-efficient operation is employed").
        let pcm: Vec<i16> = (0..320)
            .map(|i| ((i as f32 * 0.2).sin() * 6000.0) as i16)
            .collect();
        let mut payload = vec![0u8; 64];

        let mut mode0 =
            encoder_for(&CodecSpec::new(96, "AMR-WB", 16000, 1, 20).with_encode_mode(Some(0)))
                .expect("amr-wb encoder");
        assert!(mode0.encode(&pcm, &mut payload).expect("encode") > 0);
        assert_eq!(bandwidth_efficient_frame_type(&payload), 0);

        // 3GPP TS 26.114 §7.5.2.1.2.1: "the highest codec mode of the negotiated mode-set (or of
        // all modes, if no mode-set was included in the SDP answer) should be used".
        let mut default =
            encoder_for(&CodecSpec::new(96, "AMR-WB", 16000, 1, 20)).expect("encoder");
        assert!(default.encode(&pcm, &mut payload).expect("encode") > 0);
        assert_eq!(bandwidth_efficient_frame_type(&payload), 8);

        // The octet-aligned ToC octet (§4.4.2) carries FT in bits 6..3.
        let mut aligned = encoder_for(
            &octet_aligned(CodecSpec::new(96, "AMR-WB", 16000, 1, 20)).with_encode_mode(Some(2)),
        )
        .expect("encoder");
        assert_eq!(aligned.encode(&pcm, &mut payload), Ok(2 + 32));
        assert_eq!((payload[0], (payload[1] >> 3) & 0x0F), (0xF0, 2));
    }

    #[cfg(feature = "amr")]
    #[test]
    fn amr_nb_decodes_and_encodes_the_wired_modes() {
        // AMR-NB decode and encode are bit-exact for all 8 modes (3GPP TS 26.074), enabling
        // AMR-NB↔G.711 transcode at any negotiated rate.
        let nb = CodecSpec::new(97, "AMR", 8000, 1, 20);
        let mut decoder = decoder_for(&octet_aligned(nb.clone())).expect("AMR-NB decoder builds");
        // A minimal RFC 4867 octet-aligned mode-0 (MR475) frame: CMR=0xF, then ToC (F=0, FT=0, Q=1),
        // then 12 speech bytes — decodes to one 160-sample 8 kHz frame.
        let payload = {
            let mut bytes = vec![0xF0u8, 0x04];
            bytes.extend(std::iter::repeat_n(0u8, 12));
            bytes
        };
        let mut pcm = [0i16; 160];
        assert_eq!(
            decoder.decode(&payload, &mut pcm).expect("AMR-NB decodes"),
            160,
            "one 20 ms / 160-sample frame"
        );
        // Every speech frame type builds as the preferred mode, and is the mode sent.
        let speech: Vec<i16> = (0..160)
            .map(|i| ((i as f32 * 0.3).sin() * 6000.0) as i16)
            .collect();
        for frame_type in 0u8..=7 {
            let mut encoder = encoder_for(&nb.clone().with_encode_mode(Some(frame_type)))
                .expect("encoder builds");
            let mut payload = [0u8; 64];
            encoder.encode(&speech, &mut payload).expect("encode");
            assert_eq!(bandwidth_efficient_frame_type(&payload), frame_type);
        }
        // A non-speech frame type (e.g. FT=8 / SID) is declined.
        assert!(
            matches!(
                encoder_for(&nb.with_encode_mode(Some(8))),
                Err(CodecError::Unsupported(_))
            ),
            "SID/DTX frame type is declined"
        );
    }

    /// RFC 4867 §4.5: interleaving, robust sorting and frame CRCs are "OPTIONAL to implement", and
    /// §8.3.1 lets an answerer drop a payload type it cannot return unmodified. The factory is what
    /// the answer's codec choice asks, so it has to say no.
    #[cfg(feature = "amr")]
    #[test]
    fn amr_configurations_the_engine_does_not_implement_are_refused() {
        let refused = [
            AmrParams {
                crc: Some(true),
                octet_align: Some(true),
                ..AmrParams::default()
            },
            AmrParams {
                robust_sorting: Some(true),
                ..AmrParams::default()
            },
            AmrParams {
                interleaving: Some(30),
                ..AmrParams::default()
            },
            AmrParams {
                malformed: true,
                ..AmrParams::default()
            },
        ];
        for name in ["AMR", "AMR-WB"] {
            let rate = if name == "AMR" { 8000 } else { 16000 };
            for params in refused {
                let spec = CodecSpec::new(96, name, rate, 1, 20).with_amr_params(Some(params));
                assert!(spec.amr_unsupported().is_some(), "{name} {params:?}");
                assert!(matches!(
                    encoder_for(&spec),
                    Err(CodecError::Unsupported(_))
                ));
                assert!(matches!(
                    decoder_for(&spec),
                    Err(CodecError::Unsupported(_))
                ));
            }
            // The same parameters spelled out as off are the plain configuration.
            let plain = CodecSpec::new(96, name, rate, 1, 20).with_amr_params(Some(AmrParams {
                crc: Some(false),
                robust_sorting: Some(false),
                octet_align: Some(false),
                ..AmrParams::default()
            }));
            assert!(encoder_for(&plain).is_ok() && decoder_for(&plain).is_ok());
            // Two channels, and a mode-set naming a mode the codec does not have.
            assert!(encoder_for(&CodecSpec::new(96, name, rate, 2, 20)).is_err());
            let bad_set = CodecSpec::new(96, name, rate, 1, 20).with_allowed_modes(vec![0, 9]);
            assert!(matches!(
                encoder_for(&bad_set),
                Err(CodecError::Unsupported(_))
            ));
        }
        // AMR has modes 0 to 7 only; 8 is an AMR-WB mode.
        let narrowband = CodecSpec::new(97, "AMR", 8000, 1, 20).with_allowed_modes(vec![0, 8]);
        assert!(encoder_for(&narrowband).is_err());
        // The parameters of another codec's fmtp never reach an AMR decision.
        let other = CodecSpec::new(0, "PCMU", 8000, 1, 20).with_amr_params(Some(refused[0]));
        assert_eq!(other.amr, None);
        assert_eq!(other.amr_unsupported(), None);
    }

    /// The string literals `function` matches an encoding name against, read from this file.
    fn match_arm_names(function: &str) -> Vec<String> {
        let source = include_str!("factory.rs");
        let start = source
            .find(&format!("pub fn {function}("))
            .expect("function");
        let body = &source[start..];
        let end = body.find("\n}\n").expect("end of function");
        body[..end]
            .lines()
            .map(str::trim)
            .filter(|line| line.contains("=>") && !line.starts_with("//"))
            .filter_map(|line| line.split("=>").next())
            .flat_map(|pattern| pattern.split('|'))
            .map(str::trim)
            .filter_map(|name| name.strip_prefix('"')?.strip_suffix('"'))
            .map(str::to_owned)
            .collect()
    }

    #[test]
    fn every_codec_the_factory_has_an_arm_for_is_a_known_codec() {
        // The capability list is derived from `KNOWN_CODECS`, so an arm with no entry there would
        // be a codec the engine serves and never advertises.
        for function in ["decoder_for", "encoder_for"] {
            let names = match_arm_names(function);
            assert!(names.len() >= 6, "{function}: read {names:?}");
            for name in names {
                assert!(
                    KNOWN_CODECS.iter().any(|codec| codec.encoding_name == name),
                    "{function} has an arm for {name} and KNOWN_CODECS has no entry for it"
                );
            }
        }
        // The two arms that are not string literals.
        for name in [OPUS_ENCODING_NAME, EVS_ENCODING_NAME, "G726-32"] {
            assert!(KNOWN_CODECS.iter().any(|codec| codec.encoding_name == name));
        }
        // And the other way: an entry names something the factory at least recognises, which a
        // feature being off does not change (the refusal then names the feature).
        for codec in KNOWN_CODECS {
            let spec = CodecSpec::new(96, codec.encoding_name, codec.clock_rate_hz, 1, 20);
            if let Err(CodecError::Unsupported(reason)) = decoder_for(&spec) {
                assert!(reason.contains("build feature"), "{}: {reason}", codec.name);
            }
        }
    }

    #[test]
    fn the_available_codecs_are_the_ones_the_factory_builds() {
        let available = available_codecs();
        for name in ["PCMU", "PCMA", "G722", "G726", "GSM", "CN", "L16", "opus"] {
            assert!(available.contains(&name), "{name}: {available:?}");
        }
        assert_eq!(available.contains(&"G729"), cfg!(feature = "g729"));
        assert_eq!(available.contains(&"AMR"), cfg!(feature = "amr"));
        assert_eq!(available.contains(&"AMR-WB"), cfg!(feature = "amr"));
        // Comfort noise has a decoder and, by design, no encoder; it is available all the same.
        let noise = CodecSpec::new(13, "CN", 8000, 1, 20);
        assert!(decoder_for(&noise).is_ok() && encoder_for(&noise).is_err());
    }

    #[test]
    fn telephone_event_is_recognised_and_unsupported_as_audio() {
        let spec = CodecSpec::new(101, "telephone-event", 8000, 1, 20);
        assert!(spec.is_telephone_event());
        assert!(matches!(
            decoder_for(&spec),
            Err(CodecError::Unsupported(_))
        ));
    }

    #[test]
    fn zero_channels_and_ptime_are_clamped() {
        let spec = CodecSpec::new(0, "PCMU", 8000, 0, 0);
        assert_eq!(spec.channels, 1);
        assert_eq!(spec.ptime_ms, 1);
    }
}
