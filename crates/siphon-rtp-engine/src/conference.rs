//! The userspace **conference** slow path: an N-party audio mixer (MCU).
//!
//! Where a [`crate::media_pipeline::MediaCall`] bridges exactly two legs and is *packet-driven* (one
//! ingress packet → one egress packet), a conference mixes **many** legs and is *clock-driven*: a
//! 20 ms room tick pops one frame from every participant, mixes them, and emits one egress frame to
//! every participant — independent of each leg's arrival timing. Each participant is a
//! [`MediaLeg`] (jitter + decode + encode + its own egress SSRC)
//! plus a resampler pair to/from the room rate and an energy VAD; the room math lives in
//! [`Mixer`].
//!
//! Like the other slow-path actors this is split into a **pure, synchronous** core ([`Conference`] —
//! feed it datagrams via [`Conference::ingest`], advance it with [`Conference::tick`], collect the
//! datagrams to send) and a thin async wrapper (`run_conference`) that does the datapath I/O off a
//! `tokio` interval. The core takes a logical clock from its tick cadence (never `Instant::now()`),
//! so it unit-tests deterministically without sockets.
//!
//! ## Security (RTPBleed, docs/security-and-nat.md §4)
//! Unlike a SIPREC tee, every conference endpoint is a full **inbound** surface, so each participant
//! re-enforces the signalled-source gate and a constrained latch on ingress exactly as the media and
//! SRTP paths do — a packet from an unsignalled source is dropped before it can enter the mix, and a
//! participant with no resolved destination is never sent to.

use std::net::SocketAddr;

use bytes::Bytes;
use dashmap::DashMap;

use siphon_rtp_codec::{Decoder, Encoder};
use siphon_rtp_datapath::{
    rtp_media_ssrc, Datapath, EndpointId, ObservedRtcp, RxPacket, SourceFilter,
};
use siphon_rtp_dsp::resample::Resampler;
use siphon_rtp_dsp::EnergyVad;
use siphon_rtp_media::dtmf::DtmfDetector;
use siphon_rtp_media::fanout::MediaSink;
use siphon_rtp_media::jitter::JitterBuffer;
use siphon_rtp_media::leg::{MediaLeg, PcmFrame};
use siphon_rtp_media::mixer::{MixInputs, Mixer, Monitor, Role, Whisper, MAX_PARTICIPANTS};
use siphon_rtp_media::playback::{
    FinishedPlayback, Gain, OverlayBus, PlaybackError, MAX_OVERLAY_SLOTS,
};
use siphon_rtp_media::rtcp;
use siphon_rtp_media::rtp::{write_packet_with_csrcs, RtpHeader, RtpPacket};
use siphon_rtp_media::t140::T140Reassembler;
use siphon_rtp_media::text_mixer::{
    TextMixer, TextSourceConfig, MAX_PENDING_TEXT_BYTES, MAX_TEXT_REDUNDANCY,
};
use siphon_rtp_proto::{ConferenceDtmf, Event, PlayEndReason};
use siphon_rtp_srtp::leg::SecureLeg;

use crate::ingress::{Ingress, Refusal, RefusalContext, RefusalLog};
use crate::media_pipeline::{Outbound, PlayRequest};
use crate::reply_latch::{ReplyLatch, SymmetricLatch};

mod bridge;
mod dtmf_forward;
pub mod seat;
mod seating;
mod x3;
pub use bridge::UnbridgeRefusal;
pub use seat::{SeatRefusal, SEAT_VERDICT_TIMEOUT};
pub use seating::{ReleasedSeat, SeatActivation, SeatControl, SeatedCall};
pub use x3::SeatX3Source;

/// The narrowband fast-path room rate (all-G.711/G.726/PSTN, unbridged).
pub const NARROWBAND_RATE_HZ: u32 = 8_000;
/// The wideband room rate — G.722 (RFC 3551 §4.5.2), AMR-WB (3GPP TS 26.171), 16 kHz Opus.
pub const WIDEBAND_RATE_HZ: u32 = 16_000;
/// The full-band room rate. Opus is a 48 kHz codec (RFC 7587 §4.1 fixes its RTP clock at 48 kHz and
/// RFC 6716 §2 its full-band mode at a 20 kHz audio bandwidth), so an all-full-band, unbridged room
/// mixes here and no resampler is built at all — the WebRTC/voice-AI conference keeps everything
/// Opus carries instead of being folded into a 16 kHz room.
pub const FULLBAND_RATE_HZ: u32 = 48_000;
/// The room-rate ladder, ascending. [`Conference::recompute_room_rate`] picks the **lowest tier that
/// is at least every participant's native rate**, so no participant is ever downsampled on the way
/// into the mix (an all-narrowband room stays at 8 kHz and pays no resampling; an all-full-band room
/// stays at 48 kHz for the same reason). A participant between two tiers — a 12/24 kHz Opus
/// `maxplaybackrate`, say — is upsampled to the tier above rather than losing band on the way in.
/// The ladder index also keys the shared listener downsamplers, so it must stay ascending.
const ROOM_RATE_TIERS: [u32; 3] = [NARROWBAND_RATE_HZ, WIDEBAND_RATE_HZ, FULLBAND_RATE_HZ];
/// The rate a **bridged** room is pinned to. A bridge carries bare room-rate frames with no rate tag
/// and the two rooms' memberships move independently, so the only way both ends can agree without
/// inter-room resampling is a fixed rate — the wideband tier, which every codec here can reach.
const BRIDGE_RATE_HZ: u32 = WIDEBAND_RATE_HZ;
/// The highest room rate — the room-frame scratch capacity.
pub const MAX_ROOM_RATE_HZ: u32 = FULLBAND_RATE_HZ;

/// The rate a room recording is pinned to.
///
/// Wideband: the widest a room reaches short of a fullband participant, so a conference that goes
/// wideband mid-recording is captured at its own quality rather than downsampled to whatever rate it
/// happened to start at — while a narrowband room is upsampled into it rather than the file changing
/// rate partway through, which no player handles.
pub const WIDEBAND_RECORDING_RATE_HZ: u32 = 16_000;
/// The room playout interval in milliseconds (RFC 3551 default ptime).
const ROOM_TICK_MS: usize = 20;
/// Samples in one 20 ms room frame at the **maximum** room rate — the scratch-buffer capacity. The
/// live frame is `room_frame` (8 kHz → 160, 16 kHz → 320, 48 kHz → 960).
const ROOM_FRAME: usize = (MAX_ROOM_RATE_HZ as usize / 1000) * ROOM_TICK_MS;
/// The room playout tick — one mixed frame per participant per 20 ms (RFC 3551 default ptime).
pub const ROOM_TICK: std::time::Duration = std::time::Duration::from_millis(ROOM_TICK_MS as u64);
/// The longest packetization interval a participant may carry: the RFC 7587 §6.1 `maxptime`
/// ceiling, which is also the longest audio one RFC 6716 §3.2 code-3 packet can hold. Every other
/// codec here is far below it (G.711/AMR at 20 ms).
const MAX_PTIME_MS: u8 = siphon_rtp_codec::factory::OPUS_MAX_PTIME_MS;
/// Samples **per channel** in the longest decoded native frame the scratch buffers accommodate:
/// 48 kHz (Opus full-band, RFC 7587 §4.1) × 120 ms = 5760.
const MAX_NATIVE_SAMPLES: usize = MAX_ROOM_RATE_HZ as usize / 1000 * MAX_PTIME_MS as usize;
/// Audio channels in the longest decoded frame — an Opus RTP stream is mono or stereo (RFC 7587 §6.1);
/// multistream / surround (RFC 7845) is out of scope and every other codec is mono.
const MAX_NATIVE_CHANNELS: usize = 2;
/// Largest decoded native frame the scratch buffers accommodate, in **interleaved `i16` values**
/// (5760 × 2 = 11520 — see the channel contract in `siphon_rtp_codec`). A multi-channel participant's
/// frame is folded to mono immediately after decode, so every buffer downstream of `native_in` is
/// bounded by [`MAX_NATIVE_SAMPLES`].
const MAX_NATIVE_FRAME: usize = MAX_NATIVE_SAMPLES * MAX_NATIVE_CHANNELS;
/// Largest egress RTP packet.
const MAX_RTP: usize = 1500;
/// Jitter buffer: prime at 2 frames (~40 ms), cap at 16 (bounded playout latency).
const JITTER_TARGET: usize = 2;
const JITTER_MAX: usize = 16;
/// Energy VAD: the mean-square speech threshold and the hangover (frames) that bridges short pauses.
const VAD_THRESHOLD: i64 = 1_000_000;
const VAD_HANGOVER_FRAMES: u32 = 5;
/// Default active-speaker cap (`0` = no cap: a plain N-way call hears everyone). Webinars set a cap.
const DEFAULT_TOP_M: usize = 0;
/// Room ticks between per-participant RTCP Sender Reports (250 × 20 ms = 5 s, RFC 3550 §6.2 default).
const SR_INTERVAL_TICKS: u64 = 250;
/// The RFC 9071 conference text flush cadence, in milliseconds. RFC 4103 §5.2 caps T.140 buffering at
/// 300 ms, so each participant's pending text is distributed to the room at least this often. This is a
/// **second cadence**, independent of the 20 ms audio [`ROOM_TICK`] — text never touches the audio-rate
/// machinery (`room_rate`, the active-speaker mask); RFC 9071 source ids are the CSRC list, kept apart.
const TEXT_FLUSH_INTERVAL_MS: u32 = 300;
/// The conference text flush interval as a [`std::time::Duration`] (the async actor's text timer).
pub const TEXT_FLUSH: std::time::Duration =
    std::time::Duration::from_millis(TEXT_FLUSH_INTERVAL_MS as u64);
/// Largest egress text RTP packet — the RFC 3550 §5.1 fixed header (12), one CSRC (4), and the
/// worst-case RED/T.140 payload: [`MAX_TEXT_REDUNDANCY`] redundant blocks plus the primary, each at
/// most [`MAX_PENDING_TEXT_BYTES`]. Sized from those constants so the buffer always holds a flush's
/// packet (which stays under a 1500-byte MTU — see [`MAX_PENDING_TEXT_BYTES`]).
const MAX_TEXT_RTP: usize =
    12 + 4 + MAX_TEXT_REDUNDANCY * (4 + MAX_PENDING_TEXT_BYTES) + 1 + MAX_PENDING_TEXT_BYTES;

/// A participant's role plus its routing-matrix targets, named by leg tag (resolved to mixer indices
/// each tick, so the routes survive membership changes).
#[derive(Debug, Clone)]
pub struct Routing {
    /// The participant's mixing role.
    pub role: Role,
    /// If set, this participant's audio is whispered privately to that leg tag (supervisor coach) —
    /// it is excluded from the public room mix.
    pub whisper_target: Option<String>,
    /// If set, this participant hears that leg tag directly, the target unaware (supervisor monitor).
    pub monitor_target: Option<String>,
}

impl Default for Routing {
    fn default() -> Self {
        Self {
            role: Role::Talker,
            whisper_target: None,
            monitor_target: None,
        }
    }
}

/// A participant's RFC 4103 Real-Time Text leg, resolved from its `m=text` section (RFC 9071
/// multiparty RTT). A **plaintext** (`RTP/AVP`) leg leaves `secure` unset; a **secure**
/// (SDES-SRTP, `RTP/SAVP`) leg carries its own [`SecureLeg`], keyed exactly like the participant's
/// secure audio leg — each participant's text is secured independently, while the room's text mix
/// stays internal plaintext (the same model as the conference audio; docs/security-and-nat.md §4).
pub struct ParticipantTextConfig {
    /// The engine socket this participant's T.140/RED RTP arrives on (a separate `m=text` port).
    pub ingress_endpoint: EndpointId,
    /// The engine socket the mixed text is transmitted from (muxed onto the same text endpoint).
    pub egress_endpoint: EndpointId,
    /// The participant's text RTP address (latched to its observed source when `latch`).
    pub egress_dst: SocketAddr,
    /// Signalled-source gate for the text stream (its own RTPBleed defence, per-stream — §4).
    pub accepted_source: SourceFilter,
    /// Whether to latch the text reply address to the observed source (symmetric RTP).
    pub latch: bool,
    /// The negotiated T.140 payload type this participant sends and expects (`t140/1000`, RFC 4103).
    pub t140_payload_type: u8,
    /// The negotiated RFC 2198 RED payload type wrapping the T.140 blocks, or `None` for bare T.140.
    pub red_payload_type: Option<u8>,
    /// The synthesized text egress SSRC stamped on this participant's mixed text stream — also its
    /// stable **source identifier** (the CSRC the mixer labels its text with toward others, RFC 9071
    /// §4.2 / RFC 3550 §5.1).
    pub egress_ssrc: u32,
    /// SDES-SRTP crypto for a secure (`RTP/SAVP`) text leg: decrypt this participant's text ingress /
    /// encrypt its text egress with this leg's own keys (RFC 3711 / RFC 4568). `None` for a plaintext
    /// (`RTP/AVP`) text leg. Independent of the audio leg's [`ParticipantConfig::secure`] — a
    /// participant may run plaintext audio with secure text, or the reverse.
    pub secure: Option<SecureLeg>,
}

/// What the RTCP telemetry export needs to file a seat's reports: the engine address the seat sends
/// to (the capture's destination, since the room terminates RTCP rather than relaying it) and the
/// SIP `Call-ID` of the seat's own dialog (the capture's correlation id — every seat is a dialog of
/// its own). Either may be absent; a seat with no `local` publishes nothing.
#[derive(Clone, Debug, Default)]
pub struct SeatTelemetry {
    pub local: Option<SocketAddr>,
    pub sip_call_id: Option<String>,
}

/// Everything the engine resolves from a participant's SDP offer/answer to seat them in a room.
pub struct ParticipantConfig {
    /// The leg tag (SIP From/To tag) — the participant's stable id for routing + events.
    pub tag: String,
    /// Decodes this participant's ingress RTP (its negotiated codec).
    pub decoder: Box<dyn Decoder>,
    /// Encodes the mix toward this participant (its negotiated codec — must be encodable).
    pub encoder: Box<dyn Encoder>,
    /// The engine socket this participant's RTP arrives on.
    pub ingress_endpoint: EndpointId,
    /// The engine socket the mix is transmitted from.
    pub egress_endpoint: EndpointId,
    /// The participant's RTP address (latched to its observed source when `latch`). May be unset
    /// until the first packet arrives — the conference never transmits to an unresolved destination.
    pub egress_dst: SocketAddr,
    /// Signalled-source gate (RTPBleed defence on the inbound path).
    pub accepted_source: SourceFilter,
    /// Whether to latch the participant's reply address to its observed source (symmetric RTP).
    pub latch: bool,
    /// The synthesized egress SSRC stamped on this participant's mix stream (RFC 3550 §5.1).
    pub egress_ssrc: u32,
    /// The egress RTP payload type (the participant's negotiated codec PT).
    pub egress_payload_type: u8,
    /// The participant's codec as the G.107 MOS estimator knows it (`siphon-rtp-hep`), resolved from
    /// the negotiated encoding name — so an AMR-WB / G.722 leg is scored on its own impairment, not
    /// the G.711 default. See `hep_codec_for_name`.
    pub mos_codec: siphon_rtp_hep::mos::Codec,
    /// The participant's RFC 4733 telephone-event format (payload type and clock), if negotiated.
    /// Its events are filtered out of the mix, and regenerated toward the other seats when
    /// [`ParticipantConfig::dtmf`] is [`ConferenceDtmf::Forward`]. A joined seat answers with the
    /// payload type it sends, so one format serves both directions (RFC 4733 §2.3).
    pub telephone_event: Option<crate::sdp::TelephoneEvent>,
    /// Whether this seat's telephone-events are forwarded to the other seats or only raised as
    /// `dtmf` events.
    pub dtmf: ConferenceDtmf,
    /// SDES-SRTP crypto for a secure (`RTP/SAVP`) participant: decrypt ingress / encrypt egress with
    /// this leg's keys. `None` for a plain `RTP/AVP` participant.
    pub secure: Option<SecureLeg>,
    /// This seat is a **DTLS-SRTP** leg (RFC 5764) whose handshake has not completed, so `secure` is
    /// still `None` but the participant is *not* plaintext. While set, the room drops the seat's
    /// ingress and sends it nothing — decoding SRTP as if it were plaintext would mix noise into the
    /// room, and sending the mix in the clear would leak every other participant to a peer that
    /// negotiated encryption. Cleared when the handshake delivers the key.
    pub secure_pending: bool,
    /// The participant's plaintext RFC 4103 text leg (RFC 9071 multiparty RTT), if it offered one.
    /// `None` for an audio-only participant or a declined secure-text section.
    pub text: Option<ParticipantTextConfig>,
    /// This seat runs a **full RFC 8445 ICE agent** that has not yet selected a candidate pair. While
    /// set, the room drops the seat's ingress and sends it nothing: media follows ICE's decision, not
    /// the first packet to arrive, and the signalled `c=` address a NATed ICE peer offers is usually
    /// not where it can actually receive. Cleared by [`ConferenceControl::IceSelected`], which also
    /// re-points egress at the selected pair. Never set for an ice-lite seat — there the datapath's
    /// own layer-4 responder gate already covers it.
    pub ice_pending: bool,
    /// Initial role / routing.
    pub routing: Routing,
    /// How this seat's RTCP is filed by the telemetry export.
    pub telemetry: SeatTelemetry,
    /// Set when the seat is a live call's leg (`conference_seat`); `None` for a joined participant.
    pub call: Option<SeatedCall>,
}

/// One seated participant's RFC 4103 text leg: its own endpoint/gate/latch, the negotiated payload
/// types, its T.140 reassembler, and its text egress SSRC/sequence (the 1000 Hz T.140 clock is owned
/// by the [`TextMixer`], not this leg). Wholly separate from the audio [`MediaLeg`] — a second,
/// independently-anchored stream (RFC 3264 §5/§6).
struct ParticipantText {
    ingress_endpoint: EndpointId,
    egress_endpoint: EndpointId,
    egress_dst: SocketAddr,
    accepted_source: SourceFilter,
    latch: bool,
    /// SSRC-consistent symmetric latch for the text stream (its own, per-stream — §4 layer 3).
    reverse_latch: SymmetricLatch,
    /// Which refusals of this stream's ingress have already been logged at `warn`.
    refusals: RefusalLog,
    t140_payload_type: u8,
    red_payload_type: Option<u8>,
    /// The text egress SSRC (also this participant's source-identifier CSRC toward others).
    egress_ssrc: u32,
    /// The next text egress RTP sequence number (this leg owns sequence; the mixer owns timestamp).
    egress_sequence: u16,
    /// Reassembles the participant's inbound T.140/RED into deduplicated increments (RFC 4103 / 2198).
    reassembler: T140Reassembler,
    /// SDES-SRTP state for a secure (`RTP/SAVP`) text leg (decrypt ingress / encrypt egress with this
    /// leg's own keys); `None` for a plaintext text leg. The room owns this `SecureLeg` outright, just
    /// as [`Participant::secure`] owns the audio one — one owner, no `Arc<Mutex>` (RFC 3711;
    /// docs/security-and-nat.md §4). Decrypt is **fail-closed**: a packet failing auth is dropped
    /// before it can be reassembled, mixed, or move the latch.
    secure: Option<SecureLeg>,
}

/// One seated participant: its leg, resamplers to/from the room rate, VAD, and ingress security state.
struct Participant {
    /// Where this seat's received RTCP is filed ([`SeatTelemetry`]).
    telemetry: SeatTelemetry,
    tag: String,
    leg: MediaLeg,
    ingress_endpoint: EndpointId,
    egress_endpoint: EndpointId,
    egress_dst: SocketAddr,
    accepted_source: SourceFilter,
    latch: bool,
    /// The SSRC-consistent symmetric latch for this participant's ingress stream. An accepted
    /// (authenticated + source-gated) RTP packet re-points `egress_dst` only when it is
    /// SSRC-consistent — a forged/auth-failing or wrong-SSRC packet never moves the reply
    /// (docs/security-and-nat.md §4 layer 3; RFC 3550 §8).
    reverse_latch: SymmetricLatch,
    /// Which refusals of this stream's ingress have already been logged at `warn`.
    refusals: RefusalLog,
    /// This participant's codec sample rate, kept so its resamplers can be rebuilt if the room rate
    /// flips (e.g. a wideband leg joins an all-narrowband room).
    native_rate: u32,
    /// Samples **per channel** in one of this participant's decoded/encoded frames — its
    /// packetization interval at `native_rate`. Both halves of the leg share it: `add_participant`
    /// refuses a participant whose decoder and encoder disagree on rate, ptime or channels, so this
    /// one number is a valid decode-frame *and* encode-frame length. For a mono participant
    /// (everything but a stereo Opus leg) it is also the decoder's whole output count.
    native_frame: usize,
    /// Samples this participant contributes to — and hears from — one 20 ms room tick, i.e.
    /// `native_rate × ROOM_TICK_MS`. Equal to `native_frame` for the overwhelmingly common 20 ms leg
    /// (RFC 3551's default ptime), in which case one decode is exactly one tick and the carry /
    /// accumulator below stay unallocated and unused.
    tick_samples: usize,
    /// Ingress carry for a leg whose packetization interval is **not** the room tick (RFC 7587 §6.1
    /// allows an Opus leg 10..120 ms): decoded native-rate mono PCM the room has not spent yet. A
    /// 60 ms decode feeds three ticks; a 10 ms one takes two decodes to fill a tick. Empty (never
    /// allocated) for a 20 ms leg.
    ingress_carry: Vec<i16>,
    /// Valid samples in `ingress_carry`, and how many of them a tick has already spent.
    carry_len: usize,
    carry_pos: usize,
    /// Egress accumulator, the mirror of `ingress_carry`: room output at the native rate, held until
    /// a whole encoder frame is ready. A 60 ms leg emits one packet every third tick; a 10 ms leg
    /// emits two per tick. Empty (never allocated) for a 20 ms leg.
    egress_accum: Vec<i16>,
    /// Valid samples in `egress_accum`.
    accum_len: usize,
    /// Audio channels this participant's decoder emits (interleaved). > 1 only for a stereo Opus
    /// ingress (RFC 7587 §6.1 `sprop-stereo=1`); the decoded frame is folded to mono before it enters
    /// the room, since the mix bus and both resamplers are single-channel.
    native_channels: u8,
    /// The egress RTP payload type (the participant's codec PT) — the shared-encode class key.
    egress_payload_type: u8,
    /// This participant's codec for the G.107 MOS estimate (resolved at join from the encoding name).
    mos_codec: siphon_rtp_hep::mos::Codec,
    /// Whether this participant's encoder is stateless (G.711 / L16) and so can share one encode of
    /// the listener mix with every other listener on the same codec.
    stateless: bool,
    /// The seat's RFC 4733 format: the payload type filtered out of the mix and, for a forwarded
    /// event, the clock its durations are counted in.
    telephone_event: Option<crate::sdp::TelephoneEvent>,
    /// The RTP clock of this seat's audio egress stream (RFC 3551 §4.5): the clock a telephone-event
    /// toward it must use (RFC 4733 §2.1).
    egress_clock_hz: u32,
    /// Whether this seat's telephone-events are regenerated toward the other seats.
    dtmf_mode: ConferenceDtmf,
    /// The event this seat is currently being sent on behalf of another seat ([`dtmf_forward`]).
    forwarded: Option<dtmf_forward::ForwardedEvent>,
    /// native → room (None when the participant already runs at the room rate).
    to_room: Option<Resampler>,
    /// room → native (None when the participant already runs at the room rate).
    from_room: Option<Resampler>,
    vad: EnergyVad,
    /// RFC 4733 telephone-event detector — emits one [`Event::Dtmf`] per completed key press.
    dtmf: DtmfDetector,
    /// SDES-SRTP state for a secure participant (decrypt ingress / encrypt egress); `None` if plain.
    secure: Option<SecureLeg>,
    /// Awaiting a DTLS handshake — drop ingress and emit nothing until keyed (see the config field).
    secure_pending: bool,
    /// The participant's plaintext RFC 4103 text leg (RFC 9071 multiparty RTT), if it negotiated one.
    text: Option<ParticipantText>,
    /// Awaiting an RFC 8445 pair selection — drop ingress and emit nothing until ICE chooses (see
    /// the config field).
    ice_pending: bool,
    routing: Routing,
    /// Whether the first egress packet has been emitted (sets the RTP marker bit, RFC 3550 §5.1).
    started: bool,
    /// What a live call's seated leg carries besides its media ([`seating::CallSeatState`]).
    call_seat: seating::CallSeatState,
}

/// What [`Conference::tick`] reports about the active (dominant) speaker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ActiveSpeakerChange {
    /// No change since the previous tick.
    Unchanged,
    /// The dominant speaker changed to this leg tag (`None` ⇒ the floor went silent).
    Changed(Option<String>),
}

/// A conference room: the participant set, the mix bus, and all per-tick scratch (sized once so a
/// tick allocates nothing).
pub struct Conference {
    conference_id: String,
    mixer: Mixer,
    participants: Vec<Participant>,
    /// Active-speaker cap (`0` = no cap).
    top_m: usize,
    /// The live room mix rate — the lowest [`ROOM_RATE_TIERS`] entry that carries every participant
    /// without downsampling ([`NARROWBAND_RATE_HZ`] for an all-narrowband room, [`FULLBAND_RATE_HZ`]
    /// for an all-Opus one), or [`BRIDGE_RATE_HZ`] while the room is bridged. Recomputed on every
    /// membership / bridge change.
    room_rate: u32,
    /// Samples per 20 ms room frame at `room_rate` (≤ [`ROOM_FRAME`], the buffer capacity).
    room_frame: usize,
    // Per-tick scratch — reused every tick.
    room_rows: Vec<Vec<i16>>,
    roles: Vec<Role>,
    energy: Vec<i64>,
    speaking: Vec<bool>,
    whispers: Vec<Whisper>,
    monitors: Vec<Monitor>,
    native_in: Vec<i16>,
    resample_scratch: Vec<i16>,
    native_out: Vec<i16>,
    payload: Vec<u8>,
    rtp: Vec<u8>,
    /// Room bridges (live-configurable, plan §7): each tick this room feeds its participant mix to
    /// every `bridge_out` and hears every `bridge_in` as an extra contributor. A bridged room is
    /// forced to [`BRIDGE_RATE_HZ`], so both ends of a bridge share the rate and no inter-room
    /// resampling is needed. Each channel is keyed by the room on its other end, which is what
    /// `conference_unbridge` removes it by.
    bridge_in: Vec<(String, flume::Receiver<Vec<i16>>)>,
    bridge_out: Vec<(String, flume::Sender<Vec<i16>>)>,
    /// Playbacks mixed **into** the room as a non-participant source: an entry tone, a
    /// "this conference is being recorded" announcement, hold music for a lone participant. Up to
    /// [`siphon_rtp_media::playback::MAX_OVERLAY_SLOTS`] at once, exactly as a leg's overlays.
    ///
    /// It renders at `overlay_rate`, which is the room rate at the moment the *first* playback
    /// started and stays fixed for as long as any is running. The room rate can move underneath it
    /// (a wideband participant joins, a bridge forces 16 kHz), and rebuilding a running `Playback`
    /// at a new rate would mean restarting it — audibly, mid-announcement. Instead the mixed overlay
    /// frame is resampled into the room rate by `overlay_to_room` when the two differ, which is
    /// `None` in the ordinary case where they do not.
    overlay: OverlayBus,
    /// The rate `overlay` renders at; `None` when no playback is running, so the next one adopts the
    /// then-current room rate and costs no conversion.
    overlay_rate: Option<u32>,
    /// One overlay frame at `overlay_rate`, reused per tick.
    overlay_scratch: Vec<i16>,
    /// Conversion from `overlay_rate` into the room rate, when a rate change moved them apart.
    overlay_to_room: Option<Resampler>,
    /// The converted overlay frame at the room rate, reused per tick.
    overlay_room_scratch: Vec<i16>,
    /// Room playbacks that ended since the last drain, staged because the mix happens where the event
    /// vector is not in scope — the same reason `Direction` stages its own.
    overlay_finished: Vec<FinishedPlayback>,
    /// Sinks fed the room's **listener mix** every tick — what a listener actually hears, including
    /// any bridged room and any room playback, which is the useful definition of "record the
    /// conference".
    room_taps: Vec<RoomTap>,
    /// One room frame of scratch for the recording taps, so the per-tick copy allocates nothing.
    tap_scratch: Vec<i16>,
    /// Scratch for summing bridged-in rooms into one external frame (reused each tick).
    bridge_accum: Vec<i32>,
    external_buf: Vec<i16>,
    /// Per-tick shared-encode cache: the encoded listener-mix payload per egress codec (payload type),
    /// so a room of N stateless listeners on the same codec pays **one** encode, not N. Slots are
    /// reused across ticks (`share_count` is the live length); only the first `share_count` are valid.
    share_classes: Vec<(u8, Vec<u8>)>,
    share_count: usize,
    /// Shared room→tier downsamplers for the **mixed-rate** shared-encode path, indexed by
    /// [`ROOM_RATE_TIERS`]. Entry `i` converts the listener mix down to `ROOM_RATE_TIERS[i]` and is
    /// `Some` exactly while that tier sits below the live room rate. A 48 kHz room therefore shares
    /// *one* 8 kHz copy and *one* 16 kHz copy of the listener mix with all of its narrowband and
    /// wideband listeners, rather than resampling once per listener. The top tier never needs one
    /// (nothing is above it), so the array is one shorter than the ladder.
    listener_downsample: [Option<Resampler>; ROOM_RATE_TIERS.len() - 1],
    /// The listener mix downsampled to each lower tier this tick, filled lazily by that tier's first
    /// shared-encode listener and reused by the rest.
    listener_native_buf: [Vec<i16>; ROOM_RATE_TIERS.len() - 1],
    /// Whether `listener_native_buf[i]` has been computed this tick.
    listener_native_ready: [bool; ROOM_RATE_TIERS.len() - 1],
    /// DTMF events detected on ingress this drain cycle (RFC 4733), drained by the actor to the
    /// control channel.
    pending_events: Vec<Event>,
    /// One tick of silence at the widest native rate, written to a seat's recording taps for a tick
    /// it has nothing to say or hear, so a recording keeps wall-clock time. Never written to.
    tap_silence: Vec<i16>,
    /// SRTP scratch for secure participants: decrypted ingress (`clear_in`) and encrypted egress
    /// (`secure_out`). Reused per packet — `SecureLeg::protect`/`unprotect` append to a `Vec`.
    clear_in: Vec<u8>,
    secure_out: Vec<u8>,
    /// Telephone-event packets regenerated for the other seats by [`Conference::ingest`], handed to
    /// the actor by [`Conference::drain_forwarded`] (ingest has no outbound queue of its own).
    forwarded: Vec<Outbound>,
    /// The rescaled event payload of the packet being forwarded, reused per packet.
    event_scratch: Vec<u8>,
    /// The dominant speaker's tag as of the previous tick (for change detection).
    last_dominant_tag: Option<String>,
    /// RFC 9071 multiparty real-time text mix bus, kept **index-aligned** with `participants` (a text
    /// participant carries its [`TextSourceConfig`]; an audio-only one an empty slot). Driven on the
    /// [`TEXT_FLUSH`] cadence by [`Conference::text_tick`], never the 20 ms audio tick.
    text_mixer: TextMixer,
    /// Logical flush counter for the text mixer's 1000 Hz clock — deterministic (never a wall clock).
    text_flush_counter: u64,
    /// Reused scratch for a reassembled inbound text increment (so ingest copies once, off the
    /// reassembler borrow, before queueing it in the mixer).
    text_ingress_buf: String,
    /// The telemetry tap every seat's received RTCP is published to ([`Datapath::rtcp_tap`]), set
    /// when the room's actor is spawned. `None` while nothing exports RTCP.
    rtcp_tap: Option<flume::Sender<ObservedRtcp>>,
    /// Reused egress text RTP packet buffer (header + CSRC + RED payload).
    text_rtp: Vec<u8>,
}

impl Conference {
    /// Build an empty room. `top_m` caps the simultaneous active speakers (`0` = no cap).
    #[must_use]
    pub fn new(conference_id: String, top_m: usize) -> Self {
        Self {
            conference_id,
            mixer: Mixer::new(MAX_PARTICIPANTS, ROOM_FRAME),
            participants: Vec::new(),
            top_m,
            room_rate: WIDEBAND_RATE_HZ,
            room_frame: room_frame_for(WIDEBAND_RATE_HZ),
            room_rows: (0..MAX_PARTICIPANTS)
                .map(|_| vec![0i16; ROOM_FRAME])
                .collect(),
            roles: vec![Role::Talker; MAX_PARTICIPANTS],
            energy: vec![0i64; MAX_PARTICIPANTS],
            speaking: vec![false; MAX_PARTICIPANTS],
            whispers: Vec::with_capacity(MAX_PARTICIPANTS),
            monitors: Vec::with_capacity(MAX_PARTICIPANTS),
            native_in: vec![0i16; MAX_NATIVE_FRAME],
            resample_scratch: Vec::with_capacity(MAX_NATIVE_FRAME),
            native_out: vec![0i16; MAX_NATIVE_FRAME],
            payload: vec![0u8; MAX_RTP],
            rtp: vec![0u8; MAX_RTP],
            bridge_in: Vec::new(),
            bridge_out: Vec::new(),
            bridge_accum: vec![0i32; ROOM_FRAME],
            overlay: OverlayBus::new(ROOM_FRAME),
            overlay_rate: None,
            overlay_scratch: vec![0i16; ROOM_FRAME],
            overlay_to_room: None,
            overlay_room_scratch: vec![0i16; ROOM_FRAME],
            overlay_finished: Vec::with_capacity(MAX_OVERLAY_SLOTS),
            room_taps: Vec::new(),
            tap_scratch: Vec::with_capacity(ROOM_FRAME),
            external_buf: vec![0i16; ROOM_FRAME],
            share_classes: Vec::new(),
            share_count: 0,
            // The room starts wideband, so only the 8 kHz shared downsampler exists from the start;
            // `recompute_room_rate` rebuilds the set whenever the room rate moves.
            listener_downsample: build_listener_downsamplers(WIDEBAND_RATE_HZ),
            listener_native_buf: std::array::from_fn(|_| vec![0i16; ROOM_FRAME]),
            listener_native_ready: [false; ROOM_RATE_TIERS.len() - 1],
            pending_events: Vec::new(),
            tap_silence: vec![0i16; (MAX_ROOM_RATE_HZ as usize / 1000) * ROOM_TICK_MS],
            clear_in: Vec::with_capacity(MAX_RTP),
            secure_out: Vec::with_capacity(MAX_RTP),
            forwarded: Vec::new(),
            event_scratch: Vec::with_capacity(dtmf_forward::MAX_EVENT_PAYLOAD),
            last_dominant_tag: None,
            text_mixer: TextMixer::new(TEXT_FLUSH_INTERVAL_MS),
            text_flush_counter: 0,
            text_ingress_buf: String::with_capacity(256),
            rtcp_tap: None,
            text_rtp: vec![0u8; MAX_TEXT_RTP],
        }
    }

    /// The room's id.
    #[must_use]
    pub fn conference_id(&self) -> &str {
        &self.conference_id
    }

    /// Live participant count.
    #[must_use]
    pub fn participant_count(&self) -> usize {
        self.participants.len()
    }

    /// The live room mix rate — the lowest of [`NARROWBAND_RATE_HZ`] / [`WIDEBAND_RATE_HZ`] /
    /// [`FULLBAND_RATE_HZ`] that carries every seated participant without downsampling it (8 kHz
    /// all-narrowband, 16 kHz mixed or wideband, 48 kHz all-full-band), or [`WIDEBAND_RATE_HZ`] —
    /// the fixed bridge rate — while the room is bridged.
    #[must_use]
    pub fn room_rate(&self) -> u32 {
        self.room_rate
    }

    /// Samples in one 20 ms room frame at the live room rate.
    #[must_use]
    pub fn room_frame(&self) -> usize {
        self.room_frame
    }

    /// Whether the room has no participants (the actor tears the room down when this becomes true).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.participants.is_empty()
    }

    /// Set the active-speaker cap (`0` = no cap).
    pub fn set_top_m(&mut self, top_m: usize) {
        self.top_m = top_m;
    }

    /// Seat a participant, or say why the room cannot hold it: full ([`MAX_PARTICIPANTS`]), the tag
    /// already seated, or a frame [`seat::fit`] refuses. A refusal is logged here and answered to the
    /// join that asked for it.
    pub fn add_participant(&mut self, config: ParticipantConfig) -> Result<(), SeatRefusal> {
        let fitted = if self.participants.len() >= MAX_PARTICIPANTS {
            Err(SeatRefusal::RoomFull)
        } else if self
            .participants
            .iter()
            .any(|participant| participant.tag == config.tag)
        {
            Err(SeatRefusal::DuplicateTag(config.tag.clone()))
        } else {
            seat::fit(config.decoder.as_ref(), config.encoder.as_ref())
        };
        let seat::SeatFrame {
            native_rate,
            native_channels,
            native_frame,
        } = fitted.inspect_err(|refusal| {
            tracing::warn!(
                conference = %self.conference_id,
                tag = %config.tag,
                %refusal,
                "conference refused a participant"
            );
        })?;
        let stateless = config.encoder.is_stateless();
        let egress_clock_hz = config.encoder.rtp_clock_rate_hz();
        let egress_payload_type = config.egress_payload_type;
        // A leg whose packetization interval is not the 20 ms room tick needs a carry on each side —
        // both sized for "whatever a tick leaves over, plus one whole codec frame". A 20 ms leg (all
        // of G.711/AMR/G.722 and the Opus default) allocates neither and takes the direct path.
        let tick_samples = (native_rate as usize / 1000) * ROOM_TICK_MS;
        let off_tick_capacity = if native_frame == tick_samples {
            0
        } else {
            native_frame + tick_samples
        };
        // Build against the current room rate; `recompute_room_rate` below rebuilds these if seating
        // this participant flips the room (e.g. a wideband leg joins an all-narrowband room).
        let (to_room, from_room) = build_resamplers(native_rate, self.room_rate);
        let leg = MediaLeg::new(
            config.decoder,
            config.encoder,
            JitterBuffer::new(JITTER_TARGET, JITTER_MAX),
            config.egress_ssrc,
            config.egress_payload_type,
        );
        // RFC 9071 text leg: seat the text-mixer source (index-aligned with `participants`) and build
        // the per-participant text-stream state. An audio-only participant takes an empty mixer slot so
        // the two vectors stay aligned across joins/leaves.
        let (participant_text, text_source) = match config.text {
            Some(text) => {
                let source = Some(TextSourceConfig {
                    source_id: text.egress_ssrc,
                    t140_payload_type: text.t140_payload_type,
                    red_payload_type: text.red_payload_type,
                });
                let leg = ParticipantText {
                    ingress_endpoint: text.ingress_endpoint,
                    egress_endpoint: text.egress_endpoint,
                    egress_dst: text.egress_dst,
                    accepted_source: text.accepted_source,
                    latch: text.latch,
                    reverse_latch: SymmetricLatch::default(),
                    refusals: RefusalLog::default(),
                    t140_payload_type: text.t140_payload_type,
                    red_payload_type: text.red_payload_type,
                    egress_ssrc: text.egress_ssrc,
                    egress_sequence: 0,
                    reassembler: T140Reassembler::new(),
                    secure: text.secure,
                };
                (Some(leg), source)
            }
            None => (None, None),
        };
        self.text_mixer.add_participant(text_source);
        self.participants.push(Participant {
            telemetry: config.telemetry,
            tag: config.tag,
            leg,
            ingress_endpoint: config.ingress_endpoint,
            egress_endpoint: config.egress_endpoint,
            egress_dst: config.egress_dst,
            accepted_source: config.accepted_source,
            latch: config.latch,
            reverse_latch: SymmetricLatch::default(),
            refusals: RefusalLog::default(),
            native_rate,
            native_frame,
            tick_samples,
            ingress_carry: vec![0i16; off_tick_capacity],
            carry_len: 0,
            carry_pos: 0,
            egress_accum: vec![0i16; off_tick_capacity],
            accum_len: 0,
            native_channels,
            egress_payload_type,
            mos_codec: config.mos_codec,
            stateless,
            telephone_event: config.telephone_event,
            egress_clock_hz,
            dtmf_mode: config.dtmf,
            forwarded: None,
            to_room,
            from_room,
            vad: EnergyVad::new(VAD_THRESHOLD, VAD_HANGOVER_FRAMES),
            dtmf: DtmfDetector::new(),
            secure: config.secure,
            secure_pending: config.secure_pending,
            text: participant_text,
            ice_pending: config.ice_pending,
            routing: config.routing,
            started: false,
            call_seat: seating::CallSeatState::new(config.call),
        });
        self.recompute_room_rate();
        Ok(())
    }

    /// Remove a participant by tag. Returns `true` if it was seated.
    pub fn remove_participant(&mut self, tag: &str) -> bool {
        self.take_participant(tag).is_some()
    }

    /// Live-update a participant's role / routing. Returns `true` if it was seated.
    pub fn set_routing(&mut self, tag: &str, routing: Routing) -> bool {
        if let Some(participant) = self
            .participants
            .iter_mut()
            .find(|participant| participant.tag == tag)
        {
            participant.routing = routing;
            true
        } else {
            false
        }
    }

    /// Install a participant's DTLS-derived [`SecureLeg`] and clear its pending gate, so its ingress
    /// joins the mix and the mix starts reaching it. A no-op for an unknown tag (the seat left while
    /// its handshake was still running), which leaves nothing keyed and nothing sent.
    fn attach_secure_leg(&mut self, tag: &str, leg: SecureLeg) {
        let Some(participant) = self.participants.iter_mut().find(|seat| seat.tag == tag) else {
            tracing::warn!(
                conference = %self.conference_id,
                tag,
                "DTLS handshake completed for a participant that already left; key discarded"
            );
            return;
        };
        participant.secure = Some(leg);
        participant.secure_pending = false;
        tracing::info!(
            target: "siphon_rtp::media",
            conference = %self.conference_id,
            tag,
            "DTLS-SRTP handshake complete; conference seat keyed"
        );
    }

    /// Open a seat's media path on the pair its ICE agent selected (RFC 8445 §8.1.1).
    ///
    /// This is the conference counterpart of `Datapath::adopt_source` on a 2-party leg: the selected
    /// pair's remote transport becomes both the reply address and the source gate, replacing whatever
    /// the offer signalled — for a NATed ICE peer the signalled `c=` is typically an address it can
    /// never receive on, so keeping it would send the mix into the void.
    ///
    /// The gate is *narrowed* to the selected address, never widened: only a pair whose check the
    /// agent authenticated with the negotiated credentials reaches here.
    fn ice_selected(&mut self, tag: &str, remote: SocketAddr) {
        let conference_id = self.conference_id.clone();
        let Some(participant) = self.participants.iter_mut().find(|seat| seat.tag == tag) else {
            tracing::warn!(
                conference = %conference_id,
                tag,
                "ICE selected a pair for a participant that already left; selection discarded"
            );
            return;
        };
        participant.egress_dst = remote;
        participant.accepted_source = SourceFilter::Exact(remote.ip());
        // The reply address is now ICE's decision. Re-arm the symmetric latch so a stale pre-ICE
        // observation cannot immediately move it back off the selected pair.
        participant.reverse_latch = SymmetricLatch::default();
        participant.refusals = RefusalLog::default();
        participant.ice_pending = false;
        tracing::info!(
            target: "siphon_rtp::media",
            conference = %conference_id,
            tag,
            %remote,
            "ICE selected a candidate pair for a conference seat — media path open"
        );
    }

    /// Ingress one datagram for a participant endpoint: gate its source, decrypt (secure legs), then
    /// SSRC-latch its reply address, drop RTCP / telephone-event, and buffer the audio for the next
    /// room tick. Never mixes a packet from an unsignalled source (RTPBleed defence), and only an
    /// authenticated, SSRC-consistent stream can move the reply address (§4 layer 3). Returns `true`
    /// if the packet passed the signalled-source gate (so the caller can stamp media activity for the
    /// timeout sweep) — RTCP and telephone-events count as activity even though they are not mixed.
    pub fn ingest(&mut self, packet: &RxPacket) -> Ingress {
        // RFC 4103 text arrives on a separate `m=text` endpoint. Route it to the T.140 path before the
        // audio lookup, so a T.140/RED packet is reassembled — never mis-decoded as an audio frame.
        if let Some(index) = self.participants.iter().position(|participant| {
            participant
                .text
                .as_ref()
                .is_some_and(|text| text.ingress_endpoint == packet.endpoint)
        }) {
            return self.ingest_text(index, packet);
        }
        let conference_id = &self.conference_id;
        let Some(source_index) = self
            .participants
            .iter()
            .position(|participant| participant.ingress_endpoint == packet.endpoint)
        else {
            return Ingress::Refused;
        };
        let participant = &mut self.participants[source_index];
        // The shared per-seat ingress chain (source gate, DTLS/ICE pending gates, SRTP unprotect,
        // constrained latch): `crate::seat_gate`, the same one the forwarding room runs.
        let data = match crate::seat_gate::admit(
            crate::seat_gate::SeatGate {
                component: "conference",
                room_id: conference_id,
                accepted_source: participant.accepted_source,
                secure_pending: participant.secure_pending,
                ice_pending: participant.ice_pending,
                secure: &mut participant.secure,
                latch: participant.latch,
                reverse_latch: &mut participant.reverse_latch,
                refusals: &participant.refusals,
                egress_destination: &mut participant.egress_dst,
            },
            packet,
            &mut self.clear_in,
        ) {
            Ok(data) => data,
            Err(refused) => return refused,
        };
        // ETSI TS 103 221-2 X3: what the intercepted seat sent, after the ingress chain accepted it.
        if let Some(x3) = participant.call_seat.x3.as_deref() {
            x3.from_seat.deliver(packet.source, data);
        }
        if data.len() < 2 {
            return Ingress::Accepted; // gated in; too short to be audio, but the path is alive
        }
        // RFC 5761 demux: payload-type byte 64..=95 marks RTCP. We never mix it, but a Sender Report
        // carries the sender's NTP timestamp, which we echo back as LSR (+ DLSR) in our own reception
        // report so the peer can compute round-trip time; and any reception report block the peer sends
        // *about our egress stream* lets us derive round-trip time from its LSR/DLSR against the SRs we
        // sent (RFC 3550 §6.4.1). Consume both, then drop (RTCP is never mixed).
        let packet_type = data[1] & 0x7f;
        if (64..=95).contains(&packet_type) {
            // Telemetry: the seat's RTCP as the room received it, decrypted. The room terminates RTCP,
            // so the capture's destination is the seat's own engine address.
            if let Some(local) = participant.telemetry.local {
                ObservedRtcp::offer(
                    self.rtcp_tap.as_ref(),
                    participant.ingress_endpoint,
                    packet.source,
                    local,
                    data,
                );
            }
            // Sender Report NTP → our reception report's LSR/DLSR, and every reception report block
            // about our egress stream → round-trip time (shared with the forwarding room).
            let leg = &mut participant.leg;
            crate::seat_gate::consume_rtcp(data, |item| match item {
                crate::seat_gate::RtcpItem::SenderReportNtp(ntp) => {
                    leg.record_sender_report(ntp, packet.arrival);
                }
                crate::seat_gate::RtcpItem::Block(block) => {
                    leg.record_reception_report(block, packet.arrival);
                }
            });
            return Ingress::Accepted;
        }
        let Ok(parsed) = RtpPacket::parse(data) else {
            return Ingress::Accepted;
        };
        // RFC 4733 telephone-event: never feed DTMF to the audio decoder (it would mangle the mix);
        // detect the key press and surface it on the control channel instead.
        if participant.telephone_event.map(|event| event.payload_type) == Some(parsed.payload_type)
        {
            if let Ok(presses) = participant.dtmf.on_packet(parsed.timestamp, parsed.payload) {
                for event in presses {
                    // RFC 4733 §2.3.5: the duration counts in the clock of the seat's event stream,
                    // which is not 8 kHz for a wideband or full-band seat.
                    let clock = u64::from(
                        participant
                            .telephone_event
                            .map_or(crate::sdp::TelephoneEvent::DEFAULT_CLOCK_RATE_HZ, |event| {
                                event.clock_rate_hz
                            })
                            .max(1),
                    );
                    let duration_ms =
                        u32::try_from(u64::from(event.duration) * 1000 / clock).unwrap_or(u32::MAX);
                    // A seated call leg's digit names its call (the controller's correlation key), with
                    // the room beside it; a joined seat's names the room, as it always has.
                    let digit = Event::Dtmf {
                        call_id: participant.call_seat.event_call_id(conference_id),
                        from_tag: participant.tag.clone(),
                        to_tag: None,
                        conference_id: Some(conference_id.to_string()),
                        digit: event.digit.to_string(),
                        duration_ms,
                        volume: -i32::from(event.volume),
                        source: None,
                    };
                    participant.call_seat.route(&mut self.pending_events, digit);
                }
            }
            if participant.dtmf_mode == ConferenceDtmf::Forward {
                let timestamp = parsed.timestamp;
                let mut block = [0u8; dtmf_forward::MAX_EVENT_PAYLOAD];
                let length = parsed.payload.len().min(block.len());
                block[..length].copy_from_slice(&parsed.payload[..length]);
                self.forward_telephone_event(source_index, timestamp, &block[..length]);
            }
            return Ingress::Accepted;
        }
        if participant.leg.ingest_rtp(data).is_ok() {
            // Fold the receive-time arrival the datapath stamped into this leg's interarrival-jitter
            // estimate (RFC 3550 §6.4.1) — stamped at receive, so it reflects network, not queue, timing.
            participant.leg.observe_arrival(packet.arrival);
        }
        Ingress::Accepted
    }

    /// Ingress one datagram for a participant's **text** endpoint (RFC 4103): gate its source, decrypt
    /// (secure legs), latch its reply address, reassemble the T.140/RED into a deduplicated increment,
    /// and queue that increment for the next text flush (RFC 9071). Surfaces the increment on the
    /// control channel as [`Event::Text`]. Never mixes a packet from an unsignalled source (RTPBleed
    /// defence, §4); only an SSRC-consistent stream moves the reply address (§4 layer 3). For a secure
    /// (`RTP/SAVP`) text leg the SRTP packet is decrypted **first** (fail-closed: a packet failing
    /// auth/replay is dropped before it is reassembled, mixed, or moves the latch), so the whole
    /// reassembly/mix/latch runs on plaintext — exactly as the audio SDES leg decrypts before it mixes
    /// (RFC 3711; docs/security-and-nat.md §4). Returns `true` if the packet passed the source gate (so
    /// the actor stamps media activity for the timeout sweep).
    fn ingest_text(&mut self, index: usize, packet: &RxPacket) -> Ingress {
        let mut recovered = false;
        let mut from_tag = String::new();
        {
            let participant = &mut self.participants[index];
            let Some(text) = participant.text.as_mut() else {
                return Ingress::Refused;
            };
            // Layer 2 — signalled-source gate (§4): an unsignalled source never enters the room. The
            // gate runs on the wire source before any decrypt (a spoofed source never reaches the
            // crypto), exactly as the audio path gates before `unprotect`.
            let context = RefusalContext {
                component: "conference text",
                call_id: &self.conference_id,
                endpoint: packet.endpoint,
                source: packet.source,
                expected: text.accepted_source,
            };
            if !text.accepted_source.accepts(packet.source.ip()) {
                text.refusals.log(Refusal::UnsignalledSource, context);
                return Ingress::Refused;
            }
            // Secure (SDES-SRTP) text ingress: decrypt the SRTP packet first — the auth tag also proves
            // authenticity, so a forged/replayed packet fails here and is dropped fail-closed (never
            // reassembled, mixed, or allowed to move the latch below), exactly as `ingest` does for
            // secure audio (RFC 3711; docs/security-and-nat.md §4). A failed unprotect keeps the path
            // alive (the source is the authentic, gated one; a transient reorder/rekey must not reap a
            // live text leg). Plaintext legs pass through untouched.
            let plaintext: &[u8] = if let Some(secure) = text.secure.as_mut() {
                self.clear_in.clear();
                if secure.unprotect(&packet.data, &mut self.clear_in).is_err() {
                    text.refusals.log(Refusal::NotAuthenticated, context);
                    return Ingress::DroppedFromPeer;
                }
                &self.clear_in
            } else {
                &packet.data
            };
            // Layer 3 — constrained, SSRC-consistent latch (§4 layer 3; RFC 3550 §8), decided on the
            // plaintext before anything reassembles or mixes it: a new source that cannot prove it is
            // this participant's text stream is dropped and not counted as activity, and an accepted
            // stream aims the text reply address at the latched source.
            if text.latch {
                let (source, ssrc) = (packet.source, rtp_media_ssrc(plaintext));
                match text.reverse_latch.admit(source, ssrc, packet.arrival) {
                    ReplyLatch::Reject => {
                        text.refusals.log(Refusal::NewSource, context);
                        return Ingress::Refused;
                    }
                    ReplyLatch::Accept(Some(dst)) => text.egress_dst = dst,
                    ReplyLatch::Accept(None) => {}
                }
            }
            let Ok(parsed) = RtpPacket::parse(plaintext) else {
                return Ingress::Accepted; // gated in; not a parseable RTP packet
            };
            // Classify the payload: RED (RFC 2198) vs bare T.140 (RFC 4103 §4). Anything else on this
            // endpoint is gated-in but not distributed (it is not text).
            let is_red = Some(parsed.payload_type) == text.red_payload_type;
            let is_t140 = parsed.payload_type == text.t140_payload_type;
            if !is_red && !is_t140 {
                return Ingress::Accepted;
            }
            match text.reassembler.on_packet(
                parsed.sequence,
                parsed.timestamp,
                parsed.payload,
                is_red,
            ) {
                Ok(output) if !output.text.is_empty() => {
                    // Copy the increment off the reassembler borrow so the mixer can be queued next.
                    self.text_ingress_buf.clear();
                    self.text_ingress_buf.push_str(output.text);
                    recovered = true;
                    from_tag = participant.tag.clone();
                }
                Ok(_) => {} // duplicate / reordered / idle keepalive / split char: nothing new
                Err(_) => return Ingress::Accepted,
            }
        }
        if recovered {
            // RFC 9071: queue the source's increment for the next flush, keyed to this participant so
            // the mixer labels its egress with this participant's CSRC.
            self.text_mixer.push_text(index, &self.text_ingress_buf);
            // Surface the decoded text on the control channel (observability), reusing PR 2's variant.
            self.pending_events.push(Event::Text {
                call_id: self.conference_id.clone(),
                from_tag,
                to_tag: None,
                text: self.text_ingress_buf.clone(),
                direction: None,
            });
        }
        Ingress::Accepted
    }

    /// Advance the RFC 9071 text mix one flush (~300 ms — the second, text-only cadence): drain every
    /// participant's queued T.140 into per-receiver RED packets (mix-minus-self, each labelled with the
    /// contributing source's CSRC), frame each with the receiver leg's own SSRC/sequence, SRTP-encrypt
    /// it with the receiver leg's own key when that participant is secure (a plaintext receiver gets it
    /// verbatim — each leg secured independently, the mix internal plaintext, docs/security-and-nat.md
    /// §4), and append the egress datagrams to `out`. Independent of the 20 ms audio
    /// [`Conference::tick`] — it touches neither the room rate nor the active-speaker mask.
    /// Deterministic: the RTP timestamp comes from the logical flush counter, never a wall clock.
    pub fn text_tick(&mut self, out: &mut Vec<Outbound>) {
        let emit_count = self.text_mixer.flush(self.text_flush_counter);
        self.text_flush_counter = self.text_flush_counter.wrapping_add(1);
        for emit_index in 0..emit_count {
            let emit = self.text_mixer.emits()[emit_index];
            // Resolve the receiver's text leg (destination, endpoint, SSRC, next sequence).
            let (dst, egress_endpoint, egress_ssrc, sequence) =
                match self.participants[emit.receiver].text.as_ref() {
                    Some(text) if destination_usable(text.egress_dst) => (
                        text.egress_dst,
                        text.egress_endpoint,
                        text.egress_ssrc,
                        text.egress_sequence,
                    ),
                    _ => continue, // never transmit to an unresolved destination
                };
            let header = RtpHeader {
                marker: emit.marker,
                payload_type: emit.payload_type,
                sequence,
                timestamp: emit.timestamp,
                ssrc: egress_ssrc,
            };
            // RFC 9071 §4.2: stamp the contributing source as CSRC 0 so the receiver can attribute the
            // text and present each source separately. Frame straight from the mixer arena into the
            // reused text RTP buffer (disjoint fields — the arena borrow does not touch `text_rtp`).
            let csrcs = [emit.source_csrc];
            let payload = self.text_mixer.payload_of(&emit);
            let rtp_len =
                match write_packet_with_csrcs(&header, &csrcs, payload, &mut self.text_rtp) {
                    Ok(len) => len,
                    Err(_) => continue,
                };
            // Egress toward the receiver's text endpoint: SRTP-encrypt the framed RED/T.140 packet with
            // the RECEIVER leg's own key when that participant negotiated a secure (`RTP/SAVP`) text
            // stream — each participant's text is secured independently with its own key, exactly as the
            // conference AUDIO encrypts each secure participant's egress mix with its own `SecureLeg`
            // (the mix stays internal plaintext; RFC 3711; docs/security-and-nat.md §4). A plaintext
            // receiver gets the framed packet verbatim. A failed protect drops this receiver's packet
            // (fail-closed) without advancing its sequence.
            let wire: &[u8] = if let Some(secure) = self.participants[emit.receiver]
                .text
                .as_mut()
                .and_then(|text| text.secure.as_mut())
            {
                self.secure_out.clear();
                if secure
                    .protect(&self.text_rtp[..rtp_len], &mut self.secure_out)
                    .is_err()
                {
                    continue;
                }
                &self.secure_out
            } else {
                &self.text_rtp[..rtp_len]
            };
            out.push(Outbound {
                endpoint: egress_endpoint,
                dst,
                data: Bytes::copy_from_slice(wire),
            });
            // Advance the receiver leg's egress sequence only on a framed packet (RFC 3550 §5.1).
            if let Some(text) = self.participants[emit.receiver].text.as_mut() {
                text.egress_sequence = text.egress_sequence.wrapping_add(1);
            }
        }
    }

    /// Drain the DTMF / text events detected since the last call (the actor forwards them to the
    /// control channel).
    pub fn drain_events(&mut self) -> std::vec::Drain<'_, Event> {
        self.pending_events.drain(..)
    }

    /// Append a periodic [`Event::CallQuality`] (RFC 3550 jitter/loss + ITU-T G.107 MOS) for every
    /// participant that has received audio. `network_delay_ms` is a fallback one-way network delay used
    /// only for a leg with no measured RTT yet — each leg prefers its own measured `rtt/2` when a
    /// reception report has yielded one (RFC 3550 §6.4.1); pass `0.0` for no fallback. The jitter
    /// buffer's own delay is always folded in.
    pub fn build_quality_events(&self, network_delay_ms: f64, out: &mut Vec<Event>) {
        for participant in &self.participants {
            if participant.leg.ingress_ssrc().is_none() {
                continue; // no inbound stream measured yet
            }
            // One-way mouth-to-ear delay = RTT/2 (ITU-T G.107 §7.4) when this leg has a measured RTT
            // (from an inbound reception report), else the caller's fallback.
            let one_way_delay_ms = participant
                .leg
                .ingress_rtt_ms()
                .map_or(network_delay_ms, |rtt_ms| rtt_ms / 2.0);
            // MOS from the engine's canonical G.107 E-model (`siphon-rtp-hep`, shared with the HEP
            // export path) — fed the leg's measured loss + jitter + one-way delay.
            let impairments = siphon_rtp_hep::mos::Impairments {
                loss_percent: participant.leg.ingress_loss_percent(),
                one_way_delay_ms,
                jitter_ms: participant.leg.ingress_jitter_ms(),
            };
            let quality = Event::CallQuality {
                conference_id: Some(self.conference_id().to_string()),
                call_id: participant.call_seat.call_id(),
                from_tag: participant.tag.clone(),
                jitter_ms: impairments.jitter_ms,
                loss_percent: impairments.loss_percent,
                mos: siphon_rtp_hep::mos::estimate_mos(participant.mos_codec, impairments),
            };
            participant.call_seat.route(out, quality);
        }
    }

    /// Build one RTCP **Sender Report** per participant with a resolved destination, for the given NTP
    /// wall-clock time, appending each as an [`Outbound`] toward the participant's endpoint (rtcp-mux,
    /// RFC 5761). The SR carries the NTP↔RTP mapping (lip-sync) + sender counts, plus a reception
    /// report on that participant's inbound stream — cumulative loss + extended highest sequence,
    /// interarrival jitter, and LSR/DLSR (from the peer's last SR, `now_micros` being the engine's
    /// monotonic-clock reading) — so the sender sees reception quality and can derive RTT
    /// (RFC 3550 §6.4.1).
    pub fn build_sender_reports(
        &mut self,
        ntp_timestamp: u64,
        now_micros: u64,
        out: &mut Vec<Outbound>,
    ) {
        let mut buffer = [0u8; rtcp::SENDER_REPORT_LEN + rtcp::RECEPTION_REPORT_LEN];
        for index in 0..self.participants.len() {
            let dst = self.participants[index].egress_dst;
            if !destination_usable(dst) {
                continue;
            }
            let egress_endpoint = self.participants[index].egress_endpoint;
            // `fraction_lost` advances a per-interval snapshot (RFC 3550 §6.4.1), so it needs `&mut`
            // and is taken only when this leg has an inbound stream to report a block for.
            let fraction_lost = if self.participants[index].leg.ingress_ssrc().is_some() {
                self.participants[index]
                    .leg
                    .fraction_lost_since_last_report()
            } else {
                0
            };
            let leg = &self.participants[index].leg;
            let block;
            let reports: &[rtcp::ReceptionReport] = if let Some(ssrc) = leg.ingress_ssrc() {
                block = rtcp::ReceptionReport {
                    ssrc,
                    fraction_lost,
                    cumulative_lost: leg.jitter_stats().losses as u32,
                    extended_highest_seq: leg.ingress_extended_highest_seq(),
                    jitter: leg.ingress_jitter(),
                    last_sr: leg.last_sr(),
                    delay_last_sr: leg.delay_since_last_sr(now_micros),
                };
                std::slice::from_ref(&block)
            } else {
                &[]
            };
            let Some(len) = rtcp::write_sender_report(
                leg.egress_ssrc(),
                ntp_timestamp,
                leg.egress_timestamp(),
                leg.egress_packets(),
                leg.egress_octets(),
                reports,
                &mut buffer,
            ) else {
                continue;
            };
            // An unkeyed DTLS seat gets no RTCP either — a plaintext SR toward a peer expecting
            // SRTCP leaks the room's SSRC/timing and is unreadable to it anyway. Nor does a seat
            // whose ICE has not selected: there is no agreed path to send it on yet, and the
            // signalled address may be one the peer cannot receive at.
            if self.participants[index].secure_pending || self.participants[index].ice_pending {
                continue;
            }
            // RFC 5761 §5.1.1: a seated leg without `a=rtcp-mux` takes RTCP on its RTCP port only.
            if !self.participants[index].call_seat.reports_on_rtp_port() {
                continue;
            }
            // SRTCP-encrypt the report for a secure participant; plain legs send it as is.
            let wire: &[u8] = if let Some(secure) = self.participants[index].secure.as_mut() {
                self.secure_out.clear();
                if secure
                    .protect(&buffer[..len], &mut self.secure_out)
                    .is_err()
                {
                    continue;
                }
                &self.secure_out
            } else {
                &buffer[..len]
            };
            out.push(Outbound {
                endpoint: egress_endpoint,
                dst,
                data: Bytes::copy_from_slice(wire),
            });
            // Record the SR we just sent (NTP middle-32 → logical send time) so a later reception
            // report from this peer can derive round-trip time (RFC 3550 §6.4.1).
            self.participants[index]
                .leg
                .record_sent_report(ntp_timestamp, now_micros);
        }
    }

    /// Advance the room one 20 ms tick: decode + resample every participant to the room rate, mix,
    /// then encode + transmit the mix toward each participant. Appends the egress datagrams to `out`
    /// and reports any active-speaker change.
    pub fn tick(&mut self, out: &mut Vec<Outbound>) -> ActiveSpeakerChange {
        let count = self.participants.len();
        if count == 0 {
            return ActiveSpeakerChange::Unchanged;
        }

        // Decode pass: each participant → one room-rate frame + its VAD/energy.
        for index in 0..count {
            self.roles[index] = self.participants[index].routing.role;
            let produced = self.next_tick_pcm(index);
            self.tap_seat_ingress(index, produced);
            match produced {
                Some(samples) => {
                    let room_frame = self.room_frame;
                    let participant = &mut self.participants[index];
                    match participant.to_room.as_mut() {
                        Some(resampler) => {
                            self.resample_scratch.clear();
                            resampler
                                .process(&self.native_in[..samples], &mut self.resample_scratch);
                            fill_padded(
                                &mut self.room_rows[index][..room_frame],
                                &self.resample_scratch,
                            );
                        }
                        None => fill_padded(
                            &mut self.room_rows[index][..room_frame],
                            &self.native_in[..samples],
                        ),
                    }
                }
                None => self.room_rows[index][..self.room_frame].fill(0),
            }
            let frame = &self.room_rows[index][..self.room_frame];
            let energy = EnergyVad::energy(frame); // computed once, reused for VAD + top-M ranking
            self.energy[index] = energy;
            self.speaking[index] = self.participants[index].vad.is_speech_with_energy(energy);
        }

        // Resolve the sparse routing matrix (tags → current indices).
        self.build_routes();

        // Pull any bridged rooms' audio into one external frame (heard by everyone this room), then
        // fold any room playback into the same frame. `external` is exactly the right seam for it:
        // the mixer sums it into the room total so everyone hears it, and mixes nobody against it, so
        // an announcement is never treated as a participant's own audio and never subtracted back out.
        let mut have_external = self.gather_external();
        if self.mix_room_playbacks(have_external) {
            have_external = true;
        }

        // Mix.
        let active_mask = {
            let external = have_external.then_some(&self.external_buf[..self.room_frame]);
            let inputs = MixInputs {
                pcm: &self.room_rows[..count],
                roles: &self.roles[..count],
                energy: &self.energy[..count],
                speaking: &self.speaking[..count],
                external,
                frame_len: self.room_frame,
            };
            self.mixer
                .mix(&inputs, &self.whispers, &self.monitors, self.top_m)
        };

        // Feed this room's local-participant mix onward to every bridged room.
        self.send_to_bridges();

        // Tap the listener mix for any room recording — what a listener hears, bridged audio and
        // announcements included. Read here, after `mix`, because that is where the frame exists.
        if !self.room_taps.is_empty() {
            let frame_len = self.room_frame;
            let mut mix = std::mem::take(&mut self.tap_scratch);
            mix.clear();
            mix.extend_from_slice(
                &self.mixer.listener_mix()[..frame_len.min(self.mixer.listener_mix().len())],
            );
            for tap in &mut self.room_taps {
                tap.write(&mix);
            }
            self.tap_scratch = mix;
        }

        // Egress pass: each participant hears its distinct mix (active talker / routed) or the shared
        // listener mix; resample room → native, encode, packetize with the leg's own SSRC, transmit.
        // Stateless listeners on the same codec share one encode of the listener mix (shared-encode).
        self.share_count = 0;
        self.listener_native_ready = [false; ROOM_RATE_TIERS.len() - 1];
        for index in 0..count {
            let dst = self.participants[index].egress_dst;
            if !destination_usable(dst) {
                continue; // never transmit to an unresolved destination
            }
            let egress_endpoint = self.participants[index].egress_endpoint;
            let native_frame = self.participants[index].native_frame;
            let tick_samples = self.participants[index].tick_samples;

            // A listener (no distinct mix) on a stateless codec shares the encode: either the listener
            // mix is already its native PCM (native == room), or it is one shared room→tier downsample
            // (a narrowband or wideband listener in a higher-rate room, e.g. G.711 and AMR-WB legs in
            // a 48 kHz Opus room) — encode once per codec and fan out. A leg whose packetization
            // interval is not the room tick is excluded: the shared payload *is* one tick of the
            // listener mix, and such a leg's frames straddle tick boundaries at its own phase.
            let native_rate = self.participants[index].native_rate;
            // A silenced seat encodes silence of its own rather than sharing the listener mix.
            let silenced = self.participants[index].call_seat.silenced;
            // So does a seat with a recording on what it hears or a prompt of its own.
            let shareable = !silenced
                && !self.participants[index].call_seat.shapes_egress()
                && !self.mixer.has_distinct_output(index)
                && self.participants[index].stateless
                && native_frame == tick_samples
                && (native_rate == self.room_rate
                    || shared_downsample_tier(native_rate, self.room_rate).is_some());

            if shareable {
                if let Some(payload_len) = self.shared_encode(index) {
                    self.emit(index, payload_len, dst, egress_endpoint, out);
                }
                continue;
            }

            // Per-leg encode: bring this tick's mix down (or up) to the leg's native rate.
            if silenced {
                self.native_out[..tick_samples].fill(0);
            } else if let Some(resampler) = self.participants[index].from_room.as_mut() {
                let output = self.mixer.output_for(index);
                self.resample_scratch.clear();
                resampler.process(output, &mut self.resample_scratch);
                fill_padded(&mut self.native_out[..tick_samples], &self.resample_scratch);
            } else {
                let output = self.mixer.output_for(index);
                fill_padded(&mut self.native_out[..tick_samples], output);
            }
            if self.participants[index].call_seat.shapes_egress() {
                self.finish_seat_egress(index, tick_samples);
            }

            if native_frame == tick_samples {
                // The common case: one tick is exactly one codec frame.
                let participant = &mut self.participants[index];
                let payload_len = match participant
                    .leg
                    .encode_payload(&self.native_out[..tick_samples], &mut self.payload)
                {
                    Ok(len) => len,
                    Err(_) => continue,
                };
                self.emit(index, payload_len, dst, egress_endpoint, out);
                continue;
            }

            // Off-tick ptime: hold the mix until a whole codec frame is ready, then emit each one
            // that is (a 60 ms leg emits on every third tick; a 10 ms leg emits twice per tick), so
            // its RTP timestamp advances at the wall clock instead of at the tick rate.
            {
                let participant = &mut self.participants[index];
                let start = participant.accum_len;
                let end = (start + tick_samples).min(participant.egress_accum.len());
                participant.egress_accum[start..end]
                    .copy_from_slice(&self.native_out[..end - start]);
                participant.accum_len = end;
            }
            while self.participants[index].accum_len >= native_frame {
                let participant = &mut self.participants[index];
                let encoded = participant
                    .leg
                    .encode_payload(&participant.egress_accum[..native_frame], &mut self.payload);
                // Consume the frame either way — a failed encode must not wedge the accumulator.
                participant
                    .egress_accum
                    .copy_within(native_frame..participant.accum_len, 0);
                participant.accum_len -= native_frame;
                match encoded {
                    Ok(payload_len) => self.emit(index, payload_len, dst, egress_endpoint, out),
                    Err(_) => break,
                }
            }
        }

        // Active-speaker change detection (the single loudest active talker).
        let dominant_tag = self
            .dominant_speaker(active_mask)
            .map(|index| self.participants[index].tag.clone());
        if dominant_tag == self.last_dominant_tag {
            ActiveSpeakerChange::Unchanged
        } else {
            self.last_dominant_tag = dominant_tag.clone();
            ActiveSpeakerChange::Changed(dominant_tag)
        }
    }

    /// Packetize the `payload_len` bytes already staged in [`Conference::payload`] as participant
    /// `index`'s next egress packet (its own SSRC / sequence / timestamp, RFC 3550 §5.1),
    /// SRTP-protect it for a secure leg, and queue it toward `dst`. A leg emits zero, one, or several
    /// of these per room tick depending on how its packetization interval divides the 20 ms tick.
    fn emit(
        &mut self,
        index: usize,
        payload_len: usize,
        dst: SocketAddr,
        egress_endpoint: EndpointId,
        out: &mut Vec<Outbound>,
    ) {
        // Never send the room mix to a peer whose DTLS handshake has not keyed the leg: that would put
        // every other participant's audio on the wire in the clear. Nor to a full-ICE seat before its
        // agent selects a pair — the signalled address a NATed ICE peer offers is usually not where it
        // can receive, so the mix would go to a third party or nowhere. `emit` is the one point every
        // egress packet passes through, so neither guard can be bypassed by a new caller.
        if self.participants[index].secure_pending || self.participants[index].ice_pending {
            return;
        }
        // `block_media` on a seated call: nothing goes out, but the egress clock keeps running so the
        // stream resumes in step with the room (RFC 3550 §5.1).
        if self.participants[index].call_seat.blocked {
            self.participants[index].leg.skip_egress_frame();
            return;
        }
        // An encoder that produced nothing is a codec in discontinuous transmission (G.729 Annex B)
        // saying this frame need not be sent. Send no packet, but keep the egress clock: the mix
        // happened whether or not it went out, and a timestamp that stalled would drift the leg
        // against the room for the rest of the call.
        if payload_len == 0 {
            self.participants[index].leg.skip_egress_frame();
            return;
        }
        let marker = !self.participants[index].started;
        let rtp_len = match self.participants[index].leg.packetize(
            &self.payload[..payload_len],
            marker,
            &mut self.rtp,
        ) {
            Ok(len) => len,
            Err(_) => return,
        };
        // SRTP: encrypt the egress packet for a secure participant; plain legs send it as is.
        let wire: &[u8] = if let Some(secure) = self.participants[index].secure.as_mut() {
            self.secure_out.clear();
            if secure
                .protect(&self.rtp[..rtp_len], &mut self.secure_out)
                .is_err()
            {
                return;
            }
            &self.secure_out
        } else {
            &self.rtp[..rtp_len]
        };
        // ETSI TS 103 221-2 X3: what the room sends the intercepted seat, in the clear.
        if let Some(x3) = self.participants[index].call_seat.x3.as_deref() {
            x3.to_seat.deliver_egress(dst, &self.rtp[..rtp_len]);
        }
        out.push(Outbound {
            endpoint: egress_endpoint,
            dst,
            data: Bytes::copy_from_slice(wire),
        });
        self.participants[index].started = true;
    }

    /// Stage participant `index`'s next **20 ms** of native-rate mono PCM at the head of
    /// [`Conference::native_in`], returning the sample count, or `None` when the leg cannot yet
    /// supply a whole tick (starved — the caller zero-fills its room row).
    ///
    /// The room tick is a fixed 20 ms; a leg's packetization interval need not be (RFC 7587 §6.1
    /// lets an Opus leg negotiate 10..120 ms). The common 20 ms leg takes the direct path — one
    /// decode is one tick, exactly as before. Anything else is drained through the participant's
    /// carry so a 60 ms decode feeds three ticks instead of being truncated to the first 20 ms, and
    /// a 10 ms one is decoded twice instead of leaving two thirds of the tick as silence.
    fn next_tick_pcm(&mut self, index: usize) -> Option<usize> {
        let tick_samples = self.participants[index].tick_samples;
        if self.participants[index].native_frame == tick_samples {
            let participant = &mut self.participants[index];
            let channels = participant.native_channels;
            return match participant.leg.next_pcm(&mut self.native_in) {
                Ok(PcmFrame::Decoded(values) | PcmFrame::Concealed(values)) => {
                    // Fold a multi-channel decoded frame to mono at the codec boundary: the mix bus,
                    // both resamplers, and the VAD are all single-channel. A no-op for every mono
                    // participant, and driven by the channel count rather than the codec's identity
                    // (the channel contract in `siphon_rtp_codec`).
                    Some(siphon_rtp_codec::downmix_to_mono(
                        &mut self.native_in[..values],
                        channels,
                    ))
                }
                Ok(PcmFrame::Starved) | Err(_) => None,
            };
        }

        // Off-tick ptime. Compact whatever the previous ticks left over to the front of the carry,
        // then decode until a whole tick is available (or the leg starves).
        {
            let participant = &mut self.participants[index];
            if participant.carry_pos > 0 {
                participant
                    .ingress_carry
                    .copy_within(participant.carry_pos..participant.carry_len, 0);
                participant.carry_len -= participant.carry_pos;
                participant.carry_pos = 0;
            }
        }
        while self.participants[index].carry_len < tick_samples {
            let participant = &mut self.participants[index];
            let channels = participant.native_channels;
            let decoded = match participant.leg.next_pcm(&mut self.native_in) {
                Ok(PcmFrame::Decoded(values) | PcmFrame::Concealed(values)) => {
                    siphon_rtp_codec::downmix_to_mono(&mut self.native_in[..values], channels)
                }
                Ok(PcmFrame::Starved) | Err(_) => break,
            };
            let participant = &mut self.participants[index];
            let start = participant.carry_len;
            let end = (start + decoded).min(participant.ingress_carry.len());
            // The carry is sized `native_frame + tick_samples` and a decode is only attempted while
            // fewer than `tick_samples` are held, so `end > start` always. Break rather than trust
            // that: this loop runs inside the room actor, and a zero-progress iteration would hang
            // the whole room, not just this leg.
            if end == start {
                break;
            }
            participant.ingress_carry[start..end].copy_from_slice(&self.native_in[..end - start]);
            participant.carry_len = end;
        }
        if self.participants[index].carry_len < tick_samples {
            return None; // keep what did arrive; the next tick tries again
        }
        let participant = &mut self.participants[index];
        self.native_in[..tick_samples].copy_from_slice(&participant.ingress_carry[..tick_samples]);
        participant.carry_pos = tick_samples;
        Some(tick_samples)
    }

    /// Rebuild the sparse whisper/monitor index lists from each participant's tag-named routing.
    fn build_routes(&mut self) {
        self.whispers.clear();
        self.monitors.clear();
        for (index, participant) in self.participants.iter().enumerate() {
            if let Some(target_tag) = &participant.routing.whisper_target {
                if let Some(to) = self
                    .participants
                    .iter()
                    .position(|other| &other.tag == target_tag)
                {
                    self.whispers.push(Whisper { from: index, to });
                }
            }
            if let Some(target_tag) = &participant.routing.monitor_target {
                if let Some(target) = self
                    .participants
                    .iter()
                    .position(|other| &other.tag == target_tag)
                {
                    self.monitors.push(Monitor {
                        listener: index,
                        target,
                    });
                }
            }
        }
    }

    /// Produce participant `index`'s shared listener-mix payload into [`Conference::payload`],
    /// encoding the listener mix **once** per egress codec (payload type) per tick and reusing it for
    /// every other stateless listener on that codec. Returns the payload length.
    fn shared_encode(&mut self, index: usize) -> Option<usize> {
        let payload_type = self.participants[index].egress_payload_type;
        if let Some(slot) = self.share_classes[..self.share_count]
            .iter()
            .position(|(class_pt, _)| *class_pt == payload_type)
        {
            // Cache hit: reuse the already-encoded payload (no per-leg encode).
            let len = self.share_classes[slot].1.len();
            self.payload[..len].copy_from_slice(&self.share_classes[slot].1);
            Some(len)
        } else {
            // First listener of this codec this tick: encode the listener mix once and cache it. When
            // the listener's native rate is below the room's (a narrowband or wideband leg in a
            // higher-rate room), encode that tier's shared room→tier downsample instead of the
            // room-rate mix — one resample per tier per tick, not one per listener.
            let native_rate = self.participants[index].native_rate;
            // The shared payload is one room tick's worth of the listener mix, and `shareable` only
            // admits a leg whose codec frame *is* one tick, so this is its whole frame.
            let tick_samples = self.participants[index].tick_samples;
            let len = if native_rate == self.room_rate {
                self.participants[index]
                    .leg
                    .encode_payload(self.mixer.listener_mix(), &mut self.payload)
                    .ok()?
            } else {
                let tier = shared_downsample_tier(native_rate, self.room_rate)?;
                if !self.ensure_listener_native(tier) {
                    return None;
                }
                self.participants[index]
                    .leg
                    .encode_payload(
                        &self.listener_native_buf[tier][..tick_samples],
                        &mut self.payload,
                    )
                    .ok()?
            };
            if self.share_count < self.share_classes.len() {
                let slot = &mut self.share_classes[self.share_count];
                slot.0 = payload_type;
                slot.1.clear();
                slot.1.extend_from_slice(&self.payload[..len]);
            } else {
                self.share_classes
                    .push((payload_type, self.payload[..len].to_vec()));
            }
            self.share_count += 1;
            Some(len)
        }
    }

    /// Downsample the listener mix to [`ROOM_RATE_TIERS`]`[tier]` once per tick, into
    /// `listener_native_buf[tier]` — shared by every shared-encode listener at that rate. Returns
    /// whether the frame is available (`false` only when no downsampler exists for that tier, i.e.
    /// the caller mis-classified the listener).
    fn ensure_listener_native(&mut self, tier: usize) -> bool {
        if self.listener_native_ready[tier] {
            return true;
        }
        let Some(resampler) = self.listener_downsample[tier].as_mut() else {
            return false;
        };
        self.resample_scratch.clear();
        resampler.process(self.mixer.listener_mix(), &mut self.resample_scratch);
        let tier_frame = room_frame_for(ROOM_RATE_TIERS[tier]);
        fill_padded(
            &mut self.listener_native_buf[tier][..tier_frame],
            &self.resample_scratch,
        );
        self.listener_native_ready[tier] = true;
        true
    }

    /// The single loudest active talker this tick (the dominant speaker), if any.
    fn dominant_speaker(&self, active_mask: u64) -> Option<usize> {
        (0..self.participants.len())
            .filter(|&index| active_mask & (1 << index) != 0)
            .max_by_key(|&index| self.energy[index])
    }

    /// Drain each bridged-in room's channel (keeping only the newest frame), sum them into
    /// [`Conference::external_buf`], and report whether any bridged audio is present this tick.
    fn gather_external(&mut self) -> bool {
        if self.bridge_in.is_empty() {
            return false;
        }
        for slot in self.bridge_accum.iter_mut() {
            *slot = 0;
        }
        let mut have = false;
        for (_, receiver) in &self.bridge_in {
            let mut latest = None;
            while let Ok(frame) = receiver.try_recv() {
                latest = Some(frame); // keep only the newest (one-frame latency)
            }
            if let Some(frame) = latest {
                for (slot, &sample) in self.bridge_accum.iter_mut().zip(frame.iter()) {
                    *slot += i32::from(sample);
                }
                have = true;
            }
        }
        if have {
            for (dst, &value) in self.external_buf.iter_mut().zip(self.bridge_accum.iter()) {
                *dst = saturate_i16(value);
            }
        }
        have
    }

    /// Render any room playback and add it into `external_buf`, returning whether it produced audio.
    ///
    /// `already_have` says whether `gather_external` already filled the buffer with bridged audio, in
    /// which case the playback is *added* to it (saturating) rather than replacing it — a bridged room
    /// and an announcement are both things everybody hears.
    fn mix_room_playbacks(&mut self, already_have: bool) -> bool {
        if !self.overlay.is_active() {
            return false;
        }
        let overlay_frame = self.overlay_scratch.len();
        // `mix_into` adds under whatever the base already carries, so a silent base is what makes the
        // playback audible on its own.
        self.overlay_scratch[..overlay_frame].fill(0);
        self.overlay_finished.clear();
        let mut scratch = std::mem::take(&mut self.overlay_scratch);
        self.overlay
            .mix_into(&mut scratch, &mut self.overlay_finished);
        self.overlay_scratch = scratch;

        // Convert into the room rate when a rate change moved the two apart; otherwise the frame is
        // already in the room's domain and is used as-is.
        let room_frame = self.room_frame;
        let converted: &[i16] = match self.overlay_to_room.as_mut() {
            Some(resampler) => {
                self.overlay_room_scratch.clear();
                resampler.process(&self.overlay_scratch, &mut self.overlay_room_scratch);
                &self.overlay_room_scratch
            }
            None => &self.overlay_scratch,
        };

        if already_have {
            for (slot, &sample) in self.external_buf[..room_frame].iter_mut().zip(converted) {
                *slot = saturate_i16(i32::from(*slot) + i32::from(sample));
            }
        } else {
            let copied = room_frame.min(converted.len());
            self.external_buf[..copied].copy_from_slice(&converted[..copied]);
            self.external_buf[copied..room_frame].fill(0);
        }
        // A playback that drained on its own during this tick reports `Completed`.
        self.drain_room_playback_completions(PlayEndReason::Completed);
        true
    }

    /// Start a playback into the room, at the rate the room is running now (or the rate an already
    /// running playback fixed).
    fn start_room_playback(
        &mut self,
        request: PlayRequest,
        gain: Gain,
        play_id: u64,
        duration_cap_ms: Option<u64>,
    ) -> Result<(), PlaybackError> {
        // The first playback fixes the render rate; every later one joins it, so all four slots share
        // one frame length and the bus needs no per-slot conversion.
        let rate = match self.overlay_rate {
            Some(rate) => rate,
            None => {
                let rate = self.room_rate;
                self.overlay_rate = Some(rate);
                let frame = room_frame_for(rate);
                self.overlay = OverlayBus::new(frame);
                self.overlay_scratch = vec![0i16; frame];
                self.rebuild_overlay_resampler();
                rate
            }
        };
        let playback =
            request.into_playback_at(rate, ROOM_TICK_MS as u32, gain, play_id, duration_cap_ms)?;
        self.overlay.start(playback)
    }

    /// Stop one room playback (or all of them), reporting each as [`PlayEndReason::Stopped`].
    /// Returns whether anything was stopped.
    fn stop_room_playback(&mut self, play_id: Option<u64>) -> bool {
        self.overlay_finished.clear();
        let stopped = match play_id {
            Some(play_id) => match self.overlay.stop(play_id) {
                Some(finished) => {
                    self.overlay_finished.push(finished);
                    true
                }
                None => false,
            },
            None => {
                let mut finished = std::mem::take(&mut self.overlay_finished);
                self.overlay.stop_all(&mut finished);
                let any = !finished.is_empty();
                self.overlay_finished = finished;
                any
            }
        };
        self.drain_room_playback_completions(PlayEndReason::Stopped);
        stopped
    }

    /// Turn staged overlay completions into [`Event::PlayFinished`]s addressed by room.
    ///
    /// `reason` is what these completions report. The bus does not distinguish a drained playback
    /// from a stopped one — `FinishedPlayback` carries only the id and the played duration — so the
    /// caller says which, and it knows: a stop reports `Stopped`, the per-tick drain reports
    /// `Completed` because the only way a slot empties during a tick is by running out.
    fn drain_room_playback_completions(&mut self, reason: PlayEndReason) {
        if self.overlay_finished.is_empty() {
            return;
        }
        let conference_id = self.conference_id.clone();
        let finished = std::mem::take(&mut self.overlay_finished);
        for playback in &finished {
            self.pending_events.push(Event::PlayFinished {
                // A room playback is not on a call: `conference_id` is the correlator, and `call_id`
                // is empty rather than carrying a room id in a field that means something else.
                call_id: String::new(),
                conference_id: Some(conference_id.clone()),
                from_tag: String::new(),
                to_tag: None,
                play_id: playback.play_id,
                reason,
                played_ms: Some(playback.played_ms),
            });
        }
        self.overlay_finished = finished;
        self.overlay_finished.clear();
        // With no slot left, the next playback adopts the room's then-current rate and pays no
        // conversion — which is the common case and worth getting back to.
        if !self.overlay.is_active() {
            self.overlay_rate = None;
            self.overlay_to_room = None;
        }
    }

    /// Rebuild the overlay → room conversion after either rate moved.
    fn rebuild_overlay_resampler(&mut self) {
        self.overlay_to_room = match self.overlay_rate {
            Some(rate) if rate != self.room_rate => Resampler::new(rate, self.room_rate).ok(),
            _ => None,
        };
        self.overlay_room_scratch = Vec::with_capacity(self.room_frame.max(1));
    }

    /// Attach a sink to the room's listener mix at a fixed `rate` (a room recording).
    ///
    /// The rate is the tap's, not the room's, and it never moves: a recording is a file, and a room
    /// that started narrowband and went wideband mid-recording would otherwise change sample rate
    /// inside one WAV, which no player handles. The room converts into it — the room is the only
    /// thing that knows when its own rate changes, so the conversion has to live here rather than
    /// being baked into the sink at attach time.
    pub fn add_room_tap(&mut self, sink: Box<dyn MediaSink>, rate: u32) {
        let mut tap = RoomTap {
            sink,
            rate,
            resampler: None,
            scratch: Vec::new(),
        };
        tap.rebuild(self.room_rate);
        self.room_taps.push(tap);
    }

    /// Detach the room taps carrying `tag`, finishing each so its consumer closes cleanly.
    pub fn remove_room_taps_tagged(&mut self, tag: &str) {
        for tap in &mut self.room_taps {
            if tap.sink.tag() == Some(tag) {
                tap.sink.finish();
            }
        }
        self.room_taps.retain(|tap| tap.sink.tag() != Some(tag));
    }

    /// Feed this room's local-participant mix to every bridged room (drop on a full channel — late
    /// bridge audio is worthless, same policy as the media mailboxes).
    fn send_to_bridges(&self) {
        if self.bridge_out.is_empty() {
            return;
        }
        let mix = self.mixer.participant_mix();
        for (_, sender) in &self.bridge_out {
            let _ = sender.try_send(mix.to_vec());
        }
    }

    /// Attach an inbound bridge channel (this room will hear the room on the other end). Bridging
    /// forces the room to the wideband rate so both ends share it (no inter-room resampling).
    pub fn add_bridge_in(&mut self, peer: String, receiver: flume::Receiver<Vec<i16>>) {
        self.bridge_in.push((peer, receiver));
        self.recompute_room_rate();
    }

    /// Attach an outbound bridge channel (this room feeds its participant mix to the other end).
    pub fn add_bridge_out(&mut self, peer: String, sender: flume::Sender<Vec<i16>>) {
        self.bridge_out.push((peer, sender));
        self.recompute_room_rate();
    }

    /// Recompute the room mix rate from the current membership + bridge state, rebuilding every
    /// participant's resamplers (and the shared listener downsamplers) if it changed.
    ///
    /// Unbridged, the room runs at the **lowest [`ROOM_RATE_TIERS`] entry that is at least the
    /// highest seated participant's native rate**: an all-G.711 room stays at 8 kHz, an all-Opus room
    /// at 48 kHz, and either way the participants at the room rate build no resampler at all. A
    /// bridged room is pinned to [`BRIDGE_RATE_HZ`] instead, so both ends of a bridge agree on the
    /// frames they exchange without any inter-room resampling.
    fn recompute_room_rate(&mut self) {
        let bridged = !self.bridge_in.is_empty() || !self.bridge_out.is_empty();
        let target = if bridged {
            BRIDGE_RATE_HZ
        } else {
            let highest = self
                .participants
                .iter()
                .map(|participant| participant.native_rate)
                .max()
                .unwrap_or(NARROWBAND_RATE_HZ);
            room_tier_for(highest)
        };
        if target != self.room_rate {
            self.room_rate = target;
            self.room_frame = room_frame_for(target);
            for participant in &mut self.participants {
                let (to_room, from_room) = build_resamplers(participant.native_rate, target);
                participant.to_room = to_room;
                participant.from_room = from_room;
            }
            // Rebuild the shared room→tier downsamplers for the tiers now below the room rate.
            self.listener_downsample = build_listener_downsamplers(target);
            // A running room playback keeps rendering at its own rate; only the conversion into the
            // room moves. Restarting it instead would cut an announcement off mid-word because a
            // participant joined.
            self.rebuild_overlay_resampler();
            self.external_buf.resize(self.room_frame, 0);
            self.tap_scratch = Vec::with_capacity(self.room_frame);
            // A recording keeps its own rate; only the conversion into it moves, so a room that goes
            // wideband mid-recording does not change sample rate inside the file.
            for tap in &mut self.room_taps {
                tap.rebuild(target);
            }
        }
    }
}

/// The lowest room tier that carries `rate` without downsampling it — the room-rate rule. A rate
/// above the top tier (no codec here reaches one) is capped at [`MAX_ROOM_RATE_HZ`].
fn room_tier_for(rate: u32) -> u32 {
    ROOM_RATE_TIERS
        .iter()
        .copied()
        .find(|&tier| tier >= rate)
        .unwrap_or(MAX_ROOM_RATE_HZ)
}

/// Samples in one 20 ms room frame at `rate` (8 kHz → 160, 16 kHz → 320, 48 kHz → 960).
const fn room_frame_for(rate: u32) -> usize {
    (rate as usize / 1000) * ROOM_TICK_MS
}

/// The [`ROOM_RATE_TIERS`] index of `rate` when it is a ladder tier strictly **below** `room_rate` —
/// i.e. when a shared room→`rate` downsample of the listener mix exists for it. `None` for a
/// participant already at the room rate, above it, or off the ladder entirely (which then pays its
/// own per-leg resample rather than joining a shared class).
fn shared_downsample_tier(rate: u32, room_rate: u32) -> Option<usize> {
    if rate >= room_rate {
        return None;
    }
    ROOM_RATE_TIERS
        .iter()
        .position(|&tier| tier == rate)
        .filter(|&index| index + 1 < ROOM_RATE_TIERS.len())
}

/// Build the shared room→tier downsamplers for a room running at `room_rate`: one per ladder tier
/// strictly below it, `None` for the rest.
fn build_listener_downsamplers(room_rate: u32) -> [Option<Resampler>; ROOM_RATE_TIERS.len() - 1] {
    std::array::from_fn(|index| {
        let tier = ROOM_RATE_TIERS[index];
        if tier < room_rate {
            Resampler::new(room_rate, tier).ok()
        } else {
            None
        }
    })
}

/// Build a participant's native↔room resampler pair (both `None` when the rates already match).
fn build_resamplers(native_rate: u32, room_rate: u32) -> (Option<Resampler>, Option<Resampler>) {
    if native_rate == room_rate {
        (None, None)
    } else {
        (
            Resampler::new(native_rate, room_rate).ok(),
            Resampler::new(room_rate, native_rate).ok(),
        )
    }
}

/// One room-rate frame carried over a bridge between two conference rooms.
type BridgeFrame = Vec<i16>;

/// Copy `src` into `dst`, truncating or zero-padding to `dst`'s length (the room/native frames are
/// fixed-size; the resampler's output count can vary by a sample at the edges).
fn fill_padded(dst: &mut [i16], src: &[i16]) {
    let copied = src.len().min(dst.len());
    dst[..copied].copy_from_slice(&src[..copied]);
    dst[copied..].fill(0);
}

/// Whether a destination address is usable (resolved) — never transmit into the void.
fn destination_usable(dst: SocketAddr) -> bool {
    !dst.ip().is_unspecified() && dst.port() != 0
}

/// The current time as a 64-bit NTP timestamp (RFC 3550 §4): seconds since 1900 in the high 32 bits,
/// fractional seconds in the low 32. Wall-clock (RTCP carries real time, unlike the deterministic
/// mixing clock); `0` if the system clock predates the UNIX epoch.
pub(crate) fn ntp_now() -> u64 {
    match std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH) {
        Ok(elapsed) => {
            // UNIX epoch (1970) → NTP epoch (1900) is 2,208,988,800 seconds.
            let seconds = elapsed.as_secs().wrapping_add(2_208_988_800);
            let fraction = (u64::from(elapsed.subsec_nanos()) << 32) / 1_000_000_000;
            (seconds << 32) | fraction
        }
        Err(_) => 0,
    }
}

/// Clamp an `i32` mix sample to the `i16` range (the bridged-room accumulator can exceed it).
fn saturate_i16(value: i32) -> i16 {
    value.clamp(i16::MIN as i32, i16::MAX as i32) as i16
}

/// A control message into a running [`Conference`] actor.
pub enum ConferenceControl {
    /// Seat a participant. `reply` carries the room's verdict, so a join is answered `ok` only for a
    /// participant the room actually seated.
    Add {
        config: Box<ParticipantConfig>,
        reply: tokio::sync::oneshot::Sender<Result<(), SeatRefusal>>,
    },
    /// Remove a participant by tag.
    Remove(String),
    /// Live-update a participant's role / routing and, when given, its telephone-event forwarding.
    /// `reply` carries whether the tag is seated, so an unknown tag is answered as an error.
    Route {
        tag: String,
        routing: Routing,
        dtmf: Option<ConferenceDtmf>,
        reply: tokio::sync::oneshot::Sender<bool>,
    },
    /// Set the active-speaker cap.
    SetTopM(usize),
    /// Attach an inbound bridge channel — hear the named room (plan §7 room bridging).
    AddBridgeIn(String, flume::Receiver<BridgeFrame>),
    /// Attach an outbound bridge channel — feed this room's participant mix to the named room.
    AddBridgeOut(String, flume::Sender<BridgeFrame>),
    /// Drop every bridge channel to or from the named room, in both directions.
    RemoveBridge(String),
    /// Start a playback into the room. `reply` carries the actor's verdict, so a slot cap or a rate
    /// the engine cannot serve is answered as an error rather than as a hollow success.
    StartPlay {
        request: Box<PlayRequest>,
        gain: Gain,
        play_id: u64,
        duration_cap_ms: Option<u64>,
        reply: tokio::sync::oneshot::Sender<Result<(), PlaybackError>>,
    },
    /// Stop one room playback by `play_id`, or all of them when `None`. `reply` carries whether
    /// anything was stopped.
    StopPlay {
        play_id: Option<u64>,
        reply: tokio::sync::oneshot::Sender<bool>,
    },
    /// Retune a running room playback's gain. `reply` carries whether that `play_id` was running.
    SetPlayGain {
        play_id: u64,
        gain: Gain,
        reply: tokio::sync::oneshot::Sender<bool>,
    },
    /// Attach a sink to the room's listener mix at a fixed rate (a room recording).
    AddRoomTap { sink: Box<dyn MediaSink>, rate: u32 },
    /// Detach the room taps carrying `tag`.
    RemoveRoomTapTagged { tag: String },
    /// Deliver a participant's [`SecureLeg`] once its DTLS handshake completed (RFC 5764), keying the
    /// seat and clearing its pending gate so its audio joins the mix and the mix reaches it.
    AttachSecureLeg { tag: String, leg: Box<SecureLeg> },
    /// A participant's ICE agent selected a candidate pair (RFC 8445 §8.1.1): open its media path on
    /// that pair, re-pointing egress and narrowing the source gate to the selected remote transport.
    IceSelected { tag: String, remote: SocketAddr },
    /// A seat operation on a live call's leg or its prompts and recording taps ([`SeatControl`]).
    Seat(SeatControl),
    /// Tear the room down.
    Stop,
}

/// A message into a conference actor's mailbox: a redirected datagram or a control op.
pub enum ConferenceInput {
    /// A datagram redirected by the datapath for one of this room's participant endpoints.
    Packet(RxPacket),
    /// A control operation from the engine.
    Control(ConferenceControl),
}

/// The async actor for one conference: drain the mailbox into [`Conference::ingest`], and on every
/// 20 ms tick run [`Conference::tick`] and transmit the mix. Exits on `Stop`, an empty room, or a
/// closed mailbox.
async fn run_conference<D>(
    mut conference: Conference,
    inbox: flume::Receiver<ConferenceInput>,
    datapath: D,
    events: Option<flume::Sender<Event>>,
) where
    D: Datapath,
{
    let inbox = crate::mailbox::ActorInbox::new(inbox); // drained on every exit, see crate::mailbox
    let mut outbound = Vec::new();
    let mut quality_events: Vec<Event> = Vec::new();
    let mut ticks_since_report = 0u64;
    let mut ticker = tokio::time::interval(ROOM_TICK);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // The RFC 9071 text flush runs on its own ~300 ms cadence, independent of the 20 ms audio tick.
    let mut text_ticker = tokio::time::interval(TEXT_FLUSH);
    text_ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            input = inbox.recv_async() => {
                let Ok(input) = input else { break };
                match input {
                    ConferenceInput::Packet(packet) => {
                        // Stamp media activity for the timeout sweep only when the packet passes the
                        // source gate (a spoofed spray must not keep an idle path alive).
                        conference.ingest(&packet).record(&datapath, packet.endpoint);
                        // A forwarded telephone-event (RFC 4733) goes out now, not on the next
                        // audio tick: the tone must follow the key press.
                        conference.drain_forwarded(&mut outbound);
                        send_all(&datapath, &mut outbound).await;
                        // Forward any detected DTMF (RFC 4733) to the control channel.
                        for event in conference.drain_events() {
                            if let Some(sink) = &events {
                                if sink.try_send(event).is_err() {
                                    tracing::debug!("conference DTMF event dropped (sink full or closed)");
                                }
                            }
                        }
                    }
                    ConferenceInput::Control(ConferenceControl::Add { config, reply }) => {
                        let _ = reply.send(conference.add_participant(*config));
                    }
                    ConferenceInput::Control(ConferenceControl::Remove(tag)) => {
                        // Only a leaver empties the room: the removal that follows a refused seat
                        // must not stop a room another join is about to be seated in.
                        if conference.remove_participant(&tag) && conference.is_empty() {
                            break; // last leaver tears the room down
                        }
                    }
                    ConferenceInput::Control(ConferenceControl::Route { tag, routing, dtmf, reply }) => {
                        let seated = conference.set_routing(&tag, routing);
                        if let (true, Some(mode)) = (seated, dtmf) {
                            conference.set_dtmf(&tag, mode);
                        }
                        let _ = reply.send(seated);
                    }
                    ConferenceInput::Control(ConferenceControl::SetTopM(top_m)) => {
                        conference.set_top_m(top_m);
                    }
                    ConferenceInput::Control(ConferenceControl::StartPlay {
                        request,
                        gain,
                        play_id,
                        duration_cap_ms,
                        reply,
                    }) => {
                        let outcome = conference.start_room_playback(
                            *request,
                            gain,
                            play_id,
                            duration_cap_ms,
                        );
                        let _ = reply.send(outcome);
                    }
                    ConferenceInput::Control(ConferenceControl::StopPlay { play_id, reply }) => {
                        let stopped = conference.stop_room_playback(play_id);
                        let _ = reply.send(stopped);
                    }
                    ConferenceInput::Control(ConferenceControl::SetPlayGain {
                        play_id,
                        gain,
                        reply,
                    }) => {
                        let _ = reply.send(conference.overlay.set_gain(play_id, gain));
                    }
                    ConferenceInput::Control(ConferenceControl::AddRoomTap { sink, rate }) => {
                        conference.add_room_tap(sink, rate);
                    }
                    ConferenceInput::Control(ConferenceControl::RemoveRoomTapTagged { tag }) => {
                        conference.remove_room_taps_tagged(&tag);
                    }
                    ConferenceInput::Control(ConferenceControl::AddBridgeIn(peer, receiver)) => {
                        conference.add_bridge_in(peer, receiver);
                    }
                    ConferenceInput::Control(ConferenceControl::AddBridgeOut(peer, sender)) => {
                        conference.add_bridge_out(peer, sender);
                    }
                    ConferenceInput::Control(ConferenceControl::RemoveBridge(peer)) => {
                        conference.remove_bridges_with(&peer);
                    }
                    ConferenceInput::Control(ConferenceControl::AttachSecureLeg { tag, leg }) => {
                        conference.attach_secure_leg(&tag, *leg);
                    }
                    ConferenceInput::Control(ConferenceControl::IceSelected { tag, remote }) => {
                        conference.ice_selected(&tag, remote);
                    }
                    ConferenceInput::Control(ConferenceControl::Seat(control)) => {
                        // A release that empties the room tears it down, as a leave does.
                        if conference.apply_seat_control(control) {
                            break;
                        }
                    }
                    ConferenceInput::Control(ConferenceControl::Stop) => break,
                }
                // A control op can stage an event of its own — a stop reports its playback as
                // `Stopped` right away rather than waiting for a tick that may never come.
                for event in conference.drain_events() {
                    if let Some(sink) = &events {
                        if sink.try_send(event).is_err() {
                            tracing::debug!("conference event dropped (sink full or closed)");
                        }
                    }
                }
            }
            _ = ticker.tick() => {
                outbound.clear();
                let change = conference.tick(&mut outbound);
                send_all(&datapath, &mut outbound).await;
                // Anything the tick staged — a room playback that drained, and the DTMF/text events
                // the packet arm also drains. Draining only on the packet arm stranded a tick-staged
                // event in a room where nobody happens to be sending, which is exactly the room a
                // lone-participant announcement plays into.
                for event in conference.drain_events() {
                    if let Some(sink) = &events {
                        if sink.try_send(event).is_err() {
                            tracing::debug!("conference event dropped (sink full or closed)");
                        }
                    }
                }
                if let (ActiveSpeakerChange::Changed(from_tag), Some(sink)) = (change, &events) {
                    let event = Event::ActiveSpeaker {
                        conference_id: conference.conference_id().to_string(),
                        from_tag,
                    };
                    if sink.try_send(event).is_err() {
                        tracing::debug!("conference active-speaker event dropped (sink full or closed)");
                    }
                }
                // RFC 9071 multiparty text flush is on its own timer arm below.
                // Periodic per-participant RTCP Sender Reports (lip-sync + liveness, RFC 3550 §6.4.1).
                ticks_since_report += 1;
                if ticks_since_report >= SR_INTERVAL_TICKS {
                    ticks_since_report = 0;
                    outbound.clear();
                    conference.build_sender_reports(ntp_now(), datapath.now_micros(), &mut outbound);
                    send_all(&datapath, &mut outbound).await;
                    // Periodic per-participant quality estimate (jitter/loss/MOS) on the control
                    // channel, so SIPhon sees live call quality without parsing RTCP itself.
                    if let Some(sink) = &events {
                        quality_events.clear();
                        conference.build_quality_events(0.0, &mut quality_events);
                        for event in quality_events.drain(..) {
                            if sink.try_send(event).is_err() {
                                tracing::debug!(
                                    "conference quality event dropped (sink full or closed)"
                                );
                            }
                        }
                    }
                }
            }
            _ = text_ticker.tick() => {
                // RFC 9071 multiparty text flush: distribute each participant's queued T.140 to the
                // room (mix-minus-self, CSRC-labelled) and transmit. Separate cadence, own datagrams.
                outbound.clear();
                conference.text_tick(&mut outbound);
                send_all(&datapath, &mut outbound).await;
            }
        }
    }
}

/// Map a negotiated `a=rtpmap` encoding name (uppercased, per [`CodecSpec`]) to the
/// [`siphon_rtp_hep::mos::Codec`] the G.107 estimator scores. Codecs the estimator does not model
/// (G.726, GSM-FR, CN) fall back to G.711 — the most optimistic, so their MOS is an upper bound.
pub(crate) fn hep_codec_for_name(encoding_name: &str) -> siphon_rtp_hep::mos::Codec {
    use siphon_rtp_hep::mos::Codec;
    match encoding_name.to_ascii_uppercase().as_str() {
        "PCMU" | "PCMA" => Codec::G711,
        "G722" => Codec::G722,
        "G729" | "G729A" | "G729AB" => Codec::G729,
        "G723" | "G723.1" => Codec::G723_1,
        "AMR-WB" | "AMRWB" => Codec::AmrWb,
        "AMR" | "AMR-NB" | "AMRNB" => Codec::AmrNb,
        "OPUS" => Codec::Opus,
        _ => Codec::G711,
    }
}

/// Transmit each queued datagram, draining `outbound`.
pub(crate) async fn send_all<D: Datapath>(datapath: &D, outbound: &mut Vec<Outbound>) {
    for datagram in outbound.drain(..) {
        if let Err(error) = datapath
            .send(datagram.endpoint, datagram.dst, &datagram.data)
            .await
        {
            tracing::debug!(%error, "conference send failed");
        }
    }
}

/// One sink fed the room's listener mix, with the conversion from the room's rate into the sink's.
struct RoomTap {
    sink: Box<dyn MediaSink>,
    /// The rate this tap consumes at, fixed for its lifetime.
    rate: u32,
    /// Room rate → `rate`; `None` while the two match.
    resampler: Option<Resampler>,
    /// Converted frame, reused per tick so the tap allocates nothing.
    scratch: Vec<i16>,
}

impl RoomTap {
    /// Rebuild the conversion after the room rate moved to `room_rate`.
    fn rebuild(&mut self, room_rate: u32) {
        self.resampler = if room_rate == self.rate {
            None
        } else {
            Resampler::new(room_rate, self.rate).ok()
        };
        self.scratch = Vec::with_capacity((self.rate as usize / 1000) * ROOM_TICK_MS + 1);
    }

    /// Hand one room-rate frame to the sink, converting when the rates differ.
    fn write(&mut self, room_frame: &[i16]) {
        match self.resampler.as_mut() {
            Some(resampler) => {
                self.scratch.clear();
                resampler.process(room_frame, &mut self.scratch);
                self.sink.write_pcm(&self.scratch);
            }
            None => self.sink.write_pcm(room_frame),
        }
    }
}

/// A seated participant as the registry tracks it (for routing teardown + idle reaping).
struct ConferenceMember {
    tag: String,
    endpoint: EndpointId,
    /// The participant's RFC 4103 text endpoint, when it negotiated a text leg — routed to the same
    /// room actor and freed alongside the audio endpoint on leave/reap/teardown.
    text_endpoint: Option<EndpointId>,
    /// The logical tick at which this participant joined — the idle-reap baseline before it has sent
    /// any media (a just-joined silent leg is not reaped until `idle_ticks` elapse).
    joined_tick: u64,
    /// Whether this participant told us it would **not** send (`a=recvonly` / `a=inactive`, RFC 4566
    /// §6): a seat on hold, or a listen-only attendee in a webinar. Its silence is the session state
    /// its own SDP asked for, so it is measured against the held ceiling rather than the media timeout
    /// — the same rule [`crate::engine::Engine::reap_idle`] applies to a two-party call.
    held: bool,
    /// The seat's dialog `Call-ID` and G.107 codec with its RTP clock rate, for the telemetry export,
    /// which files a seat's RTCP from outside the room actor.
    sip_call_id: Option<String>,
    qos_codec: (siphon_rtp_hep::mos::Codec, u32),
    /// The call this seat is a leg of (`conference_seat`). Such a seat is the call's to free: the idle
    /// reap leaves it to the engine's call sweep, which reports it against the call.
    call_id: Option<String>,
    /// Where a timeout of this seat is reported when the reap frees it: the sink of the client whose
    /// join seated it.
    events: Option<flume::Sender<Event>>,
    /// The control client whose join seated it (its `ClientId`), set once the room has taken the seat
    /// ([`ConferenceRegistry::set_joined_seat_owner`]). A seat's owner is an identity, not a channel:
    /// the channel is replaced when the client's controller identity is reaped and minted again.
    owner: Option<u64>,
}

/// A handle to a running conference actor.
struct ConferenceHandle {
    mailbox: flume::Sender<ConferenceInput>,
    members: Vec<ConferenceMember>,
    /// The rooms this one is bridged with, in either direction ([`ConferenceRegistry::bridge`]).
    bridged_with: Vec<String>,
    task: tokio::task::JoinHandle<()>,
}

/// The registry of conference rooms: routes redirected datagrams to the owning room's actor by
/// [`EndpointId`] and holds each room's control handle. Mirrors [`crate::media_pipeline::MediaRegistry`]
/// so the single redirect dispatcher can route by endpoint across media calls, SRTP bridges, WS
/// bridges, and conferences alike.
pub struct ConferenceRegistry {
    /// Participant endpoint → the owning room actor's mailbox (the dispatcher's routing table).
    routes: DashMap<EndpointId, flume::Sender<ConferenceInput>>,
    /// Conference id → control handle (mailbox + members + task).
    rooms: DashMap<String, ConferenceHandle>,
    /// The forwarding rooms (push-to-talk group calls, [`crate::forward`]). They share this
    /// registry's place in the redirect dispatcher and its ICE seam rather than adding a consumer
    /// to every dispatcher call site: [`Self::owns`], [`Self::dispatch`] and [`Self::ice_selected`]
    /// fall through to it.
    forward: std::sync::Arc<crate::forward::ForwardRegistry>,
    /// The floor-control streams of two-party calls, which share this registry's dispatcher slot.
    floors: std::sync::Arc<crate::call_floor::CallFloorRegistry>,
    /// The SRTCP send-index ledger the forwarding rooms and the floor legs share (RFC 7714 §8).
    srtcp_ledger: std::sync::Arc<crate::srtcp_ledger::SrtcpLedger>,
}

impl Default for ConferenceRegistry {
    /// A registry with a fresh ledger. The ledger needs system randomness and has no fallback to a
    /// guessable one: when there is none the registry holds a
    /// [poisoned](crate::srtcp_ledger::SrtcpLedger::poisoned) ledger that refuses every key and every
    /// seal. The daemon builds its engine with [`Self::try_new`] and refuses to start instead.
    fn default() -> Self {
        Self::with_ledger(crate::srtcp_ledger::SrtcpLedger::default())
    }
}

impl ConferenceRegistry {
    /// A registry whose SRTCP ledger is built from system randomness.
    ///
    /// # Errors
    /// [`crate::srtcp_ledger::LedgerInitError`] when the system gives no randomness.
    pub fn try_new() -> Result<Self, crate::srtcp_ledger::LedgerInitError> {
        Ok(Self::with_ledger(
            crate::srtcp_ledger::SrtcpLedger::try_new()?,
        ))
    }

    /// [`Self::try_new`] with the randomness injected (the test seam of the startup failure).
    #[cfg(test)]
    fn try_new_with(
        fill: impl FnOnce(&mut [u8]) -> Result<(), String>,
    ) -> Result<Self, crate::srtcp_ledger::LedgerInitError> {
        Ok(Self::with_ledger(
            crate::srtcp_ledger::SrtcpLedger::try_new_with(fill)?,
        ))
    }

    fn with_ledger(ledger: crate::srtcp_ledger::SrtcpLedger) -> Self {
        let srtcp_ledger = std::sync::Arc::new(ledger);
        Self {
            routes: DashMap::default(),
            rooms: DashMap::default(),
            forward: std::sync::Arc::new(crate::forward::ForwardRegistry::with_ledger(
                srtcp_ledger.clone(),
            )),
            floors: std::sync::Arc::new(crate::call_floor::CallFloorRegistry::with_ledger(
                srtcp_ledger.clone(),
            )),
            srtcp_ledger,
        }
    }

    /// The ledger of SRTCP send indices, one counter per key, shared by every forwarding room and
    /// floor leg of the engine ([`crate::srtcp_ledger`]).
    #[must_use]
    pub fn srtcp_ledger(&self) -> &std::sync::Arc<crate::srtcp_ledger::SrtcpLedger> {
        &self.srtcp_ledger
    }

    /// Whether the registry routes datagrams for `endpoint` (the dispatcher's predicate).
    #[must_use]
    pub fn owns(&self, endpoint: EndpointId) -> bool {
        self.routes.contains_key(&endpoint)
            || self.forward.owns(endpoint)
            || self.floors.owns(endpoint)
    }

    /// The two-party calls' floor streams that share this registry's dispatcher slot.
    #[must_use]
    pub fn floors(&self) -> &std::sync::Arc<crate::call_floor::CallFloorRegistry> {
        &self.floors
    }

    /// The forwarding rooms that share this registry's dispatcher slot.
    #[must_use]
    pub fn forward(&self) -> &std::sync::Arc<crate::forward::ForwardRegistry> {
        &self.forward
    }

    /// Route a redirected datagram to its owning room actor (drop on a full or closed mailbox —
    /// late media is worthless).
    pub fn dispatch(&self, packet: RxPacket) {
        if let Some(mailbox) = self.routes.get(&packet.endpoint) {
            if mailbox.try_send(ConferenceInput::Packet(packet)).is_err() {
                tracing::trace!("conference mailbox full or closed; dropping redirected datagram");
            }
        } else if self.floors.owns(packet.endpoint) {
            self.floors.dispatch(packet);
        } else {
            self.forward.dispatch(packet);
        }
    }

    /// Whether a conference with this id exists.
    #[must_use]
    pub fn contains(&self, conference_id: &str) -> bool {
        self.rooms.contains_key(conference_id)
    }

    /// Number of live conference rooms (used by the memory-leak soak to confirm rooms drain).
    #[must_use]
    pub fn room_count(&self) -> usize {
        self.rooms.len()
    }

    /// Total live participants across all rooms (the `conference_participants` metrics gauge). Reads
    /// the per-room membership rosters — the source of truth maintained by `join`/`leave`/`reap_idle`
    /// — so it is always exact, with no separate counter to drift.
    #[must_use]
    pub fn participant_count(&self) -> usize {
        self.rooms
            .iter()
            .map(|room| room.value().members.len())
            .sum()
    }

    /// The dialog `Call-ID` a seat named when it joined, and its G.107 codec with the RTP clock rate —
    /// how the telemetry export files that seat's RTCP. `None` when `endpoint` is no seat's.
    #[must_use]
    pub fn seat_telemetry(
        &self,
        endpoint: EndpointId,
    ) -> Option<(Option<String>, (siphon_rtp_hep::mos::Codec, u32))> {
        self.rooms.iter().find_map(|room| {
            room.members
                .iter()
                .find(|member| {
                    member.endpoint == endpoint || member.text_endpoint == Some(endpoint)
                })
                .map(|member| (member.sip_call_id.clone(), member.qos_codec))
        })
    }

    /// Whether a room exists, for a verb that must answer `unknown conference` rather than silently
    /// doing nothing.
    ///
    /// Note the deliberate absence of a room-rate accessor here: the rate lives inside the actor and
    /// moves on its own tick, so anything the registry could report would already be stale. A
    /// recording pins its own rate instead and lets the room convert.
    #[must_use]
    pub fn has_room(&self, conference_id: &str) -> bool {
        self.rooms.contains_key(conference_id)
    }

    /// Send a control op to a room's actor, returning `false` when there is no such room (it was torn
    /// down while the op was in flight). The generic seam the DTLS handshake uses to key a seat.
    pub fn control(&self, conference_id: &str, control: ConferenceControl) -> bool {
        match self.rooms.get(conference_id) {
            Some(handle) => handle
                .mailbox
                .try_send(ConferenceInput::Control(control))
                .is_ok(),
            None => false,
        }
    }

    /// Remove a participant. Returns its freed endpoints — the audio endpoint plus its text endpoint
    /// when it had a text leg (RFC 9071) — for the engine to release, or an empty vector when there is
    /// no such participant. Tears the room down once its last participant leaves.
    pub fn leave(&self, conference_id: &str, tag: &str) -> Vec<EndpointId> {
        let (endpoints, empty) = {
            let Some(mut handle) = self.rooms.get_mut(conference_id) else {
                return Vec::new();
            };
            let Some(position) = handle.members.iter().position(|member| member.tag == tag) else {
                return Vec::new();
            };
            let member = handle.members.remove(position);
            let mut endpoints = vec![member.endpoint];
            endpoints.extend(member.text_endpoint);
            let _ = handle
                .mailbox
                .try_send(ConferenceInput::Control(ConferenceControl::Remove(
                    tag.to_string(),
                )));
            (endpoints, handle.members.is_empty())
        };
        for endpoint in &endpoints {
            self.routes.remove(endpoint);
        }
        if empty {
            if let Some((_, handle)) = self.rooms.remove(conference_id) {
                let _ = handle
                    .mailbox
                    .try_send(ConferenceInput::Control(ConferenceControl::Stop));
                handle.task.abort();
                self.forget_bridges(conference_id, &handle.bridged_with);
            }
        }
        endpoints
    }

    /// The room and participant tag owning `endpoint`, if any. The ICE agent knows only the endpoint
    /// it drives, so this is how a selection or a failure finds the seat it belongs to.
    #[must_use]
    pub fn participant_at(&self, endpoint: EndpointId) -> Option<(String, String)> {
        self.rooms.iter().find_map(|room| {
            room.value()
                .members
                .iter()
                .find(|member| member.endpoint == endpoint)
                .map(|member| (room.key().clone(), member.tag.clone()))
        })
    }

    /// The endpoint seating `tag` in `conference_id`, if it is still a member.
    #[must_use]
    pub fn participant_at_tag(&self, conference_id: &str, tag: &str) -> Option<EndpointId> {
        self.rooms.get(conference_id).and_then(|room| {
            room.members
                .iter()
                .find(|member| member.tag == tag)
                .map(|member| member.endpoint)
        })
    }

    /// Open the media path of the seat on `endpoint` on the candidate pair its ICE agent selected
    /// (RFC 8445 §8.1.1). Returns `false` when the endpoint is not a conference participant — which is
    /// the common case, since most ICE endpoints are 2-party legs.
    pub fn ice_selected(&self, endpoint: EndpointId, remote: SocketAddr) -> bool {
        let Some((conference_id, tag)) = self.participant_at(endpoint) else {
            // Not a mixing seat: it may be a forwarding seat.
            return self.forward.ice_selected(endpoint, remote);
        };
        match self.rooms.get(&conference_id) {
            Some(handle) => handle
                .mailbox
                .try_send(ConferenceInput::Control(ConferenceControl::IceSelected {
                    tag,
                    remote,
                }))
                .is_ok(),
            None => false,
        }
    }

    /// Live-update a participant's role / routing and, when `dtmf` is given, its telephone-event
    /// forwarding. Returns `false` if the room is gone, did not answer, or has no such participant.
    pub async fn route(
        &self,
        conference_id: &str,
        tag: &str,
        routing: Routing,
        dtmf: Option<ConferenceDtmf>,
    ) -> bool {
        let (reply, seated) = tokio::sync::oneshot::channel();
        let Some(mailbox) = self
            .rooms
            .get(conference_id)
            .map(|handle| handle.mailbox.clone())
        else {
            return false;
        };
        let route = ConferenceControl::Route {
            tag: tag.to_string(),
            routing,
            dtmf,
            reply,
        };
        if mailbox.try_send(ConferenceInput::Control(route)).is_err() {
            return false;
        }
        matches!(
            tokio::time::timeout(SEAT_VERDICT_TIMEOUT, seated).await,
            Ok(Ok(true))
        )
    }

    /// Bridge two existing rooms (plan §7), wiring a one-frame-latency channel for each enabled
    /// direction so each room hears the other's participants. Returns `false` if either room is gone.
    pub fn bridge(&self, room_a: &str, room_b: &str, a_to_b: bool, b_to_a: bool) -> bool {
        let mailbox_a = self.rooms.get(room_a).map(|handle| handle.mailbox.clone());
        let mailbox_b = self.rooms.get(room_b).map(|handle| handle.mailbox.clone());
        let (Some(mailbox_a), Some(mailbox_b)) = (mailbox_a, mailbox_b) else {
            return false;
        };
        if a_to_b {
            let (sender, receiver) = flume::bounded(2);
            let _ = mailbox_a.try_send(ConferenceInput::Control(ConferenceControl::AddBridgeOut(
                room_b.to_string(),
                sender,
            )));
            let _ = mailbox_b.try_send(ConferenceInput::Control(ConferenceControl::AddBridgeIn(
                room_a.to_string(),
                receiver,
            )));
        }
        if b_to_a {
            let (sender, receiver) = flume::bounded(2);
            let _ = mailbox_b.try_send(ConferenceInput::Control(ConferenceControl::AddBridgeOut(
                room_a.to_string(),
                sender,
            )));
            let _ = mailbox_a.try_send(ConferenceInput::Control(ConferenceControl::AddBridgeIn(
                room_b.to_string(),
                receiver,
            )));
        }
        if a_to_b || b_to_a {
            self.record_bridge(room_a, room_b);
        }
        true
    }

    /// Tear a whole room down (engine shutdown / forced delete), returning every participant endpoint
    /// for the engine to release.
    pub fn deregister(&self, conference_id: &str) -> Vec<EndpointId> {
        let Some((_, handle)) = self.rooms.remove(conference_id) else {
            return Vec::new();
        };
        let _ = handle
            .mailbox
            .try_send(ConferenceInput::Control(ConferenceControl::Stop));
        let endpoints: Vec<EndpointId> = handle
            .members
            .iter()
            .flat_map(|member| std::iter::once(member.endpoint).chain(member.text_endpoint))
            .collect();
        for endpoint in &endpoints {
            self.routes.remove(endpoint);
        }
        handle.task.abort();
        self.forget_bridges(conference_id, &handle.bridged_with);
        endpoints
    }

    /// Reap participants whose media has been idle for at least `idle_ticks`, and tear down any room
    /// left empty. `last_activity` returns an endpoint's last-accepted-packet tick (the datapath's
    /// logical clock). Returns the freed participant endpoints for the engine to release.
    /// Deterministic — driven by the logical clock, never `Instant::now()`
    /// (docs/security-and-nat.md §4 layer 6).
    ///
    /// A participant that signalled `a=recvonly` or `a=inactive` (a seat on hold, a listen-only
    /// attendee) told us it would send nothing, so its silence means nothing about its liveness. It is
    /// measured against `held_idle_ticks` instead, and `0` there means such a seat never ages out —
    /// the same rule the two-party reaper applies (RFC 3264 §8.4).
    pub fn reap_idle(
        &self,
        now: u64,
        idle_ticks: u64,
        held_idle_ticks: u64,
        last_activity: impl Fn(EndpointId) -> Option<u64>,
    ) -> Vec<EndpointId> {
        let mut freed = Vec::new();
        let mut empty_rooms = Vec::new();
        // First pass: drop idle members from each room (no `rooms` re-entrancy inside the iteration).
        for mut room in self.rooms.iter_mut() {
            let room_id = room.key().clone();
            let handle = room.value_mut();
            let mut kept = Vec::with_capacity(handle.members.len());
            for member in std::mem::take(&mut handle.members) {
                // A participant is live if either its audio or its text endpoint saw recent activity
                // (RFC 9071: a text-only talker keeps its seat), never before it has had a chance to
                // send (the join baseline).
                let last_audio = last_activity(member.endpoint).unwrap_or(member.joined_tick);
                let last_text = member
                    .text_endpoint
                    .and_then(&last_activity)
                    .unwrap_or(member.joined_tick);
                let last = last_audio.max(last_text).max(member.joined_tick);
                let budget = if member.held {
                    held_idle_ticks
                } else {
                    idle_ticks
                };
                if member.held && budget == 0 {
                    kept.push(member);
                    continue;
                }
                // A live call's seated leg is its call's to free: the engine's call sweep measures
                // it with the call's own budgets and reports it against the call, and only the
                // controller's `delete` frees it. Reaping it here would end the call's media with no
                // word to the controller, whose dialog and charging would then run on.
                if member.call_id.is_some() {
                    kept.push(member);
                    continue;
                }
                if now.saturating_sub(last) >= budget {
                    let _ = handle.mailbox.try_send(ConferenceInput::Control(
                        ConferenceControl::Remove(member.tag.clone()),
                    ));
                    // Tell the client whose join seated it: a controller that built a dialog around
                    // the join has no other way to learn the seat is gone. No call: `call_id` is
                    // empty and the room names the seat.
                    if let Some(sink) = &member.events {
                        let reason = if member.held {
                            siphon_rtp_proto::MediaTimeoutReason::HeldTooLong
                        } else {
                            siphon_rtp_proto::MediaTimeoutReason::NoMedia
                        };
                        let event = Event::MediaTimeout {
                            call_id: String::new(),
                            from_tag: member.tag.clone(),
                            conference_id: Some(room_id.clone()),
                            reason,
                        };
                        if sink.try_send(event).is_err() {
                            tracing::debug!(
                                "conference seat timeout event dropped (sink full or closed)"
                            );
                        }
                    }
                    freed.push(member.endpoint);
                    freed.extend(member.text_endpoint);
                } else {
                    kept.push(member);
                }
            }
            handle.members = kept;
            if handle.members.is_empty() {
                empty_rooms.push(room.key().clone());
            }
        }
        // Second pass (guards from the iteration released): drop the routes and tear down empty rooms.
        for endpoint in &freed {
            self.routes.remove(endpoint);
        }
        for conference_id in empty_rooms {
            if let Some((_, handle)) = self.rooms.remove(&conference_id) {
                let _ = handle
                    .mailbox
                    .try_send(ConferenceInput::Control(ConferenceControl::Stop));
                handle.task.abort();
                self.forget_bridges(&conference_id, &handle.bridged_with);
            }
        }
        freed
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn a_registry_cannot_be_built_without_randomness_and_so_the_engine_cannot_start() {
        let refused = ConferenceRegistry::try_new_with(|_| Err("no entropy".to_string()));
        assert!(matches!(refused, Err(ref error) if error.reason == "no entropy"));
        assert!(ConferenceRegistry::try_new().is_ok());
    }

    // Test seam: reaches the private registry, so it lives here rather than above the gate.
    impl ConferenceRegistry {
        /// Swap a room's control mailbox for one nobody reads and hand back its receiver: a room
        /// actor that is registered but no longer serving its mailbox.
        pub(crate) fn stall_mailbox(
            &self,
            conference_id: &str,
        ) -> Option<flume::Receiver<ConferenceInput>> {
            let mut handle = self.rooms.get_mut(conference_id)?;
            let (mailbox, unread) = flume::bounded(1024);
            handle.mailbox = mailbox;
            Some(unread)
        }
    }

    use super::*;
    use siphon_rtp_codec::g711::G711;
    use siphon_rtp_media::rtp::{write_packet, RtpHeader};
    use siphon_rtp_media::t140::{RedBuilder, RedGeneration, RedPacket};
    use std::sync::{Arc, Mutex};

    const PCMU: u8 = 0;
    /// Dynamic payload types for a conference text leg (RFC 4103 t140/1000 + its RFC 2198 RED wrap).
    const T140_PT: u8 = 98;
    const RED_PT: u8 = 99;

    fn addr(text: &str) -> SocketAddr {
        text.parse().expect("addr")
    }

    /// A G.711 µ-law participant at 8 kHz, gated to `source_ip`, replying to `dst`.
    fn ulaw_config(index: usize, source_ip: &str, dst: &str) -> ParticipantConfig {
        ParticipantConfig {
            tag: format!("party-{index}"),
            decoder: Box::new(G711::ulaw()),
            encoder: Box::new(G711::ulaw()),
            ingress_endpoint: EndpointId(index as u64 + 1),
            egress_endpoint: EndpointId(index as u64 + 1),
            egress_dst: addr(dst),
            accepted_source: SourceFilter::Exact(source_ip.parse().expect("ip")),
            latch: false,
            egress_ssrc: 0xC000_0000 + index as u32,
            egress_payload_type: PCMU,
            mos_codec: siphon_rtp_hep::mos::Codec::G711,
            telephone_event: Some(crate::sdp::TelephoneEvent {
                payload_type: 101,
                clock_rate_hz: 8000,
            }),
            dtmf: ConferenceDtmf::Events,
            secure: None,
            secure_pending: false,
            text: None,
            ice_pending: false,
            routing: Routing::default(),
            telemetry: SeatTelemetry::default(),
            call: None,
        }
    }

    /// Encode `pcm` as a G.711 µ-law RTP packet from participant `index` (PT 0, 160-sample frame).
    fn ulaw_rtp(index: usize, sequence: u16, pcm: &[i16]) -> Vec<u8> {
        let mut encoder = G711::ulaw();
        let mut payload = [0u8; 160];
        let len = encoder.encode(pcm, &mut payload).expect("encode");
        let header = RtpHeader {
            marker: false,
            payload_type: PCMU,
            sequence,
            timestamp: u32::from(sequence) * 160,
            ssrc: 0x1000_0000 + index as u32,
        };
        let mut buffer = vec![0u8; 12 + len];
        let written = write_packet(&header, &payload[..len], &mut buffer).expect("write");
        buffer.truncate(written);
        buffer
    }

    /// Full-scale amplitude of the [`Nyquist48Decoder`] probe tone.
    const NYQUIST_AMPLITUDE: i16 = 8_000;

    /// A mono 48 kHz / 20 ms decoder that emits the alternating `+A, −A, …` pattern — a full-scale
    /// tone at the 24 kHz Nyquist limit of a 48 kHz stream. **No lower rate can carry it**: any
    /// resample down to 16 kHz (or 8) runs it through an anti-alias low-pass that erases it, and the
    /// trip back up cannot invent it again. So a room that hands this pattern back sample-for-sample
    /// has provably built no resampler into the path — the assertion a "sounds fine" test cannot make.
    struct Nyquist48Decoder;

    impl Nyquist48Decoder {
        /// One decoded frame: 960 samples of the alternating Nyquist pattern.
        fn frame() -> Vec<i16> {
            (0..960)
                .map(|index| {
                    if index % 2 == 0 {
                        NYQUIST_AMPLITUDE
                    } else {
                        -NYQUIST_AMPLITUDE
                    }
                })
                .collect()
        }
    }

    impl Decoder for Nyquist48Decoder {
        fn params(&self) -> siphon_rtp_codec::CodecParams {
            siphon_rtp_codec::CodecParams {
                sample_rate_hz: 48_000,
                channels: 1,
                ptime_ms: 20,
            }
        }
        fn frame_samples(&self) -> usize {
            960
        }
        fn decode(
            &mut self,
            _payload: &[u8],
            out: &mut [i16],
        ) -> Result<usize, siphon_rtp_codec::CodecError> {
            if out.len() < 960 {
                return Err(siphon_rtp_codec::CodecError::OutputTooSmall {
                    needed: 960,
                    have: out.len(),
                });
            }
            for (index, sample) in out[..960].iter_mut().enumerate() {
                *sample = if index % 2 == 0 {
                    NYQUIST_AMPLITUDE
                } else {
                    -NYQUIST_AMPLITUDE
                };
            }
            Ok(960)
        }
        fn conceal(&mut self, out: &mut [i16]) -> Result<usize, siphon_rtp_codec::CodecError> {
            out[..960].fill(0);
            Ok(960)
        }
    }

    /// A 48 kHz / 20 ms decoder over `channels` interleaved channels — a stand-in for an Opus ingress
    /// (RFC 7587 §4.1 clocks Opus at 48 kHz; §6.1 makes the stream mono or stereo), with none of the
    /// codec. One payload byte expands to a whole frame: channel 0 carries `+base`, channel 1 carries
    /// `-base`, so a correct stereo→mono fold is exactly 0 and a missing one is not.
    struct Wideband48Decoder {
        channels: u8,
    }

    impl Wideband48Decoder {
        fn params(&self) -> siphon_rtp_codec::CodecParams {
            siphon_rtp_codec::CodecParams {
                sample_rate_hz: 48_000,
                channels: self.channels,
                ptime_ms: 20,
            }
        }
    }

    impl Decoder for Wideband48Decoder {
        fn params(&self) -> siphon_rtp_codec::CodecParams {
            Wideband48Decoder::params(self)
        }
        fn frame_samples(&self) -> usize {
            Wideband48Decoder::params(self).frame_values()
        }
        fn decode(
            &mut self,
            payload: &[u8],
            out: &mut [i16],
        ) -> Result<usize, siphon_rtp_codec::CodecError> {
            let values = Wideband48Decoder::params(self).frame_values();
            if out.len() < values {
                return Err(siphon_rtp_codec::CodecError::OutputTooSmall {
                    needed: values,
                    have: out.len(),
                });
            }
            let base = i16::from(*payload.first().unwrap_or(&0)) * 100;
            for (index, sample) in out[..values].iter_mut().enumerate() {
                *sample = if index % self.channels as usize == 0 {
                    base
                } else {
                    -base
                };
            }
            Ok(values)
        }
        fn conceal(&mut self, out: &mut [i16]) -> Result<usize, siphon_rtp_codec::CodecError> {
            let values = Wideband48Decoder::params(self).frame_values();
            out[..values].fill(0);
            Ok(values)
        }
    }

    /// The mono 48 kHz egress half of the fixture — what the engine encodes toward a wideband
    /// participant (`CodecSpec::encode_channels` is always 1). Records each PCM frame it is handed.
    struct Wideband48Encoder {
        encoded: Arc<Mutex<Vec<Vec<i16>>>>,
    }

    impl Encoder for Wideband48Encoder {
        fn params(&self) -> siphon_rtp_codec::CodecParams {
            siphon_rtp_codec::CodecParams {
                sample_rate_hz: 48_000,
                channels: 1,
                ptime_ms: 20,
            }
        }
        fn frame_samples(&self) -> usize {
            960
        }
        fn encode(
            &mut self,
            pcm: &[i16],
            out: &mut [u8],
        ) -> Result<usize, siphon_rtp_codec::CodecError> {
            if pcm.len() != 960 {
                return Err(siphon_rtp_codec::CodecError::BadFrameSize {
                    expected: 960,
                    got: pcm.len(),
                });
            }
            if let Ok(mut log) = self.encoded.lock() {
                log.push(pcm.to_vec());
            }
            out[0] = 0x42;
            Ok(1)
        }
    }

    /// A [`Wideband48Decoder`]/[`Wideband48Encoder`] participant, plus its egress PCM log.
    fn wideband_config(
        index: usize,
        channels: u8,
        source_ip: &str,
        dst: &str,
    ) -> (ParticipantConfig, Arc<Mutex<Vec<Vec<i16>>>>) {
        let encoded = Arc::new(Mutex::new(Vec::new()));
        let config = ParticipantConfig {
            tag: format!("wideband-{index}"),
            decoder: Box::new(Wideband48Decoder { channels }),
            encoder: Box::new(Wideband48Encoder {
                encoded: encoded.clone(),
            }),
            ingress_endpoint: EndpointId(index as u64 + 1),
            egress_endpoint: EndpointId(index as u64 + 1),
            egress_dst: addr(dst),
            accepted_source: SourceFilter::Exact(source_ip.parse().expect("ip")),
            latch: false,
            egress_ssrc: 0xD000_0000 + index as u32,
            egress_payload_type: 111,
            mos_codec: siphon_rtp_hep::mos::Codec::Opus,
            telephone_event: None,
            dtmf: ConferenceDtmf::Events,
            secure: None,
            secure_pending: false,
            text: None,
            ice_pending: false,
            routing: Routing::default(),
            telemetry: SeatTelemetry::default(),
            call: None,
        };
        (config, encoded)
    }

    /// A full-band (48 kHz) participant carrying `decoder`, with a mono 48 kHz egress encoder whose
    /// PCM is logged. `stateless` picks which egress path it takes: `true` joins the shared-encode
    /// class, `false` takes the per-leg encode (the path that would build a room→native resampler).
    fn full_band_config(
        index: usize,
        decoder: Box<dyn Decoder>,
        stateless: bool,
    ) -> (ParticipantConfig, Arc<Mutex<Vec<Vec<i16>>>>) {
        let encoded = Arc::new(Mutex::new(Vec::new()));
        let config = ParticipantConfig {
            tag: format!("fullband-{index}"),
            decoder,
            encoder: Box::new(FullBand48Encoder {
                encoded: encoded.clone(),
                stateless,
            }),
            ingress_endpoint: EndpointId(index as u64 + 1),
            egress_endpoint: EndpointId(index as u64 + 1),
            egress_dst: addr(&format!("10.0.0.{}:4000", index + 1)),
            accepted_source: SourceFilter::Exact(
                format!("10.0.0.{}", index + 1).parse().expect("ip"),
            ),
            latch: false,
            egress_ssrc: 0xE000_0000 + index as u32,
            egress_payload_type: 111,
            mos_codec: siphon_rtp_hep::mos::Codec::Opus,
            telephone_event: None,
            dtmf: ConferenceDtmf::Events,
            secure: None,
            secure_pending: false,
            text: None,
            ice_pending: false,
            routing: Routing::default(),
            telemetry: SeatTelemetry::default(),
            call: None,
        };
        (config, encoded)
    }

    /// Like [`Wideband48Encoder`] but with a configurable [`Encoder::is_stateless`], so a test can
    /// choose the shared-encode or the per-leg egress path.
    struct FullBand48Encoder {
        encoded: Arc<Mutex<Vec<Vec<i16>>>>,
        stateless: bool,
    }

    impl Encoder for FullBand48Encoder {
        fn params(&self) -> siphon_rtp_codec::CodecParams {
            siphon_rtp_codec::CodecParams {
                sample_rate_hz: 48_000,
                channels: 1,
                ptime_ms: 20,
            }
        }
        fn frame_samples(&self) -> usize {
            960
        }
        fn encode(
            &mut self,
            pcm: &[i16],
            out: &mut [u8],
        ) -> Result<usize, siphon_rtp_codec::CodecError> {
            if pcm.len() != 960 {
                return Err(siphon_rtp_codec::CodecError::BadFrameSize {
                    expected: 960,
                    got: pcm.len(),
                });
            }
            if let Ok(mut log) = self.encoded.lock() {
                log.push(pcm.to_vec());
            }
            out[0] = 0x24;
            Ok(1)
        }
        fn is_stateless(&self) -> bool {
            self.stateless
        }
    }

    /// A decoder at an arbitrary rate and packetization interval that expands one payload byte into
    /// a constant-valued frame — the fixture for a leg whose ptime is *not* the 20 ms room tick.
    struct ProbeDecoder {
        rate: u32,
        ptime_ms: u8,
    }

    impl ProbeDecoder {
        fn params(&self) -> siphon_rtp_codec::CodecParams {
            siphon_rtp_codec::CodecParams {
                sample_rate_hz: self.rate,
                channels: 1,
                ptime_ms: self.ptime_ms,
            }
        }
    }

    impl Decoder for ProbeDecoder {
        fn params(&self) -> siphon_rtp_codec::CodecParams {
            ProbeDecoder::params(self)
        }
        fn frame_samples(&self) -> usize {
            ProbeDecoder::params(self).frame_values()
        }
        fn decode(
            &mut self,
            payload: &[u8],
            out: &mut [i16],
        ) -> Result<usize, siphon_rtp_codec::CodecError> {
            let values = ProbeDecoder::params(self).frame_values();
            if out.len() < values {
                return Err(siphon_rtp_codec::CodecError::OutputTooSmall {
                    needed: values,
                    have: out.len(),
                });
            }
            let level = i16::from(*payload.first().unwrap_or(&0)) * 100;
            out[..values].fill(level);
            Ok(values)
        }
        fn conceal(&mut self, out: &mut [i16]) -> Result<usize, siphon_rtp_codec::CodecError> {
            let values = ProbeDecoder::params(self).frame_values();
            out[..values].fill(0);
            Ok(values)
        }
    }

    /// The matching encoder: records every PCM frame it is handed and emits one byte, so a test can
    /// see exactly how long each frame was and what it carried.
    struct ProbeEncoder {
        rate: u32,
        ptime_ms: u8,
        encoded: Arc<Mutex<Vec<Vec<i16>>>>,
    }

    impl Encoder for ProbeEncoder {
        fn params(&self) -> siphon_rtp_codec::CodecParams {
            siphon_rtp_codec::CodecParams {
                sample_rate_hz: self.rate,
                channels: 1,
                ptime_ms: self.ptime_ms,
            }
        }
        fn frame_samples(&self) -> usize {
            Encoder::params(self).frame_values()
        }
        fn encode(
            &mut self,
            pcm: &[i16],
            out: &mut [u8],
        ) -> Result<usize, siphon_rtp_codec::CodecError> {
            let expected = Encoder::params(self).frame_values();
            if pcm.len() != expected {
                return Err(siphon_rtp_codec::CodecError::BadFrameSize {
                    expected,
                    got: pcm.len(),
                });
            }
            if let Ok(mut log) = self.encoded.lock() {
                log.push(pcm.to_vec());
            }
            out[0] = 0x77;
            Ok(1)
        }
    }

    /// A [`ProbeDecoder`]/[`ProbeEncoder`] participant at `rate` / `ptime_ms`, plus its egress log.
    fn probe_config(
        index: usize,
        rate: u32,
        ptime_ms: u8,
    ) -> (ParticipantConfig, Arc<Mutex<Vec<Vec<i16>>>>) {
        let encoded = Arc::new(Mutex::new(Vec::new()));
        let config = ParticipantConfig {
            tag: format!("probe-{index}"),
            decoder: Box::new(ProbeDecoder { rate, ptime_ms }),
            encoder: Box::new(ProbeEncoder {
                rate,
                ptime_ms,
                encoded: encoded.clone(),
            }),
            ingress_endpoint: EndpointId(index as u64 + 1),
            egress_endpoint: EndpointId(index as u64 + 1),
            egress_dst: addr(&format!("10.0.0.{}:4000", index + 1)),
            accepted_source: SourceFilter::Exact(
                format!("10.0.0.{}", index + 1).parse().expect("ip"),
            ),
            latch: false,
            egress_ssrc: 0xF000_0000 + index as u32,
            egress_payload_type: 111,
            mos_codec: siphon_rtp_hep::mos::Codec::Opus,
            telephone_event: None,
            dtmf: ConferenceDtmf::Events,
            secure: None,
            secure_pending: false,
            text: None,
            ice_pending: false,
            routing: Routing::default(),
            telemetry: SeatTelemetry::default(),
            call: None,
        };
        (config, encoded)
    }

    /// A one-byte RTP packet toward a 48 kHz participant (the fixture decoders expand it themselves);
    /// the timestamp steps one 20 ms full-band frame, as RFC 7587 §4.1's 48 kHz clock requires.
    fn full_band_rtp(index: usize, sequence: u16, payload_byte: u8) -> Vec<u8> {
        let header = RtpHeader {
            marker: false,
            payload_type: 111,
            sequence,
            timestamp: u32::from(sequence) * 960,
            ssrc: 0x2000_0000 + index as u32,
        };
        let mut buffer = vec![0u8; 13];
        let written = write_packet(&header, &[payload_byte], &mut buffer).expect("write");
        buffer.truncate(written);
        buffer
    }

    /// A real Opus participant, built exactly as `conference_join` builds one — both halves through
    /// the codec factory from a negotiated RFC 7587 spec.
    fn opus_config(index: usize) -> ParticipantConfig {
        use siphon_rtp_codec::factory::{decoder_for, encoder_for, CodecSpec};

        let spec = CodecSpec::new(111, "opus", 48_000, 2, 20);
        ParticipantConfig {
            tag: format!("opus-{index}"),
            decoder: decoder_for(&spec).expect("opus decoder"),
            encoder: encoder_for(&spec).expect("opus encoder"),
            egress_payload_type: 111,
            mos_codec: siphon_rtp_hep::mos::Codec::Opus,
            ..ulaw_config(
                index,
                &format!("10.0.0.{}", index + 1),
                &format!("10.0.0.{}:4000", index + 1),
            )
        }
    }

    #[test]
    fn an_all_opus_room_mixes_at_48_khz_and_encodes_the_mix_back_to_opus() {
        // The Phase 7 gate with the real codec in both directions: two Opus participants, the room
        // at the 48 kHz tier with no resampler anywhere, one talker's speech mixed and re-encoded to
        // the listener as genuine Opus — decoded back here with this crate's own `OpusDecoder`, so
        // "it emitted something" cannot pass for "it emitted Opus".
        use siphon_rtp_codec::factory::{encoder_for, CodecSpec};
        use siphon_rtp_codec::opus::decoder::{OpusDecoder, MAX_PACKET_SAMPLES};
        use siphon_rtp_codec::opus::packet::Toc;

        const FRAME: usize = 960; // 48 kHz × 20 ms

        let mut conference = Conference::new("opus-room".into(), DEFAULT_TOP_M);
        assert!(
            conference.add_participant(opus_config(0)).is_ok(),
            "a full-band Opus talker must be seated"
        );
        assert!(
            conference.add_participant(opus_config(1)).is_ok(),
            "a full-band Opus listener must be seated"
        );

        // The room picks the full-band tier and nothing resamples: an Opus room stays 48 kHz end to
        // end, which is the whole point of the tier.
        assert_eq!(conference.room_rate(), FULLBAND_RATE_HZ);
        assert_eq!(conference.room_frame(), FRAME);
        for participant in &conference.participants {
            assert!(participant.to_room.is_none(), "no ingress resampler");
            assert!(participant.from_room.is_none(), "no egress resampler");
            assert!(
                !participant.stateless,
                "Opus is stateful, so it must take the per-leg encode, never the shared-encode \
                 fan-out that would hand one encoder's bytes to several legs"
            );
        }

        // Seat 0 speaks: real Opus RTP, from the same factory encoder a live peer's stack would use.
        let mut talker_encoder =
            encoder_for(&CodecSpec::new(111, "opus", 48_000, 2, 20)).expect("opus encoder");
        let speech = speech_pcm(FRAME * 12);
        let mut payload = vec![0u8; 1500];
        for sequence in 0..12u16 {
            let written = talker_encoder
                .encode(
                    &speech[usize::from(sequence) * FRAME..usize::from(sequence + 1) * FRAME],
                    &mut payload,
                )
                .expect("encode");
            let header = RtpHeader {
                marker: false,
                payload_type: 111,
                sequence,
                timestamp: u32::from(sequence) * FRAME as u32,
                ssrc: 0x2000_0000,
            };
            let mut buffer = vec![0u8; 12 + written];
            let length = write_packet(&header, &payload[..written], &mut buffer).expect("write");
            buffer.truncate(length);
            assert!(conference.ingest(&rx(1, "10.0.0.1:5000", buffer)).is_live());
        }

        // Tick the room and collect what seat 1 (the listener) was sent.
        let mut listener_payloads = Vec::new();
        for _ in 0..10 {
            let mut out = Vec::new();
            conference.tick(&mut out);
            for datagram in out {
                if datagram.endpoint == EndpointId(2) {
                    let packet = RtpPacket::parse(&datagram.data).expect("parse");
                    assert_eq!(packet.payload_type, 111, "the room encodes Opus back");
                    let toc = Toc::parse(packet.payload[0]);
                    assert_eq!(toc.channels(), 1, "the mix bus is mono");
                    assert_eq!(toc.frame_code, 0, "one 20 ms frame per packet");
                    listener_payloads.push(packet.payload.to_vec());
                }
            }
        }
        assert!(
            listener_payloads.len() >= 8,
            "the listener must be sent the room mix every tick, got {}",
            listener_payloads.len()
        );

        // The proof: decode the room's own egress and find the talker's speech in it.
        let mut decoder = OpusDecoder::new(48_000, 1).expect("decoder");
        let mut pcm = vec![0i16; MAX_PACKET_SAMPLES];
        let mut energy = 0i64;
        for packet in &listener_payloads {
            let written = decoder
                .decode(Some(packet), &mut pcm, MAX_PACKET_SAMPLES, false)
                .expect("the room's Opus egress must decode");
            assert_eq!(written, FRAME, "one 20 ms frame at 48 kHz");
            energy += pcm[..written]
                .iter()
                .map(|&sample| i64::from(sample) * i64::from(sample))
                .sum::<i64>();
        }
        assert!(
            energy > 1_000_000,
            "the listener must hear the talker, not silence (energy {energy})"
        );
    }

    /// Deterministic speech-like 48 kHz PCM — a pitch pulse train through a resonance plus noise, so
    /// the Opus mode / bandwidth / VAD decisions take realistic branches.
    fn speech_pcm(samples: usize) -> Vec<i16> {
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

    #[test]
    fn a_long_frame_wideband_participant_is_seated_not_rejected() {
        // 48 kHz × 60 ms = 2880 samples and × 120 ms = 5760 both exceeded the old 1920-sample scratch
        // ceiling, so `add_participant` declined the participant outright (RFC 7587 §6.1 allows ptime
        // up to 120 ms; RFC 6716 §3.2 packets carry up to 120 ms regardless).
        for ptime_ms in [20u8, 40, 60, 120] {
            let mut room = Conference::new(format!("room-{ptime_ms}"), DEFAULT_TOP_M);
            let config = ParticipantConfig {
                decoder: Box::new(siphon_rtp_codec::l16::L16::new(48_000, ptime_ms)),
                encoder: Box::new(siphon_rtp_codec::l16::L16::new(48_000, ptime_ms)),
                ..ulaw_config(0, "127.0.0.2", "127.0.0.2:5000")
            };
            assert!(
                room.add_participant(config).is_ok(),
                "{ptime_ms} ms / 48 kHz participant must be seated"
            );
            assert_eq!(
                room.participants[0].native_frame,
                48 * usize::from(ptime_ms),
                "{ptime_ms} ms native frame"
            );
            assert_eq!(room.participants[0].native_channels, 1);
        }
    }

    #[test]
    fn a_participant_whose_decoder_and_encoder_disagree_is_refused() {
        // `Participant.native_frame` is one number doing double duty — the room decodes each tick
        // into a frame that long and encodes the egress out of one. A leg whose two halves disagree
        // would hand its encoder a wrong-length frame every tick (silently dropping that leg's
        // egress), so the pair is checked at the door instead of being trusted.
        use siphon_rtp_codec::l16::L16;

        /// A named decoder/encoder pair that must be refused.
        type Mismatch = (&'static str, Box<dyn Decoder>, Box<dyn Encoder>);

        let mismatches: Vec<Mismatch> = vec![
            (
                "sample rate",
                Box::new(L16::new(16_000, 20)),
                Box::new(L16::new(8_000, 20)),
            ),
            (
                "packetization interval",
                Box::new(L16::new(16_000, 20)),
                Box::new(L16::new(16_000, 40)),
            ),
        ];
        for (what, decoder, encoder) in mismatches {
            let mut room = Conference::new(format!("room-{what}"), 0);
            let config = ParticipantConfig {
                decoder,
                encoder,
                ..ulaw_config(0, "10.0.0.1", "10.0.0.1:4000")
            };
            assert!(
                matches!(
                    room.add_participant(config),
                    Err(SeatRefusal::Mismatch { .. })
                ),
                "a {what} mismatch between decoder and encoder must be refused"
            );
            assert_eq!(room.participant_count(), 0);
        }

        // The matching pair is seated, and `native_frame` describes both halves of the leg.
        let mut room = Conference::new("room".into(), 0);
        let config = ParticipantConfig {
            decoder: Box::new(L16::new(16_000, 20)),
            encoder: Box::new(L16::new(16_000, 20)),
            ..ulaw_config(0, "10.0.0.1", "10.0.0.1:4000")
        };
        assert!(room.add_participant(config).is_ok());
        assert_eq!(room.participants[0].native_frame, 320);
    }

    #[test]
    fn a_participant_beyond_the_packetization_ceiling_is_refused() {
        // A leg's packetization interval sizes its ingress carry, its egress accumulator, and (times
        // `JITTER_MAX`) its playout queue, so an unbounded `a=ptime` buys a peer arbitrary
        // per-participant buffering. 120 ms is the RFC 7587 §6.1 `maxptime` ceiling and the longest
        // audio one RFC 6716 §3.2 packet carries, so nothing legitimate is turned away.
        use siphon_rtp_codec::l16::L16;

        let mut room = Conference::new("room".into(), 0);
        let too_long = ParticipantConfig {
            decoder: Box::new(L16::new(8_000, MAX_PTIME_MS + 1)),
            encoder: Box::new(L16::new(8_000, MAX_PTIME_MS + 1)),
            ..ulaw_config(0, "10.0.0.1", "10.0.0.1:4000")
        };
        assert_eq!(
            room.add_participant(too_long),
            Err(SeatRefusal::Ptime(MAX_PTIME_MS + 1)),
            "121 ms is beyond the ceiling"
        );

        let at_ceiling = ParticipantConfig {
            decoder: Box::new(L16::new(8_000, MAX_PTIME_MS)),
            encoder: Box::new(L16::new(8_000, MAX_PTIME_MS)),
            ..ulaw_config(0, "10.0.0.1", "10.0.0.1:4000")
        };
        assert!(
            room.add_participant(at_ceiling).is_ok(),
            "120 ms is allowed"
        );
    }

    #[test]
    fn a_stereo_participant_is_folded_into_the_mono_room() {
        // A multi-channel decoder hands back interleaved PCM (the channel contract in
        // `siphon_rtp_codec`); the mix bus and both resamplers are single-channel, so the frame is
        // folded once, on the way in. `native_frame` is the per-channel count, not the value count.
        let mut room = Conference::new("stereo-room".to_string(), DEFAULT_TOP_M);
        let (config, encoded) = wideband_config(0, 2, "127.0.0.2", "127.0.0.2:5000");
        assert!(
            room.add_participant(config).is_ok(),
            "stereo participant is seated"
        );
        assert_eq!(room.participants[0].native_channels, 2);
        assert_eq!(
            room.participants[0].native_frame, 960,
            "20 ms at 48 kHz, per channel — not the 1920 interleaved values"
        );

        // Drive two ticks' worth of ingress, then tick past the jitter-buffer prime.
        let mut out = Vec::new();
        for sequence in 0..4u16 {
            let header = RtpHeader {
                marker: false,
                payload_type: 111,
                sequence,
                timestamp: u32::from(sequence) * 960,
                ssrc: 0x0111_0111,
            };
            let mut buffer = vec![0u8; 13];
            let written = write_packet(&header, &[5u8], &mut buffer).expect("write");
            buffer.truncate(written);
            assert!(room.ingest(&rx(1, "127.0.0.2:5000", buffer)).is_live());
        }
        for _ in 0..4 {
            room.tick(&mut out);
        }
        // The egress encoder is mono and only ever sees 960-sample frames — the fold happened before
        // the room row, so a stereo ingress never leaks its interleaving into the mix.
        let log = encoded.lock().expect("log");
        assert!(!log.is_empty(), "the room must have encoded toward the leg");
        for pcm in log.iter() {
            assert_eq!(pcm.len(), 960);
        }
    }

    fn rx(endpoint: u64, source: &str, data: Vec<u8>) -> RxPacket {
        rx_at(endpoint, source, data, 0)
    }

    /// Like [`rx`] but with an explicit receive-time `arrival` (µs) — drives the deterministic RTCP
    /// interarrival-jitter / DLSR tests (RFC 3550 §6.4.1) with no wall clock.
    fn rx_at(endpoint: u64, source: &str, data: Vec<u8>, arrival: u64) -> RxPacket {
        RxPacket {
            endpoint: EndpointId(endpoint),
            source: addr(source),
            arrival,
            data: Bytes::from(data),
        }
    }

    fn decode_ulaw(rtp: &[u8]) -> Vec<i16> {
        use siphon_rtp_codec::Decoder as _;
        let packet = RtpPacket::parse(rtp).expect("parse");
        let mut decoder = G711::ulaw();
        let mut out = vec![0i16; 320];
        let samples = decoder.decode(packet.payload, &mut out).expect("decode");
        out.truncate(samples);
        out
    }

    fn frame_energy(pcm: &[i16]) -> i64 {
        EnergyVad::energy(pcm)
    }

    // ----- RFC 9071 multiparty real-time text -----

    /// The text ingress/egress endpoint id for participant `index` — distinct from its audio endpoint
    /// (`index + 1`), since `m=text` is a separate stream/port.
    fn text_endpoint(index: usize) -> u64 {
        index as u64 + 101
    }

    /// A G.711 audio participant that ALSO carries a plaintext RFC 4103 text leg (t140=98 / red=99),
    /// its text source-identifier CSRC = `0x7000_0000 + index`.
    fn ulaw_text_config(index: usize, source_ip: &str, dst: &str) -> ParticipantConfig {
        let mut config = ulaw_config(index, source_ip, dst);
        config.text = Some(ParticipantTextConfig {
            ingress_endpoint: EndpointId(text_endpoint(index)),
            egress_endpoint: EndpointId(text_endpoint(index)),
            egress_dst: addr(dst),
            accepted_source: SourceFilter::Exact(source_ip.parse().expect("ip")),
            latch: false,
            t140_payload_type: T140_PT,
            red_payload_type: Some(RED_PT),
            egress_ssrc: 0x7000_0000 + index as u32,
            secure: None,
        });
        config
    }

    /// A G.711 audio participant with a **secure** (SDES-SRTP, `RTP/SAVP`) RFC 4103 text leg — its
    /// audio stays plaintext, exactly as a mixed room seats it. The engine's leg is keyed with
    /// `(engine_local, peer_remote)`: outbound (engine→peer) text encrypts with `engine_local`, inbound
    /// (peer→engine) decrypts with `peer_remote` (the [`SecureLeg`] key-direction contract).
    fn secure_ulaw_text_config(
        index: usize,
        source_ip: &str,
        dst: &str,
        engine_local: &siphon_rtp_srtp::sdes::CryptoAttribute,
        peer_remote: &siphon_rtp_srtp::sdes::CryptoAttribute,
    ) -> ParticipantConfig {
        let mut config = ulaw_text_config(index, source_ip, dst);
        if let Some(text) = config.text.as_mut() {
            text.secure = Some(SecureLeg::new(&engine_local.key, &peer_remote.key));
        }
        config
    }

    /// Build a T.140/RED (RFC 2198) RTP packet from `source_ssrc`: primary text at `primary_ts`, with
    /// the given oldest-first redundant `(timestamp, data)` generations, framed on the RED PT.
    fn text_red_rtp(
        source_ssrc: u32,
        sequence: u16,
        primary_ts: u32,
        primary: &[u8],
        redundant: &[(u32, &[u8])],
    ) -> Vec<u8> {
        let generations: Vec<RedGeneration> = redundant
            .iter()
            .map(|(timestamp, data)| RedGeneration {
                payload_type: T140_PT,
                rtp_timestamp: *timestamp,
                data,
            })
            .collect();
        let builder = RedBuilder {
            primary_payload_type: T140_PT,
            primary_rtp_timestamp: primary_ts,
            primary_data: primary,
            redundant: &generations,
        };
        let mut red = Vec::new();
        builder.write_into(&mut red).expect("build RED");
        let header = RtpHeader {
            marker: false,
            payload_type: RED_PT,
            sequence,
            timestamp: primary_ts,
            ssrc: source_ssrc,
        };
        let mut buffer = vec![0u8; 12 + red.len()];
        let written = write_packet(&header, &red, &mut buffer).expect("write");
        buffer.truncate(written);
        buffer
    }

    /// (receiver-SSRC, CSRC 0, primary text) parsed from a plaintext RED-framed text RTP packet.
    fn decode_text_rtp(data: &[u8]) -> (u32, u32, String) {
        let packet = RtpPacket::parse(data).expect("valid text RTP");
        assert_eq!(packet.payload_type, RED_PT, "text egress is RED-framed");
        assert_eq!(
            packet.csrc_count, 1,
            "RFC 9071 §4.2: one contributing source"
        );
        let csrc = packet.csrc(0).expect("CSRC 0 present");
        let red = RedPacket::parse(packet.payload).expect("RED payload parses");
        let text = String::from_utf8(red.primary().data.to_vec()).expect("utf8");
        (packet.ssrc, csrc, text)
    }

    /// (receiver-SSRC, CSRC 0, primary text) for one egress text datagram.
    fn decode_text_egress(datagram: &Outbound) -> (u32, u32, String) {
        decode_text_rtp(&datagram.data)
    }

    #[test]
    fn two_text_talkers_each_receiver_gets_both_sources_csrc_labelled() {
        // A three-party room; A and B each type one T.140 packet. On the text flush each receiver must
        // get the OTHER talkers' text, labelled with the source's CSRC (RFC 9071 §4.2), never its own.
        let mut conference = Conference::new("room".into(), 0);
        assert!(conference
            .add_participant(ulaw_text_config(0, "10.0.0.1", "10.0.0.1:4000"))
            .is_ok());
        assert!(conference
            .add_participant(ulaw_text_config(1, "10.0.0.2", "10.0.0.2:4000"))
            .is_ok());
        assert!(conference
            .add_participant(ulaw_text_config(2, "10.0.0.3", "10.0.0.3:4000"))
            .is_ok());

        // A (source id 0x7000_0000) types "Hi"; B (0x7000_0001) types "Yo". C stays silent.
        assert!(conference
            .ingest(&rx(
                text_endpoint(0),
                "10.0.0.1:6000",
                text_red_rtp(0x1111, 1, 1000, b"Hi", &[]),
            ))
            .is_live());
        assert!(conference
            .ingest(&rx(
                text_endpoint(1),
                "10.0.0.2:6000",
                text_red_rtp(0x2222, 1, 1000, b"Yo", &[]),
            ))
            .is_live());

        let mut out = Vec::new();
        conference.text_tick(&mut out);

        // A → B,C ; B → A,C : four text datagrams.
        assert_eq!(out.len(), 4, "two talkers × two other receivers");
        let decoded: Vec<(u32, u32, String)> = out.iter().map(decode_text_egress).collect();

        // A's "Hi" (CSRC 0x7000_0000) reaches B and C — framed with their egress SSRCs — never A.
        assert!(decoded.contains(&(0x7000_0001, 0x7000_0000, "Hi".to_string())));
        assert!(decoded.contains(&(0x7000_0002, 0x7000_0000, "Hi".to_string())));
        assert!(!decoded
            .iter()
            .any(|(ssrc, csrc, _)| *ssrc == 0x7000_0000 && *csrc == 0x7000_0000));
        // B's "Yo" (CSRC 0x7000_0001) reaches A and C, never B.
        assert!(decoded.contains(&(0x7000_0000, 0x7000_0001, "Yo".to_string())));
        assert!(decoded.contains(&(0x7000_0002, 0x7000_0001, "Yo".to_string())));
        assert!(!decoded
            .iter()
            .any(|(ssrc, csrc, _)| *ssrc == 0x7000_0001 && *csrc == 0x7000_0001));

        // Receiver C's two packets are separable by CSRC into the two distinct sources.
        let to_c: Vec<(u32, String)> = decoded
            .iter()
            .filter(|(ssrc, ..)| *ssrc == 0x7000_0002)
            .map(|(_, csrc, text)| (*csrc, text.clone()))
            .collect();
        assert_eq!(
            to_c.len(),
            2,
            "C hears both A and B, de-interleaved by CSRC"
        );
        assert!(to_c.contains(&(0x7000_0000, "Hi".to_string())));
        assert!(to_c.contains(&(0x7000_0001, "Yo".to_string())));
    }

    #[test]
    fn text_ingest_emits_a_control_event_and_survives_a_dropped_packet() {
        // The reassembler recovers a lost packet from RED redundancy, and each recovered increment is
        // surfaced as Event::Text for observability (RFC 9071 + RFC 4103 §4.2).
        let mut conference = Conference::new("room".into(), 0);
        assert!(conference
            .add_participant(ulaw_text_config(0, "10.0.0.1", "10.0.0.1:4000"))
            .is_ok());
        assert!(conference
            .add_participant(ulaw_text_config(1, "10.0.0.2", "10.0.0.2:4000"))
            .is_ok());

        // A sends "H" then (packet 2 lost) "l" carrying "e" as redundancy: the receiver recovers "el".
        conference.ingest(&rx(
            text_endpoint(0),
            "10.0.0.1:6000",
            text_red_rtp(0x1111, 1, 1000, b"H", &[]),
        ));
        conference.ingest(&rx(
            text_endpoint(0),
            "10.0.0.1:6000",
            text_red_rtp(0x1111, 3, 1200, b"l", &[(1100, b"e")]),
        ));
        let events: Vec<String> = conference
            .drain_events()
            .filter_map(|event| match event {
                Event::Text { text, from_tag, .. } => {
                    assert_eq!(from_tag, "party-0");
                    Some(text)
                }
                _ => None,
            })
            .collect();
        assert_eq!(events, vec!["H".to_string(), "el".to_string()]);

        // The distributed text to B reflects the recovered stream "Hel".
        let mut out = Vec::new();
        conference.text_tick(&mut out);
        assert_eq!(out.len(), 1, "A → B");
        let (_, csrc, text) = decode_text_egress(&out[0]);
        assert_eq!(csrc, 0x7000_0000);
        assert_eq!(text, "Hel");
    }

    #[test]
    fn text_packet_from_an_unsignalled_source_is_dropped() {
        // RTPBleed: a text packet from an address the SDP never signalled never enters the room.
        let mut conference = Conference::new("room".into(), 0);
        assert!(conference
            .add_participant(ulaw_text_config(0, "10.0.0.1", "10.0.0.1:4000"))
            .is_ok());
        assert!(conference
            .add_participant(ulaw_text_config(1, "10.0.0.2", "10.0.0.2:4000"))
            .is_ok());
        assert!(
            !conference
                .ingest(&rx(
                    text_endpoint(0),
                    "10.9.9.9:6000", // not the signalled 10.0.0.1
                    text_red_rtp(0x1111, 1, 1000, b"attack", &[]),
                ))
                .is_live(),
            "unsignalled source is gated out"
        );
        let mut out = Vec::new();
        conference.text_tick(&mut out);
        assert!(out.is_empty(), "nothing distributed from a dropped packet");
    }

    #[test]
    fn text_mixing_does_not_disturb_the_audio_mix() {
        // The audio path must be byte-for-byte what it is with no text at all. Two identical rooms —
        // one with text legs, one without — driven with the same audio must produce identical audio
        // egress; and the text flush produces its own datagrams without touching the audio ones.
        fn audio_egress(with_text: bool) -> Vec<(u32, Vec<u8>)> {
            let mut conference = Conference::new("room".into(), 0);
            for index in 0..3 {
                let source_ip = format!("10.0.0.{}", index + 1);
                let dst = format!("10.0.0.{}:4000", index + 1);
                let config = if with_text {
                    ulaw_text_config(index, &source_ip, &dst)
                } else {
                    ulaw_config(index, &source_ip, &dst)
                };
                assert!(conference.add_participant(config).is_ok());
            }
            let loud = [6000i16; 160];
            for sequence in 0..10 {
                conference.ingest(&rx(1, "10.0.0.1:5000", ulaw_rtp(0, sequence, &loud)));
                conference.ingest(&rx(2, "10.0.0.2:5000", ulaw_rtp(1, sequence, &loud)));
                conference.ingest(&rx(3, "10.0.0.3:5000", ulaw_rtp(2, sequence, &loud)));
                if with_text {
                    // Interleave text ingest — it must not perturb the audio pipeline at all.
                    conference.ingest(&rx(
                        text_endpoint(0),
                        "10.0.0.1:6000",
                        text_red_rtp(
                            0x1111,
                            sequence,
                            1000 + u32::from(sequence) * 300,
                            b"x",
                            &[],
                        ),
                    ));
                }
            }
            let mut out = Vec::new();
            for _ in 0..3 {
                out.clear();
                conference.tick(&mut out);
            }
            let mut egress: Vec<(u32, Vec<u8>)> = out
                .iter()
                .map(|datagram| {
                    let packet = RtpPacket::parse(&datagram.data).expect("audio rtp");
                    // No CSRC on the audio mix — text CSRCs must never bleed onto the audio stream.
                    assert_eq!(packet.csrc_count, 0, "audio egress carries no CSRC");
                    (packet.ssrc, packet.payload.to_vec())
                })
                .collect();
            egress.sort_by_key(|(ssrc, _)| *ssrc);
            egress
        }

        assert_eq!(
            audio_egress(false),
            audio_egress(true),
            "adding text legs leaves the audio mix byte-identical"
        );
    }

    // ----- Secure (SDES-SRTP) RFC 9071 multiparty text -----

    #[test]
    fn secure_text_participant_decrypts_ingress_and_encrypts_per_recipient() {
        // A secure (SDES-SRTP) text participant's SRTP text is decrypted into the room's plaintext text
        // mix, then re-encrypted per recipient with THAT recipient's own key — a plaintext recipient
        // gets it in the clear, a secure recipient gets SRTP it can decrypt with the engine's offered
        // key. Same model as secure AUDIO in a mixed room: the mix is internal plaintext, each leg
        // secured on its own (docs/security-and-nat.md §4).
        use siphon_rtp_srtp::sdes::{CryptoAttribute, CryptoSuite};
        use siphon_rtp_srtp::SrtpContext;

        let generate =
            || CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("key");
        let (a_local, a_remote) = (generate(), generate()); // engine↔A text keys
        let (c_local, c_remote) = (generate(), generate()); // engine↔C text keys

        let mut conference = Conference::new("room".into(), 0);
        // Index 0: secure text source A; index 1: plaintext text B; index 2: secure text C.
        assert!(conference
            .add_participant(secure_ulaw_text_config(
                0,
                "10.0.0.1",
                "10.0.0.1:4000",
                &a_local,
                &a_remote,
            ))
            .is_ok());
        assert!(conference
            .add_participant(ulaw_text_config(1, "10.0.0.2", "10.0.0.2:4000"))
            .is_ok());
        assert!(conference
            .add_participant(secure_ulaw_text_config(
                2,
                "10.0.0.3",
                "10.0.0.3:4000",
                &c_local,
                &c_remote,
            ))
            .is_ok());

        // A builds a plaintext RED/T.140 "Hi" and encrypts it with its own key (A→engine).
        let plaintext = text_red_rtp(0x1111, 1, 1000, b"Hi", &[]);
        let mut a_encrypt = SrtpContext::from_key_material(&a_remote.key);
        let mut srtp_in = Vec::new();
        a_encrypt
            .protect(&plaintext, &mut srtp_in)
            .expect("A encrypt");
        assert!(conference
            .ingest(&rx(text_endpoint(0), "10.0.0.1:6000", srtp_in))
            .is_live());

        // The decrypted increment surfaces on the control channel (observe after decrypt).
        let text_events: Vec<String> = conference
            .drain_events()
            .filter_map(|event| match event {
                Event::Text { text, from_tag, .. } => {
                    assert_eq!(from_tag, "party-0");
                    Some(text)
                }
                _ => None,
            })
            .collect();
        assert_eq!(
            text_events,
            vec!["Hi".to_string()],
            "decrypted text observed"
        );

        let mut out = Vec::new();
        conference.text_tick(&mut out);
        assert_eq!(out.len(), 2, "A → B (plaintext) and A → C (secure)");

        // B (plaintext recipient) receives A's text in the clear, labelled with A's source CSRC.
        let to_b = out
            .iter()
            .find(|datagram| datagram.endpoint == EndpointId(text_endpoint(1)))
            .expect("egress to B");
        let (_, csrc_b, text_b) = decode_text_rtp(&to_b.data);
        assert_eq!(csrc_b, 0x7000_0000, "A's source CSRC");
        assert_eq!(text_b, "Hi");

        // C (secure recipient) receives SRTP; C decrypts with the engine's offered key → the same RED.
        let to_c = out
            .iter()
            .find(|datagram| datagram.endpoint == EndpointId(text_endpoint(2)))
            .expect("egress to C");
        let mut c_decrypt = SrtpContext::from_key_material(&c_local.key);
        let mut clear_c = Vec::new();
        c_decrypt
            .unprotect(&to_c.data, &mut clear_c)
            .expect("C decrypts its text egress with the engine's offered key");
        assert_ne!(
            &to_c.data[..],
            &clear_c[..],
            "C's text egress is SRTP, not plaintext"
        );
        let (_, csrc_c, text_c) = decode_text_rtp(&clear_c);
        assert_eq!(
            csrc_c, 0x7000_0000,
            "A's source CSRC survives the re-encrypt"
        );
        assert_eq!(text_c, "Hi");

        // The engine never handed A's offered key onward (distinct per-leg keys, defence-in-depth).
        assert_ne!(a_local.key, c_local.key);
    }

    #[test]
    fn secure_text_failing_srtp_auth_is_dropped_not_mixed_or_latched() {
        // Fail-closed: a text packet from the secure participant's signalled source but encrypted under
        // the WRONG key (an attacker who cannot key the leg, or a corrupted packet) fails the leg's SRTP
        // auth — it is dropped before it is reassembled, mixed, observed, or allowed to move the latch,
        // exactly as `forged_srtp_packet_does_not_move_a_participant_reply` proves for audio.
        use siphon_rtp_srtp::sdes::{CryptoAttribute, CryptoSuite};
        use siphon_rtp_srtp::SrtpContext;

        let generate =
            || CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("key");
        let (a_local, a_remote) = (generate(), generate());

        let mut conference = Conference::new("room".into(), 0);
        // A's secure text leg latches, so a forgery moving the reply would be visible.
        let mut config =
            secure_ulaw_text_config(0, "10.0.0.1", "10.0.0.1:4000", &a_local, &a_remote);
        if let Some(text) = config.text.as_mut() {
            text.latch = true;
        }
        assert!(conference.add_participant(config).is_ok());
        assert!(conference
            .add_participant(ulaw_text_config(1, "10.0.0.2", "10.0.0.2:4000"))
            .is_ok());

        // Encrypt "steal" under a key the engine never negotiated, from the gated IP but a fresh port.
        let plaintext = text_red_rtp(0x1111, 1, 1000, b"steal", &[]);
        let mut wrong = SrtpContext::from_key_material(&generate().key);
        let mut forged = Vec::new();
        wrong
            .protect(&plaintext, &mut forged)
            .expect("encrypt wrong");
        let accepted = conference
            .ingest(&rx(text_endpoint(0), "10.0.0.1:9999", forged))
            .is_live();
        assert!(
            accepted,
            "the source is authentic + gated, so the path stays alive (no reap)"
        );

        // Nothing was reassembled/mixed and nothing was observed.
        assert!(
            conference.drain_events().next().is_none(),
            "no Event::Text from a packet that failed SRTP auth"
        );
        let mut out = Vec::new();
        conference.text_tick(&mut out);
        assert!(
            out.is_empty(),
            "an inauthentic secure text packet is never distributed to any recipient"
        );

        // The forged packet never moved the text reply address (latch runs only after decrypt).
        assert_eq!(
            conference.participants[0]
                .text
                .as_ref()
                .expect("text leg")
                .egress_dst,
            addr("10.0.0.1:4000"),
            "a forged, auth-failing packet must not steal the text reply direction"
        );
    }

    #[test]
    fn mixed_secure_and_plaintext_text_room_secures_each_leg_independently() {
        // A two-party mixed room: A secure, B plaintext, both typing. Each receives the other's text
        // with its own leg's security — B gets A's text in the clear, A gets B's text as SRTP under A's
        // own key. Proves the mix is correct across a mixed room, each leg secured independently.
        use siphon_rtp_srtp::sdes::{CryptoAttribute, CryptoSuite};
        use siphon_rtp_srtp::SrtpContext;

        let generate =
            || CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("key");
        let (a_local, a_remote) = (generate(), generate());

        let mut conference = Conference::new("room".into(), 0);
        assert!(conference
            .add_participant(secure_ulaw_text_config(
                0,
                "10.0.0.1",
                "10.0.0.1:4000",
                &a_local,
                &a_remote,
            ))
            .is_ok());
        assert!(conference
            .add_participant(ulaw_text_config(1, "10.0.0.2", "10.0.0.2:4000"))
            .is_ok());

        // A (secure) types "Hi": encrypt under A's key. B (plaintext) types "Yo": plain RED.
        let a_plain = text_red_rtp(0x1111, 1, 1000, b"Hi", &[]);
        let mut a_encrypt = SrtpContext::from_key_material(&a_remote.key);
        let mut a_srtp = Vec::new();
        a_encrypt.protect(&a_plain, &mut a_srtp).expect("A encrypt");
        assert!(conference
            .ingest(&rx(text_endpoint(0), "10.0.0.1:6000", a_srtp))
            .is_live());
        assert!(conference
            .ingest(&rx(
                text_endpoint(1),
                "10.0.0.2:6000",
                text_red_rtp(0x2222, 1, 2000, b"Yo", &[]),
            ))
            .is_live());

        let mut out = Vec::new();
        conference.text_tick(&mut out);
        assert_eq!(out.len(), 2, "A → B and B → A");

        // B (plaintext) receives A's decrypted "Hi", labelled with A's source CSRC, in the clear.
        let to_b = out
            .iter()
            .find(|datagram| datagram.endpoint == EndpointId(text_endpoint(1)))
            .expect("egress to B");
        let (_, csrc_b, text_b) = decode_text_rtp(&to_b.data);
        assert_eq!(csrc_b, 0x7000_0000);
        assert_eq!(text_b, "Hi");

        // A (secure) receives B's "Yo" as SRTP under A's own key; decrypting recovers the RED with B's
        // CSRC — the plaintext B leg's text was encrypted for the secure A leg.
        let to_a = out
            .iter()
            .find(|datagram| datagram.endpoint == EndpointId(text_endpoint(0)))
            .expect("egress to A");
        let mut a_decrypt = SrtpContext::from_key_material(&a_local.key);
        let mut clear_a = Vec::new();
        a_decrypt
            .unprotect(&to_a.data, &mut clear_a)
            .expect("A decrypts its text egress with the engine's offered key");
        assert_ne!(&to_a.data[..], &clear_a[..], "A's text egress is SRTP");
        let (_, csrc_a, text_a) = decode_text_rtp(&clear_a);
        assert_eq!(csrc_a, 0x7000_0001, "B's source CSRC");
        assert_eq!(text_a, "Yo");
    }

    #[test]
    fn secure_text_leaves_the_audio_mix_byte_identical() {
        // The audio path must be byte-for-byte what it is with no text at all — securing the text legs
        // (a wholly separate stream/actor path) must not perturb the audio mix. Mirrors
        // `text_mixing_does_not_disturb_the_audio_mix`, but with SDES-SRTP text legs.
        fn audio_egress(with_secure_text: bool) -> Vec<(u32, Vec<u8>)> {
            use siphon_rtp_srtp::sdes::{CryptoAttribute, CryptoSuite};
            let generate =
                || CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("key");

            let mut conference = Conference::new("room".into(), 0);
            for index in 0..3 {
                let source_ip = format!("10.0.0.{}", index + 1);
                let dst = format!("10.0.0.{}:4000", index + 1);
                let config = if with_secure_text {
                    let (local, remote) = (generate(), generate());
                    secure_ulaw_text_config(index, &source_ip, &dst, &local, &remote)
                } else {
                    ulaw_config(index, &source_ip, &dst)
                };
                assert!(conference.add_participant(config).is_ok());
            }
            let loud = [6000i16; 160];
            for sequence in 0..10 {
                conference.ingest(&rx(1, "10.0.0.1:5000", ulaw_rtp(0, sequence, &loud)));
                conference.ingest(&rx(2, "10.0.0.2:5000", ulaw_rtp(1, sequence, &loud)));
                conference.ingest(&rx(3, "10.0.0.3:5000", ulaw_rtp(2, sequence, &loud)));
            }
            let mut out = Vec::new();
            for _ in 0..3 {
                out.clear();
                conference.tick(&mut out);
            }
            let mut egress: Vec<(u32, Vec<u8>)> = out
                .iter()
                .map(|datagram| {
                    let packet = RtpPacket::parse(&datagram.data).expect("audio rtp");
                    assert_eq!(packet.csrc_count, 0, "audio egress carries no CSRC");
                    (packet.ssrc, packet.payload.to_vec())
                })
                .collect();
            egress.sort_by_key(|(ssrc, _)| *ssrc);
            egress
        }

        assert_eq!(
            audio_egress(false),
            audio_egress(true),
            "securing the text legs leaves the audio mix byte-identical"
        );
    }

    #[tokio::test]
    async fn a_text_leaver_frees_its_text_route_and_endpoint() {
        // The registry must return BOTH the audio and text endpoints on leave so neither leaks.
        let registry = ConferenceRegistry::default();
        let datapath = siphon_rtp_datapath::udp::UdpLoopbackDatapath::new();
        registry
            .join(
                "room",
                ulaw_text_config(0, "10.0.0.1", "10.0.0.1:4000"),
                0,
                false,
                datapath.clone(),
                None,
            )
            .await
            .expect("seated");
        assert!(registry.owns(EndpointId(1)), "audio endpoint routed");
        assert!(
            registry.owns(EndpointId(text_endpoint(0))),
            "text endpoint routed"
        );
        let freed = registry.leave("room", "party-0");
        assert!(freed.contains(&EndpointId(1)));
        assert!(freed.contains(&EndpointId(text_endpoint(0))));
        assert!(
            !registry.owns(EndpointId(text_endpoint(0))),
            "text route released"
        );
    }

    #[test]
    fn three_participants_each_receive_one_mixed_packet() {
        let mut conference = Conference::new("room".into(), 0);
        assert!(conference
            .add_participant(ulaw_config(0, "10.0.0.1", "10.0.0.1:4000"))
            .is_ok());
        assert!(conference
            .add_participant(ulaw_config(1, "10.0.0.2", "10.0.0.2:4000"))
            .is_ok());
        assert!(conference
            .add_participant(ulaw_config(2, "10.0.0.3", "10.0.0.3:4000"))
            .is_ok());

        // Each party speaks a loud constant; feed enough to keep the jitter buffers primed.
        let loud = [6000i16; 160];
        for sequence in 0..10 {
            conference.ingest(&rx(1, "10.0.0.1:5000", ulaw_rtp(0, sequence, &loud)));
            conference.ingest(&rx(2, "10.0.0.2:5000", ulaw_rtp(1, sequence, &loud)));
            conference.ingest(&rx(3, "10.0.0.3:5000", ulaw_rtp(2, sequence, &loud)));
        }

        let mut out = Vec::new();
        for _ in 0..3 {
            out.clear();
            conference.tick(&mut out);
        }

        assert_eq!(out.len(), 3, "one mixed packet per participant");
        let mut ssrcs = Vec::new();
        for datagram in &out {
            let packet = RtpPacket::parse(&datagram.data).expect("valid egress RTP");
            assert_eq!(packet.payload_type, PCMU);
            assert_eq!(packet.payload.len(), 160, "G.711 8 kHz / 20 ms frame");
            ssrcs.push(packet.ssrc);
            // Each listener hears the other two loud talkers → non-silent egress.
            assert!(frame_energy(&decode_ulaw(&datagram.data)) > VAD_THRESHOLD);
        }
        ssrcs.sort_unstable();
        ssrcs.dedup();
        assert_eq!(
            ssrcs.len(),
            3,
            "each participant carries a distinct egress SSRC"
        );
    }

    #[test]
    fn unsignalled_source_is_dropped_from_the_mix() {
        // Party 0 is gated to 10.0.0.1; an attacker sprays loud audio from 10.0.0.99. Party 1 must
        // hear silence — the spoofed packets never enter the mix (RTPBleed defence).
        let mut conference = Conference::new("room".into(), 0);
        conference
            .add_participant(ulaw_config(0, "10.0.0.1", "10.0.0.1:4000"))
            .expect("seated");
        conference
            .add_participant(ulaw_config(1, "10.0.0.2", "10.0.0.2:4000"))
            .expect("seated");

        let loud = [6000i16; 160];
        for sequence in 0..10 {
            conference.ingest(&rx(1, "10.0.0.99:5000", ulaw_rtp(0, sequence, &loud)));
            // wrong source
        }

        let mut out = Vec::new();
        for _ in 0..3 {
            out.clear();
            conference.tick(&mut out);
        }
        let party_one = out
            .iter()
            .find(|datagram| datagram.endpoint == EndpointId(2))
            .expect("party 1 egress");
        assert!(
            frame_energy(&decode_ulaw(&party_one.data)) < VAD_THRESHOLD,
            "the spoofed source was rejected → the listener hears silence"
        );
    }

    #[test]
    fn a_symmetric_seat_drops_a_wrong_ssrc_spray_instead_of_mixing_it() {
        // docs/security-and-nat.md §4 layer 3: a `symmetric` seat runs its gate open, so the latch is
        // the only constraint left. Party 0 latches its own quiet stream; an attacker then sprays loud
        // audio under another SSRC from an address party 0 never sent from. The latch rejects it, so
        // it is dropped rather than mixed and party 1 hears silence, the same drop the datapath's
        // Forward path makes.
        let mut conference = Conference::new("room".into(), 0);
        let mut symmetric = ulaw_config(0, "10.0.0.1", "10.0.0.1:4000");
        symmetric.accepted_source = SourceFilter::Any;
        symmetric.latch = true;
        conference.add_participant(symmetric).expect("seated");
        conference
            .add_participant(ulaw_config(1, "10.0.0.2", "10.0.0.2:4000"))
            .expect("seated");

        let quiet = [0i16; 160];
        assert!(
            conference
                .ingest(&rx(1, "10.0.0.1:7000", ulaw_rtp(0, 0, &quiet)))
                .is_live(),
            "party 0's own stream latches"
        );
        let loud = [6000i16; 160];
        for sequence in 1..10 {
            let mut spray = ulaw_rtp(0, sequence, &loud);
            spray[8..12].copy_from_slice(&0xDEAD_BEEF_u32.to_be_bytes());
            assert!(
                !conference.ingest(&rx(1, "10.0.0.99:5000", spray)).is_live(),
                "a rejected source is not activity"
            );
        }
        assert_eq!(
            conference.participants[0].egress_dst,
            addr("10.0.0.1:7000"),
            "the spray never moves the reply"
        );

        let mut out = Vec::new();
        for _ in 0..3 {
            out.clear();
            conference.tick(&mut out);
        }
        let party_one = out
            .iter()
            .find(|datagram| datagram.endpoint == EndpointId(2))
            .expect("party 1 egress");
        assert!(
            frame_energy(&decode_ulaw(&party_one.data)) < VAD_THRESHOLD,
            "the spray never entered the mix"
        );
    }

    #[test]
    fn signalled_source_reaches_the_mix() {
        // Positive control for the gate test: from the correct source, party 1 hears party 0.
        let mut conference = Conference::new("room".into(), 0);
        conference
            .add_participant(ulaw_config(0, "10.0.0.1", "10.0.0.1:4000"))
            .expect("seated");
        conference
            .add_participant(ulaw_config(1, "10.0.0.2", "10.0.0.2:4000"))
            .expect("seated");

        let loud = [6000i16; 160];
        for sequence in 0..10 {
            conference.ingest(&rx(1, "10.0.0.1:5000", ulaw_rtp(0, sequence, &loud)));
            // correct source
        }

        let mut out = Vec::new();
        for _ in 0..3 {
            out.clear();
            conference.tick(&mut out);
        }
        let party_one = out
            .iter()
            .find(|datagram| datagram.endpoint == EndpointId(2))
            .expect("party 1 egress");
        assert!(
            frame_energy(&decode_ulaw(&party_one.data)) > VAD_THRESHOLD,
            "the gated source is heard by the other party"
        );
    }

    #[test]
    fn participant_without_destination_is_not_transmitted_to() {
        // A participant whose address is not yet resolved (latching, no packet seen) gets no egress.
        let mut conference = Conference::new("room".into(), 0);
        conference
            .add_participant(ulaw_config(0, "10.0.0.1", "10.0.0.1:4000"))
            .expect("seated");
        let mut pending = ulaw_config(1, "10.0.0.2", "10.0.0.2:4000");
        pending.egress_dst = addr("0.0.0.0:0"); // unresolved
        pending.latch = true;
        conference.add_participant(pending).expect("seated");

        let loud = [6000i16; 160];
        for sequence in 0..10 {
            conference.ingest(&rx(1, "10.0.0.1:5000", ulaw_rtp(0, sequence, &loud)));
        }
        let mut out = Vec::new();
        for _ in 0..3 {
            out.clear();
            conference.tick(&mut out);
        }
        assert!(
            out.iter()
                .all(|datagram| datagram.endpoint == EndpointId(1)),
            "only the resolved participant (endpoint 1) is transmitted to"
        );
    }

    #[test]
    fn remove_and_empty_room_lifecycle() {
        let mut conference = Conference::new("room".into(), 0);
        conference
            .add_participant(ulaw_config(0, "10.0.0.1", "10.0.0.1:4000"))
            .expect("seated");
        conference
            .add_participant(ulaw_config(1, "10.0.0.2", "10.0.0.2:4000"))
            .expect("seated");
        assert_eq!(conference.participant_count(), 2);
        assert!(conference.remove_participant("party-0"));
        assert_eq!(conference.participant_count(), 1);
        assert!(!conference.remove_participant("party-0"), "already gone");
        assert!(conference.remove_participant("party-1"));
        assert!(conference.is_empty());
    }

    #[test]
    fn bridged_room_audio_reaches_the_other_room() {
        // Room A's participant speaks; room B's participant is silent. With a one-way bridge A→B, B's
        // participant hears A's audio even though no one in B is talking.
        let (bridge_sender, bridge_receiver) = flume::bounded(2);
        let mut room_a = Conference::new("a".into(), 0);
        room_a
            .add_participant(ulaw_config(0, "10.0.0.1", "10.0.0.1:4000"))
            .expect("seated");
        room_a.add_bridge_out("b".into(), bridge_sender);

        let mut room_b = Conference::new("b".into(), 0);
        room_b
            .add_participant(ulaw_config(1, "10.0.0.2", "10.0.0.2:4000"))
            .expect("seated");
        room_b.add_bridge_in("a".into(), bridge_receiver);

        let loud = [6000i16; 160];
        for sequence in 0..10 {
            room_a.ingest(&rx(1, "10.0.0.1:5000", ulaw_rtp(0, sequence, &loud)));
        }
        // Tick A so it feeds its participant mix across the bridge.
        let mut out_a = Vec::new();
        for _ in 0..3 {
            out_a.clear();
            room_a.tick(&mut out_a);
        }
        // B ticks and hears A across the bridge (B's own participant is silent). The bridged frame is
        // consumed on the tick that drains the channel, so scan a few ticks for the audible one.
        let mut out_b = Vec::new();
        let mut heard_across_bridge = false;
        for _ in 0..3 {
            out_b.clear();
            room_b.tick(&mut out_b);
            if let Some(datagram) = out_b
                .iter()
                .find(|datagram| datagram.endpoint == EndpointId(2))
            {
                if frame_energy(&decode_ulaw(&datagram.data)) > VAD_THRESHOLD {
                    heard_across_bridge = true;
                    break;
                }
            }
        }
        assert!(
            heard_across_bridge,
            "room B hears room A's participant across the bridge"
        );
    }

    #[test]
    fn room_rate_tracks_membership_and_bridging() {
        use siphon_rtp_codec::g722::G722;

        // An all-G.711 (8 kHz) room uses the narrowband fast path.
        let mut conference = Conference::new("room".into(), 0);
        conference
            .add_participant(ulaw_config(0, "10.0.0.1", "10.0.0.1:4000"))
            .expect("seated");
        conference
            .add_participant(ulaw_config(1, "10.0.0.2", "10.0.0.2:4000"))
            .expect("seated");
        assert_eq!(
            conference.room_rate(),
            8_000,
            "all-narrowband room runs at 8 kHz"
        );

        // A wideband (G.722, 16 kHz) participant joins → the room flips to 16 kHz.
        let mut wideband = ulaw_config(2, "10.0.0.3", "10.0.0.3:4000");
        wideband.decoder = Box::new(G722::new(20));
        wideband.encoder = Box::new(G722::new(20));
        wideband.egress_payload_type = 9;
        conference.add_participant(wideband).expect("seated");
        assert_eq!(
            conference.room_rate(),
            16_000,
            "a wideband leg forces 16 kHz"
        );

        // It leaves → back to the narrowband fast path.
        conference.remove_participant("party-2");
        assert_eq!(
            conference.room_rate(),
            8_000,
            "narrowband again after the wideband leg leaves"
        );

        // Bridging forces the wideband rate even for an all-narrowband room.
        let (sender, _receiver) = flume::bounded(2);
        conference.add_bridge_out("other".into(), sender);
        assert_eq!(conference.room_rate(), 16_000, "a bridge forces 16 kHz");
    }

    #[test]
    fn room_rate_is_the_lowest_tier_that_carries_every_member() {
        // The full room-rate matrix. The rule is one line — the lowest ladder tier at or above the
        // highest seated participant's native rate — so no leg is ever downsampled into the mix, and
        // a room whose members all sit exactly on a tier resamples nothing at all.
        use siphon_rtp_codec::g722::G722;
        use siphon_rtp_codec::l16::L16;

        let narrowband = || -> Box<dyn Decoder> { Box::new(G711::ulaw()) }; // 8 kHz
        let wideband = || -> Box<dyn Decoder> { Box::new(G722::new(20)) }; // 16 kHz
        let full_band = || -> Box<dyn Decoder> { Box::new(L16::new(48_000, 20)) }; // 48 kHz
        let between = || -> Box<dyn Decoder> { Box::new(L16::new(24_000, 20)) }; // 24 kHz (off-ladder)

        // (membership, expected room rate)
        let cases: Vec<(Vec<Box<dyn Decoder>>, u32)> = vec![
            (vec![narrowband(), narrowband()], NARROWBAND_RATE_HZ),
            (vec![wideband(), wideband()], WIDEBAND_RATE_HZ),
            (vec![full_band(), full_band()], FULLBAND_RATE_HZ),
            (vec![narrowband(), wideband()], WIDEBAND_RATE_HZ),
            (vec![narrowband(), full_band()], FULLBAND_RATE_HZ),
            (vec![wideband(), full_band()], FULLBAND_RATE_HZ),
            (
                vec![narrowband(), wideband(), full_band()],
                FULLBAND_RATE_HZ,
            ),
            // A rate between two tiers is carried by the tier *above* it — upsampled into the mix
            // rather than losing band on the way in.
            (vec![between()], FULLBAND_RATE_HZ),
            (vec![narrowband(), between()], FULLBAND_RATE_HZ),
        ];

        for (index, (decoders, expected)) in cases.into_iter().enumerate() {
            let mut conference = Conference::new(format!("room-{index}"), 0);
            for (seat, decoder) in decoders.into_iter().enumerate() {
                let rate = decoder.params().sample_rate_hz;
                let ptime = decoder.params().ptime_ms;
                let mut config = ulaw_config(
                    seat,
                    &format!("10.0.0.{}", seat + 1),
                    &format!("10.0.0.{}:4000", seat + 1),
                );
                config.tag = format!("seat-{seat}");
                config.decoder = decoder;
                config.encoder = Box::new(L16::new(rate, ptime));
                config.egress_payload_type = 96 + seat as u8;
                assert!(conference.add_participant(config).is_ok(), "seat {seat}");
            }
            assert_eq!(
                conference.room_rate(),
                expected,
                "case {index}: room rate must be the lowest tier carrying every member"
            );
            assert_eq!(
                conference.room_frame(),
                (expected as usize / 1000) * 20,
                "case {index}: room frame follows the room rate"
            );
        }
    }

    #[test]
    fn room_rate_moves_up_and_back_down_as_members_join_and_leave() {
        // Mid-call transitions: every rate change must rebuild each seated participant's resamplers,
        // so the leg that *was* at the room rate starts resampling and the one that arrives at it
        // stops. A rate that changes without that rebuild would silently mix at the wrong length.
        use siphon_rtp_codec::g722::G722;
        use siphon_rtp_codec::l16::L16;

        let mut conference = Conference::new("room".into(), 0);
        conference
            .add_participant(ulaw_config(0, "10.0.0.1", "10.0.0.1:4000"))
            .expect("seated");
        assert_eq!(conference.room_rate(), NARROWBAND_RATE_HZ);
        assert!(
            conference.participants[0].to_room.is_none(),
            "the narrowband leg is at the 8 kHz room rate — no resampler"
        );

        // A wideband leg joins: 8 kHz → 16 kHz, and the narrowband leg gains resamplers.
        let mut wideband = ulaw_config(1, "10.0.0.2", "10.0.0.2:4000");
        wideband.decoder = Box::new(G722::new(20));
        wideband.encoder = Box::new(G722::new(20));
        wideband.egress_payload_type = 9;
        conference.add_participant(wideband).expect("seated");
        assert_eq!(conference.room_rate(), WIDEBAND_RATE_HZ);
        assert!(
            conference.participants[0].to_room.is_some(),
            "8 kHz → 16 kHz"
        );
        assert!(conference.participants[1].to_room.is_none(), "16 kHz leg");

        // A full-band leg joins: 16 kHz → 48 kHz, and *both* earlier legs are rebuilt.
        let mut full_band = ulaw_config(2, "10.0.0.3", "10.0.0.3:4000");
        full_band.decoder = Box::new(L16::new(48_000, 20));
        full_band.encoder = Box::new(L16::new(48_000, 20));
        full_band.egress_payload_type = 97;
        conference.add_participant(full_band).expect("seated");
        assert_eq!(conference.room_rate(), FULLBAND_RATE_HZ);
        assert!(conference.participants[0].to_room.is_some(), "8 → 48 kHz");
        assert!(conference.participants[1].to_room.is_some(), "16 → 48 kHz");
        assert!(
            conference.participants[2].to_room.is_none(),
            "the 48 kHz leg is at the room rate"
        );

        // The full-band leg leaves: 48 kHz → 16 kHz again, and the wideband leg loses its resampler.
        conference.remove_participant("party-2");
        assert_eq!(conference.room_rate(), WIDEBAND_RATE_HZ);
        assert!(conference.participants[1].to_room.is_none());

        // The wideband leg leaves too: back to the 8 kHz fast path, nobody resampling.
        conference.remove_participant("party-1");
        assert_eq!(conference.room_rate(), NARROWBAND_RATE_HZ);
        assert!(conference.participants[0].to_room.is_none());
        assert!(conference.participants[0].from_room.is_none());
    }

    #[test]
    fn a_bridge_pins_even_an_all_full_band_room_to_the_wideband_rate() {
        // A bridge carries bare room-rate frames with no rate tag and the two rooms' memberships move
        // independently, so both ends are pinned to one fixed rate. That is a deliberate trade: a
        // bridged full-band room gives up its 48 kHz mix rather than risk mixing two rooms' frames at
        // different rates (which is what "no inter-room resampling" actually costs).
        use siphon_rtp_codec::l16::L16;

        let mut conference = Conference::new("room".into(), 0);
        for index in 0..2 {
            let mut config = ulaw_config(
                index,
                &format!("10.0.0.{}", index + 1),
                &format!("10.0.0.{}:4000", index + 1),
            );
            config.decoder = Box::new(L16::new(48_000, 20));
            config.encoder = Box::new(L16::new(48_000, 20));
            config.egress_payload_type = 96 + index as u8;
            assert!(conference.add_participant(config).is_ok());
        }
        assert_eq!(
            conference.room_rate(),
            FULLBAND_RATE_HZ,
            "all-full-band room"
        );

        let (sender, _receiver) = flume::bounded(2);
        conference.add_bridge_out("other".into(), sender);
        assert_eq!(
            conference.room_rate(),
            BRIDGE_RATE_HZ,
            "a bridge pins the room to the shared bridge rate"
        );
        assert_eq!(conference.room_frame(), 320);
        for participant in &conference.participants {
            assert!(
                participant.to_room.is_some() && participant.from_room.is_some(),
                "the 48 kHz legs now resample into the pinned bridge rate"
            );
        }
    }

    #[test]
    fn an_all_full_band_room_resamples_nothing() {
        // The Phase 7 gate. Two 48 kHz legs; one speaks a full-scale tone at the 24 kHz Nyquist
        // limit — content that *only* a 48 kHz path can carry, since any resample down to 16 kHz runs
        // it through an anti-alias low-pass that erases it for good. The listener therefore hears it
        // back sample-for-sample only if the room built no resampler at all.
        let mut conference = Conference::new("opus-room".into(), 0);
        let (talker, _talker_log) = full_band_config(0, Box::new(Nyquist48Decoder), false);
        let (listener, listener_log) = full_band_config(1, Box::new(Nyquist48Decoder), false);
        assert!(conference.add_participant(talker).is_ok());
        assert!(conference.add_participant(listener).is_ok());

        assert_eq!(conference.room_rate(), FULLBAND_RATE_HZ);
        assert_eq!(conference.room_frame(), 960, "48 kHz × 20 ms");
        // Structural proof: not one resampler exists on either leg, in either direction.
        for participant in &conference.participants {
            assert!(
                participant.to_room.is_none(),
                "no ingress resampler in an all-full-band room"
            );
            assert!(
                participant.from_room.is_none(),
                "no egress resampler in an all-full-band room"
            );
        }

        // Only seat 0 sends; seat 1 stays silent, so it hears exactly seat 0's frame.
        for sequence in 0..10 {
            assert!(conference
                .ingest(&rx(1, "10.0.0.1:5000", full_band_rtp(0, sequence, 1)))
                .is_live());
        }
        let mut out = Vec::new();
        for _ in 0..3 {
            out.clear();
            conference.tick(&mut out);
        }

        // Audio proof: the listener's encoder was handed the Nyquist pattern back, bit for bit.
        let log = listener_log.lock().expect("log");
        let heard = log.last().expect("the listener was encoded toward");
        assert_eq!(
            heard.as_slice(),
            Nyquist48Decoder::frame().as_slice(),
            "a 24 kHz tone survives the room only if nothing resampled it"
        );
        // And no shared room→tier downsample ran either — nothing below 48 kHz was needed.
        assert_eq!(
            conference.listener_native_ready,
            [false; ROOM_RATE_TIERS.len() - 1],
            "an all-full-band room never touches the shared downsamplers"
        );
    }

    #[test]
    fn narrowband_and_wideband_listeners_each_share_one_downsample_in_a_full_band_room() {
        // The three-rate shared-encode path: a 48 kHz room with both 8 kHz and 16 kHz listeners pays
        // *one* room→8 kHz resample and *one* room→16 kHz resample per tick — one per tier, not one
        // per listener — and one encode per codec class on top of each.
        use siphon_rtp_codec::l16::L16;

        let mut conference = Conference::new("mixed-room".into(), 0);
        // Seat 0: the full-band talker (a loud constant, so it survives the downsample as energy).
        let (talker, _talker_log) = wideband_config(0, 1, "10.0.0.1", "10.0.0.1:4000");
        assert!(conference.add_participant(talker).is_ok());
        // Seats 1-2: G.711 (8 kHz) listeners. Seats 3-4: L16 (16 kHz) listeners. All stateless.
        for index in 1..3 {
            assert!(conference
                .add_participant(ulaw_config(
                    index,
                    &format!("10.0.0.{}", index + 1),
                    &format!("10.0.0.{}:4000", index + 1),
                ))
                .is_ok());
        }
        for index in 3..5 {
            let mut config = ulaw_config(
                index,
                &format!("10.0.0.{}", index + 1),
                &format!("10.0.0.{}:4000", index + 1),
            );
            config.decoder = Box::new(L16::new(16_000, 20));
            config.encoder = Box::new(L16::new(16_000, 20));
            config.egress_payload_type = 97;
            assert!(conference.add_participant(config).is_ok());
        }
        assert_eq!(conference.room_rate(), FULLBAND_RATE_HZ);

        // Drive the full-band talker (payload byte 60 → a constant 6000, loud enough for the VAD).
        for sequence in 0..10 {
            assert!(conference
                .ingest(&rx(1, "10.0.0.1:5000", full_band_rtp(0, sequence, 60)))
                .is_live());
        }
        let mut out = Vec::new();
        for _ in 0..3 {
            out.clear();
            conference.tick(&mut out);
        }

        let datagram = |endpoint: u64| {
            out.iter()
                .find(|datagram| datagram.endpoint == EndpointId(endpoint))
                .unwrap_or_else(|| panic!("no egress for endpoint {endpoint}"))
        };
        let narrowband_one = RtpPacket::parse(&datagram(2).data).expect("rtp");
        let narrowband_two = RtpPacket::parse(&datagram(3).data).expect("rtp");
        let wideband_one = RtpPacket::parse(&datagram(4).data).expect("rtp");
        let wideband_two = RtpPacket::parse(&datagram(5).data).expect("rtp");

        assert_eq!(narrowband_one.payload.len(), 160, "8 kHz / 20 ms G.711");
        assert_eq!(wideband_one.payload.len(), 640, "16 kHz / 20 ms L16");
        assert_eq!(
            narrowband_one.payload, narrowband_two.payload,
            "both 8 kHz listeners share the one room→8 kHz downsample + encode"
        );
        assert_eq!(
            wideband_one.payload, wideband_two.payload,
            "both 16 kHz listeners share the one room→16 kHz downsample + encode"
        );
        assert_ne!(narrowband_one.ssrc, narrowband_two.ssrc, "distinct streams");
        assert_ne!(wideband_one.ssrc, wideband_two.ssrc, "distinct streams");
        // Both tiers actually ran their shared downsample this tick — and the audio arrived.
        assert_eq!(
            conference.listener_native_ready,
            [true; ROOM_RATE_TIERS.len() - 1],
            "one shared downsample per tier below the room rate"
        );
        assert!(
            frame_energy(&decode_ulaw(&datagram(2).data)) > VAD_THRESHOLD,
            "the narrowband listeners hear the full-band talker"
        );
        let mut wideband_pcm = vec![0i16; 320];
        let decoded = L16::new(16_000, 20)
            .decode(wideband_one.payload, &mut wideband_pcm)
            .expect("decode");
        assert_eq!(decoded, 320);
        assert!(
            frame_energy(&wideband_pcm) > VAD_THRESHOLD,
            "the wideband listeners hear the full-band talker"
        );
    }

    /// A one-byte RTP packet whose timestamp steps `frame_samples` — the packetization interval of
    /// the [`ProbeDecoder`] it feeds.
    fn probe_rtp(index: usize, sequence: u16, payload_byte: u8, frame_samples: u32) -> Vec<u8> {
        let header = RtpHeader {
            marker: false,
            payload_type: 111,
            sequence,
            timestamp: u32::from(sequence) * frame_samples,
            ssrc: 0x3000_0000 + index as u32,
        };
        let mut buffer = vec![0u8; 13];
        let written = write_packet(&header, &[payload_byte], &mut buffer).expect("write");
        buffer.truncate(written);
        buffer
    }

    #[test]
    fn a_leg_whose_ptime_exceeds_the_room_tick_hears_whole_frames_in_real_time() {
        // The room ticks every 20 ms but RFC 7587 §6.1 lets an Opus leg negotiate up to 120 ms, so a
        // 60 ms leg must hear one *whole* 60 ms frame every third tick — not a 20 ms frame padded
        // with 40 ms of silence three times as fast, which is what a fixed one-frame-per-tick egress
        // produces (audible as gapped, chipmunked audio, with the RTP timestamp running at 3× real
        // time against the wall clock).
        let mut conference = Conference::new("room".into(), 0);
        let (talker, _talker_log) = probe_config(0, 48_000, 20);
        let (long_ptime, long_log) = probe_config(1, 48_000, 60);
        assert!(conference.add_participant(talker).is_ok());
        assert!(conference.add_participant(long_ptime).is_ok());
        assert_eq!(conference.room_rate(), FULLBAND_RATE_HZ);

        // Only seat 0 speaks (level 6000, above the VAD threshold); seat 1 listens.
        for sequence in 0..30 {
            assert!(conference
                .ingest(&rx(1, "10.0.0.1:5000", probe_rtp(0, sequence, 60, 960)))
                .is_live());
        }
        let mut emitted = Vec::new();
        for _ in 0..12 {
            let mut out = Vec::new();
            conference.tick(&mut out);
            for datagram in out {
                if datagram.endpoint == EndpointId(2) {
                    emitted.push(datagram);
                }
            }
        }

        let log = long_log.lock().expect("log");
        assert_eq!(
            log.len(),
            4,
            "12 ticks are 240 ms, which is exactly four 60 ms frames — one per tick would be twelve, \
             running the leg's clock at 3x real time"
        );
        for frame in log.iter() {
            assert_eq!(frame.len(), 2880, "one whole 60 ms frame at 48 kHz");
            assert!(
                frame.iter().all(|&sample| sample == 6000),
                "the whole 60 ms carries audio — a padded frame would be 2/3 zeros"
            );
        }
        assert_eq!(
            emitted.len(),
            log.len(),
            "one egress packet per encoded frame, not one per tick"
        );
        // Real time: the RTP timestamp advances one 60 ms frame per packet (RFC 3550 §5.1), so the
        // stream's clock matches the wall clock instead of running three times ahead of it.
        let timestamps: Vec<u32> = emitted
            .iter()
            .map(|datagram| {
                RtpPacket::parse(&datagram.data)
                    .expect("valid egress RTP")
                    .timestamp
            })
            .collect();
        for pair in timestamps.windows(2) {
            assert_eq!(
                pair[1].wrapping_sub(pair[0]),
                2880,
                "60 ms at 48 kHz per packet"
            );
        }
    }

    #[test]
    fn a_leg_whose_ptime_is_shorter_than_the_room_tick_hears_every_frame() {
        // The mirror case: a 10 ms Opus leg needs *two* packets out of every 20 ms tick, or half the
        // audio is dropped on the floor and its RTP timestamp runs at half real time.
        let mut conference = Conference::new("room".into(), 0);
        let (talker, _talker_log) = probe_config(0, 48_000, 20);
        let (short_ptime, short_log) = probe_config(1, 48_000, 10);
        assert!(conference.add_participant(talker).is_ok());
        assert!(conference.add_participant(short_ptime).is_ok());

        for sequence in 0..30 {
            assert!(conference
                .ingest(&rx(1, "10.0.0.1:5000", probe_rtp(0, sequence, 60, 960)))
                .is_live());
        }
        let mut emitted = 0usize;
        for _ in 0..6 {
            let mut out = Vec::new();
            conference.tick(&mut out);
            emitted += out
                .iter()
                .filter(|datagram| datagram.endpoint == EndpointId(2))
                .count();
        }

        let log = short_log.lock().expect("log");
        for frame in log.iter() {
            assert_eq!(frame.len(), 480, "one whole 10 ms frame at 48 kHz");
        }
        assert_eq!(
            log.len(),
            12,
            "six 20 ms ticks are 120 ms, which is twelve 10 ms frames — one per tick would drop \
             half the audio and halve the RTP clock"
        );
        assert_eq!(emitted, log.len(), "one egress packet per encoded frame");
        assert!(
            log.iter().all(|frame| frame.iter().all(|&s| s == 6000)),
            "every 10 ms frame carries the talker's audio"
        );
    }

    #[test]
    fn a_long_ptime_ingress_is_drained_a_tick_at_a_time() {
        // The ingress mirror: a 60 ms leg hands the room 60 ms of PCM per decode, which must be spent
        // over three ticks. Consuming a whole frame per tick would burn its jitter buffer three times
        // too fast and drop two thirds of its audio; the room row is only 20 ms long.
        let mut conference = Conference::new("room".into(), 0);
        let (long_ptime, _long_log) = probe_config(0, 48_000, 60);
        let (listener, listener_log) = probe_config(1, 48_000, 20);
        assert!(conference.add_participant(long_ptime).is_ok());
        assert!(conference.add_participant(listener).is_ok());

        // Exactly four 60 ms packets = 240 ms of audio = 12 room ticks' worth.
        for sequence in 0..4 {
            assert!(conference
                .ingest(&rx(1, "10.0.0.1:5000", probe_rtp(0, sequence, 60, 2880)))
                .is_live());
        }
        for _ in 0..12 {
            let mut out = Vec::new();
            conference.tick(&mut out);
        }

        let log = listener_log.lock().expect("log");
        let with_audio = log
            .iter()
            .filter(|frame| frame.iter().all(|&sample| sample == 6000))
            .count();
        assert_eq!(
            with_audio, 12,
            "four 60 ms packets are 240 ms of audio, which is exactly twelve 20 ms ticks; \
             consuming a whole 60 ms frame per tick would spend them in four and leave eight silent"
        );
        for frame in log.iter() {
            assert_eq!(
                frame.len(),
                960,
                "the 20 ms listener still hears 20 ms frames"
            );
        }
    }

    #[test]
    fn a_full_band_room_tick_never_grows_its_scratch() {
        // The room's per-tick scratch is sized once, for the *maximum* room rate and packetization
        // interval; a 48 kHz tick is 3× the samples of a 16 kHz one and the mixed-rate room drives
        // both shared downsamplers, so this is exactly where a buffer sized for the old 16 kHz
        // ceiling would start reallocating on the hot path. Capacity is the observable: a `Vec` that
        // never grows never allocated.
        use siphon_rtp_codec::l16::L16;

        let mut conference = Conference::new("room".into(), 0);
        let (talker, _log) = wideband_config(0, 1, "10.0.0.1", "10.0.0.1:4000");
        assert!(conference.add_participant(talker).is_ok());
        assert!(conference
            .add_participant(ulaw_config(1, "10.0.0.2", "10.0.0.2:4000"))
            .is_ok());
        let mut wideband = ulaw_config(2, "10.0.0.3", "10.0.0.3:4000");
        wideband.decoder = Box::new(L16::new(16_000, 20));
        wideband.encoder = Box::new(L16::new(16_000, 20));
        wideband.egress_payload_type = 97;
        assert!(conference.add_participant(wideband).is_ok());
        assert_eq!(conference.room_rate(), FULLBAND_RATE_HZ);

        let mut out = Vec::new();
        // Warm up past the jitter prime, then record every scratch capacity.
        for sequence in 0..60 {
            assert!(conference
                .ingest(&rx(1, "10.0.0.1:5000", full_band_rtp(0, sequence, 60)))
                .is_live());
            out.clear();
            conference.tick(&mut out);
        }
        let scratch = conference.resample_scratch.capacity();
        let rows: Vec<usize> = conference
            .room_rows
            .iter()
            .map(|row| row.capacity())
            .collect();
        let shared: Vec<usize> = conference
            .listener_native_buf
            .iter()
            .map(|buffer| buffer.capacity())
            .collect();
        let payload = conference.payload.capacity();

        for sequence in 60..200 {
            assert!(conference
                .ingest(&rx(1, "10.0.0.1:5000", full_band_rtp(0, sequence, 60)))
                .is_live());
            out.clear();
            conference.tick(&mut out);
        }
        assert_eq!(
            conference.resample_scratch.capacity(),
            scratch,
            "the resample scratch must never grow mid-tick"
        );
        assert!(
            conference
                .room_rows
                .iter()
                .map(|row| row.capacity())
                .eq(rows),
            "the room rows must never grow mid-tick"
        );
        assert!(
            conference
                .listener_native_buf
                .iter()
                .map(|buffer| buffer.capacity())
                .eq(shared),
            "the shared listener downsample buffers must never grow mid-tick"
        );
        assert_eq!(conference.payload.capacity(), payload);
    }

    #[test]
    fn a_full_band_room_mixes_minus_self_at_48k() {
        // The mix itself at the new rate: three loud 48 kHz talkers, each hearing the other two and
        // never itself, across the full 960-sample frame.
        let mut conference = Conference::new("room".into(), 0);
        let mut logs = Vec::new();
        for index in 0..3 {
            let (config, log) =
                full_band_config(index, Box::new(Wideband48Decoder { channels: 1 }), false);
            assert!(conference.add_participant(config).is_ok());
            logs.push(log);
        }
        assert_eq!(conference.room_rate(), FULLBAND_RATE_HZ);

        // Levels 1000 / 2000 / 3000 (payload byte × 100), all above the VAD threshold.
        for sequence in 0..10 {
            for index in 0..3u8 {
                assert!(conference
                    .ingest(&rx(
                        u64::from(index) + 1,
                        &format!("10.0.0.{}:5000", index + 1),
                        full_band_rtp(index as usize, sequence, (index + 1) * 10),
                    ))
                    .is_live());
            }
        }
        let mut out = Vec::new();
        for _ in 0..3 {
            out.clear();
            conference.tick(&mut out);
        }
        assert_eq!(out.len(), 3, "one mixed packet per participant");
        for (index, expected) in [(0usize, 5000i16), (1, 4000), (2, 3000)] {
            let log = logs[index].lock().expect("log");
            let heard = log.last().expect("encoded toward");
            assert_eq!(heard.len(), 960, "a 48 kHz / 20 ms frame");
            assert!(
                heard.iter().all(|&sample| sample == expected),
                "seat {index} hears the other two ({expected}) across the whole 960-sample frame"
            );
        }
    }

    #[test]
    fn narrowband_room_still_mixes_correctly_at_8k() {
        // The 8 kHz fast path must still mix: three G.711 talkers, each hears the others, at 8 kHz.
        let mut conference = Conference::new("room".into(), 0);
        for index in 0..3 {
            conference
                .add_participant(ulaw_config(
                    index,
                    &format!("10.0.0.{}", index + 1),
                    &format!("10.0.0.{}:4000", index + 1),
                ))
                .expect("seated");
        }
        assert_eq!(conference.room_rate(), 8_000);
        let loud = [6000i16; 160];
        for sequence in 0..10 {
            for index in 0..3 {
                conference.ingest(&rx(
                    index as u64 + 1,
                    &format!("10.0.0.{}:5000", index + 1),
                    ulaw_rtp(index, sequence, &loud),
                ));
            }
        }
        let mut out = Vec::new();
        for _ in 0..3 {
            out.clear();
            conference.tick(&mut out);
        }
        assert_eq!(out.len(), 3, "one mixed packet per participant at 8 kHz");
        for datagram in &out {
            let packet = RtpPacket::parse(&datagram.data).expect("valid egress RTP");
            assert_eq!(packet.payload.len(), 160, "8 kHz / 20 ms G.711 frame");
            assert!(frame_energy(&decode_ulaw(&datagram.data)) > VAD_THRESHOLD);
        }
    }

    #[test]
    fn listeners_share_one_encode_of_the_listener_mix() {
        // One talker + two silent listeners, all G.711. The listeners hear the talker via the shared
        // listener mix; their egress payloads are byte-identical (one encode fanned out) but each is
        // its own RTP stream (distinct SSRC), and they decode to the talker's audio.
        let mut conference = Conference::new("room".into(), 0);
        for index in 0..3 {
            conference
                .add_participant(ulaw_config(
                    index,
                    &format!("10.0.0.{}", index + 1),
                    &format!("10.0.0.{}:4000", index + 1),
                ))
                .expect("seated");
        }
        let loud = [6000i16; 160];
        for sequence in 0..10 {
            conference.ingest(&rx(1, "10.0.0.1:5000", ulaw_rtp(0, sequence, &loud)));
        }
        let mut out = Vec::new();
        for _ in 0..3 {
            out.clear();
            conference.tick(&mut out);
        }
        let listener_one = out
            .iter()
            .find(|datagram| datagram.endpoint == EndpointId(2))
            .expect("p1");
        let listener_two = out
            .iter()
            .find(|datagram| datagram.endpoint == EndpointId(3))
            .expect("p2");
        let packet_one = RtpPacket::parse(&listener_one.data).expect("p1 rtp");
        let packet_two = RtpPacket::parse(&listener_two.data).expect("p2 rtp");
        assert_eq!(
            packet_one.payload, packet_two.payload,
            "listeners share one encoded listener-mix payload"
        );
        assert_ne!(
            packet_one.ssrc, packet_two.ssrc,
            "but each is its own RTP stream"
        );
        assert!(
            frame_energy(&decode_ulaw(&listener_one.data)) > VAD_THRESHOLD,
            "the listeners hear the talker"
        );
    }

    #[test]
    fn narrowband_listeners_share_a_downsampled_encode_in_a_wideband_room() {
        // An L16/16 kHz talker forces a wideband room; two silent G.711/8 kHz listeners hear one
        // shared room→8 kHz downsample of the listener mix, encoded once and fanned out.
        use siphon_rtp_codec::l16::L16;
        use siphon_rtp_codec::Encoder as _;

        let mut conference = Conference::new("room".into(), 0);
        let mut wideband = ulaw_config(0, "10.0.0.1", "10.0.0.1:4000");
        wideband.decoder = Box::new(L16::new(16_000, 20));
        wideband.encoder = Box::new(L16::new(16_000, 20));
        wideband.egress_payload_type = 97;
        conference.add_participant(wideband).expect("seated");
        conference
            .add_participant(ulaw_config(1, "10.0.0.2", "10.0.0.2:4000"))
            .expect("seated");
        conference
            .add_participant(ulaw_config(2, "10.0.0.3", "10.0.0.3:4000"))
            .expect("seated");
        assert_eq!(conference.room_rate(), 16_000, "wideband room");

        // A loud L16 RTP frame (320 samples @ 16 kHz).
        let l16_rtp = |sequence: u16| -> Vec<u8> {
            let mut encoder = L16::new(16_000, 20);
            let mut payload = [0u8; 640];
            let len = encoder
                .encode(&[6000i16; 320], &mut payload)
                .expect("encode");
            let header = RtpHeader {
                marker: false,
                payload_type: 97,
                sequence,
                timestamp: u32::from(sequence) * 320,
                ssrc: 0x5151_5151,
            };
            let mut buffer = vec![0u8; 12 + len];
            let written = write_packet(&header, &payload[..len], &mut buffer).expect("write");
            buffer.truncate(written);
            buffer
        };
        for sequence in 0..10 {
            conference.ingest(&rx(1, "10.0.0.1:5000", l16_rtp(sequence)));
        }
        let mut out = Vec::new();
        for _ in 0..3 {
            out.clear();
            conference.tick(&mut out);
        }
        let listener_one = out
            .iter()
            .find(|datagram| datagram.endpoint == EndpointId(2))
            .expect("l1");
        let listener_two = out
            .iter()
            .find(|datagram| datagram.endpoint == EndpointId(3))
            .expect("l2");
        let packet_one = RtpPacket::parse(&listener_one.data).expect("p1");
        let packet_two = RtpPacket::parse(&listener_two.data).expect("p2");
        assert_eq!(packet_one.payload_type, 0, "G.711 listener egress");
        assert_eq!(
            packet_one.payload.len(),
            160,
            "downsampled 8 kHz / 20 ms G.711 frame"
        );
        assert_eq!(
            packet_one.payload, packet_two.payload,
            "narrowband listeners share one downsampled encode"
        );
        assert_ne!(packet_one.ssrc, packet_two.ssrc, "distinct streams");
        assert!(
            frame_energy(&decode_ulaw(&listener_one.data)) > VAD_THRESHOLD,
            "the listeners hear the wideband talker"
        );
    }

    #[test]
    fn telephone_event_emits_dtmf_event() {
        // An RFC 4733 telephone-event packet is detected as a DTMF press and surfaced on the control
        // channel — never fed to the audio decoder.
        let mut conference = Conference::new("room".into(), 0);
        conference
            .add_participant(ulaw_config(0, "10.0.0.1", "10.0.0.1:4000"))
            .expect("seated");
        // Event 5, End bit set, volume 10, duration 0x0320 = 800 samples (RFC 4733).
        let event_payload = [5u8, 0x80 | 10, 0x03, 0x20];
        let header = RtpHeader {
            marker: true,
            payload_type: 101,
            sequence: 1,
            timestamp: 16_000,
            ssrc: 0x1234_5678,
        };
        let mut buffer = vec![0u8; 16];
        let len = write_packet(&header, &event_payload, &mut buffer).expect("write");
        buffer.truncate(len);

        assert!(conference.ingest(&rx(1, "10.0.0.1:5000", buffer)).is_live());
        let events: Vec<Event> = conference.drain_events().collect();
        assert_eq!(events.len(), 1, "one DTMF event extracted");
        match &events[0] {
            Event::Dtmf {
                digit,
                from_tag,
                call_id,
                duration_ms,
                ..
            } => {
                assert_eq!(digit, "5");
                assert_eq!(from_tag, "party-0");
                assert_eq!(call_id, "room");
                assert_eq!(duration_ms, &100, "800 samples / 8 = 100 ms");
            }
            other => panic!("expected DTMF, got {other:?}"),
        }
    }

    #[test]
    fn sender_reports_carry_egress_counters() {
        use siphon_rtp_media::rtcp::{parse_compound, RtcpPacket};

        let mut conference = Conference::new("room".into(), 0);
        conference
            .add_participant(ulaw_config(0, "10.0.0.1", "10.0.0.1:4000"))
            .expect("seated");
        conference
            .add_participant(ulaw_config(1, "10.0.0.2", "10.0.0.2:4000"))
            .expect("seated");
        let loud = [6000i16; 160];
        for sequence in 0..10 {
            conference.ingest(&rx(1, "10.0.0.1:5000", ulaw_rtp(0, sequence, &loud)));
            conference.ingest(&rx(2, "10.0.0.2:5000", ulaw_rtp(1, sequence, &loud)));
        }
        let ticks = 4u32;
        let mut out = Vec::new();
        for _ in 0..ticks {
            out.clear();
            conference.tick(&mut out);
        }

        let ntp = 0x1122_3344_5566_7788u64;
        let mut reports = Vec::new();
        conference.build_sender_reports(ntp, 0, &mut reports);
        assert_eq!(
            reports.len(),
            2,
            "one SR per participant with a destination"
        );
        let parsed = parse_compound(&reports[0].data).expect("parse SR");
        match &parsed[0] {
            RtcpPacket::SenderReport(report) => {
                assert_eq!(report.ssrc, 0xC000_0000, "party-0's egress SSRC");
                assert_eq!(report.ntp_timestamp, ntp);
                assert_eq!(report.packet_count, ticks, "one egress packet per tick");
                assert_eq!(report.octet_count, ticks * 160, "160-byte G.711 payloads");
                // ...plus a reception report on party-0's inbound stream.
                assert_eq!(report.reports.len(), 1, "a reception report block");
                assert_eq!(
                    report.reports[0].ssrc, 0x1000_0000,
                    "party-0's inbound SSRC"
                );
            }
            other => panic!("expected SR, got {other:?}"),
        }
    }

    #[test]
    fn reception_report_carries_jitter_lsr_and_dlsr() {
        use siphon_rtp_media::rtcp::{parse_compound, RtcpPacket};

        let mut conference = Conference::new("room".into(), 0);
        assert!(conference
            .add_participant(ulaw_config(0, "10.0.0.1", "10.0.0.1:4000"))
            .is_ok());

        // Four audio packets whose arrivals drift off their RTP timestamps build interarrival jitter
        // (the schedule the MediaLeg unit test uses — jitter settles at 9 RTP units, RFC 3550 §6.4.1).
        let pcm = [3000i16; 160];
        for (sequence, &arrival) in [0u64, 20_000, 60_000, 80_000].iter().enumerate() {
            conference.ingest(&rx_at(
                1,
                "10.0.0.1:5000",
                ulaw_rtp(0, sequence as u16, &pcm),
                arrival,
            ));
        }

        // An inbound Sender Report (received at 90 ms) gives the engine an NTP timestamp to echo as LSR.
        let sr_ntp = 0x1122_3344_5566_7788u64;
        let mut sr_buffer = [0u8; rtcp::SENDER_REPORT_LEN];
        let sr_len = rtcp::write_sender_report(0x1000_0000, sr_ntp, 0, 0, 0, &[], &mut sr_buffer)
            .expect("build inbound SR");
        conference.ingest(&rx_at(
            1,
            "10.0.0.1:5000",
            sr_buffer[..sr_len].to_vec(),
            90_000,
        ));

        // Build the engine's report 1.0 s after the SR arrived ⇒ DLSR = 1 s = 65536 units of 1/65536 s.
        let mut reports = Vec::new();
        conference.build_sender_reports(0xAABB_CCDD_1122_3344, 90_000 + 1_000_000, &mut reports);

        let parsed = parse_compound(&reports[0].data).expect("parse SR");
        let RtcpPacket::SenderReport(report) = &parsed[0] else {
            panic!("expected SR, got {:?}", parsed[0]);
        };
        let block = report.reports[0];
        assert_eq!(block.jitter, 9, "drifting arrivals ⇒ interarrival jitter");
        assert_eq!(
            block.last_sender_report, 0x3344_5566,
            "LSR = middle 32 NTP bits of the inbound SR"
        );
        assert_eq!(
            block.delay_since_last_sr, 65_536,
            "DLSR = 1.0 s in 1/65536 s units"
        );
    }

    /// `count` PCMU packets paced exactly 20 ms apart, sent through a real UDP endpoint and read
    /// back with the arrival stamp the datapath gave them.
    async fn paced_arrivals(
        datapath: &siphon_rtp_datapath::udp::UdpLoopbackDatapath,
        count: u16,
    ) -> Vec<RxPacket> {
        use siphon_rtp_datapath::{Datapath, FlowAction};
        let leg = datapath.alloc_endpoint().await.expect("alloc");
        datapath
            .install_flow(leg.id, FlowAction::Redirect)
            .expect("redirect flow");
        let rx_stream = datapath.rx();
        let phone = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let pcm = [3000i16; 160];
        let mut arrivals = Vec::new();
        for sequence in 0..count {
            phone
                .send_to(&ulaw_rtp(0, sequence, &pcm), leg.local_addr)
                .await
                .expect("send");
            let packet =
                tokio::time::timeout(std::time::Duration::from_secs(2), rx_stream.recv_async())
                    .await
                    .expect("no timeout")
                    .expect("packet");
            arrivals.push(packet);
        }
        arrivals
    }

    /// RFC 3550 §6.4.1: packets paced exactly at their RTP timestamp spacing have zero
    /// interarrival jitter, but only if the arrival stamp is in real microseconds. On the logical
    /// clock (one tick a second) a whole run shares one stamp, so jitter climbs on a clean stream.
    #[tokio::test]
    async fn evenly_paced_packets_read_zero_jitter_on_the_monotonic_clock() {
        let next = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let source = {
            let next = next.clone();
            Arc::new(move || {
                1_000_000 + 20_000 * next.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            })
        };
        let datapath =
            siphon_rtp_datapath::udp::UdpLoopbackDatapath::new().with_micros_source(source);
        let arrivals = paced_arrivals(&datapath, 12).await;

        let mut conference = Conference::new("room".into(), 0);
        conference
            .add_participant(ulaw_config(0, "10.0.0.1", "10.0.0.1:4000"))
            .expect("seated");
        for packet in arrivals {
            conference.ingest(&RxPacket {
                endpoint: EndpointId(1),
                source: addr("10.0.0.1:5000"),
                ..packet
            });
        }
        let mut reports = Vec::new();
        conference.build_sender_reports(0x1122_3344_5566_7788, 0, &mut reports);
        let parsed = siphon_rtp_media::rtcp::parse_compound(&reports[0].data).expect("parse SR");
        let siphon_rtp_media::rtcp::RtcpPacket::SenderReport(report) = &parsed[0] else {
            panic!("expected SR");
        };
        assert_eq!(report.reports[0].jitter, 0, "even pacing is zero jitter");
    }

    #[test]
    fn quality_events_carry_jitter_loss_and_mos() {
        let mut conference = Conference::new("room".into(), 0);
        assert!(conference
            .add_participant(ulaw_config(0, "10.0.0.1", "10.0.0.1:4000"))
            .is_ok());

        // In-order audio with drifting arrivals: builds jitter, no loss (RFC 3550 §6.4.1).
        let pcm = [3000i16; 160];
        for (sequence, &arrival) in [0u64, 20_000, 60_000, 80_000].iter().enumerate() {
            conference.ingest(&rx_at(
                1,
                "10.0.0.1:5000",
                ulaw_rtp(0, sequence as u16, &pcm),
                arrival,
            ));
        }

        let mut events = Vec::new();
        conference.build_quality_events(0.0, &mut events);
        assert_eq!(
            events.len(),
            1,
            "one quality event for the active participant"
        );
        match &events[0] {
            Event::CallQuality {
                conference_id,
                call_id,
                from_tag,
                jitter_ms,
                loss_percent,
                mos,
            } => {
                assert_eq!(conference_id.as_deref(), Some("room"));
                assert!(call_id.is_none(), "a conference event carries no call_id");
                assert_eq!(from_tag, "party-0");
                assert!(
                    *jitter_ms > 0.0,
                    "drifting arrivals ⇒ jitter, got {jitter_ms}"
                );
                assert_eq!(*loss_percent, 0.0, "all packets in order ⇒ no loss");
                assert!(*mos > 4.0, "clean low-jitter call ⇒ good MOS, got {mos}");
            }
            other => panic!("expected CallQuality, got {other:?}"),
        }
    }

    #[test]
    fn measured_rtt_from_inbound_reception_report_lowers_mos() {
        // End-to-end RTT (RFC 3550 §6.4.1): the engine sends an SR (recording its NTP↔send-time), the
        // peer replies with a reception report on the engine's egress SSRC echoing that LSR + a DLSR,
        // and the engine derives RTT — halved into the E-model one-way delay, which lowers the MOS.
        let mut conference = Conference::new("room".into(), 0);
        assert!(conference
            .add_participant(ulaw_config(0, "10.0.0.1", "10.0.0.1:4000"))
            .is_ok());

        // In-order audio so there is an inbound stream to report on (no loss).
        let pcm = [3000i16; 160];
        for sequence in 0..4u16 {
            conference.ingest(&rx_at(
                1,
                "10.0.0.1:5000",
                ulaw_rtp(0, sequence, &pcm),
                u64::from(sequence) * 20_000,
            ));
        }

        // Baseline: no reception report yet ⇒ no measured RTT ⇒ delay fallback 0.
        let mut baseline = Vec::new();
        conference.build_quality_events(0.0, &mut baseline);
        let Event::CallQuality {
            mos: baseline_mos, ..
        } = baseline[0]
        else {
            panic!("expected CallQuality, got {:?}", baseline[0]);
        };

        // The engine sends its SR at t = 100 ms with NTP middle-32 = 0x1234_5678.
        let engine_ntp = 0x0000_1234_5678_0000u64;
        let mut out = Vec::new();
        conference.build_sender_reports(engine_ntp, 100_000, &mut out);

        // The peer replies (arriving at t = 1.0 s) with a reception report on the engine's egress SSRC
        // (party-0 = 0xC000_0000), echoing that LSR and DLSR = 0.5 s (32768 units of 1/65536 s):
        // rtt = 1_000_000 − 500_000 − 100_000 = 400 ms ⇒ one-way 200 ms (past the G.107 delay knee).
        let block = rtcp::ReceptionReport {
            ssrc: 0xC000_0000,
            last_sr: 0x1234_5678,
            delay_last_sr: 32_768,
            ..rtcp::ReceptionReport::default()
        };
        let mut buffer = [0u8; rtcp::SENDER_REPORT_LEN + rtcp::RECEPTION_REPORT_LEN];
        let len = rtcp::write_sender_report(0x1000_0000, 0, 0, 0, 0, &[block], &mut buffer)
            .expect("peer SR with reception block");
        conference.ingest(&rx_at(
            1,
            "10.0.0.1:5000",
            buffer[..len].to_vec(),
            1_000_000,
        ));

        // The measured RTT now feeds one-way delay into the MOS, scoring below the delay-free baseline.
        let mut delayed = Vec::new();
        conference.build_quality_events(0.0, &mut delayed);
        let Event::CallQuality {
            mos: delayed_mos, ..
        } = delayed[0]
        else {
            panic!("expected CallQuality, got {:?}", delayed[0]);
        };
        assert!(
            delayed_mos < baseline_mos,
            "measured RTT (200 ms one-way) lowers MOS: {baseline_mos} -> {delayed_mos}"
        );
    }

    #[test]
    fn hep_codec_maps_encoding_names() {
        use siphon_rtp_hep::mos::Codec;
        // Static + dynamic codecs the estimator models map to their own impairment...
        assert_eq!(hep_codec_for_name("PCMU"), Codec::G711);
        assert_eq!(hep_codec_for_name("pcma"), Codec::G711); // case-insensitive
        assert_eq!(hep_codec_for_name("G722"), Codec::G722);
        assert_eq!(hep_codec_for_name("AMR-WB"), Codec::AmrWb);
        assert_eq!(hep_codec_for_name("AMR"), Codec::AmrNb);
        assert_eq!(hep_codec_for_name("OPUS"), Codec::Opus);
        assert_eq!(hep_codec_for_name("G729"), Codec::G729);
        // ...and unmodelled ones (G.726, GSM-FR) fall back to G.711.
        assert_eq!(hep_codec_for_name("G726-32"), Codec::G711);
        assert_eq!(hep_codec_for_name("GSM"), Codec::G711);
    }

    #[cfg(feature = "amr")]
    #[test]
    fn amr_wb_listener_receives_amr_wb_egress() {
        // A G.711 talker forces a 16 kHz room; an AMR-WB (16 kHz) listener receives the mix encoded
        // as a valid RFC 4867 AMR-WB payload (the VoLTE-conference egress case).
        use siphon_rtp_codec::amr::AmrWb;
        use siphon_rtp_codec::Decoder as _;

        let mut conference = Conference::new("room".into(), 0);
        conference
            .add_participant(ulaw_config(0, "10.0.0.1", "10.0.0.1:4000"))
            .expect("seated");
        let mut wideband = ulaw_config(1, "10.0.0.2", "10.0.0.2:4000");
        wideband.decoder = Box::new(AmrWb::new());
        wideband.encoder = Box::new(AmrWb::new());
        wideband.egress_payload_type = 96;
        conference.add_participant(wideband).expect("seated");
        assert_eq!(
            conference.room_rate(),
            16_000,
            "wideband room for the AMR-WB leg"
        );

        let loud = [6000i16; 160];
        for sequence in 0..10 {
            conference.ingest(&rx(1, "10.0.0.1:5000", ulaw_rtp(0, sequence, &loud)));
        }
        let mut out = Vec::new();
        for _ in 0..3 {
            out.clear();
            conference.tick(&mut out);
        }
        let egress = out
            .iter()
            .find(|datagram| datagram.endpoint == EndpointId(2))
            .expect("amr egress");
        let packet = RtpPacket::parse(&egress.data).expect("rtp");
        assert_eq!(packet.payload_type, 96, "AMR-WB egress payload type");
        assert!(packet.payload.len() >= 2, "CMR + ToC + speech");
        assert_eq!(packet.payload[0], 0xF0, "CMR = no codec-mode request");
        // The payload round-trips through the AMR-WB decoder without error.
        let mut decoder = AmrWb::new();
        let mut pcm = vec![0i16; 320];
        assert!(
            decoder.decode(packet.payload, &mut pcm).is_ok(),
            "valid AMR-WB payload"
        );
    }

    #[test]
    fn secure_participant_decrypts_ingress_and_encrypts_egress() {
        // An SDES-SRTP participant: the engine decrypts its inbound audio into the mix and encrypts
        // the room mix back to it. A plain participant validates the decrypt; decrypting the secure
        // leg's egress validates the encrypt.
        use siphon_rtp_srtp::sdes::{CryptoAttribute, CryptoSuite};
        use siphon_rtp_srtp::SrtpContext;

        let local =
            CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("local key");
        let remote =
            CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("remote key");

        let mut conference = Conference::new("room".into(), 0);
        let mut secure = ulaw_config(0, "10.0.0.1", "10.0.0.1:4000");
        secure.secure = Some(SecureLeg::new(&local.key, &remote.key));
        conference.add_participant(secure).expect("seated");
        conference
            .add_participant(ulaw_config(1, "10.0.0.2", "10.0.0.2:4000"))
            .expect("seated");

        // The secure leg's UA encrypts its audio with the remote key; the plain leg sends plaintext.
        let mut peer_encrypt = SrtpContext::from_key_material(&remote.key);
        let loud = [6000i16; 160];
        for sequence in 0..10 {
            let mut srtp = Vec::new();
            peer_encrypt
                .protect(&ulaw_rtp(0, sequence, &loud), &mut srtp)
                .expect("peer protect");
            conference.ingest(&rx(1, "10.0.0.1:5000", srtp));
            conference.ingest(&rx(2, "10.0.0.2:5000", ulaw_rtp(1, sequence, &loud)));
        }

        let mut out = Vec::new();
        for _ in 0..3 {
            out.clear();
            conference.tick(&mut out);
        }

        // The plain leg hears the secure talker → the engine decrypted its SRTP into the mix.
        let plain = out
            .iter()
            .find(|datagram| datagram.endpoint == EndpointId(2))
            .expect("plain egress");
        assert!(
            frame_energy(&decode_ulaw(&plain.data)) > VAD_THRESHOLD,
            "the plain leg hears the decrypted secure talker"
        );

        // The secure leg's egress is SRTP; its UA decrypts it with the local key and hears the room.
        let secure_egress = out
            .iter()
            .find(|datagram| datagram.endpoint == EndpointId(1))
            .expect("secure egress");
        let mut peer_decrypt = SrtpContext::from_key_material(&local.key);
        let mut clear = Vec::new();
        peer_decrypt
            .unprotect(&secure_egress.data, &mut clear)
            .expect("secure egress decrypts with the engine's offered key");
        assert_ne!(
            &secure_egress.data[..],
            &clear[..],
            "egress is SRTP, not plaintext"
        );
        assert!(
            frame_energy(&decode_ulaw(&clear)) > VAD_THRESHOLD,
            "the secure leg hears the room after decrypt"
        );
    }

    #[test]
    fn forged_srtp_packet_does_not_move_a_participant_reply() {
        // B2: a secure participant's reply address is re-latched only *after* SRTP unprotect and only
        // for an SSRC-consistent stream. A forged, auth-failing packet from the gated IP must not move
        // it (the latch previously ran before the decrypt, so a forgery could steal the reply).
        use siphon_rtp_srtp::sdes::{CryptoAttribute, CryptoSuite};
        use siphon_rtp_srtp::SrtpContext;

        let local =
            CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("local key");
        let remote =
            CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("remote key");

        let mut conference = Conference::new("room".into(), 0);
        let mut secure = ulaw_config(0, "10.0.0.1", "10.0.0.1:4000");
        secure.secure = Some(SecureLeg::new(&local.key, &remote.key));
        secure.latch = true; // symmetric-RTP: follow the participant to its real source
        conference.add_participant(secure).expect("seated");

        // An authentic packet (encrypted by the peer) from a fresh source port latches the reply.
        let mut peer_encrypt = SrtpContext::from_key_material(&remote.key);
        let loud = [6000i16; 160];
        let mut srtp = Vec::new();
        peer_encrypt
            .protect(&ulaw_rtp(0, 1, &loud), &mut srtp)
            .expect("peer protect");
        conference.ingest(&rx(1, "10.0.0.1:7000", srtp));
        assert_eq!(
            conference.participants[0].egress_dst,
            addr("10.0.0.1:7000"),
            "an authentic packet latches the reply toward the participant's real source"
        );

        // A forged packet from the same gated IP (different port), never SRTP-protected, fails auth
        // and must not move the reply.
        conference.ingest(&rx(1, "10.0.0.1:9999", ulaw_rtp(0, 2, &loud)));
        assert_eq!(
            conference.participants[0].egress_dst,
            addr("10.0.0.1:7000"),
            "a forged, auth-failing packet must not steal the reply direction (B2)"
        );
    }

    // --- Full-ICE conference seats (RFC 8445) ---------------------------------------------------

    /// A seat that runs a full ICE agent: gate open on the source (a peer-reflexive check arrives
    /// from a transport the SDP never carried), but `ice_pending` until the agent selects a pair.
    fn ice_config_pending(index: usize, dst: &str) -> ParticipantConfig {
        let mut config = ulaw_config(index, "10.0.0.1", dst);
        config.accepted_source = SourceFilter::Any;
        config.ice_pending = true;
        config
    }

    fn loud_frame() -> Vec<i16> {
        vec![8_000i16; 160]
    }

    #[test]
    fn a_full_ice_seat_mixes_nothing_before_its_agent_selects_a_pair() {
        // Media must follow ICE's decision, not race it. Without this gate the room would mix
        // whatever arrived first — the blind latch the connectivity check exists to replace.
        let mut conference = Conference::new("room".into(), 0);
        assert!(conference
            .add_participant(ice_config_pending(0, "10.0.0.1:4000"))
            .is_ok());
        assert!(conference
            .add_participant(ulaw_config(1, "10.0.0.2", "10.0.0.2:4000"))
            .is_ok());

        let gated_in = conference
            .ingest(&rx(1, "10.0.0.1:5000", ulaw_rtp(0, 1, &loud_frame())))
            .is_live();
        assert!(
            !gated_in,
            "a pending ICE seat's media is neither mixed nor counted as activity"
        );
    }

    #[test]
    fn a_full_ice_seat_is_sent_nothing_before_its_agent_selects_a_pair() {
        // The signalled c= address of a NATed ICE peer is typically one it cannot receive on, so
        // sending the mix there before selection would leak the room to a third party or nowhere.
        let mut conference = Conference::new("room".into(), 0);
        assert!(conference
            .add_participant(ice_config_pending(0, "10.0.0.1:4000"))
            .is_ok());
        assert!(conference
            .add_participant(ulaw_config(1, "10.0.0.2", "10.0.0.2:4000"))
            .is_ok());
        // Give the room something to mix, from the *other* (non-ICE) participant.
        conference.ingest(&rx(2, "10.0.0.2:5000", ulaw_rtp(1, 1, &loud_frame())));

        let mut out = Vec::new();
        conference.tick(&mut out);
        assert!(
            out.iter().all(|packet| packet.endpoint != EndpointId(1)),
            "nothing may be transmitted to a seat whose ICE has not selected"
        );
    }

    #[test]
    fn ice_selection_opens_the_path_and_repoints_egress_at_the_selected_pair() {
        let mut conference = Conference::new("room".into(), 0);
        assert!(conference
            .add_participant(ice_config_pending(0, "10.0.0.1:4000"))
            .is_ok());
        assert!(conference
            .add_participant(ulaw_config(1, "10.0.0.2", "10.0.0.2:4000"))
            .is_ok());

        // The agent selects a peer-reflexive transport — deliberately neither the signalled address
        // nor its port, which is the whole point of ICE for a NATed peer.
        conference.ice_selected("party-0", addr("203.0.113.9:60000"));

        assert!(!conference.participants[0].ice_pending);
        assert_eq!(
            conference.participants[0].egress_dst,
            addr("203.0.113.9:60000"),
            "egress follows the selected pair, not the signalled c="
        );
        assert_eq!(
            conference.participants[0].accepted_source,
            SourceFilter::Exact("203.0.113.9".parse().expect("ip")),
            "the gate narrows to the selected pair — it is never left open after selection"
        );

        // And media now flows in.
        assert!(conference
            .ingest(&rx(1, "203.0.113.9:60000", ulaw_rtp(0, 1, &loud_frame())))
            .is_live());
    }

    #[test]
    fn ice_selection_narrows_the_gate_so_the_pre_selection_source_is_shut_out() {
        // The window before selection runs with SourceFilter::Any so a peer-reflexive check is not
        // dropped by address. Selection must close that window, not leave it open.
        let mut conference = Conference::new("room".into(), 0);
        assert!(conference
            .add_participant(ice_config_pending(0, "10.0.0.1:4000"))
            .is_ok());
        conference.ice_selected("party-0", addr("203.0.113.9:60000"));

        assert!(
            !conference
                .ingest(&rx(1, "198.51.100.7:5000", ulaw_rtp(0, 1, &loud_frame())))
                .is_live(),
            "a source ICE did not select must not reach the mix once a pair is chosen"
        );
    }

    #[test]
    fn ice_selection_for_a_departed_participant_is_discarded() {
        // A selection can race a leave; it must not panic or resurrect a seat.
        let mut conference = Conference::new("room".into(), 0);
        assert!(conference
            .add_participant(ice_config_pending(0, "10.0.0.1:4000"))
            .is_ok());
        conference.remove_participant("party-0");
        conference.ice_selected("party-0", addr("203.0.113.9:60000"));
        assert!(conference.is_empty());
    }

    #[test]
    fn an_ice_pending_seat_gets_no_rtcp_sender_report() {
        // There is no agreed path to send one on yet, and the signalled address may be unreachable.
        let mut conference = Conference::new("room".into(), 0);
        assert!(conference
            .add_participant(ice_config_pending(0, "10.0.0.1:4000"))
            .is_ok());
        assert!(conference
            .add_participant(ulaw_config(1, "10.0.0.2", "10.0.0.2:4000"))
            .is_ok());

        let mut out = Vec::new();
        // The per-participant SR goes out every RTCP_INTERVAL_TICKS ticks; drive well past one.
        for _ in 0..300 {
            out.clear();
            conference.tick(&mut out);
            assert!(
                out.iter().all(|packet| packet.endpoint != EndpointId(1)),
                "no RTP and no RTCP may reach a seat whose ICE has not selected"
            );
        }
    }

    #[test]
    fn duplicate_tag_is_rejected() {
        let mut conference = Conference::new("room".into(), 0);
        assert!(conference
            .add_participant(ulaw_config(0, "10.0.0.1", "10.0.0.1:4000"))
            .is_ok());
        let mut duplicate = ulaw_config(9, "10.0.0.9", "10.0.0.9:4000");
        duplicate.tag = "party-0".into();
        assert_eq!(
            conference.add_participant(duplicate),
            Err(SeatRefusal::DuplicateTag("party-0".into())),
            "tag already seated"
        );
    }

    #[test]
    fn a_seat_beyond_the_room_cap_is_refused_as_full() {
        let mut conference = Conference::new("room".into(), 0);
        for index in 0..MAX_PARTICIPANTS {
            conference
                .add_participant(ulaw_config(index, "192.0.2.1", "192.0.2.1:4000"))
                .expect("seated");
        }
        assert_eq!(
            conference.add_participant(ulaw_config(
                MAX_PARTICIPANTS,
                "192.0.2.1",
                "192.0.2.1:4000"
            )),
            Err(SeatRefusal::RoomFull)
        );
        assert_eq!(conference.participant_count(), MAX_PARTICIPANTS);
    }

    /// The registry answers a join with the room actor's verdict. A seat the room refuses leaves no
    /// member, no route and, when it was the room's first, no room behind; a second join under a
    /// seated tag is refused without disturbing the first.
    #[tokio::test]
    async fn the_registry_answers_a_join_with_the_rooms_verdict() {
        use siphon_rtp_codec::l16::L16;

        let registry = ConferenceRegistry::default();
        let datapath = siphon_rtp_datapath::udp::UdpLoopbackDatapath::new();
        let mismatched = ParticipantConfig {
            decoder: Box::new(L16::new(16_000, 20)),
            encoder: Box::new(L16::new(16_000, 40)),
            ..ulaw_config(0, "192.0.2.1", "192.0.2.1:4000")
        };
        let refused = registry
            .join("room", mismatched, 0, false, datapath.clone(), None)
            .await;
        assert!(
            matches!(refused, Err(SeatRefusal::Mismatch { .. })),
            "{refused:?}"
        );
        assert!(
            !registry.contains("room"),
            "a refused first seat leaves no room"
        );
        assert!(!registry.owns(EndpointId(1)), "nor a route");

        let seated = ulaw_config(0, "192.0.2.1", "192.0.2.1:4000");
        registry
            .join("room", seated, 0, false, datapath.clone(), None)
            .await
            .expect("seated");
        let mut duplicate = ulaw_config(1, "192.0.2.2", "192.0.2.2:4000");
        duplicate.tag = "party-0".into();
        assert_eq!(
            registry
                .join("room", duplicate, 0, false, datapath.clone(), None)
                .await,
            Err(SeatRefusal::DuplicateTag("party-0".into()))
        );
        assert_eq!(registry.participant_count(), 1);
        assert_eq!(
            registry.participant_at_tag("room", "party-0"),
            Some(EndpointId(1)),
            "the first seat keeps its endpoint"
        );
        assert!(
            !registry.owns(EndpointId(2)),
            "the refused seat is not routed"
        );
    }

    /// A G.711 participant that is a live call's leg (`conference_seat`), its events going to `sink`.
    fn call_seat_config(
        index: usize,
        source_ip: &str,
        dst: &str,
        sink: Option<flume::Sender<Event>>,
        rtcp_mux: bool,
    ) -> ParticipantConfig {
        ParticipantConfig {
            call: Some(SeatedCall {
                call_id: format!("call-{index}"),
                events: sink,
                rtcp_mux,
            }),
            ..ulaw_config(index, source_ip, dst)
        }
    }

    /// An RFC 4733 end-of-event packet for digit `5`, 800 samples long.
    fn digit_five(sequence: u16) -> Vec<u8> {
        use siphon_rtp_media::rtp::write_packet;
        let event_payload = [5u8, 0x80 | 10, 0x03, 0x20];
        let header = RtpHeader {
            marker: true,
            payload_type: 101,
            sequence,
            timestamp: 16_000,
            ssrc: 0x1234_5678,
        };
        let mut buffer = vec![0u8; 16];
        let len = write_packet(&header, &event_payload, &mut buffer).expect("write");
        buffer.truncate(len);
        buffer
    }

    #[test]
    fn a_seated_call_legs_digit_names_its_call_and_reaches_its_owner() {
        let (sink, events) = flume::unbounded();
        let mut conference = Conference::new("room".into(), 0);
        conference
            .add_participant(call_seat_config(
                0,
                "192.0.2.1",
                "192.0.2.1:4000",
                Some(sink),
                true,
            ))
            .expect("seated");
        assert!(conference
            .ingest(&rx(1, "192.0.2.1:5000", digit_five(1)))
            .is_live());
        assert_eq!(
            conference.drain_events().count(),
            0,
            "nothing is staged for the room's sink: the call owner has it"
        );
        match events.try_recv().expect("the call owner hears the digit") {
            Event::Dtmf {
                call_id,
                from_tag,
                conference_id,
                digit,
                ..
            } => {
                assert_eq!(call_id, "call-0", "the call's own id, not the room's");
                assert_eq!(from_tag, "party-0");
                assert_eq!(conference_id.as_deref(), Some("room"));
                assert_eq!(digit, "5");
            }
            other => panic!("expected DTMF, got {other:?}"),
        }
    }

    #[test]
    fn a_joined_seats_digit_still_names_the_room() {
        let mut conference = Conference::new("room".into(), 0);
        conference
            .add_participant(ulaw_config(0, "192.0.2.1", "192.0.2.1:4000"))
            .expect("seated");
        conference.ingest(&rx(1, "192.0.2.1:5000", digit_five(1)));
        let events: Vec<Event> = conference.drain_events().collect();
        assert!(matches!(
            events.as_slice(),
            [Event::Dtmf { call_id, conference_id: Some(room), .. }] if call_id == "room" && room == "room"
        ));
    }

    #[test]
    fn a_seated_call_legs_quality_names_both_its_call_and_its_room() {
        let (sink, events) = flume::unbounded();
        let mut conference = Conference::new("room".into(), 0);
        conference
            .add_participant(call_seat_config(
                0,
                "192.0.2.1",
                "192.0.2.1:4000",
                Some(sink),
                true,
            ))
            .expect("seated");
        conference
            .add_participant(ulaw_config(1, "192.0.2.2", "192.0.2.2:4000"))
            .expect("seated");
        let loud = [6000i16; 160];
        for sequence in 0..5 {
            conference.ingest(&rx(1, "192.0.2.1:5000", ulaw_rtp(0, sequence, &loud)));
            conference.ingest(&rx(2, "192.0.2.2:5000", ulaw_rtp(1, sequence, &loud)));
        }
        let mut staged = Vec::new();
        conference.build_quality_events(0.0, &mut staged);
        assert!(
            matches!(
                staged.as_slice(),
                [Event::CallQuality { call_id: None, conference_id: Some(room), .. }] if room == "room"
            ),
            "the joined seat's report is staged for the room: {staged:?}"
        );
        assert!(matches!(
            events.try_recv().expect("the seated leg's report goes to its owner"),
            Event::CallQuality { call_id: Some(call), conference_id: Some(room), from_tag, .. }
                if call == "call-0" && room == "room" && from_tag == "party-0"
        ));
    }

    #[test]
    fn a_pending_call_seat_is_neither_mixed_nor_sent_to_until_activated() {
        let mut conference = Conference::new("room".into(), 0);
        let mut pending = call_seat_config(0, "192.0.2.1", "192.0.2.1:4000", None, true);
        pending.secure_pending = true;
        conference.add_participant(pending).expect("seated");
        conference
            .add_participant(ulaw_config(1, "192.0.2.2", "192.0.2.2:4000"))
            .expect("seated");
        let loud = [6000i16; 160];
        assert!(
            !conference
                .ingest(&rx(1, "198.51.100.7:5000", ulaw_rtp(0, 0, &loud)))
                .is_live(),
            "a pending seat takes nothing"
        );
        for sequence in 0..5 {
            conference.ingest(&rx(2, "192.0.2.2:5000", ulaw_rtp(1, sequence, &loud)));
        }
        let mut out = Vec::new();
        for _ in 0..3 {
            conference.tick(&mut out);
        }
        assert!(
            out.iter()
                .all(|datagram| datagram.endpoint != EndpointId(1)),
            "nothing is sent to a pending seat"
        );

        // Activated with the gate and destination the call's previous owner had in force.
        let moved: SocketAddr = "198.51.100.7:6000".parse().expect("addr");
        assert!(conference.activate_participant(
            "party-0",
            SeatActivation {
                secure: None,
                accepted_source: SourceFilter::Exact(moved.ip()),
                egress_dst: moved,
                latch: SymmetricLatch::default(),
            },
        ));
        assert!(!conference.activate_participant(
            "nobody",
            SeatActivation {
                secure: None,
                accepted_source: SourceFilter::Any,
                egress_dst: moved,
                latch: SymmetricLatch::default(),
            },
        ));
        assert!(
            conference
                .ingest(&rx(1, "198.51.100.7:5000", ulaw_rtp(0, 1, &loud)))
                .is_live(),
            "the activated gate admits the leg's own source"
        );
        out.clear();
        conference.tick(&mut out);
        let toward_seat: Vec<&Outbound> = out
            .iter()
            .filter(|datagram| datagram.endpoint == EndpointId(1))
            .collect();
        assert_eq!(toward_seat.len(), 1, "the seat now hears the room");
        assert_eq!(toward_seat[0].dst, moved, "at the activated destination");
        let first = RtpPacket::parse(&toward_seat[0].data).expect("RTP");
        assert!(
            first.marker,
            "the first packet of the mix carries the marker bit"
        );
        out.clear();
        conference.tick(&mut out);
        let second = out
            .iter()
            .find(|datagram| datagram.endpoint == EndpointId(1))
            .expect("a second packet");
        assert!(!RtpPacket::parse(&second.data).expect("RTP").marker);
    }

    #[test]
    fn taking_a_participant_out_hands_back_its_srtp_state() {
        use siphon_rtp_srtp::sdes::{CryptoAttribute, CryptoSuite};
        let local = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("key");
        let remote = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("key");
        let mut conference = Conference::new("room".into(), 0);
        let mut secure = call_seat_config(0, "192.0.2.1", "192.0.2.1:4000", None, true);
        secure.secure = Some(SecureLeg::new(&local.key, &remote.key));
        conference.add_participant(secure).expect("seated");
        conference
            .add_participant(ulaw_config(1, "192.0.2.2", "192.0.2.2:4000"))
            .expect("seated");
        assert!(matches!(
            conference.take_participant("party-0"),
            Some(ReleasedSeat {
                secure: Some(_),
                ..
            })
        ));
        assert!(matches!(
            conference.take_participant("party-1"),
            Some(ReleasedSeat { secure: None, .. })
        ));
        assert!(conference.take_participant("party-0").is_none(), "gone");
        assert!(conference.is_empty());
    }

    #[test]
    fn a_silenced_seat_hears_silence_and_a_blocked_one_hears_nothing() {
        let mut conference = Conference::new("room".into(), 0);
        conference
            .add_participant(call_seat_config(
                0,
                "192.0.2.1",
                "192.0.2.1:4000",
                None,
                true,
            ))
            .expect("seated");
        conference
            .add_participant(ulaw_config(1, "192.0.2.2", "192.0.2.2:4000"))
            .expect("seated");
        let loud = [6000i16; 160];
        let mut sequence = 0;
        let mut toward_seat = |conference: &mut Conference| {
            for _ in 0..3 {
                conference.ingest(&rx(2, "192.0.2.2:5000", ulaw_rtp(1, sequence, &loud)));
                sequence += 1;
            }
            let mut out = Vec::new();
            conference.tick(&mut out);
            out.into_iter()
                .filter(|datagram| datagram.endpoint == EndpointId(1))
                .map(|datagram| decode_ulaw(&datagram.data))
                .collect::<Vec<_>>()
        };
        // Prime the jitter buffer, then hear the other party.
        let _ = toward_seat(&mut conference);
        let _ = toward_seat(&mut conference);
        let heard = toward_seat(&mut conference);
        assert!(
            frame_energy(&heard[0]) > 1_000_000,
            "the mix reaches the seat"
        );

        assert!(conference.set_egress_gate("party-0", Some(true), None));
        let heard = toward_seat(&mut conference);
        assert_eq!(heard.len(), 1, "a silenced seat still gets a packet");
        assert!(frame_energy(&heard[0]) < 1_000, "and it carries silence");

        assert!(conference.set_egress_gate("party-0", Some(false), Some(true)));
        assert!(
            toward_seat(&mut conference).is_empty(),
            "a blocked seat gets nothing"
        );

        assert!(conference.set_egress_gate("party-0", None, Some(false)));
        let heard = toward_seat(&mut conference);
        assert!(
            frame_energy(&heard[0]) > 1_000_000,
            "unblocked: the mix again"
        );
        assert!(!conference.set_egress_gate("nobody", Some(true), None));
    }

    #[test]
    fn a_seat_that_never_negotiated_rtcp_mux_gets_no_sender_report() {
        let mut conference = Conference::new("room".into(), 0);
        conference
            .add_participant(call_seat_config(
                0,
                "192.0.2.1",
                "192.0.2.1:4000",
                None,
                false,
            ))
            .expect("seated");
        conference
            .add_participant(call_seat_config(
                1,
                "192.0.2.2",
                "192.0.2.2:4000",
                None,
                true,
            ))
            .expect("seated");
        let mut reports = Vec::new();
        conference.build_sender_reports(0x1122_3344_5566_7788, 0, &mut reports);
        assert_eq!(
            reports.len(),
            1,
            "only the multiplexing seat gets an SR on its RTP port"
        );
        assert_eq!(reports[0].endpoint, EndpointId(2));
    }

    #[tokio::test]
    async fn the_idle_reap_leaves_a_seated_call_leg_to_its_call_and_reports_a_joined_seat() {
        let registry = ConferenceRegistry::default();
        let datapath = siphon_rtp_datapath::udp::UdpLoopbackDatapath::new();
        let (join_sink, join_events) = flume::unbounded();
        registry
            .join(
                "room",
                ulaw_config(0, "192.0.2.1", "192.0.2.1:4000"),
                0,
                false,
                datapath.clone(),
                Some(join_sink),
            )
            .await
            .expect("joined");
        let mut call_seat = call_seat_config(1, "192.0.2.2", "192.0.2.2:4000", None, true);
        call_seat.secure_pending = true;
        registry
            .seat_call("room", call_seat, 0, false, datapath.clone(), None)
            .await
            .expect("seated pending");
        assert!(
            !registry.owns(EndpointId(2)),
            "a pending call seat is not routed"
        );
        assert_eq!(
            registry.seated_call("room", "party-1").as_deref(),
            Some("call-1")
        );
        assert_eq!(
            registry.seated_call("room", "party-0"),
            None,
            "a join is no call's"
        );
        assert!(registry.activate_call_seat(
            "room",
            "party-1",
            SeatActivation {
                secure: None,
                accepted_source: SourceFilter::Exact("192.0.2.2".parse().expect("ip")),
                egress_dst: addr("192.0.2.2:4000"),
                latch: SymmetricLatch::default(),
            },
        ));
        assert!(registry.owns(EndpointId(2)), "activation routes the seat");

        let freed = registry.reap_idle(1_000, 30, 0, |_| None);
        assert_eq!(freed, vec![EndpointId(1)], "only the joined seat is freed");
        assert_eq!(
            registry.participant_count(),
            1,
            "the call's leg stays seated"
        );
        match join_events
            .try_recv()
            .expect("the joined seat's client is told")
        {
            Event::MediaTimeout {
                call_id,
                from_tag,
                conference_id,
                reason,
            } => {
                assert!(call_id.is_empty(), "a joined seat has no call");
                assert_eq!(from_tag, "party-0");
                assert_eq!(conference_id.as_deref(), Some("room"));
                assert_eq!(reason, siphon_rtp_proto::MediaTimeoutReason::NoMedia);
            }
            other => panic!("expected media_timeout, got {other:?}"),
        }

        // Releasing the call's leg hands its (plain) state back and empties the room.
        assert!(matches!(
            registry.release_call_seat("room", "party-1").await,
            Some(ReleasedSeat { secure: None, .. })
        ));
        assert!(
            !registry.contains("room"),
            "the last seat out tears the room down"
        );
        assert!(!registry.owns(EndpointId(2)));
        assert!(registry
            .release_call_seat("room", "party-1")
            .await
            .is_none());
    }

    /// A recording sink that keeps every frame it is handed.
    struct CaptureSink {
        label: String,
        frames: std::sync::Arc<std::sync::Mutex<Vec<Vec<i16>>>>,
    }

    impl MediaSink for CaptureSink {
        fn write_pcm(&mut self, pcm: &[i16]) {
            if let Ok(mut frames) = self.frames.lock() {
                frames.push(pcm.to_vec());
            }
        }

        fn tag(&self) -> Option<&str> {
            Some(&self.label)
        }
    }

    /// The frames a [`CaptureSink`] kept.
    type Captured = std::sync::Arc<std::sync::Mutex<Vec<Vec<i16>>>>;

    fn capture(label: &str) -> (Box<dyn MediaSink>, Captured) {
        let frames = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        (
            Box::new(CaptureSink {
                label: label.to_string(),
                frames: frames.clone(),
            }),
            frames,
        )
    }

    fn loudest(frames: &Captured) -> i64 {
        frames
            .lock()
            .expect("frames")
            .iter()
            .map(|frame| frame_energy(frame))
            .max()
            .unwrap_or(0)
    }

    #[test]
    fn a_seats_taps_hear_what_its_party_says_and_what_the_room_sends_it() {
        let mut conference = Conference::new("room".into(), 0);
        conference
            .add_participant(call_seat_config(
                0,
                "192.0.2.1",
                "192.0.2.1:4000",
                None,
                true,
            ))
            .expect("seated");
        conference
            .add_participant(ulaw_config(1, "192.0.2.2", "192.0.2.2:4000"))
            .expect("seated");
        let (said, said_frames) = capture("rec-1");
        let (heard, heard_frames) = capture("rec-1");
        assert!(conference.add_seat_tap("party-0", false, said));
        assert!(conference.add_seat_tap("party-0", true, heard));
        let (unseated, _) = capture("rec-2");
        assert!(!conference.add_seat_tap("nobody", false, unseated));

        // The seat talks while the other party is quiet: its own voice reaches the "said" tap only.
        let loud = [6000i16; 160];
        let quiet = [0i16; 160];
        let mut out = Vec::new();
        for sequence in 0..6 {
            conference.ingest(&rx(1, "192.0.2.1:5000", ulaw_rtp(0, sequence, &loud)));
            conference.ingest(&rx(2, "192.0.2.2:5000", ulaw_rtp(1, sequence, &quiet)));
            conference.tick(&mut out);
        }
        assert!(
            loudest(&said_frames) > 1_000_000,
            "the seat's voice is tapped"
        );
        assert!(
            loudest(&heard_frames) < 1_000,
            "minus self: it does not hear itself"
        );
        // The other party talks: what the seat hears is tapped.
        for sequence in 6..12 {
            conference.ingest(&rx(1, "192.0.2.1:5000", ulaw_rtp(0, sequence, &quiet)));
            conference.ingest(&rx(2, "192.0.2.2:5000", ulaw_rtp(1, sequence, &loud)));
            conference.tick(&mut out);
        }
        assert!(
            loudest(&heard_frames) > 1_000_000,
            "what the room sends it is tapped"
        );
        let ticks = heard_frames.lock().expect("frames").len();
        assert_eq!(ticks, 12, "one frame a tick, whatever the seat sent");

        // A stopping recording takes exactly its own taps off.
        conference.remove_seat_taps_tagged("party-0", "rec-1");
        conference.tick(&mut out);
        assert_eq!(heard_frames.lock().expect("frames").len(), 12);

        // Leaving hands the taps back with the seat.
        let (again, _) = capture("rec-3");
        assert!(conference.add_seat_tap("party-0", true, again));
        let released = conference.take_participant("party-0").expect("seated");
        assert_eq!(released.taps.len(), 1);
        assert!(released.taps[0].0, "an egress tap");
        assert_eq!(released.taps[0].1.tag(), Some("rec-3"));
    }

    #[test]
    fn a_seat_prompt_replaces_the_mix_and_reports_its_end_for_the_call() {
        use siphon_rtp_media::player::{PcmPlayer, PcmRepeat};

        let (sink, events) = flume::unbounded();
        let mut conference = Conference::new("room".into(), 0);
        conference
            .add_participant(call_seat_config(
                0,
                "192.0.2.1",
                "192.0.2.1:4000",
                Some(sink),
                true,
            ))
            .expect("seated");
        let prompt = |value: i16| {
            PlayRequest::Pcm(Box::new(PcmPlayer::from_shared(
                std::sync::Arc::from(vec![value; 480]),
                8000,
                PcmRepeat::Times(0),
                0,
            )))
        };
        conference
            .start_seat_playback(
                "party-0",
                prompt(9000),
                false,
                Gain::from_decibels(0),
                7,
                None,
            )
            .expect("started");
        // A second superseding prompt ends the first as superseded.
        conference
            .start_seat_playback(
                "party-0",
                prompt(9000),
                false,
                Gain::from_decibels(0),
                8,
                None,
            )
            .expect("started");
        assert!(matches!(
            events.try_recv().expect("the superseded prompt is reported"),
            Event::PlayFinished { call_id, play_id: 7, reason: PlayEndReason::Superseded, .. }
                if call_id == "call-0"
        ));
        let mut out = Vec::new();
        conference.tick(&mut out);
        let heard = out
            .iter()
            .find(|datagram| datagram.endpoint == EndpointId(1))
            .expect("the seat hears its prompt");
        assert!(frame_energy(&decode_ulaw(&heard.data)) > 1_000_000);
        for _ in 0..4 {
            conference.tick(&mut out);
        }
        assert!(matches!(
            events.try_recv().expect("the prompt's end is reported"),
            Event::PlayFinished { call_id, play_id: 8, reason: PlayEndReason::Completed, conference_id: None, .. }
                if call_id == "call-0"
        ));
        // An endless overlay, stopped by id; an unknown id stops nothing.
        conference
            .start_seat_playback(
                "party-0",
                PlayRequest::Pcm(Box::new(PcmPlayer::from_shared(
                    std::sync::Arc::from(vec![9000i16; 480]),
                    8000,
                    PcmRepeat::Forever,
                    0,
                ))),
                true,
                Gain::from_decibels(0),
                9,
                None,
            )
            .expect("started");
        assert!(conference.set_seat_play_gain("party-0", 9, Gain::from_decibels(-6)));
        assert!(!conference.stop_seat_playback("party-0", Some(99)));
        assert!(conference.stop_seat_playback("party-0", Some(9)));
        assert!(matches!(
            events.try_recv().expect("stopped"),
            Event::PlayFinished {
                play_id: 9,
                reason: PlayEndReason::Stopped,
                ..
            }
        ));
        assert!(conference
            .start_seat_playback("nobody", prompt(1), false, Gain::from_decibels(0), 10, None)
            .is_err());
    }

    proptest::proptest! {
        /// The conference ingest eats untrusted network bytes — RFC 5761 RTCP demux, RTP parse, SRTP
        /// decrypt (secure leg), RFC 4733 telephone-event detect — then the tick decodes/resamples/
        /// mixes/encodes what survived. Arbitrary input on either a plain or a secure leg must never
        /// panic, index out of bounds, or loop: it parses-or-drops and keeps mixing.
        #[test]
        fn ingest_arbitrary_bytes_never_panics(
            packets in proptest::collection::vec(
                (1u64..=2, proptest::collection::vec(proptest::num::u8::ANY, 0usize..400)),
                0usize..24,
            ),
        ) {
            use siphon_rtp_srtp::sdes::{CryptoAttribute, CryptoSuite};

            let local = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("local");
            let remote = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("remote");
            let mut conference = Conference::new("fuzz".into(), 0);
            conference.add_participant(ulaw_config(0, "10.0.0.1", "10.0.0.1:4000")).expect("seated"); // plain (endpoint 1)
            let mut secure = ulaw_config(1, "10.0.0.2", "10.0.0.2:4000"); // SRTP (endpoint 2)
            secure.secure = Some(SecureLeg::new(&local.key, &remote.key));
            conference.add_participant(secure).expect("seated");

            let mut out = Vec::new();
            for (endpoint, data) in packets {
                // Use the gated source so the bytes actually reach the parse/decrypt path.
                let source = if endpoint == 1 { "10.0.0.1:5000" } else { "10.0.0.2:5000" };
                conference.ingest(&rx(endpoint, source, data));
                out.clear();
                conference.tick(&mut out);
                let _ = conference.drain_events().count();
            }
        }
    }

    /// Telephone-event forwarding (RFC 4733): the owner's digits regenerated toward the other seats.
    mod dtmf_forward {
        use super::*;
        use crate::sdp::TelephoneEvent as EventFormat;

        const OWNER_EVENT_CLOCK: u32 = 48_000;
        const OWNER_SSRC_SEED: u32 = 0x2000_0000;

        /// A telephone-event RTP packet from the owner (endpoint 1), at its 48 kHz event clock.
        fn event_packet(
            sequence: u16,
            timestamp: u32,
            marker: bool,
            end: bool,
            duration: u16,
        ) -> Vec<u8> {
            let [high, low] = duration.to_be_bytes();
            let payload = [5u8, (u8::from(end) << 7) | 10, high, low];
            let header = RtpHeader {
                marker,
                payload_type: 101,
                sequence,
                timestamp,
                ssrc: OWNER_SSRC_SEED,
            };
            let mut buffer = vec![0u8; 16];
            let length = write_packet(&header, &payload, &mut buffer).expect("write");
            buffer.truncate(length);
            buffer
        }

        /// The owner: Opus with `telephone-event/48000`, forwarding or not.
        fn owner(dtmf: ConferenceDtmf) -> ParticipantConfig {
            ParticipantConfig {
                telephone_event: Some(EventFormat {
                    payload_type: 101,
                    clock_rate_hz: OWNER_EVENT_CLOCK,
                }),
                dtmf,
                accepted_source: SourceFilter::Exact("192.0.2.1".parse().expect("ip")),
                egress_dst: addr("192.0.2.1:4000"),
                ..opus_config(0)
            }
        }

        /// A G.711 target on `endpoint` index `index` (endpoint `index + 1`).
        fn target(index: usize) -> ParticipantConfig {
            ulaw_config(
                index,
                &format!("192.0.2.{}", index + 1),
                &format!("192.0.2.{}:4000", index + 1),
            )
        }

        /// A room with the owner (endpoint 1) and G.711 targets at endpoints 2 and 3, after three
        /// ticks of audio so each target's egress clock has moved off zero. Returns the last audio
        /// packet each target was sent.
        fn room(dtmf: ConferenceDtmf) -> (Conference, Vec<Outbound>) {
            let mut conference = Conference::new("room".into(), 0);
            conference.add_participant(owner(dtmf)).expect("owner");
            conference.add_participant(target(1)).expect("target");
            conference.add_participant(target(2)).expect("target");
            let mut audio = Vec::new();
            for _ in 0..3 {
                audio.clear();
                conference.tick(&mut audio);
            }
            (conference, audio)
        }

        fn owner_sends(conference: &mut Conference, packet: Vec<u8>) {
            assert!(conference
                .ingest(&rx(1, "192.0.2.1:5000", packet))
                .is_live());
        }

        fn forwarded(conference: &mut Conference) -> Vec<Outbound> {
            let mut out = Vec::new();
            conference.drain_forwarded(&mut out);
            out
        }

        fn parsed(outbound: &Outbound) -> RtpPacket<'_> {
            RtpPacket::parse(&outbound.data).expect("parse")
        }

        fn to_endpoint(out: &[Outbound], endpoint: u64) -> Vec<&Outbound> {
            out.iter()
                .filter(|outbound| outbound.endpoint == EndpointId(endpoint))
                .collect()
        }

        /// The owner holds `5` for 60 ms and releases it: start, one update, three E-bit ends.
        fn owner_presses_five(conference: &mut Conference, start_timestamp: u32) {
            owner_sends(
                conference,
                event_packet(1, start_timestamp, true, false, 960),
            );
            owner_sends(
                conference,
                event_packet(2, start_timestamp, false, false, 1920),
            );
            for sequence in 3..6 {
                owner_sends(
                    conference,
                    event_packet(sequence, start_timestamp, false, true, 2880),
                );
            }
        }

        #[test]
        fn forwards_the_owners_digit_to_each_target_in_its_own_format_and_stream() {
            let (mut conference, audio) = room(ConferenceDtmf::Forward);
            let last_audio: Vec<(u32, u16)> = [2u64, 3]
                .iter()
                .map(|endpoint| {
                    let packets = to_endpoint(&audio, *endpoint);
                    let packet = parsed(packets.last().expect("audio"));
                    (packet.timestamp, packet.sequence)
                })
                .collect();
            owner_presses_five(&mut conference, 96_000);
            let out = forwarded(&mut conference);
            assert!(
                to_endpoint(&out, 1).is_empty(),
                "nothing is sent back to the source"
            );
            for (position, endpoint) in [2u64, 3].iter().enumerate() {
                let (audio_timestamp, audio_sequence) = last_audio[position];
                let packets = to_endpoint(&out, *endpoint);
                assert_eq!(packets.len(), 5, "every packet of the event is regenerated");
                let expected_durations = [160u16, 320, 480, 480, 480];
                for (index, outbound) in packets.iter().enumerate() {
                    let packet = parsed(outbound);
                    assert_eq!(
                        packet.payload_type, 101,
                        "the target's own event payload type"
                    );
                    assert_eq!(
                        packet.ssrc,
                        0xC000_0000 + *endpoint as u32 - 1,
                        "the target's own SSRC"
                    );
                    assert_eq!(
                        packet.timestamp,
                        audio_timestamp.wrapping_add(160),
                        "the event start is the target's next audio timestamp, held for the event"
                    );
                    assert_eq!(
                        packet.sequence,
                        audio_sequence.wrapping_add(1 + index as u16),
                        "the sequence continues the target's audio stream"
                    );
                    assert_eq!(packet.marker, index == 0, "marker on the first packet only");
                    let event = siphon_rtp_media::dtmf::TelephoneEvent::parse(packet.payload)
                        .expect("event");
                    assert_eq!(event.event, 5);
                    assert_eq!(event.volume, 10);
                    assert_eq!(event.end, index >= 2, "the three redundant ends carry E");
                    assert_eq!(
                        event.duration, expected_durations[index],
                        "duration rescaled 48 kHz to 8 kHz"
                    );
                    assert_eq!(packet.payload[1] & 0x40, 0, "R stays 0");
                }
            }
            let events: Vec<Event> = conference.drain_events().collect();
            match events.as_slice() {
                [Event::Dtmf {
                    from_tag,
                    digit,
                    duration_ms,
                    volume,
                    ..
                }] => {
                    assert_eq!(from_tag, "opus-0");
                    assert_eq!(digit, "5");
                    assert_eq!(*duration_ms, 60, "2880 ticks at the seat's 48 kHz clock");
                    assert_eq!(*volume, -10);
                }
                other => panic!("expected one dtmf event, got {other:?}"),
            }
        }

        #[test]
        fn a_second_press_starts_a_new_event_with_a_fresh_base() {
            let (mut conference, _) = room(ConferenceDtmf::Forward);
            owner_presses_five(&mut conference, 96_000);
            let first = forwarded(&mut conference);
            let mut audio = Vec::new();
            conference.tick(&mut audio);
            conference.tick(&mut audio);
            owner_presses_five(&mut conference, 200_000);
            let second = forwarded(&mut conference);
            let first_base = parsed(to_endpoint(&first, 2)[0]).timestamp;
            let second_packets = to_endpoint(&second, 2);
            assert!(parsed(second_packets[0]).marker, "a new event is marked");
            assert_eq!(
                parsed(second_packets[0]).timestamp,
                first_base.wrapping_add(160 * 2),
                "the base follows the target's audio clock, two ticks later"
            );
        }

        #[test]
        fn events_mode_raises_the_event_and_forwards_nothing() {
            let (mut conference, _) = room(ConferenceDtmf::Events);
            owner_presses_five(&mut conference, 96_000);
            assert!(forwarded(&mut conference).is_empty());
            assert_eq!(conference.drain_events().count(), 1);
        }

        #[test]
        fn another_seats_digit_stays_an_event_while_the_owner_forwards() {
            let (mut conference, _) = room(ConferenceDtmf::Forward);
            assert!(conference
                .ingest(&rx(2, "192.0.2.2:5000", digit_five(1)))
                .is_live());
            assert!(forwarded(&mut conference).is_empty());
            assert_eq!(conference.drain_events().count(), 1);
        }

        #[test]
        fn a_seat_that_cannot_take_the_event_gets_nothing() {
            let mut conference = Conference::new("room".into(), 0);
            conference
                .add_participant(owner(ConferenceDtmf::Forward))
                .expect("owner");
            conference.add_participant(target(1)).expect("good target");
            let mut without_event = target(2);
            without_event.telephone_event = None;
            conference.add_participant(without_event).expect("seated");
            let mut mismatched = target(3);
            mismatched.telephone_event = Some(EventFormat {
                payload_type: 101,
                clock_rate_hz: 16_000,
            });
            conference.add_participant(mismatched).expect("seated");
            let mut pending = target(4);
            pending.secure_pending = true;
            conference.add_participant(pending).expect("seated");
            let mut blocked = target(5);
            blocked.call = Some(SeatedCall {
                call_id: "call-5".into(),
                events: None,
                rtcp_mux: true,
            });
            conference.add_participant(blocked).expect("seated");
            assert!(conference.set_egress_gate("party-5", None, Some(true)));
            let mut silenced = target(6);
            silenced.call = Some(SeatedCall {
                call_id: "call-6".into(),
                events: None,
                rtcp_mux: true,
            });
            conference.add_participant(silenced).expect("seated");
            assert!(conference.set_egress_gate("party-6", Some(true), None));
            let mut unresolved = target(7);
            unresolved.egress_dst = addr("0.0.0.0:0");
            conference.add_participant(unresolved).expect("seated");

            owner_presses_five(&mut conference, 96_000);
            let out = forwarded(&mut conference);
            assert_eq!(
                to_endpoint(&out, 2).len(),
                5,
                "the one seat that can take it"
            );
            for endpoint in 3..=8 {
                assert!(
                    to_endpoint(&out, endpoint).is_empty(),
                    "endpoint {endpoint} must get no event"
                );
            }
        }

        #[test]
        fn a_secure_seat_gets_an_srtp_protected_event() {
            use siphon_rtp_srtp::sdes::{CryptoAttribute, CryptoSuite};
            use siphon_rtp_srtp::SrtpContext;

            let local =
                CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("local key");
            let remote =
                CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("remote key");
            let mut conference = Conference::new("room".into(), 0);
            conference
                .add_participant(owner(ConferenceDtmf::Forward))
                .expect("owner");
            let mut secure = target(1);
            secure.secure = Some(SecureLeg::new(&local.key, &remote.key));
            conference.add_participant(secure).expect("seated");
            owner_sends(&mut conference, event_packet(1, 96_000, true, true, 2880));
            let out = forwarded(&mut conference);
            let wire = to_endpoint(&out, 2);
            assert_eq!(wire.len(), 1);
            let mut peer = SrtpContext::from_key_material(&local.key);
            let mut clear = Vec::new();
            peer.unprotect(&wire[0].data, &mut clear)
                .expect("the event is SRTP under the seat's key");
            let packet = RtpPacket::parse(&clear).expect("parse");
            assert_eq!(packet.payload_type, 101);
            assert_eq!(packet.payload, &[5, 0x80 | 10, 0x01, 0xE0]);
        }

        #[test]
        fn forwarding_can_be_switched_on_and_off_live() {
            let (mut conference, _) = room(ConferenceDtmf::Events);
            owner_presses_five(&mut conference, 96_000);
            assert!(forwarded(&mut conference).is_empty());
            assert!(conference.set_dtmf("opus-0", ConferenceDtmf::Forward));
            owner_presses_five(&mut conference, 200_000);
            assert_eq!(
                forwarded(&mut conference).len(),
                10,
                "5 packets to 2 targets"
            );
            assert!(conference.set_dtmf("opus-0", ConferenceDtmf::Events));
            owner_presses_five(&mut conference, 300_000);
            assert!(forwarded(&mut conference).is_empty());
            assert!(
                !conference.set_dtmf("nobody", ConferenceDtmf::Forward),
                "an unknown tag is reported"
            );
        }
    }
    /// A frame a peer sends again in a later packet (RFC 4867 §4.3.2 / §8.1 `max-red`, and the EVS
    /// registration that refers to it) is heard once by a conference seat: the seat's jitter path
    /// hands the packet's RTP timestamp to the decoder, which decodes each frame once.
    #[cfg(any(feature = "amr", feature = "evs"))]
    mod redundancy {
        use super::*;
        use siphon_rtp_codec::factory::{decoder_for, encoder_for, CodecSpec};

        /// A decoder that logs every non-empty PCM it produces, whichever entry point decoded it.
        struct Recording {
            inner: Box<dyn Decoder>,
            heard: Arc<Mutex<Vec<Vec<i16>>>>,
        }

        impl Recording {
            fn note(&self, out: &[i16], values: usize) {
                if values > 0 {
                    self.heard.lock().expect("log").push(out[..values].to_vec());
                }
            }
        }

        impl Decoder for Recording {
            fn params(&self) -> siphon_rtp_codec::CodecParams {
                self.inner.params()
            }
            fn frame_samples(&self) -> usize {
                self.inner.frame_samples()
            }
            fn rtp_clock_rate_hz(&self) -> u32 {
                self.inner.rtp_clock_rate_hz()
            }
            fn decode(
                &mut self,
                payload: &[u8],
                out: &mut [i16],
            ) -> Result<usize, siphon_rtp_codec::CodecError> {
                let values = self.inner.decode(payload, out)?;
                self.note(out, values);
                Ok(values)
            }
            fn decode_at(
                &mut self,
                rtp_timestamp: u32,
                payload: &[u8],
                out: &mut [i16],
            ) -> Result<usize, siphon_rtp_codec::CodecError> {
                let values = self.inner.decode_at(rtp_timestamp, payload, out)?;
                self.note(out, values);
                Ok(values)
            }
            fn last_skipped_ticks(&self) -> u32 {
                self.inner.last_skipped_ticks()
            }
            fn restart_repeat_tracking(&mut self) {
                self.inner.restart_repeat_tracking();
            }
            fn conceal(&mut self, out: &mut [i16]) -> Result<usize, siphon_rtp_codec::CodecError> {
                self.inner.conceal(out)
            }
        }

        /// How a codec frames a payload of several frames, and its RTP clock.
        #[derive(Clone, Copy)]
        enum Kind {
            /// RFC 4867 §4.4 octet-aligned AMR / AMR-WB: CMR octet, one ToC octet a frame, frames.
            OctetAlignedAmr { frame_octets: usize, ticks: u32 },
            /// 3GPP TS 26.445 A.2.2 header-full EVS at 13.2 kbit/s: a ToC octet a frame, frames.
            HeaderFullEvs { ticks: u32 },
        }

        impl Kind {
            fn ticks(self) -> u32 {
                match self {
                    Self::OctetAlignedAmr { ticks, .. } | Self::HeaderFullEvs { ticks } => ticks,
                }
            }

            /// One frame as a payload of its own: its ToC octet and its bits.
            fn frame(self, seed: u8) -> Vec<u8> {
                let (toc, octets): (&[u8], usize) = match self {
                    // F = 0, FT = 0 (mode 0), Q = 1
                    Self::OctetAlignedAmr { frame_octets, .. } => (&[0xF0, 0x04], frame_octets),
                    // F = 0, EVS primary 13.2 kbit/s
                    Self::HeaderFullEvs { .. } => (&[0x04], 33),
                };
                let mut payload = toc.to_vec();
                let mut state = u32::from(seed).wrapping_mul(2_654_435_761).wrapping_add(1);
                for _ in 0..octets {
                    state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                    payload.push((state >> 24) as u8);
                }
                payload
            }

            /// A payload of `frames` (each from [`Kind::frame`]), the first carrying the
            /// packet's timestamp.
            fn join(self, frames: &[&Vec<u8>]) -> Vec<u8> {
                let header = match self {
                    Self::OctetAlignedAmr { .. } => 1,
                    Self::HeaderFullEvs { .. } => 0,
                };
                // one ToC octet a frame in both
                let toc_octets = 1;
                let mut payload: Vec<u8> = frames[0][..header].to_vec();
                for (index, frame) in frames.iter().enumerate() {
                    let more = if index + 1 < frames.len() { 0x80 } else { 0 };
                    let more = match self {
                        Self::OctetAlignedAmr { .. } => more,
                        Self::HeaderFullEvs { .. } => more >> 1,
                    };
                    payload.push(frame[header] | more);
                }
                for frame in frames {
                    payload.extend_from_slice(&frame[header + toc_octets..]);
                }
                payload
            }
        }

        fn seat_config(decoder: Recording, spec: &CodecSpec) -> ParticipantConfig {
            let (mut config, _) = probe_config(0, 16_000, 20);
            config.decoder = Box::new(decoder);
            config.encoder = encoder_for(spec).expect("encoder");
            config
        }

        /// Feed frames `0..frames` as redundant packets (packet `n` repeats frame `n - 1` ahead of
        /// frame `n`, at the timestamp of its first frame) to a seat, tick the room, and return what
        /// the seat's decoder produced, next to what a decoder given each frame once produces.
        fn heard_and_reference(
            spec: &CodecSpec,
            kind: Kind,
            frames: u8,
        ) -> (Vec<Vec<i16>>, Vec<Vec<i16>>) {
            let single: Vec<Vec<u8>> = (0..frames).map(|seed| kind.frame(seed + 1)).collect();
            let heard = Arc::new(Mutex::new(Vec::new()));
            let recording = Recording {
                inner: decoder_for(spec).expect("decoder"),
                heard: heard.clone(),
            };
            let mut conference = Conference::new("room".into(), 0);
            assert!(conference
                .add_participant(seat_config(recording, spec))
                .is_ok());
            let (listener, _) = probe_config(1, 16_000, 20);
            assert!(conference.add_participant(listener).is_ok());

            let base = 90_000u32;
            for (index, frame) in single.iter().enumerate() {
                let (timestamp, payload) = match index.checked_sub(1) {
                    None => (base, kind.join(&[frame])),
                    Some(previous) => (
                        base + previous as u32 * kind.ticks(),
                        kind.join(&[&single[previous], frame]),
                    ),
                };
                let header = RtpHeader {
                    marker: false,
                    payload_type: 111,
                    sequence: index as u16,
                    timestamp,
                    ssrc: 0x3000_0000,
                };
                let mut buffer = vec![0u8; 12 + payload.len()];
                let written = write_packet(&header, &payload, &mut buffer).expect("write");
                buffer.truncate(written);
                assert!(conference.ingest(&rx(1, "10.0.0.1:5000", buffer)).is_live());
            }
            for _ in 0..usize::from(frames) + 4 {
                conference.tick(&mut Vec::new());
            }

            let mut plain = decoder_for(spec).expect("decoder");
            let mut out = vec![0i16; 11_520];
            let reference = single
                .iter()
                .map(|frame| {
                    let values = plain.decode(frame, &mut out).expect("decode");
                    out[..values].to_vec()
                })
                .collect();
            let heard = heard.lock().expect("log").clone();
            (heard, reference)
        }

        /// A seat whose peer changes SSRC (RFC 3550 §8.2) and restarts its timestamps lower, with
        /// sequence numbers continuing: all of the new stream is heard, not discarded as repeats of
        /// the old one. Returns the values the decoder produced, and the number expected.
        fn heard_across_an_ssrc_change(spec: &CodecSpec, kind: Kind) -> (usize, usize) {
            let heard = Arc::new(Mutex::new(Vec::new()));
            let recording = Recording {
                inner: decoder_for(spec).expect("decoder"),
                heard: heard.clone(),
            };
            let mut conference = Conference::new("room".into(), 0);
            assert!(conference
                .add_participant(seat_config(recording, spec))
                .is_ok());
            let (listener, _) = probe_config(1, 16_000, 20);
            assert!(conference.add_participant(listener).is_ok());
            let (old, new) = (3u16, 40u16);
            for index in 0..old + new {
                let (ssrc, timestamp) = if index < old {
                    (0x3000_0000, 8_000 + u32::from(index) * kind.ticks())
                } else {
                    (0x4000_0000, u32::from(index - old) * kind.ticks())
                };
                let header = RtpHeader {
                    marker: false,
                    payload_type: 111,
                    sequence: index,
                    timestamp,
                    ssrc,
                };
                let payload = kind.join(&[&kind.frame(index as u8 + 1)]);
                let mut buffer = vec![0u8; 12 + payload.len()];
                let written = write_packet(&header, &payload, &mut buffer).expect("write");
                buffer.truncate(written);
                assert!(conference.ingest(&rx(1, "10.0.0.1:5000", buffer)).is_live());
                // one packet and one tick, so the jitter buffer never holds more than it caps
                conference.tick(&mut Vec::new());
            }
            for _ in 0..4 {
                conference.tick(&mut Vec::new());
            }
            let values = heard.lock().expect("log").iter().map(Vec::len).sum();
            (values, usize::from(old + new) * kind.ticks() as usize)
        }

        fn assert_each_frame_once(spec: &CodecSpec, kind: Kind) {
            let (heard, reference) = heard_and_reference(spec, kind, 8);
            let values = |frames: &[Vec<i16>]| frames.iter().map(Vec::len).sum::<usize>();
            assert_eq!(
                values(&heard),
                values(&reference),
                "every frame decoded exactly once, not twice"
            );
            assert_eq!(
                heard, reference,
                "the audio is that of a stream with no repeats"
            );
        }

        #[cfg(feature = "amr")]
        #[test]
        fn an_amr_wb_seat_decodes_a_repeated_frame_once() {
            let spec = CodecSpec::new(104, "AMR-WB", 16_000, 1, 20).with_amr_params(Some(
                siphon_rtp_codec::factory::AmrParams {
                    octet_align: Some(true),
                    max_red: Some(40),
                    ..Default::default()
                },
            ));
            assert_each_frame_once(
                &spec,
                Kind::OctetAlignedAmr {
                    frame_octets: 17,
                    ticks: 320,
                },
            );
        }

        #[cfg(feature = "amr")]
        #[test]
        fn an_amr_nb_seat_decodes_a_repeated_frame_once() {
            let spec = CodecSpec::new(102, "AMR", 8_000, 1, 20).with_amr_params(Some(
                siphon_rtp_codec::factory::AmrParams {
                    octet_align: Some(true),
                    max_red: Some(40),
                    ..Default::default()
                },
            ));
            assert_each_frame_once(
                &spec,
                Kind::OctetAlignedAmr {
                    frame_octets: 12,
                    ticks: 160,
                },
            );
        }

        #[cfg(feature = "amr")]
        #[test]
        fn an_amr_wb_seat_hears_a_new_ssrc_that_restarts_its_timestamps() {
            let spec = CodecSpec::new(104, "AMR-WB", 16_000, 1, 20).with_amr_params(Some(
                siphon_rtp_codec::factory::AmrParams {
                    octet_align: Some(true),
                    max_red: Some(40),
                    ..Default::default()
                },
            ));
            let (values, expected) = heard_across_an_ssrc_change(
                &spec,
                Kind::OctetAlignedAmr {
                    frame_octets: 17,
                    ticks: 320,
                },
            );
            assert_eq!(values, expected);
        }

        #[cfg(feature = "evs")]
        #[test]
        fn an_evs_seat_hears_a_new_ssrc_that_restarts_its_timestamps() {
            let spec = CodecSpec::new(110, "EVS", 16_000, 1, 20).with_evs_params(Some(
                siphon_rtp_codec::evs_fmtp::EvsParams::parse("bw=wb;max-red=40").expect("fmtp"),
            ));
            let (values, expected) =
                heard_across_an_ssrc_change(&spec, Kind::HeaderFullEvs { ticks: 320 });
            assert_eq!(values, expected);
        }

        #[cfg(feature = "evs")]
        #[test]
        fn an_evs_seat_decodes_a_repeated_frame_once() {
            let spec = CodecSpec::new(110, "EVS", 16_000, 1, 20).with_evs_params(Some(
                siphon_rtp_codec::evs_fmtp::EvsParams::parse("bw=wb;max-red=40").expect("fmtp"),
            ));
            assert_each_frame_once(&spec, Kind::HeaderFullEvs { ticks: 320 });
        }
    }
}
