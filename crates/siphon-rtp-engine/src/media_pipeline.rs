//! The userspace media slow path: per-call transcode / record / DTMF-extraction actors.
//!
//! Where the datapath `Forward` fast path relays an opaque datagram untouched and the
//! [`crate::srtp_bridge`] terminates SRTP, a **media-processing** call sets every audio endpoint to
//! [`FlowAction::Redirect`](siphon_rtp_datapath::FlowAction::Redirect) and the redirect dispatcher
//! routes each datagram to that call's [`MediaCall`] actor. The actor:
//!
//! - re-enforces the signalled-source gate (RTPBleed defence — `Redirect` bypasses the datapath's
//!   gate, exactly as the SRTP bridge must, docs/security-and-nat.md §4 layer 2),
//! - latches the observed source so the reverse direction replies symmetrically (RFC 3550),
//! - transcodes audio between the two legs' negotiated codecs (decode → resample → encode),
//! - relays RTCP and unknown packets verbatim (RFC 5761 demux),
//! - extracts RFC 4733 telephone-events to `Event::Dtmf` and repacketizes them onto the egress
//!   stream, and
//! - optionally records each direction's decoded audio to a WAV file on teardown.
//!
//! Transcode is **packet-driven**, not clock-driven: each ingress packet produces one egress packet
//! (the receiving endpoint owns the playout jitter buffer), so the actor needs no playout ticker.
//! The per-packet transform lives in [`MediaCall::process`], which is pure (datagrams in → datagrams
//! + events out) so it unit-tests deterministically without sockets.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use dashmap::DashMap;
use siphon_rtp_srtp::leg::{SecureLeg, SecureLegRollover};

use siphon_rtp_codec::cn::{Cn, COMFORT_NOISE_LEVEL_DBOV};
use siphon_rtp_codec::factory::CodecSpec;
use siphon_rtp_codec::{Decoder, Encoder, NO_MODE_REQUEST};
use siphon_rtp_datapath::{
    rtp_media_ssrc, Datapath, EndpointId, ObservedRtcp, RxPacket, SourceFilter,
};
use siphon_rtp_dsp::resample::Resampler;
use siphon_rtp_dsp::{EchoCanceller, NoiseSuppressor, RecordToneDetector, ToneOutcome};
use siphon_rtp_media::dtmf::{DtmfDetector, DtmfSequence, DtmfStep};
use siphon_rtp_media::fanout::MediaSink;
use siphon_rtp_media::ingress::IngressStats;
use siphon_rtp_media::pcap::CapturedPacket;
use siphon_rtp_media::playback::{
    FinishedPlayback, Gain, OverlayBus, Playback, PlaybackError, PlaybackSource, MAX_OVERLAY_SLOTS,
};
use siphon_rtp_media::player::PcmPlayer;
use siphon_rtp_media::repacketize::Repacketizer;
use siphon_rtp_media::rtp::{write_packet, RtpHeader, RtpPacket};
use siphon_rtp_media::ssrc_mix::SourceMix;
use siphon_rtp_media::tone::{ToneGenerator, ToneSpec};
use siphon_rtp_proto::{Event, PlayEndReason, ProfileFlags, RtcpAppStream};

use crate::app_events::{surface_app_packets, AppEventQueue, AppScope};
use crate::ingress::{Ingress, Refusal, RefusalContext, RefusalLog};
use crate::plain_tap::PlainTaps;
use crate::reply_latch::{ReplyLatch, SymmetricLatch};
use crate::x3::X3Taps;

mod actor;
mod capture;
mod carry;
pub use carry::{PeerAnswer, PeerMove};
mod direction_gate;
mod dtls_keys;
mod fax_detect;
mod heard;
mod ingress_clock;
mod join;
mod joined_route;
mod payload_type_relay;
mod per_ssrc;
mod prompt_decode;
mod relay_tap;
mod secure_hold;
mod split;
mod surrender;
mod x3_single_leg;
mod x3_split;

pub(crate) use actor::send_all;
use actor::{run_media_call, ACTOR_TEARDOWN_GRACE};
pub use capture::{ActorCapture, Party};
use ingress_clock::IngressClock;
pub use join::{egress_frame_shape, JoinAttach};
pub use relay_tap::CarriedAttachments;
use relay_tap::TapDecode;
pub(crate) use secure_hold::is_real_address;
pub use secure_hold::{HeldBack, HeldEgress, HeldResume, HeldTaps};
pub use split::{
    ConfirmError, DetachOutcome, HeardSinks, IsolationTaps, PlayoutSource, SplitAttach,
    CONTROL_CONFIRM_TIMEOUT,
};
pub use surrender::{SecureLegs, SurrenderedCall};

/// The playout-clock tick driving injected media (PlayMedia / PlayDtmf): one egress packet per
/// 20 ms, the telephony default ptime (RFC 3551).
pub const INJECT_TICK: std::time::Duration = std::time::Duration::from_millis(20);

/// How many [`INJECT_TICK`]s between periodic per-leg [`Event::CallQuality`] reports — 250 × 20 ms ≈
/// 5 s, the same reporting cadence the conference actor uses for its quality events / RTCP SRs.
const QUALITY_INTERVAL_TICKS: u64 = 250;

/// Largest RTP packet the egress scratch buffers accommodate.
const MAX_RTP: usize = 1500;

/// Highest native PCM sample rate any codec in the factory decodes to, in Hz — Opus full-band
/// (RFC 6716 §2 / RFC 7587 §4.1: Opus always clocks RTP at 48 kHz).
const MAX_SAMPLE_RATE_HZ: usize = 48_000;
/// Longest packetization one payload may carry, in milliseconds. RFC 7587 §6.1 caps Opus
/// `ptime`/`maxptime` at 120 ms, and RFC 6716 §3.2 lets a code-3 packet carry up to 120 ms of audio
/// (48 × 2.5 ms frames) *whatever* ptime was negotiated — so a conformant decoder must be able to
/// emit that much from one packet, negotiated ptime or not.
const MAX_PTIME_MS: usize = siphon_rtp_codec::factory::OPUS_MAX_PTIME_MS as usize;
/// Samples **per channel** in the longest frame: 48 kHz × 120 ms = 5760. Sizes every mono buffer —
/// the egress frame, the repacketizer drain, the echo reference, injected prompt audio.
const MAX_FRAME_SAMPLES: usize = MAX_SAMPLE_RATE_HZ / 1000 * MAX_PTIME_MS;
/// Audio channels in the longest **decoded** frame. RFC 7587 §6.1 makes an Opus RTP stream mono or
/// stereo; Opus multistream / surround (RFC 7845) is out of scope, and every other codec is mono.
const MAX_CHANNELS: usize = 2;
/// Largest decoded PCM frame in **interleaved `i16` values** — 5760 × 2 = 11520 (see the channel
/// contract in `siphon_rtp_codec`). Sizes the decode scratch only: the media path folds a
/// multi-channel frame to mono immediately (`downmix_to_mono`), so everything after the decode is
/// bounded by `MAX_FRAME_SAMPLES`.
const MAX_PCM: usize = MAX_FRAME_SAMPLES * MAX_CHANNELS;

/// Echo-canceller adaptive-filter tail, in milliseconds at the near-end codec rate. 64 ms (512 taps
/// @ 8 kHz / 1024 @ 16 kHz) spans the line/acoustic residual impulse-response *after* the GCC-PHAT
/// estimator removes the bulk transport delay — the MDF partitioned-block backend covers it at
/// O(N log N), so a generous tail is cheap.
const AEC_TAIL_MILLIS: u32 = 64;
/// Default GCC-PHAT bulk-delay search range, in milliseconds at the near-end codec rate — the window
/// the estimator looks for the echo in. 256 ms is 2048 samples @ 8 kHz / 4096 @ 16 kHz.
///
/// The delay this has to span is **not** a loudspeaker→microphone path. It is the reference the
/// engine sent toward a party coming back on that party's uplink, so the whole media path is in the
/// loop *twice* with the acoustic reflection in the middle: on a relayed call that is access →
/// carrier → access in each direction. A wide-area hop is rarely the dominant term (tens of ms round
/// trip); the carrier and mobile legs are, at conventionally 100–200 ms each way, which puts a
/// mobile-over-PSTN echo somewhere past 200 ms before the handset's own acoustic path is reached.
///
/// The previous 128 ms covered a handset plus a LAN and nothing further, and the failure was
/// **silent**: GCC-PHAT commits the tallest lag inside its window whatever that lag is, so an echo
/// beyond the window does not produce "no lock" — it produces a lock on noise, after which the
/// adaptive filter converges against a reference that is not the echo. The canceller runs, reports
/// no error, and cancels nothing, which from outside is indistinguishable from a leg with no echo on
/// it. [`build_echo_canceller`] now reports what the estimator concluded so that stops being true.
///
/// **Why the default stops here rather than at the 512 ms cap.** [`choose_block_size`] sizes the
/// estimation FFT at ≥ 2× the range and rounds to a power of two, so at 16 kHz the choice is not
/// continuous: 256 ms buys an 8192-point block and 512 ms buys a 16384-point one, with nothing in
/// between. That doubles the estimator's per-leg state (~0.76 MB, 64 KiB of it the Hann taper) and — because a lock needs
/// `FIRST_LOCK_CONFIRMATIONS` whole blocks — pushes the first lock from ~1.5 s of far-end-active audio
/// to ~3 s. Three seconds of uncancelled echo at the start of a call is the reported symptom again,
/// just time-boxed, so the wider window is a per-deployment decision rather than a default: a leg
/// that needs it asks with `ProfileFlags::echo_delay_search_ms`, and a weak-lock warning tells the
/// operator when it does.
///
/// [`AEC_TAIL_MILLIS`] deliberately does **not** move with this: the tail spans the residual impulse
/// response *after* the estimator has removed the bulk delay, so it is a property of the line and
/// the room, not of the network between them.
const AEC_DELAY_SEARCH_MILLIS: u32 = 256;
/// Bounds accepted for a per-leg `echo_delay_search_ms` override, in milliseconds. The floor keeps a
/// request from rounding to a degenerate range; the ceiling is the widest any supported media rate
/// can express (1 s at 8 kHz, [`EchoCanceller::MAX_DELAY_SEARCH_SAMPLES`]). A value inside these
/// bounds that the *negotiated* rate cannot reach is clamped with a warning rather than rejected —
/// see [`build_echo_canceller`].
///
/// Taken from `siphon-rtp-proto` rather than written here: a controller has to validate against the
/// same bound to refuse a bad profile at config load instead of on every call, and the number being
/// stated twice is what let the two disagree.
const AEC_DELAY_SEARCH_MILLIS_MIN: u32 = siphon_rtp_proto::ECHO_DELAY_SEARCH_MS_MIN;
/// See [`AEC_DELAY_SEARCH_MILLIS_MIN`].
const AEC_DELAY_SEARCH_MILLIS_MAX: u32 = siphon_rtp_proto::ECHO_DELAY_SEARCH_MS_MAX;
/// Default adaptive tail in long-tail mode (`ProfileFlags::echo_long_tail`), in milliseconds — the
/// filter spans the echo path itself, so this has to cover the whole relay delay rather than just the
/// residual dispersion [`AEC_TAIL_MILLIS`] covers after the estimator removes the bulk.
///
/// 256 ms rather than the reachable maximum for the same reason the search default stops there: the
/// per-frame cost scales with the tail (the MDF's gradient constraint runs a transform pair *inside*
/// the per-partition loop), so a leg that needs more asks for it.
const AEC_LONG_TAIL_MILLIS: u32 = 256;
/// Bounds accepted for a long-tail request. The ceiling is a duration both supported media rates can
/// serve — asking for more at 8 kHz would succeed there and fail at 16 kHz, which is the
/// rate-dependent limit this whole path exists to stop shipping.
///
/// It is deliberately **not** simply what the tap cap
/// ([`EchoCanceller::MAX_TAIL_SAMPLES_SUPPORTED`]) buys, which is 2 s at 8 kHz and 1 s at 16 kHz.
/// Pinning it to the wideband figure is how it ended up at 512 ms: the cap is a *tap* count, so
/// tying a millisecond ceiling to it makes the ceiling move whenever the taps do, and the number an
/// operator reads then means a different duration per rate. 1 s is the reach the narrower rate can
/// also give, stated once.
///
/// Taken from `siphon-rtp-proto` for the same reason as [`AEC_DELAY_SEARCH_MILLIS_MIN`].
const AEC_LONG_TAIL_MILLIS_MIN: u32 = siphon_rtp_proto::ECHO_LONG_TAIL_MS_MIN;
/// See [`AEC_LONG_TAIL_MILLIS_MIN`].
const AEC_LONG_TAIL_MILLIS_MAX: u32 = siphon_rtp_proto::ECHO_LONG_TAIL_MS_MAX;

/// How a leg cancels echo: whether at all, and in which of the two postures.
///
/// One value rather than a handful of parallel `bool`s and `Option`s threaded side by side, because
/// they are only ever meaningful together — every one of them is inert without `enabled`, and
/// `delay_search_ms` means two different things depending on `long_tail`. Bundling them also keeps
/// the settings from being passed positionally, which for adjacent booleans is a silent-swap waiting
/// to happen.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct EchoProfile {
    /// Cancel this direction's near-end (uplink) echo at all. Built at the ingress codec's native
    /// rate; a codec at a rate the canceller rejects (< 8 kHz or not a 50 Hz multiple) transcodes
    /// uncancelled rather than failing.
    pub enabled: bool,
    /// Milliseconds of GCC-PHAT bulk-delay search window, or — when `long_tail` is set — of adaptive
    /// tail. `None` keeps the engine default (256 ms of search). Widen it when the far party is
    /// behind a carrier or a mobile network: the echo path is the whole media path twice over, and an
    /// echo outside the window is not found at all while the canceller goes on reporting no error.
    pub delay_search_ms: Option<u32>,
    /// Span the echo path with the filter instead of estimating a bulk delay first — no estimator, so
    /// no lock to get wrong, at roughly 6× the per-frame cost at a 512 ms tail and 11.5× at the 1 s
    /// ceiling (about 1.7× more once a caller freezes the foreground).
    pub long_tail: bool,
    /// Chain the residual-echo WOLA post-filter after the linear canceller. Adds ~32 ms of latency,
    /// so it is opt-in on a turn-taking bridge.
    pub residual_suppression: bool,
}

impl EchoProfile {
    /// The echo posture a controller asked for on this leg.
    #[must_use]
    pub fn from_profile(profile: &ProfileFlags) -> Self {
        Self {
            enabled: profile.echo_cancellation,
            delay_search_ms: profile.echo_delay_search_ms,
            long_tail: profile.echo_long_tail,
            residual_suppression: profile.echo_residual_suppression,
        }
    }
}

/// Range-check a controller's echo settings at the control plane, before any port is allocated or any
/// dialog is committed.
///
/// Rejected rather than clamped, deliberately, and the split from [`build_echo_canceller`]'s clamp is
/// the point: a value outside these bounds is a controller mistake it can see and fix, and silently
/// substituting a different window would leave it configuring one thing and getting another. A value
/// *inside* them that the negotiated codec rate cannot express is not a mistake — the controller
/// cannot know the rate when it writes the profile — so that one is clamped with a warning, because
/// refusing it there would drop the canceller entirely and be strictly worse than a shorter window.
///
/// # Errors
/// The reason string, ready to return as a `CmdResult::Error`.
pub(crate) fn validate_echo_delay_search_ms(profile: &ProfileFlags) -> Result<(), String> {
    // The posture flags are inert without a canceller, and saying so is better than accepting a
    // profile that reads as if it configured something. Refused only when they would otherwise be
    // silently ignored.
    if !profile.echo_cancellation && (profile.echo_long_tail || profile.echo_residual_suppression) {
        return Err(
            "echo-posture-without-canceller: echo_long_tail and echo_residual_suppression \
             configure how the echo canceller runs, so they do nothing without echo_cancellation"
                .to_string(),
        );
    }
    let Some(requested) = profile.echo_delay_search_ms else {
        return Ok(());
    };
    let (low, high, meaning) = if profile.echo_long_tail {
        (
            AEC_LONG_TAIL_MILLIS_MIN,
            AEC_LONG_TAIL_MILLIS_MAX,
            "the adaptive tail the canceller spans the echo path with (echo_long_tail is set, so \
             this is a tail length and not a search window)",
        )
    } else {
        (
            AEC_DELAY_SEARCH_MILLIS_MIN,
            AEC_DELAY_SEARCH_MILLIS_MAX,
            "the window the echo canceller searches for the returning echo, which on a relayed \
             call spans the media path twice",
        )
    };
    if (low..=high).contains(&requested) {
        return Ok(());
    }
    Err(format!(
        "echo-delay-search-range: echo_delay_search_ms must be {low}-{high} ms (got {requested}); \
         it is {meaning}"
    ))
}

/// Check that a fax-pinned profile asks for nothing that would decode the audio.
///
/// `fax_passthrough` asserts the payload leaves the engine exactly as it arrived, so a profile that
/// also asks for a feature needing the decoded PCM is self-contradictory. Refusing it at the control
/// plane is the whole point: honouring either half silently would leave the controller to discover
/// which one won from the audio, and for a fax that means a transmission that fails with no error
/// recorded anywhere. Every flag named here is a term of `resolve_pipeline`'s `needs_decoded_audio`,
/// i.e. each one on its own forces the userspace media path.
///
/// The other half of the same rule — a codec mismatch, which is an *implicit* transcode — is not
/// visible in the profile and is enforced at the answer, where both legs' codecs are known.
///
/// # Errors
/// The reason string, ready to return as a `CmdResult::Error`.
/// Check a profile's cross-field rules before a call is set up — every check that can be made from
/// the profile alone, in one call so an entry point takes one refusal branch rather than one per
/// rule. Run at `offer`, `answer` and `answer_local` before any port is allocated.
///
/// # Errors
/// The reason string, ready to return as a `CmdResult::Error`.
pub(crate) fn validate_profile(profile: &ProfileFlags) -> Result<(), String> {
    refuse_contradictory_latch_flags(profile)?;
    validate_echo_delay_search_ms(profile)?;
    crate::engine::validate_sip_call_id(profile)?;
    crate::capture::validate_capture_request(profile)?;
    validate_floor_fmtp(profile)?;
    refuse_floor_security(profile)?;
    crate::floor_srtcp::refuse_media_srtcp_keys(profile)?;
    validate_fax_passthrough(profile)
}

/// `symmetric` opens the gate and latches the first stream, `asymmetric` never learns a source: one
/// leg cannot be both, and picking one silently would change who a reply goes to.
pub(crate) fn refuse_contradictory_latch_flags(profile: &ProfileFlags) -> Result<(), String> {
    if profile.asymmetric() && profile.symmetric() {
        return Err(
            "asymmetric-conflicts-with-symmetric: a profile cannot carry both `symmetric` (learn the \
             peer's source) and `asymmetric` (never learn it)"
                .to_string(),
        );
    }
    Ok(())
}

/// The controller's `floor_fmtp` is written into an SDP line verbatim, so a line break in it would
/// write lines of its own: refused before anything is allocated.
fn validate_floor_fmtp(profile: &ProfileFlags) -> Result<(), String> {
    match &profile.floor_fmtp {
        Some(fmtp) => crate::sdp::validate_floor_fmtp(fmtp).map_err(|error| error.to_string()),
        None => Ok(()),
    }
}

/// `floor_keys` protect the floor stream with AEAD_AES_128_GCM SRTCP (3GPP TS 33.180 §9.4,
/// [`crate::floor_srtcp`]) and are checked here, before anything is allocated. (`key_mgmt` is not
/// refused: it is an SDP attribute the controller owns and the engine writes verbatim, see
/// [`crate::sdp::apply_key_mgmt`].)
///
/// # Errors
/// The reason string, ready to return as a `CmdResult::Error`.
pub(crate) fn refuse_floor_security(profile: &ProfileFlags) -> Result<(), String> {
    profile.validate().map_err(|error| error.to_string())?;
    crate::floor_srtcp::master_keys(&profile.floor_keys)?;
    crate::floor_srtcp::master_keys(&profile.media_srtcp_keys)?;
    Ok(())
}

pub(crate) fn validate_fax_passthrough(profile: &ProfileFlags) -> Result<(), String> {
    if !profile.fax_passthrough {
        return Ok(());
    }
    let requested: Vec<&str> = [
        ("noise_suppression", profile.noise_suppression),
        ("echo_cancellation", profile.echo_cancellation),
        ("beep_detection", profile.beep_detection),
        ("record_call", profile.record_call),
        ("ws_uri", profile.ws_uri.is_some()),
        ("ws_tee", profile.ws_tee.is_some()),
    ]
    .into_iter()
    .filter_map(|(flag, set)| set.then_some(flag))
    .collect();
    if !requested.is_empty() {
        // Name every conflict, not the first one: a controller fixing them one offer at a time
        // learns the rule an error at a time.
        return Err(format!(
            "fax-passthrough-needs-decoded-audio: fax_passthrough forwards the payload verbatim, \
             so it cannot be combined with {} — each needs the decoded audio, and a fax does not \
             survive a decode/re-encode cycle",
            requested.join(", ")
        ));
    }
    // Codec manipulation is the *implicit* route to the same place: every directive here can leave
    // the two legs on different codecs, which `resolve_pipeline` turns into a transcode nobody asked
    // for. The answer would refuse that anyway, but refusing the directive at the offer names the
    // actual mistake and does it before any port is allocated. `codec-except-` / `codec-accept-` are
    // a keep-list — they only prevent a strip — so they stay allowed.
    // Matched exactly as `parse_codec_flags` matches them — `strip_prefix`, so case-sensitively on
    // the prefix. A looser match here would refuse a string the parser ignores, which is a different
    // rule in a second place rather than the same rule enforced earlier.
    const TRANSCODING_DIRECTIVES: [&str; 5] = [
        "codec-transcode-",
        "codec-mask-",
        "codec-consume-",
        "codec-strip-",
        "codec-offer-",
    ];
    let manipulating: Vec<&str> = profile
        .flags
        .iter()
        .filter(|flag| {
            TRANSCODING_DIRECTIVES
                .iter()
                .any(|prefix| flag.starts_with(prefix))
        })
        .map(String::as_str)
        .collect();
    if !manipulating.is_empty() {
        return Err(format!(
            "fax-passthrough-would-transcode: fax_passthrough forwards the payload verbatim, so it \
             cannot be combined with the codec directive(s) {} — each can leave the two legs on \
             different codecs, which the engine bridges by decoding and re-encoding",
            manipulating.join(", ")
        ));
    }
    Ok(())
}

/// A preallocated FIFO of far-end **reference** PCM: the egress samples one direction produced toward
/// its receiving party, buffered for the *opposite* direction's [`EchoCanceller`] to cancel that
/// party's uplink echo against (the audio played toward a party is the reference for cancelling the
/// echo of it on that party's send path — spec §"Reference/near-end plumbing"). One contiguous ring;
/// bounded with drop-oldest, since a producer/consumer interleave skew must never grow it without
/// limit and late reference audio is worthless (bounded media backpressure: drop-oldest, never grow).
/// Zero per-frame heap allocation: the buffer is preallocated and `push`/`read_into` are copy loops.
struct EchoReference {
    /// Contiguous ring storage (`capacity` samples), oldest sample at `head`.
    buffer: Box<[i16]>,
    /// Index of the oldest valid sample.
    head: usize,
    /// Number of valid samples currently buffered (`0..=capacity`).
    length: usize,
    /// The sample rate the buffered reference PCM is at — the producing direction's egress codec
    /// rate, which (by the offer/answer model) equals the consuming direction's near-end rate.
    sample_rate_hz: u32,
}

impl EchoReference {
    /// A ring holding up to `capacity` reference samples at `sample_rate_hz`.
    fn new(capacity: usize, sample_rate_hz: u32) -> Self {
        Self {
            buffer: vec![0i16; capacity].into_boxed_slice(),
            head: 0,
            length: 0,
            sample_rate_hz,
        }
    }

    /// Append `samples` to the ring, dropping the oldest samples first when the ring is full so the
    /// **newest** reference is always retained (a stalled consumer must not pin stale far-end audio).
    fn push(&mut self, samples: &[i16]) {
        let capacity = self.buffer.len();
        if capacity == 0 {
            return;
        }
        for &sample in samples {
            if self.length == capacity {
                // Full: overwrite the oldest slot and advance `head` (drop-oldest, length unchanged).
                self.buffer[self.head] = sample;
                self.head = (self.head + 1) % capacity;
            } else {
                let tail = (self.head + self.length) % capacity;
                self.buffer[tail] = sample;
                self.length += 1;
            }
        }
    }

    /// Drain the oldest `min(out.len(), length)` samples into `out` (frame-synchronous with the
    /// near-end frame the caller is cancelling), zero-padding any shortfall so `out` is fully valid.
    /// Returns the number of real (non-padded) reference samples delivered.
    fn read_into(&mut self, out: &mut [i16]) -> usize {
        let capacity = self.buffer.len();
        let take = out.len().min(self.length);
        for slot in out[..take].iter_mut() {
            *slot = self.buffer[self.head];
            self.head = (self.head + 1) % capacity;
        }
        self.length -= take;
        for slot in out[take..].iter_mut() {
            *slot = 0;
        }
        take
    }
}

/// Build the engine's default [`EchoCanceller`] for a leg at `sample_rate_hz` (the near-end / uplink
/// codec rate), or `None` when the rate is one the canceller rejects (< 8 kHz or not a 50 Hz multiple,
/// or an MDF tail past its cap) — the leg is then transcoded/bridged uncancelled rather than failing.
///
/// The backend is the **MDF partitioned-block frequency-domain** filter with automatic GCC-PHAT
/// bulk-delay estimation and the two-path/NCC double-talk detector — the safe, robust default: the
/// estimator recovers the unknown loudspeaker→mic + network round-trip delay, the MDF's per-block NCC
/// keeps the filter from ever learning (and thus cancelling) the near-end talker, and it re-converges
/// cleanly after a delay re-lock. MDF is chosen here for the media-relay path's **long** echo tail —
/// its partitioned FFT covers a wide tail at O(N log N); the time-domain two-path backend in
/// `siphon-rtp-dsp` (`cancel_two_path`) is the alternative for a short handset tail, and both backends
/// re-converge after a delay re-lock. The MDF adds a fixed ~16 ms block algorithmic latency the
/// receiving jitter buffer absorbs; its per-frame cost is tens of µs, so it stays inline on the actor
/// (no `spawn_blocking`). The residual-echo WOLA post-filter is chained only when the leg asks for it
/// (`ProfileFlags::echo_residual_suppression`), because it costs a further ~32 ms of algorithmic
/// latency — cheap for a transcoded call, and material on a turn-taking bridge where the round trip is
/// what an interruption feels like. All state is preallocated
/// ⇒ `cancel` allocates nothing on the hot path. Shared by the 2-party transcode path
/// ([`Direction::new`]) and the WS voice-AI bridge so both cancel with the identical, single-sourced
/// configuration.
/// `delay_search_millis` overrides [`AEC_DELAY_SEARCH_MILLIS`] for this leg (the controller's
/// `ProfileFlags::echo_delay_search_ms`), because how far away the far party is, is a property of the
/// deployment and not of the engine: a LAN softphone wants a narrow window and should not pay for
/// more, and a leg reached through a carrier and a mobile network is *broken* without a wide one. It
/// is already range-checked at the control plane; a value that the negotiated rate cannot express is
/// **clamped with a warning** rather than rejected, because rejecting it here would leave the leg
/// with no canceller at all — trading a window that is merely narrower than asked for the exact
/// silent do-nothing this whole path exists to stop.
pub(crate) fn build_echo_canceller(
    sample_rate_hz: u32,
    echo: EchoProfile,
) -> Option<EchoCanceller> {
    if echo.long_tail {
        return build_long_tail_echo_canceller(sample_rate_hz, echo);
    }
    let tail_samples = (sample_rate_hz * AEC_TAIL_MILLIS / 1000).max(1) as usize;
    let requested_millis = echo.delay_search_ms.unwrap_or(AEC_DELAY_SEARCH_MILLIS);
    // u64 throughout: the control plane bounds the request, but the conversion should not be the
    // thing relying on that.
    let requested = ((u64::from(sample_rate_hz) * u64::from(requested_millis)) / 1000).max(1);
    let search_range = usize::try_from(requested)
        .unwrap_or(usize::MAX)
        .min(EchoCanceller::MAX_DELAY_SEARCH_SAMPLES);
    if (search_range as u64) < requested {
        let reachable_millis = (search_range as u64 * 1000) / u64::from(sample_rate_hz).max(1);
        tracing::warn!(
            target: "siphon_rtp::media",
            sample_rate_hz,
            requested_millis,
            reachable_millis,
            search_range_samples = search_range,
            max_search_range_samples = EchoCanceller::MAX_DELAY_SEARCH_SAMPLES,
            "echo-canceller delay search range clamped: the estimator's sample cap is a shorter \
             window at this rate than was asked for; an echo beyond the clamped window will not be \
             found"
        );
    }
    match EchoCanceller::with_mdf_delay_estimation(sample_rate_hz, tail_samples, search_range) {
        Ok(canceller) => {
            tracing::debug!(
                target: "siphon_rtp::media",
                sample_rate_hz,
                mode = "delay-estimation",
                tail_samples,
                search_range_samples = search_range,
                search_range_millis = requested_millis.min(
                    u32::try_from((search_range as u64 * 1000) / u64::from(sample_rate_hz).max(1))
                        .unwrap_or(u32::MAX)
                ),
                "echo canceller built"
            );
            chain_residual_suppression(canceller.with_two_path_dtd(), sample_rate_hz, echo)
        }
        Err(error) => {
            tracing::warn!(
                target: "siphon_rtp::media",
                %error,
                sample_rate_hz,
                search_range_samples = search_range,
                "echo cancellation requested but unsupported at the codec rate; leaving it uncancelled"
            );
            None
        }
    }
}

/// The long-tail posture: no bulk-delay estimator, and a filter long enough to span the whole echo
/// path (`ProfileFlags::echo_long_tail`).
///
/// Chosen per leg because it trades cost for reach. The estimating build is cheap and exact when it
/// works, but it can only cancel an echo it has located, so an echo beyond its window is never
/// found and the leg passes through uncancelled. This build makes no alignment decision, so it reaches
/// whatever the tail covers; it simply pays for the taps, at roughly 6× the per-frame cost at 512 ms and 11.5× at
/// the 1 s ceiling, because the MDF runs its gradient constraint's transform pair inside the
/// per-partition loop. At the worst corner — 1 s at a 16 kHz rate, with a caller over the far end so
/// the second filter runs too (about 1.7× more as the mean over a call with a caller one second in
/// eight, about 1.8× while both filters adapt) — that is ~1.2 ms per 20 ms frame on average and ~1.3 ms
/// (about 6.5 % of a core) sustained, per call, so a box sizing concurrency for long-tail legs should measure rather than assume.
///
/// The mode is named on the build line on purpose. With no estimator there is no delay report, so a
/// long-tail leg emits none of the lock/weak-lock/never-locked lines a reader uses to tell a working
/// canceller from a broken one — and silence that means "fine" here and "never located the echo"
/// elsewhere is the ambiguity this whole path was opened to remove.
fn build_long_tail_echo_canceller(sample_rate_hz: u32, echo: EchoProfile) -> Option<EchoCanceller> {
    let requested_millis = echo.delay_search_ms.unwrap_or(AEC_LONG_TAIL_MILLIS);
    let requested = ((u64::from(sample_rate_hz) * u64::from(requested_millis)) / 1000).max(1);
    let tail_samples = usize::try_from(requested)
        .unwrap_or(usize::MAX)
        .min(EchoCanceller::MAX_TAIL_SAMPLES_SUPPORTED);
    if (tail_samples as u64) < requested {
        let reachable_millis = (tail_samples as u64 * 1000) / u64::from(sample_rate_hz).max(1);
        // Clamped rather than refused, for the same reason the search window is: a shorter filter
        // still cancels what it reaches, and refusing here would leave the leg with none at all.
        tracing::warn!(
            target: "siphon_rtp::media",
            sample_rate_hz,
            requested_millis,
            reachable_millis,
            tail_samples,
            max_tail_samples = EchoCanceller::MAX_TAIL_SAMPLES_SUPPORTED,
            "echo-canceller long tail clamped: the filter's tap cap is a shorter tail at this rate \
             than was asked for; echo arriving beyond the clamped tail will not be cancelled"
        );
    }
    match EchoCanceller::with_mdf_long_tail(sample_rate_hz, tail_samples) {
        Ok(canceller) => {
            tracing::debug!(
                target: "siphon_rtp::media",
                sample_rate_hz,
                mode = "long-tail",
                tail_samples,
                tail_millis = requested_millis.min(
                    u32::try_from((tail_samples as u64 * 1000) / u64::from(sample_rate_hz).max(1))
                        .unwrap_or(u32::MAX)
                ),
                "echo canceller built (no bulk-delay estimator, so this leg reports no delay lock)"
            );
            chain_residual_suppression(canceller.with_two_path_dtd(), sample_rate_hz, echo)
        }
        Err(error) => {
            tracing::warn!(
                target: "siphon_rtp::media",
                %error,
                sample_rate_hz,
                tail_samples,
                "echo cancellation requested but unsupported at the codec rate; leaving it uncancelled"
            );
            None
        }
    }
}

/// Chain the residual-echo WOLA post-filter when the leg asked for it.
///
/// An unsupported rate keeps the **linear** canceller and drops only the post-filter, which is the
/// asymmetry that matters: the post-filter is an improvement on cancellation, so losing it costs
/// quality, while losing the canceller with it would cost the leg its echo control entirely. Logged
/// either way, because a silently absent post-filter is a quieter version of the same problem.
fn chain_residual_suppression(
    canceller: EchoCanceller,
    sample_rate_hz: u32,
    echo: EchoProfile,
) -> Option<EchoCanceller> {
    if !echo.residual_suppression {
        return Some(canceller);
    }
    match canceller.with_residual_suppression() {
        Ok(suppressed) => {
            tracing::debug!(
                target: "siphon_rtp::media",
                sample_rate_hz,
                added_latency_samples = suppressed.residual_suppression_latency_samples(),
                "residual-echo suppressor chained after the linear canceller"
            );
            Some(suppressed)
        }
        Err(error) => {
            tracing::warn!(
                target: "siphon_rtp::media",
                %error,
                sample_rate_hz,
                "residual echo suppression requested but unsupported at this rate; the linear \
                 canceller runs without it"
            );
            // `with_residual_suppression` consumes the canceller on the error path, so rebuild the
            // same leg with the post-filter request cleared rather than losing echo cancellation
            // over an unavailable *improvement* to it. Terminates: the rebuilt profile has
            // `residual_suppression` false, so this arm cannot be reached twice.
            build_echo_canceller(
                sample_rate_hz,
                EchoProfile {
                    residual_suppression: false,
                    ..echo
                },
            )
        }
    }
}

/// Build the answering-machine record-tone detector for a leg decoding at `sample_rate_hz`, honouring
/// an optional `cadence_guard_ms` override from the control plane.
///
/// `None` when the rate is one the detector does not support (it works on the 8 kHz and 16 kHz
/// telephony rates; a 48 kHz Opus leg is left unwatched rather than mis-measured) or when the override
/// is not a usable guard — both are logged, never silent, so an operator sees why no event ever came.
pub(crate) fn build_record_tone_detector(
    sample_rate_hz: u32,
    cadence_guard_ms: Option<u32>,
) -> Option<RecordToneDetector> {
    let mut parameters = siphon_rtp_dsp::RecordToneParameters::default();
    if let Some(guard_ms) = cadence_guard_ms {
        parameters.cadence_guard_ms = guard_ms;
    }
    match RecordToneDetector::with_parameters(sample_rate_hz, parameters) {
        Ok(detector) => Some(detector),
        Err(error) => {
            tracing::warn!(
                target: "siphon_rtp::media",
                %error,
                sample_rate_hz,
                cadence_guard_ms,
                "record-tone (beep) detection requested but unsupported at the codec rate; \
                 leaving this leg unwatched"
            );
            None
        }
    }
}

/// An RTP/RTCP datagram the pipeline wants to transmit: from `endpoint` toward `dst`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outbound {
    /// The endpoint (socket) to transmit from.
    pub endpoint: EndpointId,
    /// Where to transmit it (the peer's latched/signalled address).
    pub dst: SocketAddr,
    /// The datagram bytes.
    pub data: Bytes,
}

/// A SIPREC / monitor raw-RTP tee target on one direction's ingress: the original ingress RTP is
/// copied verbatim out `subscriber_endpoint` toward `srs_dst` (a Session Recording Server, RFC 7866
/// §6). The tee carries the source leg's **negotiated codec, byte-for-byte** — no decode/re-encode —
/// so it works for any codec (G.711, AMR-WB, …) regardless of whether the engine has an encoder for
/// it. The subscriber is send-only: the engine never installs an inbound flow on `subscriber_endpoint`
/// (no RTPBleed surface — docs/security-and-nat.md §4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RawTee {
    /// The engine endpoint the forked RTP is transmitted from (send-only toward the SRS).
    pub subscriber_endpoint: EndpointId,
    /// The SRS's RTP address (from `subscribe_answer`).
    pub srs_dst: SocketAddr,
}

/// One direction of a media-processing call: ingress codec → (resample) → egress codec.
///
/// "Direction" means the flow of media from one party toward the other. `a_to_b` decodes party A's
/// ingress and encodes it for party B; `b_to_a` is the reverse. The egress sequence/timestamp/SSRC
/// belong to the *synthesized* stream the engine sends to the receiving party.
///
/// A direction may run in **relay-only** mode (`relay_only`): it forwards the ingress RTP verbatim to
/// the peer (no decode/encode), used when a plain passthrough call is promoted to userspace so a
/// SIPREC raw tee can be added to it. In that mode the codec fields are unused (a no-op G.711 pair).
/// Idle-egress comfort noise for a **single-leg** local-answer / IVR leg (RFC 3389). Such a leg faces
/// the caller on *both* directions, so re-encoding the decoded ingress would loop the caller's own
/// audio back to it (self-echo). Instead the playout tick fills the idle egress with a continuous
/// comfort-noise stream: a 1-byte CN packet on the negotiated [`Self::cn_pt`] when the caller offered
/// CN (its own generator renders it), else a low-level noise frame from [`Self::generator`] encoded in
/// the leg's audio codec. Either way the egress sequence/timestamp advance continuously, so a
/// following prompt hands over with no gap or clip. `Some` on a `Direction` marks it comfort-idle.
struct ComfortNoise {
    /// RFC 3389 CN egress payload type when the caller negotiated CN at the egress clock rate; `None`
    /// ⇒ audio-encoded low-level noise on the leg's own audio codec.
    cn_pt: Option<u8>,
    /// Noise source for the audio-encoded fallback (and unused when `cn_pt` is `Some`).
    generator: Cn,
}

pub struct Direction {
    /// The endpoint datagrams arrive on for this direction (the sending party's engine socket).
    ingress_endpoint: EndpointId,
    /// Signalled-source gate for the sending party (RTPBleed defence on the Redirect path).
    accepted_source: SourceFilter,
    /// The SSRC-consistent symmetric latch for this direction's ingress stream. When an accepted
    /// (authenticated + source-gated) RTP packet arrives, the *reverse* direction's `egress_dst` is
    /// re-pointed to the observed source only when it is SSRC-consistent — a forged/auth-failing or
    /// wrong-SSRC packet never moves the reply direction (docs/security-and-nat.md §4 layer 3).
    source_latch: SymmetricLatch,
    /// What a held call keeps of this ingress's Sender Reports ([`Direction::place_report`]).
    reports: secure_hold::HeldReports,
    /// Which refusals of this direction's ingress have already been logged at `warn`.
    refusals: RefusalLog,
    /// The telemetry tap for this direction's received RTCP ([`Datapath::rtcp_tap`]), set when the
    /// call is registered. `None` while nothing exports RTCP.
    rtcp_tap: Option<flume::Sender<ObservedRtcp>>,
    /// The endpoint to transmit from (the receiving party's engine socket).
    egress_endpoint: EndpointId,
    /// Where to transmit (the receiving party's address; latched to its observed source).
    egress_dst: SocketAddr,
    /// When `true`, forward the ingress RTP verbatim to the peer (no transcode) — a promoted
    /// passthrough relay. The codec fields below are unused in this mode.
    relay_only: bool,
    /// On a relay-only direction, how the forwarded copy's payload type changes (see
    /// [`RelayConfig::payload_type_map`]).
    payload_type_map: Vec<(u8, u8)>,
    /// On a relay-only direction, the decode that feeds `forks` and `egress_taps` without touching
    /// the forwarded packet. `None` on a transcoding direction, whose own decode feeds them.
    tap: Option<TapDecode>,
    /// SIPREC / monitor raw-RTP tee targets: each receives the **original ingress RTP** byte-for-byte
    /// (RFC 7866 §6). Independent of transcode/relay — added/removed by `subscribe_answer`/`unsubscribe`.
    raw_tee: Vec<RawTee>,
    /// Lawful-interception content tap (ETSI TS 103 221-2 X3), when this call is under interception.
    ///
    /// Fires inside [`Direction::handle`] on the **decrypted** slice and only for datagrams the
    /// engine accepted — deliberately *not* where `MediaCall::capture_ingress` sits. The pcap
    /// recorder copies the verbatim wire bytes before `handle` runs, which on a secure leg is
    /// ciphertext, and copies them before the SRTP authentication decision, which would present
    /// forged packets to an agency as the target's media. Neither is acceptable for interception.
    ///
    /// The tap carries its own target-relative direction, fixed when it was installed, so the
    /// per-packet path does not branch on which leg is the warrant's target.
    x3: X3Taps,
    /// Lawful-interception tap on what this direction **sends** toward the party, set only on the
    /// one direction of a single-leg call that faces its caller (media_pipeline/x3_single_leg.rs).
    x3_egress: X3Taps,
    /// The taps of this direction's ingress that carry what the target hears, re-stamped for this
    /// direction's own egress, which delivers them while the call is split (media_pipeline/x3_split.rs).
    x3_toward: X3Taps,
    /// Plaintext-RTP taps of a tee or decoded recording moved over from a crypto bridge flow while
    /// the call is held here (media_pipeline/secure_hold.rs). Empty otherwise.
    plain_taps: PlainTaps,
    /// The spool capture of this direction's ingress, on the decrypted slice like the X3 tap
    /// (media_pipeline/capture.rs). `None` unless the call is captured.
    capture: Option<capture::DirectionCapture>,
    /// Where RTCP goes when the party it faces keeps it on a port of its own (secure_hold.rs).
    rtcp_out: Option<(EndpointId, SocketAddr)>,
    decoder: Box<dyn Decoder>,
    encoder: Box<dyn Encoder>,
    /// Audio channels the decoder emits per frame (`decoder.params().channels`) — 1 for every
    /// telephony codec, 2 for a stereo Opus ingress (RFC 7587 §6.1 `sprop-stereo=1`). When > 1 the
    /// decoded interleaved frame is folded to mono right after decode
    /// ([`siphon_rtp_codec::downmix_to_mono`]) so the rest of this direction — noise suppression, echo
    /// cancellation, forks, resampler, repacketizer, encoder — stays single-channel. Driven
    /// by the channel count, not by the codec's identity.
    ingress_channels: u8,
    /// Ingress frames this direction's decoder rejected. Counted so a persistently undecodable stream
    /// is visible rather than silent; the first failure is logged at `error!` and the rest at `debug!`
    /// (a per-packet `error!` would be a log-flood vector on a hostile stream).
    decode_errors: u64,
    /// Preallocated decode buffer: the interleaved PCM one ingress frame decodes into, [`MAX_PCM`]
    /// long so the longest frame any codec can produce fits (48 kHz × 120 ms × 2 channels). Allocated
    /// **once**, here, rather than being a per-packet stack array — clearing 23 KB on every packet
    /// would cost more than the decode itself and would evict the codec's own working set from L1.
    /// [`Direction::handle`] moves it out of `self` for the frame (a pointer swap) so the pipeline can
    /// still borrow `self` mutably, and puts it back before returning.
    decode_scratch: Vec<i16>,
    /// Preallocated far-end reference frame for [`Direction::echo_canceller`], the same length as
    /// `decode_scratch` (the near-end frame it is subtracted from), so a read is always in bounds.
    /// Empty when the direction does not cancel — the buffer costs nothing on a leg without AEC.
    echo_scratch: Vec<i16>,
    /// Preallocated egress frame the repacketizer drains into — exactly `egress_frame_samples` long
    /// (one encoder frame), so the drain neither allocates nor zeroes per packet.
    egress_scratch: Vec<i16>,
    /// Reused buffer for rewriting a relayed RTCP compound's report sender SSRC (see
    /// [`Direction::handle`]). RTCP is rare next to RTP, but it is still per-call traffic and this
    /// keeps the relay allocation-free; it grows once to the largest compound the leg has seen.
    rtcp_scratch: Vec<u8>,
    rtcp_learned_for: Option<SocketAddr>,
    /// Sample-rate converter when the ingress codec rate differs from the egress codec rate.
    resampler: Option<Resampler>,
    /// Single-channel noise suppression on this direction's decoded ingress audio, applied in place
    /// before record/fork/silence/resample/encode so every downstream consumer sees the cleaned
    /// signal. `Some` only when the control requested it *and* the ingress rate is 8/16 kHz (built and
    /// rate-gated in `Direction::new`); introduces the suppressor's WOLA latency on this leg.
    noise_suppressor: Option<NoiseSuppressor>,
    /// Acoustic/line echo canceller for **this direction's near-end** (the decoded ingress uplink),
    /// applied post-decode / post-NS, pre-resample/pre-encode (in the ingress codec's native-rate
    /// domain) when the leg enabled the `echo_cancellation` profile flag. Its far-end **reference** is
    /// the *opposite* direction's [`Direction::echo_reference`] — the PCM the engine most recently sent
    /// toward this party — handed in per packet by [`MediaCall::process`] (no `Arc<Mutex>` over leg
    /// state, mirroring [`Direction::echo_into`]). `None` on a leg without the flag, or when the
    /// ingress codec rate is one the canceller rejects (< 8 kHz or not a 50 Hz multiple), in which case
    /// the audio is transcoded uncancelled. Preallocated ⇒ its per-frame `cancel` allocates nothing.
    echo_canceller: Option<EchoCanceller>,
    /// A preallocated ring of **this direction's** egress PCM toward its receiving party (captured in
    /// [`Direction::emit_pcm`], at the egress codec rate), read frame-synchronously by the *opposite*
    /// direction's [`Direction::echo_canceller`] as the far-end reference. Present iff the *opposite*
    /// direction cancels (it needs this direction's egress as its reference); `None` otherwise, so emit
    /// captures nothing.
    echo_reference: Option<EchoReference>,
    /// Answering-machine record-tone ("voicemail beep") detector over this direction's decoded
    /// ingress audio, fed post-decode / post-NS / post-AEC — the same PCM the SIPREC and recording
    /// forks see, so what it judges is what the leg actually sent. `Some` only when the control armed
    /// `beep_detection` *and* the ingress rate is 8/16 kHz (built and rate-gated in `Direction::new`).
    /// **Taken (set to `None`) the moment it fires**: that is the once-per-leg latch, and it frees the
    /// STFT state for the rest of the call. Preallocated ⇒ its per-frame `process` allocates nothing.
    beep_detector: Option<RecordToneDetector>,
    /// Fax tone detection over the same decoded ingress, once armed ([`fax_detect`]).
    fax_detection: Option<fax_detect::FaxDetection>,
    egress_sequence: u16,
    /// How many times `egress_sequence` has wrapped (RFC 3550 §6.4.1), so a stream handed to a bridge
    /// and back keeps the receiver's cycle count.
    egress_cycles: u16,
    egress_timestamp: u32,
    egress_ssrc: u32,
    egress_payload_type: u8,
    /// Egress PCM samples per frame at the codec's *native* rate (sizes the encode work / ptime).
    egress_frame_samples: u32,
    /// Egress RTP timestamp step per packet, in *RTP-clock* units (ptime × RTP clock ÷ 1000). Equal
    /// to `egress_frame_samples` for every codec whose RTP clock matches its sample rate, but not for
    /// G.722 (16 kHz audio, 8 kHz RTP clock; RFC 3551 §4.5.2) — there it is half the sample count.
    egress_timestamp_increment: u32,
    /// The ingress media clock the transcode's egress clock keeps time with (see [`IngressClock`]).
    ingress_clock: IngressClock,
    /// Re-frames the decoded/resampled ingress PCM to the egress `ptime` (rtpengine `ptime=<N>` override
    /// or an ingress↔egress `a=ptime` mismatch). Accumulates egress-domain samples and drains exactly
    /// `egress_frame_samples` per emitted packet, so one ingress frame can yield zero-or-many egress
    /// packets. Sample-exact FIFO; preallocated (zero per-frame heap alloc on the hot path).
    repacketizer: Repacketizer,
    /// Pending RFC 3550 §5.1 marker: set when an ingress packet flags a talkspurt start (marker bit),
    /// consumed by the next emitted egress packet — never a blind per-packet copy, since one ingress
    /// packet maps to zero-or-many egress packets under repacketization.
    pending_marker: bool,
    /// Ingress RFC 4733 telephone-event payload type, if negotiated.
    telephone_event_in: Option<u8>,
    /// The negotiated RFC 3389 comfort-noise payload type of the ingress, if any.
    comfort_noise_in: Option<u8>,
    /// Egress RFC 4733 telephone-event payload type (what the receiving party expects).
    telephone_event_out: Option<u8>,
    /// The one audio payload type this direction's decoder takes, when the peer may legally send
    /// others (RFC 3264 §6.1: any format it answered). A packet on another payload type is refused
    /// and counted in `ingress_payload_refused`, never fed to the decoder of the wrong codec. `None`
    /// (the default) decodes whatever arrives.
    ingress_audio_payload_type: Option<u8>,
    /// How many ingress packets `ingress_audio_payload_type` refused.
    ingress_payload_refused: u64,
    dtmf: DtmfDetector,
    /// Fork sinks fed the decoded ingress audio (post-decode, pre-encode): SIPREC / monitor
    /// subscribers, each re-encoding for a send-only Session Recording Server (RFC 7866 §6), and the
    /// decoded recordings. Empty unless something attached one.
    forks: Vec<Box<dyn MediaSink>>,
    /// Sinks fed the **egress** PCM — what this party actually hears, overlay and injected prompt
    /// included, immediately before it is encoded. The mirror of `forks`, and fed from exactly the
    /// point `echo_reference` is, for the same reason: that is the definition of "what the party
    /// hears", whatever produced it (transcode, prompt, echo reflect, conference mix).
    ///
    /// Empty unless a recording asked for `direction: egress`. A single-leg IVR leg is the case that
    /// needs it — there is no second party whose *ingress* is the engine's own audio.
    egress_taps: Vec<Box<dyn MediaSink>>,
    /// Replace egress audio with comfort silence (digit-suppression / hold).
    silenced: bool,
    /// Drop egress audio entirely (not even silence).
    blocked: bool,
    /// Whether the party this direction's egress faces said it will receive media at all. `false`
    /// for a caller that offered `sendonly` or `inactive` (RFC 3264 §6.1), which is sent nothing —
    /// enforced in [`Direction::push_egress`], the choke point every egress datagram passes, so the
    /// decode, the forks and every recording run as usual and only the send is withheld.
    peer_receives: bool,
    /// Suppress relaying this leg's RFC 4733 telephone-event (DTMF) packets to the peer while still
    /// detecting them (`block DTMF`). When set, an ingress telephone-event still fires the control
    /// plane's `Event::Dtmf` (observability) but is not repacketized toward the peer — the digit is
    /// seen by the controller but not heard by the far side. Independent of `blocked` (audio drop).
    dtmf_blocked: bool,
    /// Egress codec native sample rate, for resampling injected prompt audio onto this stream.
    egress_sample_rate: u32,
    /// An active prompt / DTMF injection on this egress direction (PlayMedia / PlayDtmf). While set,
    /// transcoded audio toward this party is suppressed and the injected media plays instead.
    injection: Option<Injection>,
    /// Overlay playbacks mixed *under* this egress rather than replacing it (`play_media` with
    /// `overlay`) — ringback beneath a ringing leg, hold music beneath silence, a background bed
    /// beneath a conversation. Independent of `injection`: an overlay rides whatever the egress is
    /// already carrying, including a superseding prompt, and when nothing else is producing it keeps
    /// the stream alive on its own (see [`Direction::tick_egress`]).
    overlay: OverlayBus,
    /// Overlays that ended since the last drain, staged here because the egress mix happens deep in
    /// [`Direction::emit_pcm`] / [`Direction::emit_encoded`] where the event vector is not in scope.
    /// Drained into [`Event::PlayFinished`]s by [`MediaCall::process`] / [`MediaCall::tick`].
    /// Preallocated to the slot cap, so pushing a completion allocates nothing.
    overlay_finished: Vec<FinishedPlayback>,
    /// One egress frame of scratch for the overlay blend, so mixing never allocates and never
    /// mutates the caller's buffer (the transcode path's frame is borrowed from `egress_scratch`).
    overlay_scratch: Vec<i16>,
    /// One egress frame of scratch the superseding [`Injection::Audio`] playback renders into, and
    /// the buffer an overlay-only tick fills with silence before the overlays are mixed over it.
    /// Distinct from `overlay_scratch` because the blend runs *inside* the emit path, on the frame
    /// this one holds.
    inject_scratch: Vec<i16>,
    /// Egress frames the *packet-driven* path (transcode / echo) emitted since the last playout
    /// tick. An overlay advances one frame per emitted egress frame, so when this is zero the tick
    /// knows nothing is carrying the overlay and emits an overlay-only frame instead — which is what
    /// lets ringback play toward a party that is receiving no media at all.
    transcode_frames_since_tick: u32,
    /// Idle-egress comfort noise for a **single-leg** local-answer / IVR leg (`Some` only on that
    /// leg's caller-facing egress — [`MediaCall::with_comfort_idle`]). When set, [`Direction::handle`]
    /// must not loop the caller's own audio back (self-echo): it decodes for recording / DTMF but
    /// emits nothing, and the playout tick fills the idle egress with comfort noise instead (see
    /// [`ComfortNoise`]). A player injection overrides it; the `echo` verb reflects via `echo_into`.
    comfort: Option<ComfortNoise>,
    /// SDES-SRTP on a **secure + transcoding** leg (BGCF/SBC: e.g. a secure AMR-WB access leg ↔ a
    /// plaintext G.711 PSTN leg). When the *ingress* faces the secure peer, `secure_ingress` decrypts
    /// each datagram (SRTP→RTP / SRTCP→RTCP) before decode; when the *egress* faces the secure peer,
    /// `secure_egress` encrypts each transcoded/relayed datagram before transmit. Both reference the
    /// one shared [`SecureLeg`] for the call (single-owner actor ⇒ the `Mutex` is uncontended). `None`
    /// on a plaintext leg — the existing transcode path is unchanged.
    secure_ingress: Option<Arc<Mutex<SecureLeg>>>,
    secure_egress: Option<Arc<Mutex<SecureLeg>>>,
    /// This direction faces a peer whose key is still being negotiated — a DTLS-SRTP leg (RFC 5764)
    /// whose handshake has not completed. **All** media on it is dropped while set: an unkeyed secure
    /// ingress would otherwise be decoded as if it were plaintext (turning ciphertext into noise at
    /// the far end), and an unkeyed secure egress would put the other party's cleartext on the wire.
    /// Cleared by [`MediaCall::attach_secure_leg`] when the handshake delivers the key; always `false`
    /// on a plaintext or SDES leg, whose key is known at answer time.
    secure_pending: bool,
    /// This direction sends from an endpoint whose RFC 8445 agent has not selected a pair yet, so it
    /// has nowhere it may send: the signalled address is only a candidate, and media MUST follow the
    /// selected pair (RFC 8445 §12). Egress is withheld (a prompt held, not burned down) until
    /// [`MediaCall::ice_selected`] clears it. Ingress is not affected: the datapath's own ICE gate
    /// (docs/security-and-nat.md §4 layer 4) admits nothing before a check validates the source.
    awaiting_ice: bool,
    /// Receiver-side reception statistics for this direction's inbound stream (RFC 3550 §6.4.1): the
    /// loss / jitter (and RTT, when measured) feeding the periodic [`Event::CallQuality`] a 2-party
    /// transcode call reports on the control channel — the transcode counterpart to the conference
    /// per-participant quality report. Fed once per accepted ingress RTP packet in
    /// [`Direction::handle`]; loss is the sequence-gap model (this direction has no playout jitter
    /// buffer — the receiving endpoint owns that). Left inert on a relay-only direction (never fed).
    ingress: IngressStats,
    /// The G.107 codec class (ITU-T G.107) of this direction's **ingress** stream, for the MOS in its
    /// quality report — the codec the sending party used (what this direction decodes).
    ingress_mos_codec: siphon_rtp_hep::mos::Codec,
    /// The front that decodes this direction's ingress apart per source once the stream shows several
    /// interleaved on it (RFC 3550 §8), and mixes them on the RTP timeline. Inert, one comparison per
    /// packet, for an ordinary one-source stream. `None` when the direction was built without the
    /// codec to make a second decoder from.
    source_mix: Option<SourceMix>,
    /// Running min / mean / max of this direction's periodic MOS (and peak jitter / loss) across the
    /// whole call, for the end-of-call CDR ([`Event::CallSummary`]). Folded one sample per periodic
    /// quality tick (~5 s) by [`Direction::accumulate_quality`]; never touched on the per-packet path.
    quality: QualityAggregate,
    /// Isolated for a split bridge (media_pipeline/split.rs): nothing decoded here is re-encoded toward
    /// the other party, and this party's egress plays the bot's audio on the playout tick instead.
    split: Option<Box<split::SplitEgress>>,
    /// Which sinks stand in for the party this direction faces (media_pipeline/heard.rs).
    heard: heard::HeardView,
    /// The bot a join or whisper mixes into what this party hears (media_pipeline/join.rs).
    join: join::JoinState,
}

/// One periodic quality reading for a direction: an ITU-T G.107 MOS and the RFC 3550 loss/jitter it
/// was derived from. Shared by the live [`Event::CallQuality`] emit and the end-of-call aggregate so
/// both read one consistent computation.
#[derive(Clone, Copy)]
struct QualitySample {
    mos: f64,
    jitter_ms: f64,
    loss_percent: f64,
}

/// Running end-of-call quality accumulation for one [`Direction`]'s ingress stream: the min / mean /
/// max of its periodic G.107 MOS samples (each with the call-relative time it was taken), plus the
/// peak RFC 3550 jitter and loss seen across the call. Fed one sample per periodic quality tick
/// (~5 s) by [`Direction::accumulate_quality`], so it is plain arithmetic over already-computed
/// estimates — no per-packet work and zero allocation. Read at teardown for the call's CDR: the
/// instantaneous loss/jitter there come straight from [`IngressStats`], while these carry the
/// over-the-call shape a single final snapshot cannot (rtpengine's "avg/min/max MOS ... at 0:33").
#[derive(Debug, Default, Clone)]
pub(crate) struct QualityAggregate {
    samples: u32,
    mos_sum: f64,
    mos_min: f64,
    mos_min_at_ms: u64,
    mos_max: f64,
    mos_max_at_ms: u64,
    jitter_ms_max: f64,
    loss_percent_max: f64,
}

impl QualityAggregate {
    /// Fold one periodic quality sample, taken at call-relative time `at_ms`, into the running stats.
    fn record(&mut self, mos: f64, jitter_ms: f64, loss_percent: f64, at_ms: u64) {
        if self.samples == 0 || mos < self.mos_min {
            self.mos_min = mos;
            self.mos_min_at_ms = at_ms;
        }
        if self.samples == 0 || mos > self.mos_max {
            self.mos_max = mos;
            self.mos_max_at_ms = at_ms;
        }
        self.jitter_ms_max = self.jitter_ms_max.max(jitter_ms);
        self.loss_percent_max = self.loss_percent_max.max(loss_percent);
        self.mos_sum += mos;
        self.samples += 1;
    }

    /// Number of samples folded (`0` ⇒ no inbound media was ever measured on this direction).
    pub(crate) fn samples(&self) -> u32 {
        self.samples
    }

    /// Mean MOS across the call, or `None` if no sample was ever taken.
    pub(crate) fn mos_average(&self) -> Option<f64> {
        (self.samples > 0).then(|| self.mos_sum / f64::from(self.samples))
    }

    /// Lowest MOS sample (worst instant), or `None` if none was taken.
    pub(crate) fn mos_min(&self) -> Option<f64> {
        (self.samples > 0).then_some(self.mos_min)
    }

    /// Call-relative time (ms) of the lowest MOS sample.
    pub(crate) fn mos_min_at_ms(&self) -> u64 {
        self.mos_min_at_ms
    }

    /// Highest MOS sample (best instant), or `None` if none was taken.
    pub(crate) fn mos_max(&self) -> Option<f64> {
        (self.samples > 0).then_some(self.mos_max)
    }

    /// Call-relative time (ms) of the highest MOS sample.
    pub(crate) fn mos_max_at_ms(&self) -> u64 {
        self.mos_max_at_ms
    }

    /// Peak interarrival jitter (ms) observed across the call.
    pub(crate) fn jitter_ms_max(&self) -> f64 {
        self.jitter_ms_max
    }

    /// Peak packet loss (%) observed across the call.
    pub(crate) fn loss_percent_max(&self) -> f64 {
        self.loss_percent_max
    }
}

/// One direction's end-of-call quality, snapshotted from the media actor at teardown for the CDR: the
/// RFC 3550 reception counters/estimates for the stream this direction *received*, plus its running
/// G.107 MOS aggregate. `rtt_ms` is `Some` only when a reception report yielded a round-trip time
/// (usually only the conference path); on the relay/transcode path it stays `None` and the CDR marks
/// the MOS `loss+jitter`-based, never fabricating a zero RTT.
#[derive(Debug, Clone, Default)]
pub struct DirectionQuality {
    pub ssrc: Option<u32>,
    /// The SSRC this direction originated its egress stream under, or `None` for a relay-only
    /// direction, which forwards the sender's packets (and its SSRC) without reading them.
    pub egress_ssrc: Option<u32>,
    /// Reception figures of the **primary** source: the one that carried the most packets (RFC 3550
    /// §6.4.1, Appendix A.3), so a leg with one source, every ordinary call, reports exactly as it
    /// always did, and a leg with several reports one stream rather than the sum of unrelated
    /// sequence spaces. `ssrc`, `loss_percent` and `jitter_ms` below are that source's too.
    pub packets_received: u64,
    pub packets_expected: u32,
    pub packets_lost: u32,
    /// Every source's own figures, most packets first, when the leg received more than one source
    /// (RFC 3550 §8); empty for the ordinary single-source leg.
    pub sources: Vec<siphon_rtp_media::ingress::SourceReport>,
    /// Packets from sources past the bound on how many one stream tracks, counted and otherwise
    /// ignored (`siphon_rtp_media::ingress::MAX_RECEIVE_SOURCES`).
    pub ignored_source_packets: u64,
    /// Ingress frames this direction's decoder rejected. Each is audio the engine dropped *before*
    /// it numbered its egress stream, so the far party sees no gap: this counter is the only place
    /// the loss shows.
    pub decode_errors: u64,
    /// Ingress packets refused because they were on an audio payload type the one decoder does not
    /// take, likewise dropped before the egress stream is numbered.
    pub payload_refusals: u64,
    pub loss_percent: f64,
    pub jitter_ms: f64,
    /// Peak interarrival jitter (ms) / packet loss (%) sampled across the call (worst instant), the
    /// companion to the cumulative `jitter_ms` / `loss_percent` above.
    pub jitter_ms_max: f64,
    pub loss_percent_max: f64,
    pub rtt_ms: Option<f64>,
    pub mos_samples: u32,
    pub mos_average: Option<f64>,
    pub mos_min: Option<f64>,
    pub mos_min_at_ms: u64,
    pub mos_max: Option<f64>,
    pub mos_max_at_ms: u64,
}

/// A media call's per-direction end-of-call quality: `a_to_b` measures what the offerer (`from_tag`)
/// sent, `b_to_a` what the answerer (`to_tag`) sent. The engine requests this over the actor's mailbox
/// at teardown (before the task is aborted) to assemble the call's CDR.
#[derive(Debug, Clone, Default)]
pub struct FinalCallQuality {
    pub a_to_b: DirectionQuality,
    pub b_to_a: DirectionQuality,
}

/// One playout tick's egress action, computed while the injection is borrowed and applied after.
enum InjectStep {
    /// Encode + send this many samples of the prompt frame already rendered into the direction's
    /// `overlay_scratch` (the [`Playback`] writes straight into it — no per-tick buffer).
    Audio(usize),
    /// Send this telephone-event packet (bytes already framed by the generator).
    Dtmf {
        bytes: [u8; 4],
        marker: bool,
        payload_type: u8,
        timestamp: u32,
    },
    /// Inter-digit silence in a multi-digit DTMF sequence — emit nothing this tick, but keep the
    /// injection active (the next digit is still to come; RFC 4733 gap between events).
    DtmfSilence,
    /// The injection finished — clear it and resume transcode.
    Exhausted,
    /// No injection active.
    Idle,
}

/// A `play_media` prompt that just ended, reported by the injection paths so the actor can emit the
/// matching [`Event::PlayFinished`]. Carries the accept's `play_id` (the load-bearing correlator),
/// how it ended, and the milliseconds actually played (for observability / CDR).
struct FinishedPlay {
    play_id: u64,
    reason: PlayEndReason,
    played_ms: u64,
}

/// What the control plane asked to play, before the actor knows the target direction's egress
/// clock. A tone must be built at the egress rate (a synthesised source is never resampled) and a
/// prompt needs the egress rate to decide whether it needs a resampler, so both are resolved into a
/// [`Playback`] inside the actor rather than by the engine that sent the request.
pub enum PlayRequest {
    /// Recorded audio, already decoded to PCM at its own native rate.
    Pcm(Box<PcmPlayer>),
    /// A synthesised call-progress tone, rendered at whatever rate the target direction runs at.
    Tone(ToneSpec),
}

impl PlayRequest {
    /// Turn the request into a [`Playback`] on `direction`'s egress clock.
    fn into_playback(
        self,
        direction: &Direction,
        gain: Gain,
        play_id: u64,
        duration_cap_ms: Option<u64>,
    ) -> Result<Playback, PlaybackError> {
        self.into_playback_at(
            direction.egress_sample_rate,
            direction.egress_ptime_ms(),
            gain,
            play_id,
            duration_cap_ms,
        )
    }

    /// As `PlayRequest::into_playback`, but against an explicit rate and frame length rather than a
    /// leg's. A conference room has no `Direction` — it renders one mix at the room rate on a fixed
    /// 20 ms tick — so it needs the same construction without one.
    pub fn into_playback_at(
        self,
        egress_rate: u32,
        packetization_time_ms: u32,
        gain: Gain,
        play_id: u64,
        duration_cap_ms: Option<u64>,
    ) -> Result<Playback, PlaybackError> {
        let source = match self {
            PlayRequest::Pcm(player) => PlaybackSource::Pcm(player),
            PlayRequest::Tone(spec) => {
                PlaybackSource::Tone(Box::new(ToneGenerator::new(spec, egress_rate)))
            }
        };
        Playback::new(
            source,
            egress_rate,
            packetization_time_ms,
            gain,
            play_id,
            duration_cap_ms,
        )
    }
}

/// Media injected onto an egress direction by a control verb.
enum Injection {
    /// A prompt / announcement / tone from [`super::engine`]'s `PlayMedia` **without** `overlay`:
    /// it supersedes this party's egress audio for as long as it runs. The [`Playback`] owns the
    /// resampler onto the egress rate, the playout gain, the `play_id` the eventual
    /// [`Event::PlayFinished`] carries, and the milliseconds played.
    Audio(Playback),
    /// An RFC 4733 DTMF sequence from `PlayDtmf` (`code`, one event per digit), sharing the egress
    /// stream's SSRC. Each digit event carries its own start timestamp (`base_timestamp` plus the
    /// sequence step's offset), holding it constant across that event's packets (RFC 4733 §2.5.1.2).
    Dtmf {
        sequence: DtmfSequence,
        payload_type: u8,
        /// The RTP timestamp of the sequence's first event; later digit events start at this plus the
        /// step's `timestamp_offset` so the peer resolves each press separately (RFC 4733 §2.5.1.2).
        base_timestamp: u32,
        /// Ticks this burst has occupied, gaps between digits included: when it ends the egress
        /// timestamp moves on by that many frames, so the stream's clock is not left behind the
        /// burst (RFC 4733 §2.5.1.2, RFC 3550 §5.1).
        ticks: u32,
    },
}

/// One tick of a DTMF burst: count it, and take the next step of the sequence.
fn dtmf_next_step(sequence: &mut DtmfSequence, ticks: &mut u32) -> DtmfStep {
    *ticks = ticks.saturating_add(1);
    sequence.next_step()
}

/// The first playback id of the range the engine keeps for tones it plays for its own reasons (a
/// fax sender's CNG), not for a controller's `play_media`. `play_media` ids stay below it. An
/// engine tone is never reported ([`Event::PlayFinished`]: no controller holds its id), no
/// call-wide stop or `end_play` ends it (only its own id, or the pipeline's end),
/// and the controller's playback verbs cannot address it.
pub const ENGINE_PLAY_IDS: u64 = 1 << 63;

/// Whether `play_id` is one of the engine's own tones ([`ENGINE_PLAY_IDS`]).
#[must_use]
pub const fn is_engine_play(play_id: u64) -> bool {
    play_id >= ENGINE_PLAY_IDS
}

/// A URL fetch that has not been handed to the actor yet.
pub const FETCH_PENDING: u8 = 0;
/// A URL fetch whose start has been sent to the actor.
pub const FETCH_HANDED: u8 = 1;
/// A URL fetch that was cancelled: the actor refuses its start, and what the controller is told is
/// decided by who moved it here (the canceller when it was still pending, the actor when it was handed).
pub const FETCH_CANCELLED: u8 = 2;

/// Per-direction construction parameters, built by the engine from the negotiated SDP.
pub struct DirectionConfig {
    pub ingress_endpoint: EndpointId,
    pub accepted_source: SourceFilter,
    pub egress_endpoint: EndpointId,
    pub egress_dst: SocketAddr,
    pub decoder: Box<dyn Decoder>,
    pub encoder: Box<dyn Encoder>,
    pub egress_ssrc: u32,
    pub egress_payload_type: u8,
    pub telephone_event_in: Option<u8>,
    /// The RFC 3389 comfort-noise payload type the call negotiated for this direction's ingress, if
    /// any: the only payload type a pause of a party in DTX is told by besides the codec's own
    /// descriptors (media_pipeline/join.rs).
    pub comfort_noise_in: Option<u8>,
    pub telephone_event_out: Option<u8>,
    /// Request noise suppression on this direction's decoded ingress audio. Built and rate-gated (to
    /// 8/16 kHz) in `Direction::new`; inert on an unsupported ingress rate.
    pub noise_suppression: bool,
    /// Cancel this direction's near-end (uplink) echo, referenced against the opposite direction's
    /// egress toward the same party, and how. See [`EchoProfile`].
    pub echo: EchoProfile,
    /// Watch this direction's decoded ingress audio for an answering-machine record tone and report
    /// it as [`Event::BeepDetected`]. Built and rate-gated (to 8/16 kHz) in `Direction::new`; inert
    /// on an unsupported ingress rate. Fires once — the detector is dropped with the event.
    pub beep_detection: bool,
    /// Override for the record-tone detector's cadence guard, in milliseconds — how long it waits
    /// after a candidate tone to rule out a repeat, which is also its reporting latency. `None` keeps
    /// the detector's own default. Inert without `beep_detection`.
    pub beep_cadence_guard_ms: Option<u32>,
    /// Produce this direction's egress a far-end **reference** ring for the *opposite* direction's
    /// canceller. True exactly when the opposite direction cancels (it needs the audio this direction
    /// sends toward its party as its reference). For a symmetric leg (both directions cancel) this
    /// equals `echo_cancellation`; it is separate so a future asymmetric single-leg AEC — and the
    /// integration tests — can drive one direction's canceller from the other's reference without the
    /// reverse also cancelling.
    pub produce_echo_reference: bool,
    /// The G.107 codec class of the **ingress** stream (what this direction decodes), for the MOS in
    /// the periodic [`Event::CallQuality`] this direction reports.
    pub ingress_mos_codec: siphon_rtp_hep::mos::Codec,
    /// The codec `decoder` was built from, so a second source interleaved on this stream (RFC 3550
    /// §8) gets a decoder of its own and the sources are mixed on the RTP timeline instead of being
    /// decoded one after another through one decoder. `None` keeps the one decoder for the stream.
    pub ingress_codec: Option<CodecSpec>,
}

/// Per-direction parameters for a **relay-only** direction (a promoted passthrough leg): just the
/// ingress gate and where to forward verbatim. No codecs — the RTP is copied untouched.
pub struct RelayConfig {
    pub ingress_endpoint: EndpointId,
    pub accepted_source: SourceFilter,
    pub egress_endpoint: EndpointId,
    pub egress_dst: SocketAddr,
    /// This leg's negotiated RFC 4733 telephone-event payload type, if known. Carried so `block DTMF`
    /// can drop the verbatim relay of that PT even on a plain (untranscoded) relay. `None` when the
    /// leg negotiated no telephone-event or its PT could not be resolved — DTMF cannot be gated then.
    pub telephone_event: Option<u8>,
    /// This leg's negotiated audio codec, decoded **for the direction's sinks only** (a WS tee, a
    /// decoded recording) while one is attached. The relay itself never reads it: every packet is
    /// still forwarded as it arrived. `None` when the leg has no codec to decode (offer-only).
    pub tap_codec: Option<CodecSpec>,
    /// `(number this leg sends, number its peer expects)` for every format whose numbers differ
    /// (RFC 3264 §8.3.2); empty when they agree. Applied to the copy the relay forwards.
    pub payload_type_map: Vec<(u8, u8)>,
}

/// A companion **RTCP** relay for a *non-muxed* secure-transcode (`SrtpMedia`) leg. RTCP is never
/// transcoded — on the secure side it is SRTCP-decrypted (ingress) / SRTCP-encrypted (egress) against
/// the call's shared [`SecureLeg`] (RFC 3711), and on the plaintext side relayed verbatim; RFC 5761
/// keeps it on its own port here (the muxed case rides the RTP endpoint and is handled inside
/// `Direction::handle`). The `SecureLeg` is the *same* instance the RTP directions share — its SRTCP
/// contexts are distinct from the SRTP ones, so the single-owner actor keeps all crypto state in one
/// place. The RTPBleed source gate is enforced on the RTCP endpoint too.
pub struct RtcpRelay {
    ingress_endpoint: EndpointId,
    accepted_source: SourceFilter,
    egress_endpoint: EndpointId,
    /// The peer's signalled RTCP address. (Dynamic RTCP-follows-RTP latching is a follow-up — RTCP is
    /// gated to the signalled source and forwarded to the signalled address, matching the plain SRTP
    /// bridge's RTCP flows.)
    egress_dst: SocketAddr,
    /// Decrypt SRTCP→RTCP when the ingress faces the secure peer.
    secure_ingress: Option<Arc<Mutex<SecureLeg>>>,
    /// Encrypt RTCP→SRTCP when the egress faces the secure peer.
    secure_egress: Option<Arc<Mutex<SecureLeg>>>,
    /// Which side of this relay a *pending* DTLS key belongs to, for a leg whose handshake has not
    /// completed. `None` on a plaintext or SDES relay (keyed at answer time). While set, the relay
    /// drops — same reasoning as [`Direction::secure_pending`], applied to SRTCP.
    secure_pending: Option<SecureSide>,
    /// Which refusals of this relay's ingress have already been logged at `warn`.
    refusals: RefusalLog,
    /// The telemetry tap for the RTCP this relay decrypts, as on [`Direction`].
    rtcp_tap: Option<flume::Sender<ObservedRtcp>>,
    /// The spool capture of the RTCP this relay admits (decrypted) and forwards (before SRTCP).
    capture: Option<capture::RelayCapture>,
    /// Whether the relay exists only because a capture holds the call, so it goes when the capture
    /// does and the kernel relays that RTCP again.
    capture_owned: bool,
    /// Whose RTCP this relays, the caller's (A) or the callee's: the party whose stream its Sender Reports describe.
    from_caller: Option<bool>,
}

/// Which side of a relay an as-yet-undelivered DTLS key will be installed on.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SecureSide {
    /// The ingress faces the secure peer — decrypt SRTCP→RTCP once keyed.
    Ingress,
    /// The egress faces the secure peer — encrypt RTCP→SRTCP once keyed.
    Egress,
}

impl RtcpRelay {
    /// A plaintext RTCP relay; layer on `with_secure_ingress` / `with_secure_egress` for the secure side.
    #[must_use]
    pub fn new(
        ingress_endpoint: EndpointId,
        accepted_source: SourceFilter,
        egress_endpoint: EndpointId,
        egress_dst: SocketAddr,
    ) -> Self {
        Self {
            ingress_endpoint,
            accepted_source,
            egress_endpoint,
            egress_dst,
            secure_ingress: None,
            secure_egress: None,
            secure_pending: None,
            refusals: RefusalLog::default(),
            rtcp_tap: None,
            capture: None,
            capture_owned: false,
            from_caller: None,
        }
    }

    /// Name the party whose RTCP this relays: on a held call its Sender Reports are held to the
    /// totals of the direction that carries the same party's RTP (RFC 3550 §6.4.1).
    #[must_use]
    pub fn from_party(mut self, caller: bool) -> Self {
        self.from_caller = Some(caller);
        self
    }

    /// SRTCP-decrypt ingress datagrams against `leg` (the ingress faces the secure peer).
    #[must_use]
    pub fn with_secure_ingress(mut self, leg: Arc<Mutex<SecureLeg>>) -> Self {
        self.secure_ingress = Some(leg);
        self
    }

    /// SRTCP-encrypt egress datagrams against `leg` (the egress faces the secure peer).
    #[must_use]
    pub fn with_secure_egress(mut self, leg: Arc<Mutex<SecureLeg>>) -> Self {
        self.secure_egress = Some(leg);
        self
    }

    /// Mark this relay as awaiting a DTLS key on `side` — it drops until
    /// the call's `attach_secure_leg` delivers one (RFC 5764: no key, no traffic).
    #[must_use]
    pub fn with_pending_secure(mut self, side: SecureSide) -> Self {
        self.secure_pending = Some(side);
        self
    }

    /// Install the DTLS handshake's [`SecureLeg`] on whichever side [`RtcpRelay::with_pending_secure`]
    /// flagged, and start relaying. A no-op on a relay that was never pending (a plaintext or SDES
    /// leg), so the caller can hand the key to every relay without tracking which need it.
    fn attach_secure_leg(&mut self, leg: &Arc<Mutex<SecureLeg>>) {
        match self.secure_pending.take() {
            Some(SecureSide::Ingress) => self.secure_ingress = Some(leg.clone()),
            Some(SecureSide::Egress) => self.secure_egress = Some(leg.clone()),
            None => {}
        }
    }

    /// Gate `packet`'s source against the signalled one (RTPBleed, docs/security-and-nat.md §4
    /// layer 2; RFC 3264) and, when admitted, [`RtcpRelay::relay_to`] `destination`. A refused source
    /// is logged and reported as [`Ingress::Refused`], never relayed.
    pub(crate) fn relay_gated(
        &self,
        destination: SocketAddr,
        packet: &RxPacket,
        call_id: &str,
        out: &mut Vec<Outbound>,
        reports: Option<secure_hold::HeldRelay<'_>>,
    ) -> Ingress {
        if !self.accepted_source.accepts(packet.source.ip()) {
            self.refusals.log(
                Refusal::UnsignalledSource,
                RefusalContext {
                    component: "media-pipeline rtcp",
                    call_id,
                    endpoint: self.ingress_endpoint,
                    source: packet.source,
                    expected: self.accepted_source,
                },
            );
            return Ingress::Refused;
        }
        self.relay_to(destination, packet, call_id, out, reports)
    }

    /// The endpoint this relay receives RTCP on.
    pub(crate) fn ingress_endpoint(&self) -> EndpointId {
        self.ingress_endpoint
    }

    /// The endpoint this relay transmits from.
    pub(crate) fn egress_endpoint(&self) -> EndpointId {
        self.egress_endpoint
    }

    /// The peer's signalled RTCP address, the destination until a latched one replaces it.
    pub(crate) fn egress_dst(&self) -> SocketAddr {
        self.egress_dst
    }

    /// Publish the RTCP this relay admits to the telemetry tap.
    #[must_use]
    pub(crate) fn with_rtcp_tap(mut self, tap: Option<flume::Sender<ObservedRtcp>>) -> Self {
        self.rtcp_tap = tap;
        self
    }

    /// Relay one RTCP datagram: SRTCP-decrypt (if the ingress is secure) → SRTCP-encrypt (if the
    /// egress is secure — [`SecureLeg`] auto-demuxes RTCP) → transmit toward `destination`: the
    /// peer's signalled RTCP address, or its latched source for a plain relay that follows its peer
    /// (RFC 4961 symmetric RTP). Drops on any (de)crypt failure — never forward garbage RTCP — and
    /// says so: the source already passed the gate, so a drop here is [`Ingress::DroppedFromPeer`].
    ///
    /// `reports` is the direction that carries the same party's RTP on a held call: the Sender
    /// Reports relayed here are of the stream it sends, and are held to its totals.
    fn relay_to(
        &self,
        destination: SocketAddr,
        packet: &RxPacket,
        call_id: &str,
        out: &mut Vec<Outbound>,
        mut reports: Option<secure_hold::HeldRelay<'_>>,
    ) -> Ingress {
        let (data, source) = (&packet.data[..], packet.source);
        // Awaiting the DTLS handshake: drop rather than relay SRTCP verbatim (to a peer that cannot
        // read it) or RTCP in the clear (to one that must not receive it unencrypted).
        if self.secure_pending.is_some() {
            return Ingress::DroppedFromPeer;
        }
        let decrypted;
        let plaintext: &[u8] = if let Some(leg) = &self.secure_ingress {
            let mut buffer = Vec::new();
            let Ok(mut guard) = leg.lock() else {
                return Ingress::DroppedFromPeer;
            };
            if guard.unprotect(data, &mut buffer).is_err() {
                self.refusals.log(
                    Refusal::NotAuthenticated,
                    RefusalContext {
                        component: "media-pipeline rtcp",
                        call_id,
                        endpoint: self.ingress_endpoint,
                        source,
                        expected: self.accepted_source,
                    },
                );
                return Ingress::DroppedFromPeer;
            }
            drop(guard);
            decrypted = buffer;
            &decrypted
        } else {
            data
        };
        ObservedRtcp::offer(
            self.rtcp_tap.as_ref(),
            self.ingress_endpoint,
            source,
            destination,
            plaintext,
        );
        if let Some(capture) = &self.capture {
            if let Some(tap) = &capture.ingress {
                tap.offer_now(source, plaintext, None);
            }
        }
        let plaintext = match reports.as_mut() {
            // Withheld (RFC 3550 §7.2): the source was the signalled one, so nothing is refused.
            Some(held) => match held.place(plaintext) {
                Some(renamed) => renamed,
                None => return Ingress::Accepted,
            },
            None => plaintext,
        };
        // What goes out, after any report rewrite and before SRTCP protection.
        if let Some(tap) = self
            .capture
            .as_ref()
            .and_then(|capture| capture.egress.as_ref())
        {
            tap.offer_sent(destination, plaintext, None);
        }
        let encrypted;
        let payload: &[u8] = if let Some(leg) = &self.secure_egress {
            let mut buffer = Vec::new();
            let Ok(mut guard) = leg.lock() else {
                return Ingress::DroppedFromPeer;
            };
            if guard.protect(plaintext, &mut buffer).is_err() {
                return Ingress::DroppedFromPeer;
            }
            drop(guard);
            encrypted = buffer;
            &encrypted
        } else {
            plaintext
        };
        out.push(Outbound {
            endpoint: self.egress_endpoint,
            dst: destination,
            data: Bytes::copy_from_slice(payload),
        });
        Ingress::Accepted
    }
}

/// A datagram from the signalled peer that [`Direction::handle`] dropped before the reply latch. Each
/// is counted as dropped ([`Ingress::DroppedFromPeer`]); only the authentication failure is worth a
/// `warn`, since the other two are a malformed datagram and the handshake window.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Dropped {
    /// Too short to be RTP or RTCP.
    Malformed,
    /// A DTLS leg the handshake has not keyed yet (or whose key can no longer be read).
    Unkeyed,
    /// Failed SRTP authentication or replay protection (RFC 3711 §3.3).
    NotAuthenticated,
}

impl Direction {
    /// Where this direction's refusals are logged from.
    fn refusal_context<'a>(&self, call_id: &'a str, source: SocketAddr) -> RefusalContext<'a> {
        RefusalContext {
            component: "media-pipeline",
            call_id,
            endpoint: self.ingress_endpoint,
            source,
            expected: self.accepted_source,
        }
    }

    /// Account for a datagram [`Direction::handle`] dropped before the latch: logged (only the
    /// authentication failure is worth a `warn`) and reported as a drop from the signalled peer.
    fn peer_drop(&self, dropped: Dropped, call_id: &str, source: SocketAddr) -> Ingress {
        if dropped == Dropped::NotAuthenticated {
            self.refusals.log(
                Refusal::NotAuthenticated,
                self.refusal_context(call_id, source),
            );
        }
        Ingress::DroppedFromPeer
    }

    fn new(config: DirectionConfig) -> Self {
        let ingress_params = config.decoder.params();
        let ingress_rate = ingress_params.sample_rate_hz;
        // Channels the decoder emits (interleaved). > 1 only for a stereo Opus ingress; the decoded
        // frame is folded to mono in `handle` so nothing downstream is multi-channel.
        let ingress_channels = ingress_params.channels.max(1);
        // The RTP clock the ingress interarrival jitter is measured in (RFC 3550 §6.4.1) — not always
        // the sample rate (G.722 clocks RTP at 8 kHz while sampling 16 kHz; RFC 3551 §4.5.2). Read it
        // before the decoder is moved into the struct.
        let ingress_rtp_clock_rate_hz = config.decoder.rtp_clock_rate_hz();
        let egress_params = config.encoder.params();
        let egress_rate = egress_params.sample_rate_hz;
        // Build a resampler only when the codecs run at different rates (e.g. AMR-WB 16 k → G.711 8 k).
        let resampler = if ingress_rate == egress_rate {
            None
        } else {
            Resampler::new(ingress_rate, egress_rate).ok()
        };
        // Noise suppression runs on the decoded ingress PCM at the ingress codec's native rate; the
        // suppressor only supports 8/16 kHz, so an unsupported rate (e.g. 48 kHz Opus) leaves it off.
        let noise_suppressor = if config.noise_suppression {
            NoiseSuppressor::new(ingress_rate).ok()
        } else {
            None
        };
        // Echo cancellation on this direction's near-end (the decoded uplink), referenced against the
        // opposite direction's egress toward the same party (spec §"Reference/near-end plumbing"). Built
        // at the ingress codec's native rate (what the decoder emits, so its 20 ms frame matches the
        // decoded frame) — see [`build_echo_canceller`] for the backend/default rationale.
        let echo_canceller = if config.echo.enabled {
            build_echo_canceller(ingress_rate, config.echo)
        } else {
            None
        };
        // Record-tone detection on the decoded ingress PCM, at the ingress codec's native rate. Like
        // the suppressor it only supports 8/16 kHz, so an unsupported rate (48 kHz Opus) leaves it
        // off rather than silently mis-scaling every frequency it would report.
        let beep_detector = if config.beep_detection {
            build_record_tone_detector(ingress_rate, config.beep_cadence_guard_ms)
        } else {
            None
        };
        // When the *opposite* direction cancels, this direction produces the far-end reference it reads:
        // a preallocated ring of the egress PCM this direction sends toward its party (captured in
        // `emit_pcm`, at the egress codec rate). Bounded (drop-oldest), and only present when the sibling
        // cancels. Sized to a couple of the largest possible frames so a single decoded frame always
        // fits, while an interleave/rate skew is bounded by drop-oldest.
        let echo_reference = if config.produce_echo_reference {
            // Mono egress PCM (the media path is single-channel), so the longest frame is
            // `MAX_FRAME_SAMPLES`; two of them bound a producer/consumer interleave skew.
            Some(EchoReference::new(2 * MAX_FRAME_SAMPLES, egress_rate))
        } else {
            None
        };
        // The egress frame the encoder consumes (and the repacketizer drains) is the encoder's own
        // `frame_samples` — sizing it here from the encoder guarantees the repacketizer always feeds
        // the encoder exactly one frame's worth. A ptime override reaches this via the egress
        // `CodecSpec.ptime_ms` the encoder was built with (sample-based codecs honour it; a frame-based
        // codec such as AMR packs one 20 ms frame per 20 ms of it, up to four).
        //
        // Bound it to the scratch ceiling so an adversarial `a=ptime` can never overflow the fixed
        // egress frame buffer; the timestamp step is recomputed from the same bounded count so drain
        // and RTP clock stay in lock-step. `MAX_FRAME_SAMPLES` covers every in-spec combination
        // (48 kHz × 120 ms, the RFC 7587 §6.1 ceiling), so the clamp only ever bites on an out-of-spec
        // `a=ptime` — and when it does it re-frames the egress away from what the SDP advertised, so
        // it is logged rather than applied silently.
        //
        // The engine's egress is always mono (`CodecSpec::encode_channels`), so the per-channel
        // sample count is also the interleaved value count and one number serves the buffer size, the
        // repacketizer drain quantum, and the RTP timestamp step. Should a multi-channel egress ever
        // land, those three separate: buffers scale by `frame_values`, the timestamp step does not.
        let egress_frame_values = egress_params.frame_samples();
        if egress_frame_values > MAX_FRAME_SAMPLES {
            tracing::warn!(
                target: "siphon_rtp::media",
                egress_ptime_ms = egress_params.ptime_ms,
                egress_rate_hz = egress_rate,
                egress_channels = egress_params.channels,
                requested_samples = egress_frame_values,
                capped_samples = MAX_FRAME_SAMPLES,
                "egress frame exceeds the media-path frame ceiling — capping the egress ptime \
                 (the advertised a=ptime cannot be honoured)"
            );
        }
        let egress_frame_samples = (egress_frame_values as u32).min(MAX_FRAME_SAMPLES as u32);
        // RFC 3551 §4.5.2: the synthesized-egress RTP timestamp advances at the codec's RTP clock,
        // which is not always the native sample rate — G.722 clocks RTP at 8 kHz while sampling
        // 16 kHz audio. So the per-packet step is native-samples × RTP-clock ÷ native-rate (= the
        // 8 kHz / 16 kHz halving for G.722; an identity for every other telephony codec).
        let egress_rtp_clock = config.encoder.rtp_clock_rate_hz();
        let egress_timestamp_increment = if egress_rate == 0 {
            egress_frame_samples
        } else {
            ((u64::from(egress_frame_samples) * u64::from(egress_rtp_clock))
                / u64::from(egress_rate)) as u32
        };
        // The repacketizer accumulates egress-domain PCM: one push is at most a decoded+resampled
        // ingress frame (≤ `MAX_PCM`), and it holds < one egress frame of leftover, so `MAX_PCM` of
        // push headroom never reallocates it.
        let repacketizer = Repacketizer::new(egress_frame_samples as usize, MAX_PCM);
        Self {
            ingress_endpoint: config.ingress_endpoint,
            accepted_source: config.accepted_source,
            source_latch: SymmetricLatch::default(),
            reports: Default::default(),
            refusals: RefusalLog::default(),
            rtcp_tap: None,
            egress_endpoint: config.egress_endpoint,
            egress_dst: config.egress_dst,
            relay_only: false,
            payload_type_map: Vec::new(),
            tap: None,
            raw_tee: Vec::new(),
            x3: X3Taps::default(),
            x3_egress: X3Taps::default(),
            x3_toward: X3Taps::default(),
            plain_taps: PlainTaps::default(),
            capture: None,
            rtcp_out: None,
            decoder: config.decoder,
            encoder: config.encoder,
            ingress_channels,
            decode_errors: 0,
            decode_scratch: vec![0i16; MAX_PCM],
            // Only a cancelling direction ever reads a far-end frame; sized to match the near-end
            // (decode) frame so `read_into`/`cancel` are always in bounds.
            echo_scratch: if echo_canceller.is_some() {
                vec![0i16; MAX_PCM]
            } else {
                Vec::new()
            },
            egress_scratch: vec![0i16; egress_frame_samples as usize],
            rtcp_scratch: Vec::new(),
            rtcp_learned_for: None,
            resampler,
            noise_suppressor,
            echo_canceller,
            echo_reference,
            beep_detector,
            fax_detection: None,
            egress_sequence: 0,
            egress_cycles: 0,
            egress_timestamp: 0,
            egress_ssrc: config.egress_ssrc,
            egress_payload_type: config.egress_payload_type,
            egress_frame_samples,
            egress_timestamp_increment,
            ingress_clock: IngressClock::new(
                ingress_rate,
                ingress_rtp_clock_rate_hz,
                egress_rtp_clock,
            ),
            repacketizer,
            // RFC 3550 §5.1: don't fabricate a talkspurt marker — propagate the sender's. The first
            // egress packet carries the marker only if the ingress stream flagged one.
            pending_marker: false,
            telephone_event_in: config.telephone_event_in,
            comfort_noise_in: config.comfort_noise_in,
            telephone_event_out: config.telephone_event_out,
            ingress_audio_payload_type: None,
            ingress_payload_refused: 0,
            dtmf: DtmfDetector::new(),
            forks: Vec::new(),
            egress_taps: Vec::new(),
            silenced: false,
            blocked: false,
            peer_receives: true,
            dtmf_blocked: false,
            egress_sample_rate: egress_rate,
            injection: None,
            // Overlay scratch is sized to one egress frame here, so the mix path never allocates and
            // never grows mid-stream (the egress frame size is fixed for the life of the direction).
            overlay: OverlayBus::new(egress_frame_samples as usize),
            overlay_finished: Vec::with_capacity(MAX_OVERLAY_SLOTS),
            overlay_scratch: vec![0i16; egress_frame_samples as usize],
            inject_scratch: vec![0i16; egress_frame_samples as usize],
            transcode_frames_since_tick: 0,
            // A comfort-idle single-leg egress is opted in after construction via `enable_comfort_idle`
            // (offer-only local answer / IVR); a normal 2-party direction never idles on comfort noise.
            comfort: None,
            secure_ingress: None,
            secure_egress: None,
            secure_pending: false,
            awaiting_ice: false,
            // The ingress interarrival jitter is measured at the ingress codec's RTP clock (RFC 3550
            // §6.4.1), which the decoder exposes — 8 kHz for G.711, 16 kHz for AMR-WB, etc.
            ingress: IngressStats::new(ingress_rtp_clock_rate_hz),
            ingress_mos_codec: config.ingress_mos_codec,
            source_mix: config.ingress_codec.map(SourceMix::new),
            quality: QualityAggregate::default(),
            split: None,
            heard: heard::HeardView::default(),
            join: Default::default(),
        }
    }

    /// Build a **relay-only** direction: ingress RTP is forwarded verbatim to the peer (no
    /// decode/encode). Used when a plain passthrough call is promoted to userspace so a SIPREC raw
    /// tee can be attached. The codec fields are unused; a trivial G.711 µ-law pair stands in so the
    /// struct is fully constructed (it is never invoked in this mode).
    fn new_relay(config: RelayConfig) -> Self {
        Self {
            ingress_endpoint: config.ingress_endpoint,
            accepted_source: config.accepted_source,
            source_latch: SymmetricLatch::default(),
            reports: Default::default(),
            refusals: RefusalLog::default(),
            rtcp_tap: None,
            egress_endpoint: config.egress_endpoint,
            egress_dst: config.egress_dst,
            relay_only: true,
            payload_type_map: config.payload_type_map,
            tap: config.tap_codec.map(TapDecode::new),
            raw_tee: Vec::new(),
            x3: X3Taps::default(),
            x3_egress: X3Taps::default(),
            x3_toward: X3Taps::default(),
            plain_taps: PlainTaps::default(),
            capture: None,
            rtcp_out: None,
            decoder: Box::new(siphon_rtp_codec::g711::G711::ulaw()),
            encoder: Box::new(siphon_rtp_codec::g711::G711::ulaw()),
            // A relay-only direction never decodes, so the channel fold and the decode-error counter
            // are both inert (the stand-in G.711 codec is mono anyway) and every PCM scratch is empty.
            ingress_channels: 1,
            decode_errors: 0,
            decode_scratch: Vec::new(),
            echo_scratch: Vec::new(),
            egress_scratch: Vec::new(),
            rtcp_scratch: Vec::new(),
            rtcp_learned_for: None,
            resampler: None,
            // A relay-only leg forwards verbatim (never decodes), so there is nothing to suppress,
            // cancel or listen to for a record tone, and it produces no reference for the opposite
            // direction. `resolve_pipeline` never routes an armed call here: any of those flags
            // promotes it to a decoding pipeline instead.
            noise_suppressor: None,
            echo_canceller: None,
            echo_reference: None,
            beep_detector: None,
            fax_detection: None,
            egress_sequence: 0,
            egress_cycles: 0,
            egress_timestamp: 0,
            egress_ssrc: 0,
            egress_payload_type: 0,
            egress_frame_samples: 0,
            egress_timestamp_increment: 0,
            // A relay-only direction re-stamps nothing, so it keeps no ingress clock.
            ingress_clock: IngressClock::new(0, 0, 0),
            // A relay-only direction forwards RTP verbatim; the repacketizer (frame size 0) never drains.
            repacketizer: Repacketizer::new(0, 0),
            pending_marker: false,
            // Carry the leg's telephone-event PT so `block DTMF` can drop the verbatim relay of it even
            // though this direction never transcodes. `telephone_event_out` stays `None` — a relay-only
            // leg never repacketizes; it drops or forwards the packet whole.
            telephone_event_in: config.telephone_event,
            comfort_noise_in: None,
            telephone_event_out: None,
            ingress_audio_payload_type: None,
            ingress_payload_refused: 0,
            dtmf: DtmfDetector::new(),
            forks: Vec::new(),
            egress_taps: Vec::new(),
            silenced: false,
            blocked: false,
            peer_receives: true,
            dtmf_blocked: false,
            egress_sample_rate: 0,
            injection: None,
            // A relay-only direction forwards opaque payloads and never synthesizes egress, so there
            // is nothing for an overlay to ride and no frame to mix it into. The bus stays empty;
            // `play_media` promotes the call to a processing one before it can reach here.
            overlay: OverlayBus::new(0),
            overlay_finished: Vec::new(),
            overlay_scratch: Vec::new(),
            inject_scratch: Vec::new(),
            transcode_frames_since_tick: 0,
            // A relay-only direction forwards opaque payloads and never synthesizes egress, so it is
            // never comfort-idle (that is only a decode/re-encode single-leg IVR).
            comfort: None,
            secure_ingress: None,
            secure_egress: None,
            secure_pending: false,
            awaiting_ice: false,
            // A relay-only direction never builds a quality report (a promoted passthrough is spawned
            // with no control-event sink, and its quality is reported off the in-kernel relay's RTCP
            // via `Engine::run_rtcp_export`), so its reception estimator stays inert — never fed.
            ingress: IngressStats::new(8000),
            ingress_mos_codec: siphon_rtp_hep::mos::Codec::G711,
            source_mix: None,
            // A relay-only direction never samples quality (see above), so the aggregate stays empty.
            quality: QualityAggregate::default(),
            split: None,
            heard: heard::HeardView::default(),
            join: Default::default(),
        }
    }

    /// Emit the raw-RTP tee for one accepted ingress datagram: copy the **original ingress bytes**
    /// verbatim out each subscriber endpoint toward its SRS (SIPREC raw tee — RFC 7866 §6). No
    /// decode/re-encode, so it carries the source leg's negotiated codec byte-for-byte and works for
    /// any codec the engine cannot encode (e.g. AMR-WB). Applied to RTP, RTCP, and DTMF alike — the
    /// SRS receives exactly what the leg sent.
    fn tee_raw(&self, data: &[u8], out: &mut Vec<Outbound>) {
        for tee in &self.raw_tee {
            out.push(Outbound {
                endpoint: tee.subscriber_endpoint,
                dst: tee.srs_dst,
                data: Bytes::copy_from_slice(data),
            });
        }
    }

    /// Egress packetization in milliseconds, derived from the codec's frame size and rate.
    fn egress_ptime_ms(&self) -> u32 {
        if self.egress_sample_rate == 0 {
            return 20;
        }
        (self.egress_frame_samples * 1000 / self.egress_sample_rate).max(1)
    }

    /// Move the egress timestamp on by the `ticks` a DTMF burst occupied: the burst advanced only the
    /// sequence, and the audio that follows must continue at the stream's clock, not where the burst
    /// began (RFC 4733 §2.5.1.2, RFC 3550 §5.1).
    fn advance_timestamp_past_burst(&mut self, ticks: u32) {
        let before = self.egress_timestamp;
        self.egress_timestamp =
            before.wrapping_add(self.egress_timestamp_increment.wrapping_mul(ticks));
        // The party's clock must not count these ticks again when its audio resumes (join.rs).
        self.note_spent_ticks(before);
    }

    /// Advance an active injection by one tick, emitting at most one egress packet. Clears the
    /// injection when the prompt / DTMF burst is exhausted, returning [`FinishedPlay`] when a
    /// `play_media` prompt drained naturally (all repeats / the duration cap) so the caller emits the
    /// [`Event::PlayFinished`]. A drained DTMF burst reports nothing (it carries no `play_id`).
    fn tick_injection(&mut self, out: &mut Vec<Outbound>) -> Option<FinishedPlay> {
        // Produce this tick's egress step while holding the injection borrow, then act on it after
        // the borrow ends (the encode/packetize path needs `&mut self` again). The prompt renders
        // straight into the direction's preallocated scratch — nothing is allocated per tick.
        let mut scratch = std::mem::take(&mut self.inject_scratch);
        let step = match self.injection.as_mut() {
            Some(Injection::Audio(playback)) => match playback.next_frame(&mut scratch) {
                Some(written) => InjectStep::Audio(written),
                None => InjectStep::Exhausted,
            },
            Some(Injection::Dtmf {
                sequence,
                payload_type,
                base_timestamp,
                ticks,
            }) => match dtmf_next_step(sequence, ticks) {
                DtmfStep::Event {
                    payload,
                    timestamp_offset,
                } => InjectStep::Dtmf {
                    bytes: payload.bytes,
                    marker: payload.is_first,
                    payload_type: *payload_type,
                    // Each digit is its own event, offset from the sequence base (RFC 4733 §2.5.1.2).
                    timestamp: base_timestamp.wrapping_add(timestamp_offset),
                },
                DtmfStep::Silence => InjectStep::DtmfSilence,
                DtmfStep::Done => InjectStep::Exhausted,
            },
            None => InjectStep::Idle,
        };

        let finished = match step {
            InjectStep::Audio(written) => {
                // Clocked by the tick like the overlay-only frame: the party's clock must not count
                // these ticks again when it resumes (media_pipeline/join.rs).
                let before = self.egress_timestamp;
                self.emit_encoded(&scratch[..written], out);
                self.note_spent_ticks(before);
                None
            }
            InjectStep::Dtmf {
                bytes,
                marker,
                payload_type,
                timestamp,
            } => {
                let header = RtpHeader {
                    marker,
                    payload_type,
                    sequence: self.egress_sequence,
                    timestamp,
                    ssrc: self.egress_ssrc,
                };
                let mut buffer = [0u8; MAX_RTP];
                if let Ok(total) = write_packet(&header, &bytes, &mut buffer) {
                    self.push_egress(&buffer[..total], out);
                    self.advance_egress_sequence();
                }
                None
            }
            // Inter-digit gap: emit nothing and keep the injection so the next digit still plays.
            InjectStep::DtmfSilence => None,
            InjectStep::Exhausted => {
                // The prompt / DTMF burst drained naturally. Clear it and, for a `play_media` prompt,
                // report it as `Completed` so the actor emits the matching `Event::PlayFinished`.
                match self.injection.take() {
                    Some(Injection::Audio(playback)) => Some(FinishedPlay {
                        play_id: playback.play_id(),
                        reason: PlayEndReason::Completed,
                        played_ms: playback.played_ms(),
                    }),
                    Some(Injection::Dtmf { ticks, .. }) => {
                        self.advance_timestamp_past_burst(ticks);
                        None
                    }
                    _ => None,
                }
            }
            InjectStep::Idle => None,
        };
        self.inject_scratch = scratch;
        finished
    }

    /// Mix any active overlay playbacks into one egress-rate frame, just before it is encoded.
    ///
    /// The single choke point every synthesised egress frame passes through — transcode, injected
    /// prompt, comfort noise and the overlay-only tick alike — so an overlay cannot be bypassed by a
    /// new caller, and so an overlay advances **exactly one frame per emitted egress frame** (its
    /// playout clock is the stream it rides, never a second clock racing it).
    ///
    /// Returns the frame to encode: the caller's own slice when no overlay is active (the common
    /// case pays one boolean), else the blended copy in `scratch`. Completions are staged on
    /// `overlay_finished` for [`MediaCall`] to turn into [`Event::PlayFinished`]s — the emit path
    /// has no event vector in scope.
    fn blend_overlays<'frame>(
        &mut self,
        pcm: &'frame [i16],
        scratch: &'frame mut [i16],
    ) -> &'frame [i16] {
        let bot = self.join_has_audio();
        if !(self.overlay.is_active() || bot) || pcm.is_empty() {
            return pcm;
        }
        let length = pcm.len().min(scratch.len());
        if length == 0 {
            return pcm;
        }
        scratch[..length].copy_from_slice(&pcm[..length]);
        if self.overlay.is_active() {
            self.overlay
                .mix_into(&mut scratch[..length], &mut self.overlay_finished);
        }
        self.mix_join(&mut scratch[..length]);
        &scratch[..length]
    }

    /// Encode one PCM frame and append it as an egress packet, advancing the egress counters. Shared
    /// by the prompt-injection path; the transcode path in [`Direction::handle`] inlines the same.
    fn emit_encoded(&mut self, pcm: &[i16], out: &mut Vec<Outbound>) {
        // Overlay mixing happens on the direction's own scratch, moved out for the frame (a pointer
        // swap) so `blend_overlays` can borrow `self` mutably, and put back before returning.
        let mut scratch = std::mem::take(&mut self.overlay_scratch);
        let mixed = self.blend_overlays(pcm, &mut scratch);
        // After the blend, before the encode: exactly what this party hears, so the far-end reference
        // of the other direction's echo canceller sees it too, a bot-only frame included.
        if let Some(reference) = self.echo_reference.as_mut() {
            reference.push(mixed);
        }
        for tap in &mut self.egress_taps {
            tap.write_pcm(mixed);
        }
        let mut payload = [0u8; MAX_RTP];
        let encoded = self.encoder.encode(mixed, &mut payload);
        self.overlay_scratch = scratch;
        let Ok(payload_len) = encoded else {
            return;
        };
        // An encoder that produced nothing is a codec in discontinuous transmission (G.729 Annex B)
        // saying this frame need not be sent. Emitting an RTP packet with an empty payload instead
        // would defeat the saving and give the peer a frame it cannot classify — the gap is the
        // point. The timestamp still advances, because it is a sampling instant and the audio
        // happened whether or not it was sent; the sequence number does not, because a frame the
        // sender chose to skip is not one the network lost and counting it as loss would corrupt
        // the peer's RFC 3550 §6.4.1 reception report.
        if payload_len == 0 {
            self.egress_timestamp = self
                .egress_timestamp
                .wrapping_add(self.egress_timestamp_increment);
            return;
        }
        let header = RtpHeader {
            marker: false,
            payload_type: self.egress_payload_type,
            sequence: self.egress_sequence,
            timestamp: self.egress_timestamp,
            ssrc: self.egress_ssrc,
        };
        let mut buffer = [0u8; MAX_RTP];
        if let Ok(total) = write_packet(&header, &payload[..payload_len], &mut buffer) {
            self.push_egress(&buffer[..total], out);
            self.advance_egress_sequence();
            self.egress_timestamp = self
                .egress_timestamp
                .wrapping_add(self.egress_timestamp_increment);
        }
    }

    /// Mark this egress direction as a **single-leg** local-answer / IVR leg's comfort-idle egress
    /// (RFC 3389): [`Direction::handle`] stops looping the caller's audio back, and the playout tick
    /// fills the idle egress with comfort noise. `cn_pt` is the negotiated CN payload type when the
    /// caller offered CN (a 1-byte CN packet is sent on it, which the caller's own generator renders),
    /// else `None` for audio-encoded low-level noise on the leg's own codec. The fallback noise
    /// generator runs at the egress codec's native sample rate.
    fn enable_comfort_idle(&mut self, cn_pt: Option<u8>) {
        self.comfort = Some(ComfortNoise {
            cn_pt,
            generator: Cn::new(self.egress_sample_rate, self.egress_ptime_ms() as u8),
        });
    }

    /// One playout tick for this egress direction. An active injection (prompt / DTMF) advances first;
    /// otherwise, on a comfort-idle single-leg leg (`comfort.is_some()`) with `comfort_enabled` (the
    /// `echo` verb off) and not blocked, one comfort-noise frame is emitted so the caller hears a
    /// continuous "nothing to say" stream, never its own audio or dead air. A normal 2-party direction
    /// with no injection emits nothing. Returns the [`FinishedPlay`] a drained prompt reports.
    fn tick_egress(
        &mut self,
        comfort_enabled: bool,
        out: &mut Vec<Outbound>,
    ) -> Option<FinishedPlay> {
        // A peer whose DTLS handshake has not keyed the leg gets nothing — and, crucially, an
        // injection is **held** rather than advanced. `push_egress` would drop each rendered frame
        // anyway, so ticking the player on would silently burn a prompt down to nothing while the
        // handshake ran, and the caller would hear a `PlayFinished{Completed}` for audio no one ever
        // received. Holding it means a prompt queued at answer time plays in full once the key lands.
        //
        // Read and reset the packet-driven emit counter every tick, whether or not it is used, so a
        // direction that starts an overlay later does not inherit a stale count.
        let transcode_frames = std::mem::take(&mut self.transcode_frames_since_tick);
        self.tick_join(out);
        if self.secure_pending || self.awaiting_ice {
            return None;
        }
        if self.injection.is_some() {
            // The superseding prompt is tick-clocked and mixes any overlay in on the way out.
            return self.tick_injection(out);
        }
        if self.split.is_some() {
            self.tick_split(out);
            return None;
        }
        if comfort_enabled && !self.blocked && self.comfort.is_some() {
            self.emit_comfort(out);
            return None;
        }
        // Nothing else is producing this party's egress. If an overlay is running and the
        // packet-driven path emitted nothing during the last tick, the overlay carries the stream by
        // itself — which is exactly the ringback-under-a-ringing-leg case, where there is no live
        // audio to ride. When the transcode path *did* emit, it already carried the overlay
        // (`emit_pcm` blends), so emitting here too would put two frames on one SSRC in one ptime.
        if transcode_frames == 0 && !self.blocked && self.overlay.is_active() {
            self.emit_overlay_only(out);
        } else if !self.blocked {
            self.emit_join_frames(out);
        }
        None
    }

    /// Emit one egress frame carrying **only** the overlay mix, over digital silence.
    ///
    /// Goes through [`Direction::emit_encoded`] like every other synthesised frame, so the overlay
    /// blend, the SRTP protect and the sequence/timestamp advance are the shared ones — the stream
    /// stays continuous and a later transcode frame hands over with no gap.
    fn emit_overlay_only(&mut self, out: &mut Vec<Outbound>) {
        let frame = self.egress_frame_samples as usize;
        if frame == 0 {
            return;
        }
        let mut silence = std::mem::take(&mut self.inject_scratch);
        if silence.len() < frame {
            silence.resize(frame, 0);
        }
        silence[..frame].fill(0);
        // Clocked by the tick, not by a packet of the party: its egress ticks are taken off the gap
        // the party's own clock carries when it resumes (media_pipeline/join.rs).
        let before = self.egress_timestamp;
        self.emit_encoded(&silence[..frame], out);
        self.note_spent_ticks(before);
        self.inject_scratch = silence;
    }

    /// Emit one idle comfort-noise egress frame (RFC 3389), advancing the egress sequence/timestamp so
    /// the stream stays continuous and a following prompt hands over with no gap or clip. `silence_media`
    /// (hold/mute) emits digital silence instead; otherwise a 1-byte CN packet on the negotiated PT
    /// (the caller renders it) when CN was negotiated, else audio-encoded low-level noise on the codec.
    fn emit_comfort(&mut self, out: &mut Vec<Outbound>) {
        let frame = self.egress_frame_samples as usize;
        // Hold/mute (silence_media): digital silence, still a continuous stream on the audio codec.
        if self.silenced {
            let mut pcm = [0i16; MAX_FRAME_SAMPLES];
            pcm[..frame].fill(0);
            self.emit_encoded(&pcm[..frame], out);
            return;
        }
        let cn_pt = self.comfort.as_ref().and_then(|comfort| comfort.cn_pt);
        if let Some(payload_type) = cn_pt {
            self.emit_comfort_cn(payload_type, out);
            return;
        }
        // CN was not negotiated: audio-encoded low-level noise on the leg's own codec.
        let mut pcm = [0i16; MAX_FRAME_SAMPLES];
        if let Some(comfort) = self.comfort.as_mut() {
            comfort
                .generator
                .fill(COMFORT_NOISE_LEVEL_DBOV, &mut pcm[..frame]);
        }
        self.emit_encoded(&pcm[..frame], out);
    }

    /// Emit one RFC 3389 comfort-noise packet (a single `-dBov` level byte, §3.1) on the negotiated CN
    /// payload type, sharing the egress stream's SSRC and advancing its sequence + timestamp — CN
    /// interleaves in the audio SSRC / sequence / timestamp space (§2), so a following prompt continues
    /// the same stream seamlessly. The caller's own generator renders the noise from the level byte.
    fn emit_comfort_cn(&mut self, payload_type: u8, out: &mut Vec<Outbound>) {
        let header = RtpHeader {
            marker: false,
            payload_type,
            sequence: self.egress_sequence,
            timestamp: self.egress_timestamp,
            ssrc: self.egress_ssrc,
        };
        let mut buffer = [0u8; MAX_RTP];
        if let Ok(total) = write_packet(&header, &[COMFORT_NOISE_LEVEL_DBOV], &mut buffer) {
            self.push_egress(&buffer[..total], out);
            self.advance_egress_sequence();
            self.egress_timestamp = self
                .egress_timestamp
                .wrapping_add(self.egress_timestamp_increment);
        }
    }

    /// Build this direction's periodic call-quality event (RFC 3550 §6.4.1 loss/jitter + ITU-T G.107
    /// MOS) from the accumulated ingress statistics, or `None` before any inbound packet (nothing to
    /// report) or on a relay-only direction (its quality is reported off the in-kernel relay's RTCP,
    /// not here). `from_tag` names the leg the quality is measured on; `call_id` correlates it. The
    /// one-way mouth-to-ear delay is `RTT/2` (ITU-T G.107 §7.4) when a reception report has yielded an
    /// RTT, else 0 — the transcode path does not originate its own Sender Reports, so RTT is usually
    /// absent, matching the passive plain-relay QoS export.
    /// This direction's current MOS + the RFC 3550 loss/jitter it was derived from, or `None` before
    /// any inbound packet (nothing to report) or on a relay-only direction (whose quality is reported
    /// off the in-kernel relay's RTCP, not here). Shared by the periodic [`Self::quality_event`] and
    /// the end-of-call [`Self::accumulate_quality`] so both read one consistent computation. The
    /// one-way mouth-to-ear delay is `RTT/2` (ITU-T G.107 §7.4) when a reception report has yielded an
    /// RTT, else 0 — the transcode path does not originate its own Sender Reports, so RTT is usually
    /// absent, matching the passive plain-relay QoS export.
    fn current_quality(&self) -> Option<QualitySample> {
        if self.relay_only || self.ingress.ssrc().is_none() {
            return None;
        }
        let one_way_delay_ms = self.ingress.rtt_ms().map_or(0.0, |rtt_ms| rtt_ms / 2.0);
        let impairments = siphon_rtp_hep::mos::Impairments {
            loss_percent: self.ingress.loss_percent(),
            one_way_delay_ms,
            jitter_ms: self.ingress.jitter_ms(),
        };
        Some(QualitySample {
            mos: siphon_rtp_hep::mos::estimate_mos(self.ingress_mos_codec, impairments),
            jitter_ms: impairments.jitter_ms,
            loss_percent: impairments.loss_percent,
        })
    }

    fn quality_event(&self, call_id: &str, from_tag: &str) -> Option<Event> {
        let sample = self.current_quality()?;
        Some(Event::CallQuality {
            conference_id: None,
            call_id: Some(call_id.to_string()),
            from_tag: from_tag.to_string(),
            jitter_ms: sample.jitter_ms,
            loss_percent: sample.loss_percent,
            mos: sample.mos,
        })
    }

    /// Fold this direction's current quality into its running `QualityAggregate` for the call's CDR.
    /// `at_ms` is the call-relative time of the sample (for the min/max timestamps in the summary). A
    /// no-op before any inbound media, or on a relay-only direction. Driven on the ~5 s quality cadence
    /// — pure arithmetic over accumulated estimates, no per-packet work.
    fn accumulate_quality(&mut self, at_ms: u64) {
        if let Some(sample) = self.current_quality() {
            self.quality
                .record(sample.mos, sample.jitter_ms, sample.loss_percent, at_ms);
        }
    }

    /// Snapshot this direction's end-of-call quality for the CDR — the RFC 3550 reception stats for the
    /// stream it received, plus its running MOS aggregate. All read-only; safe at teardown.
    fn quality_snapshot(&self) -> DirectionQuality {
        DirectionQuality {
            ssrc: self.ingress.ssrc(),
            egress_ssrc: (!self.relay_only).then_some(self.egress_ssrc),
            packets_received: self.ingress.received(),
            packets_expected: self.ingress.expected(),
            packets_lost: self.ingress.cumulative_lost(),
            sources: if self.ingress.source_count() > 1 {
                self.ingress.source_reports()
            } else {
                Vec::new()
            },
            ignored_source_packets: self.ingress.ignored_packets(),
            decode_errors: self.decode_errors,
            payload_refusals: self.ingress_payload_refused,
            loss_percent: self.ingress.loss_percent(),
            jitter_ms: self.ingress.jitter_ms(),
            jitter_ms_max: self.quality.jitter_ms_max(),
            loss_percent_max: self.quality.loss_percent_max(),
            rtt_ms: self.ingress.rtt_ms(),
            mos_samples: self.quality.samples(),
            mos_average: self.quality.mos_average(),
            mos_min: self.quality.mos_min(),
            mos_min_at_ms: self.quality.mos_min_at_ms(),
            mos_max: self.quality.mos_max(),
            mos_max_at_ms: self.quality.mos_max_at_ms(),
        }
    }

    /// Transform one accepted datagram for this direction, appending any outbound datagrams and DTMF
    /// events. `source`-gating is the caller's responsibility (it owns both directions); the reply
    /// latch is decided here, because only here is the packet both authenticated and not yet consumed.
    /// `arrival_micros` is the datapath's receive-time stamp on the datagram, folded into the ingress
    /// interarrival-jitter estimate (RFC 3550 §6.4.1) that feeds this direction's quality report.
    ///
    /// Returns `Err` for a datagram dropped before the latch — too short, unkeyed, or failing SRTP
    /// authentication — which the caller counts as dropped. Otherwise the latch's verdict: [`ReplyLatch::Reject`] when `latch` is set and the packet comes from a new source that
    /// cannot prove it is the latched stream: it was dropped before the tee, the interception tap, the
    /// relay and the decode, and the caller must not count it as activity. Otherwise
    /// [`ReplyLatch::Accept`], carrying the address the reverse direction should reply to when the
    /// latch has one (docs/security-and-nat.md §4 layer 3). A failed-auth SRTP packet never reaches
    /// the latch at all.
    fn handle(
        &mut self,
        data: &[u8],
        source: SocketAddr,
        latch: bool,
        arrival_micros: u64,
        leg_meta: LegMeta<'_>,
        // The far-end reference for this direction's echo canceller: the *opposite* direction's egress
        // ring (the PCM the engine sent toward this party). Handed in by [`MediaCall::process`] so the
        // cross-direction read needs no `Arc<Mutex>` over leg state. `None` when the leg has no AEC.
        echo_reference: Option<&mut EchoReference>,
        out: &mut Vec<Outbound>,
        events: &mut Vec<Event>,
    ) -> Result<ReplyLatch, Dropped> {
        if data.len() < 2 {
            return Err(Dropped::Malformed);
        }
        // A DTLS leg whose handshake has not keyed it yet: drop, never interpret. Decoding SRTP as
        // plaintext would emit noise at the peer, and forwarding it verbatim would leak the encrypted
        // stream to a party that never negotiated it (docs/security-and-nat.md §4).
        if self.secure_pending {
            return Err(Dropped::Unkeyed);
        }
        // Secure ingress (SDES-SRTP): decrypt before anything else, so the tee / relay / RFC 5761
        // demux / decode all operate on plaintext. SecureLeg auto-demuxes SRTP vs SRTCP. A failed
        // unprotect (bad auth / replay / wrong key) drops the datagram — never forward garbage — and
        // (crucially) before the reply latch, so an inauthentic packet never reaches it.
        let decrypted;
        let data: &[u8] = if let Some(leg) = self.secure_ingress.as_ref() {
            let mut plain = Vec::new();
            let Ok(mut guard) = leg.lock() else {
                return Err(Dropped::Unkeyed);
            };
            if let Err(error) = guard.unprotect(data, &mut plain) {
                // A datagram that is not SRTP at all (a NAT keepalive on the media port) is
                // malformed, not a key mismatch: it must not take the flow's authentication
                // warning ahead of a real one.
                return Err(match Refusal::of_unprotect(&error) {
                    Some(Refusal::NotSrtp) => Dropped::Malformed,
                    _ => Dropped::NotAuthenticated,
                });
            }
            drop(guard);
            decrypted = plain;
            &decrypted
        } else {
            data
        };
        // Layer 3, the SSRC-consistent reply latch (docs/security-and-nat.md §4 layer 3; RFC 3550 §8):
        // after the decrypt, so only an authenticated packet reaches it, and before the tee, the tap,
        // the relay and the decode below, so a packet it rejects is dropped outright rather than
        // merely kept from moving the reply, exactly as the datapath's `Forward` path drops it.
        let admitted = self.admit_to_reply_latch(latch, source, data, arrival_micros);
        if admitted == ReplyLatch::Reject {
            return Ok(admitted);
        }
        // SIPREC raw tee (RFC 7866 §6): copy the original ingress RTP/RTCP/DTMF byte-for-byte to each
        // subscriber's SRS before any transcode/relay. The SRS records the leg's *actual* media in its
        // negotiated codec — independent of hold/mute/transcode on the A↔B path.
        self.tee_raw(data, out);

        // Lawful-interception content (ETSI TS 103 221-2 X3). Placed **here** for two reasons that
        // are both defects if got wrong:
        //   * it is after the decrypt rebinding above, so a secure leg delivers plaintext RTP the
        //     agency can actually decode rather than ciphertext it has no key for;
        //   * it is after the `secure_pending` drop and the failed-`unprotect` drop, so a forged or
        //     replayed packet — which the engine refuses to relay — is never presented to the agency
        //     as the target's media.
        // It is also before the `relay_only` early return below, so an intercepted plain relay is
        // covered without being forced into a transcode. RTCP is filtered inside the tap (a PDU
        // declares payload format 8, "RTP packet").
        self.settle_join_boundary();
        self.deliver_x3_ingress(source, data);
        // A tee's or a recording's copy, taken off the bridge while this call is held (RTCP is not audio).
        if !self.plain_taps.is_empty()
            && !(64..=95).contains(&(data[1] & 0x7f))
            && self.plain_taps.offer_except(data, self.heard_taps())
        {
            self.plain_taps.prune_closed();
        }
        // The pcap capture a crypto bridge fed before this call was held: the same plaintext, RTCP
        // included, with the facts the capture needs to write it truthfully.
        if self.plain_taps.capturing()
            && self.plain_taps.offer_capture(
                crate::plain_tap::BridgeHop::Ingress,
                self.ingress_endpoint,
                source,
                data,
            )
        {
            self.plain_taps.prune_closed();
        }
        if let Some(capture) = &self.capture {
            // The spool capture: decrypted and authenticated like the tap above, RTCP included.
            if let Some(tap) = &capture.ingress {
                tap.offer(source, arrival_micros, data, self.telephone_event_in);
            }
        }

        // Telemetry: the party's RTCP, as plaintext, for the HEP export. A leg carried here never
        // passes the datapath's own relay tap, so without this a secure, transcoded or locally
        // answered leg would export no RTCP at all. Accepted packets only, like the relay tap.
        if (64..=95).contains(&(data[1] & 0x7f)) {
            ObservedRtcp::offer(
                self.rtcp_tap.as_ref(),
                self.ingress_endpoint,
                source,
                self.egress_dst,
                data,
            );
            // RTCP APP parts (a client's floor control in its audio RTCP, 3GPP TS 24.380 §8) go to
            // the controller. The compound is then relayed exactly as before: this reads it, it
            // does not consume it.
            surface_app_packets(
                AppScope::Call(leg_meta.call_id),
                leg_meta.near_tag,
                RtcpAppStream::Audio,
                data,
                &mut 0,
                &mut 0,
                |event| events.push(event),
            );
        }

        // Relay-only (promoted passthrough): forward the ingress RTP verbatim to the peer — no
        // decode/encode. (The raw tee above already copied it to any subscriber, regardless of
        // `blocked`, so the SRS still records a held leg — RFC 7866 §6.) `blocked` suppresses the
        // peer-bound forward so block/unblock still works after promotion.
        if self.relay_only {
            // `block DTMF` on a plain relay: drop the verbatim forward of this leg's RFC 4733
            // telephone-event PT (still detect + emit the event for the controller), but keep RTCP
            // and ordinary RTP flowing. Only the RTP demux applies (RTCP PT 64..=95 is not DTMF).
            if self.dtmf_blocked {
                let packet_type = data[1] & 0x7f; // RTP payload type = low 7 bits of byte 1
                let is_rtcp = (64..=95).contains(&packet_type);
                if !is_rtcp && Some(packet_type) == self.telephone_event_in {
                    // Detect + emit the event so the controller still sees the digit (observability),
                    // then drop the packet — the peer never hears the tone. A malformed telephone-event
                    // still drops (never forward a blocked DTMF PT).
                    if let Ok(parsed) = RtpPacket::parse(data) {
                        if let Ok(presses) = self.dtmf.on_packet(parsed.timestamp, parsed.payload) {
                            for event in presses {
                                events.push(Event::Dtmf {
                                    call_id: leg_meta.call_id.to_string(),
                                    from_tag: leg_meta.from_tag.to_string(),
                                    to_tag: leg_meta.to_tag.map(str::to_string),
                                    conference_id: None,
                                    digit: event.digit.to_string(),
                                    duration_ms: u32::from(event.duration) / 8,
                                    volume: -i32::from(event.volume),
                                    source: None,
                                });
                            }
                        }
                    }
                    return Ok(admitted);
                }
            }
            if !self.blocked {
                let copy = self.relayed_copy(data);
                self.capture_sent(&copy, self.egress_dst, false);
                out.push(Outbound {
                    endpoint: self.egress_endpoint,
                    dst: self.egress_dst,
                    data: copy,
                });
                // The packet is on its way, exactly as it arrived. Only now is a copy decoded for
                // the sinks, so nothing the decode does can reach the forward above.
                self.feed_relay_sinks(data, arrival_micros, leg_meta);
            }
            // A promoted-passthrough leg latches the reply symmetrically too; `admitted` says where.
            return Ok(admitted);
        }

        // RFC 5761 demux: payload-type byte 64..=95 marks RTCP — relay it (re-encrypting toward a
        // secure egress), untranscoded apart from the report sender SSRC. RTCP carries no per-stream
        // SSRC at the latch offset, so it never aims the reply; the latch above admitted it only from
        // the latched source, or from anywhere before a stream was latched.
        let packet_type = data[1] & 0x7f;
        if (64..=95).contains(&packet_type) {
            // This direction re-originates RTP under `egress_ssrc`, so the party on the other end has
            // never seen the far party's SSRC. Relaying its reports verbatim would have the media and
            // the reports about that media arrive under two different source identities — which RFC
            // 3550 §6.4.1 makes consequential rather than cosmetic, because LSR is defined per source
            // SSRC: a conforming receiver files the relayed SR under a source it gets no RTP from, and
            // reports `LSR = 0` for the stream it does get, leaving the engine's passive round-trip
            // estimate uncomputable and a passive monitor unable to correlate the leg at all.
            //
            // Rewritten into a reused scratch buffer, so the relay stays allocation-free on a path
            // that also carries the (rare, ~5 s) RTCP of every call.
            self.rtcp_scratch.clear();
            self.rtcp_scratch.extend_from_slice(data);
            // Malformed, truncated, or carrying no report to rewrite (SDES/BYE/APP): the rewrite left
            // it exactly as it arrived rather than risk a half-edited datagram on the wire.
            siphon_rtp_media::rtcp::rewrite_report_sender_ssrc(
                &mut self.rtcp_scratch,
                self.egress_ssrc,
            );
            let mut scratch = std::mem::take(&mut self.rtcp_scratch);
            if let Some(commit) = self.place_report(&mut scratch) {
                let index = out.len();
                self.push_egress(&scratch, out);
                // RFC 3550 §6.4.1: the totals are of what was sent, so they wait for the send.
                if out.len() > index {
                    self.queue_report(index, commit);
                }
            }
            self.rtcp_scratch = scratch;
            return Ok(admitted);
        }

        let Ok(parsed) = RtpPacket::parse(data) else {
            return Ok(admitted); // malformed RTP — drop (never forward garbage)
        };
        // The authenticated stream's SSRC (RFC 3550 §5.1).
        let stream_ssrc = parsed.ssrc;

        // Fold this RTP packet into the per-direction reception statistics (RFC 3550 §6.4.1): SSRC +
        // sequence for the sequence-gap loss, RTP timestamp + arrival for interarrival jitter. Counts
        // audio *and* RFC 4733 telephone-events (they share the audio SSRC + sequence space). O(1),
        // zero-alloc — the ~5 s quality tick reads the accumulated estimate, never the per-packet path.
        self.ingress
            .on_rtp(parsed.ssrc, parsed.sequence, parsed.timestamp);
        self.ingress.observe_arrival(arrival_micros);
        // Audio or a telephone-event, the party is sending: a bot-only regime ends. A pause of a
        // party in DTX is not, and while the bot alone is sent it has no frame of its own (join.rs).
        if self.note_party_ingress(&parsed) {
            return Ok(admitted);
        }

        // RFC 4733 telephone-event: extract a DTMF event and repacketize onto the egress stream.
        if Some(parsed.payload_type) == self.telephone_event_in {
            if let Ok(presses) = self.dtmf.on_packet(parsed.timestamp, parsed.payload) {
                for event in presses {
                    // The sinks on this stream that forward a press (the hosted WebSocket bridge of
                    // a takeover) hear it too, in the event's own clock converted to milliseconds.
                    let duration_ms = u32::from(event.duration) / 8;
                    for sink in &mut self.forks {
                        sink.on_dtmf(event.digit, duration_ms);
                    }
                    events.push(Event::Dtmf {
                        call_id: leg_meta.call_id.to_string(),
                        from_tag: leg_meta.from_tag.to_string(),
                        to_tag: leg_meta.to_tag.map(str::to_string),
                        conference_id: None,
                        digit: event.digit.to_string(),
                        // RTP timestamp units are samples at the 8 kHz telephone-event clock (RFC 4733).
                        duration_ms,
                        volume: -i32::from(event.volume),
                        source: None,
                    });
                }
            }
            // `block DTMF`: still detect + emit the event above (the controller sees the digit), but
            // do not relay it to the peer — the far side never hears the tone. v1 = drop mode.
            // A comfort-idle single-leg leg (`comfort.is_some()`) also never relays: it faces the
            // caller on both directions, so repacketizing the event onto this egress would echo the
            // caller's own DTMF tone back to it. The `Event::Dtmf` above still fired.
            if !self.dtmf_blocked && self.comfort.is_none() && self.split.is_none() {
                self.relay_telephone_event(&parsed, out);
            }
            return Ok(admitted);
        }

        if self.refuses_payload_type(parsed.payload_type) {
            return Ok(admitted);
        }
        if self.blocked {
            return Ok(admitted);
        }
        // Decode → fold to mono → (noise suppression) → echo cancel → record/fork → (silence) →
        // resample → encode → transmit, on this direction's preallocated decode scratch. The buffer is
        // moved out of `self` for the frame so the pipeline below can borrow `self` mutably, and put
        // back before returning — a pointer swap, not a copy.
        let mut scratch = std::mem::take(&mut self.decode_scratch);
        self.transcode_frame(
            &mut scratch,
            &parsed,
            (stream_ssrc, arrival_micros),
            echo_reference,
            leg_meta,
            out,
            events,
        );
        self.decode_scratch = scratch;
        Ok(admitted)
    }

    /// Run the record-tone ("voicemail beep") detector over one decoded ingress frame and, on a
    /// confirmed tone, emit the leg's single [`Event::BeepDetected`].
    ///
    /// The detector is **taken** when it fires: that is the once-per-leg latch (the controller never
    /// has to de-duplicate) and it frees the STFT state for the rest of the call. A rejected
    /// candidate is logged at `debug` with the rule that dropped it, so an operator chasing a false
    /// negative can see the tone was heard and why it did not qualify. A no-op on a leg that was not
    /// armed, or whose codec rate the detector does not support.
    fn detect_record_tone(
        &mut self,
        decoded: &[i16],
        leg_meta: LegMeta<'_>,
        events: &mut Vec<Event>,
    ) {
        let Some(detector) = self.beep_detector.as_mut() else {
            return;
        };
        match detector.process(decoded) {
            ToneOutcome::Detected(detection) => {
                tracing::info!(
                    target: "siphon_rtp::media",
                    call_id = leg_meta.call_id,
                    from_tag = leg_meta.near_tag,
                    frequency_hz = detection.frequency_hz,
                    duration_ms = detection.duration_ms,
                    offset_ms = detection.start_offset_ms,
                    "answering-machine record tone detected on this leg"
                );
                events.push(Event::BeepDetected {
                    call_id: leg_meta.call_id.to_string(),
                    from_tag: leg_meta.near_tag.to_string(),
                    to_tag: leg_meta.far_tag.map(str::to_string),
                    frequency_hz: detection.frequency_hz,
                    duration_ms: detection.duration_ms,
                    offset_ms: detection.start_offset_ms,
                });
                self.beep_detector = None;
            }
            ToneOutcome::Rejected {
                frequency_hz,
                duration_ms,
                reason,
            } => {
                tracing::debug!(
                    target: "siphon_rtp::media",
                    call_id = leg_meta.call_id,
                    from_tag = leg_meta.near_tag,
                    frequency_hz,
                    duration_ms,
                    reason = ?reason,
                    "tone heard on this leg but not reported as a record tone"
                );
            }
            ToneOutcome::Idle | ToneOutcome::Tracking { .. } => {}
        }
    }

    /// The decode → fold → NS → AEC → record/fork → resample → repacketize tail of
    /// [`Direction::handle`], run on `scratch` — this direction's preallocated decode buffer, handed in
    /// so it is not borrowed from `self` while the rest of the pipeline needs `&mut self`.
    ///
    /// `scratch` is [`MAX_PCM`] long, sized for the largest **interleaved** frame any codec produces
    /// (48 kHz × 120 ms × 2 channels), so a 60 ms or 120 ms Opus packet decodes instead of being
    /// rejected with `OutputTooSmall`. A decode failure is logged and counted, never swallowed.
    #[allow(clippy::too_many_arguments)]
    fn transcode_frame(
        &mut self,
        scratch: &mut [i16],
        parsed: &RtpPacket<'_>,
        (stream_ssrc, arrival_micros): (u32, u64),
        echo_reference: Option<&mut EchoReference>,
        leg_meta: LegMeta<'_>,
        out: &mut Vec<Outbound>,
        events: &mut Vec<Event>,
    ) {
        // Several sources interleaved on this stream (RFC 3550 §8) are decoded apart and mixed on the
        // RTP timeline; every ordinary stream pays one comparison here and takes the path below.
        if self
            .source_mix
            .as_mut()
            .is_some_and(|mix| mix.mixes(stream_ssrc))
        {
            self.transcode_mixed(
                scratch,
                parsed,
                (stream_ssrc, arrival_micros),
                echo_reference,
                leg_meta,
                out,
                events,
            );
            return;
        }
        let decoded = scratch;
        let samples = match self.ingress.decode_at(&mut *self.decoder, parsed, decoded) {
            Ok(samples) => samples,
            Err(error) => {
                self.note_undecodable(&error, parsed, stream_ssrc);
                return;
            }
        };
        // Every frame of this payload was already decoded from an earlier one that carried it again
        // (EVS `max-red`): nothing to play, record or forward, and nothing for the clock to follow.
        let skipped_ticks = self.decoder.last_skipped_ticks();
        if samples == 0 && skipped_ticks > 0 {
            return;
        }
        // A multi-channel decoder (a stereo Opus ingress — RFC 7587 §6.1 `sprop-stereo=1`) hands back
        // interleaved PCM; the whole media path below is single-channel, so fold it here, once, at the
        // codec boundary. A no-op for every mono codec (`ingress_channels == 1`), and driven by the
        // channel count rather than the codec's identity — see the channel contract in
        // `siphon_rtp_codec`.
        let samples =
            siphon_rtp_codec::downmix_to_mono(&mut decoded[..samples], self.ingress_channels);
        // How much of the sender's clock passed with no packet before this one (DTX, loss). Taken
        // before any early return below so the ingress clock always follows the stream; spent on the
        // egress clock only where this frame is actually re-encoded.
        let carried_gap = self.advance_ingress_clock(
            stream_ssrc,
            parsed.timestamp.wrapping_add(skipped_ticks),
            samples,
        );
        self.transcode_decoded(
            decoded,
            (samples, carried_gap),
            parsed.marker,
            echo_reference,
            leg_meta,
            out,
            events,
        );
    }

    /// Re-frame decoded egress-domain PCM to this direction's egress `ptime` and emit one RTP packet
    /// per full egress frame. The accumulator (preallocated) buffers a partial frame across ingress
    /// packets, so a small ingress frame waits for a full egress frame and a large one emits several —
    /// each with sequence +1 (RFC 3550 §5.1) and timestamp +`egress_timestamp_increment` (in the RTP
    /// clock, RFC 3551 §4.5.2), advanced by [`Direction::emit_pcm`].
    pub(super) fn repacketize(
        &mut self,
        egress_pcm: &[i16],
        ingress_marker: bool,
        out: &mut Vec<Outbound>,
    ) {
        // RFC 3550 §5.1: the marker flags the first packet of a talkspurt. Carry the sender's talkspurt
        // boundary to the *first* egress packet that follows (repacketization means one ingress packet
        // maps to zero-or-many egress packets), rather than stamping every egress packet with it.
        if ingress_marker {
            self.pending_marker = true;
        }
        // No egress framing (degenerate frame size 0): emit the chunk as one packet, unchanged.
        if self.repacketizer.frame_samples() == 0 {
            let marker = std::mem::take(&mut self.pending_marker);
            self.emit_pcm(egress_pcm, marker, out);
            return;
        }
        self.repacketizer.push(egress_pcm);
        // Drain into the preallocated egress frame — exactly one encoder frame long, so the drain
        // neither allocates nor zeroes per packet. Moved out of `self` for the loop (a pointer swap) so
        // `emit_pcm` can borrow `self` mutably, and put back after.
        let mut frame = std::mem::take(&mut self.egress_scratch);
        while let Some(count) = self.repacketizer.next_frame(&mut frame) {
            let marker = std::mem::take(&mut self.pending_marker);
            self.emit_pcm(&frame[..count], marker, out);
        }
        self.egress_scratch = frame;
    }

    /// Append one egress datagram toward this direction's peer, encrypting it (SRTP/SRTCP, auto-
    /// demuxed by [`SecureLeg`]) first when the egress faces a secure peer. `plaintext` is a complete
    /// RTP or RTCP packet; on a plaintext leg it is forwarded verbatim. A failed protect drops it.
    fn push_egress(&self, plaintext: &[u8], out: &mut Vec<Outbound>) {
        // Unkeyed secure peer: emit nothing rather than send it cleartext. This is the one choke point
        // every egress datagram passes through — transcode, injected prompt, comfort noise, relayed
        // telephone-event and echo reflect alike — so the guard cannot be bypassed by a new caller.
        if self.secure_pending || self.awaiting_ice {
            return;
        }
        // The direction withholds media, never RTCP: "RTCP is still sent and received for sendonly,
        // recvonly, and inactive streams" (RFC 3264 §5.1; RFC 3550 §6 reports flow both ways).
        if !self.peer_receives && !siphon_rtp_srtp::leg::is_rtcp(plaintext) {
            return;
        }
        if self.rtcp_has_no_place(plaintext) {
            return;
        }
        let data = if let Some(leg) = self.secure_egress.as_ref() {
            let Ok(mut guard) = leg.lock() else { return };
            // Sealed into the leg's own reusable buffer; the one allocation left is the datagram's
            // owned bytes, exactly what a plaintext leg pays.
            match guard.protect_buffered(plaintext) {
                Ok(sealed) => Bytes::copy_from_slice(sealed),
                Err(error) => {
                    crate::egress_track::log_protect_failure(
                        &error,
                        "media-pipeline",
                        guard.reuse_refusals(),
                    );
                    return;
                }
            }
        } else {
            Bytes::copy_from_slice(plaintext)
        };
        // Lawful interception of a single-leg call's egress, on the plaintext just sent.
        if !self.x3_egress.is_empty() {
            self.x3_egress.deliver_egress(self.egress_dst, plaintext);
        }
        self.deliver_x3_toward(plaintext);
        let (endpoint, dst, on_rtcp_port) = match self.rtcp_out {
            Some((endpoint, dst)) if (64..=95).contains(&(plaintext[1] & 0x7f)) => {
                (endpoint, dst, true)
            }
            _ => (self.egress_endpoint, self.egress_dst, false),
        };
        self.capture_sent(plaintext, dst, on_rtcp_port);
        out.push(Outbound {
            endpoint,
            dst,
            data,
        });
    }

    /// Encode one frame of egress PCM and append the resulting RTP packet to `out`, advancing this
    /// direction's egress sequence/timestamp. Shared by the transcode path ([`Direction::handle`])
    /// and the echo path ([`Direction::echo_into`]); `pcm` must already be at the egress codec's rate.
    fn emit_pcm(&mut self, pcm: &[i16], marker: bool, out: &mut Vec<Outbound>) {
        // An overlay rides whatever the egress is already carrying, so it is mixed in here, before
        // the reference capture and the encode — the party's echo canceller must reference what the
        // party actually hears, overlay included. The scratch is moved out for the frame (a pointer
        // swap) so the blend can borrow `self` mutably, and put back before returning.
        let mut scratch = std::mem::take(&mut self.overlay_scratch);
        let pcm = self.blend_overlays(pcm, &mut scratch);
        // This is the packet-driven egress clock; the playout tick reads the counter to decide
        // whether an overlay still needs a frame of its own this tick.
        self.transcode_frames_since_tick = self.transcode_frames_since_tick.saturating_add(1);
        // Capture the egress PCM as the far-end reference for the *opposite* direction's echo canceller
        // (present iff that direction cancels): this is exactly what the engine sends toward this party,
        // whose echo the reverse direction cancels off that party's uplink. Whatever the egress source
        // — transcode, injected prompt, or echo-test reflect — it is what the party hears.
        if let Some(reference) = self.echo_reference.as_mut() {
            reference.push(pcm);
        }
        // The egress tap reads the same frame for the same reason: it is what the party hears.
        for tap in &mut self.egress_taps {
            tap.write_pcm(pcm);
        }
        let mut payload = [0u8; MAX_RTP];
        let encoded = self.encoder.encode(pcm, &mut payload);
        self.overlay_scratch = scratch;
        let Ok(payload_len) = encoded else {
            return;
        };
        // An encoder that produced nothing is a codec in discontinuous transmission (G.729 Annex B)
        // saying this frame need not be sent. Emitting an RTP packet with an empty payload instead
        // would defeat the saving and give the peer a frame it cannot classify — the gap is the
        // point. The timestamp still advances, because it is a sampling instant and the audio
        // happened whether or not it was sent; the sequence number does not, because a frame the
        // sender chose to skip is not one the network lost and counting it as loss would corrupt
        // the peer's RFC 3550 §6.4.1 reception report.
        if payload_len == 0 {
            self.egress_timestamp = self
                .egress_timestamp
                .wrapping_add(self.egress_timestamp_increment);
            return;
        }
        let header = RtpHeader {
            marker,
            payload_type: self.egress_payload_type,
            sequence: self.egress_sequence,
            timestamp: self.egress_timestamp,
            ssrc: self.egress_ssrc,
        };
        let mut buffer = [0u8; MAX_RTP];
        if let Ok(total) = write_packet(&header, &payload[..payload_len], &mut buffer) {
            self.push_egress(&buffer[..total], out);
            self.advance_egress_sequence();
            self.egress_timestamp = self
                .egress_timestamp
                .wrapping_add(self.egress_timestamp_increment);
        }
    }

    /// Offer one authenticated datagram to this direction's reply latch when the call latches
    /// (docs/security-and-nat.md §4 layer 3); a call that does not latch accepts it and aims nothing.
    /// A rejection is logged by [`MediaCall::process`], which both callers return through.
    fn admit_to_reply_latch(
        &mut self,
        latch: bool,
        source: SocketAddr,
        data: &[u8],
        arrival_micros: u64,
    ) -> ReplyLatch {
        if !latch {
            return ReplyLatch::Accept(None);
        }
        self.source_latch
            .admit(source, rtp_media_ssrc(data), arrival_micros)
    }

    /// Echo this direction's ingress audio straight back to the party that sent it (the classic echo
    /// test). `self` decodes the ingress (its decoder faces the sending party); `egress` is the
    /// direction whose egress faces that same party, used to re-encode + transmit the audio home.
    ///
    /// RFC 4733 telephone-events are still detected and emitted as [`Event::Dtmf`] (so the SBC can end
    /// the test on `#`) but are not echoed; RTCP is ignored. Both directions carry the party's single
    /// negotiated codec, so no resampling is needed — the decoded PCM feeds the egress encoder directly.
    ///
    /// Decides the reply latch before anything is reflected and returns its verdict, exactly as
    /// [`Direction::handle`] does.
    fn echo_into(
        &mut self,
        egress: &mut Direction,
        data: &[u8],
        source: SocketAddr,
        latch: bool,
        arrival_micros: u64,
        leg_meta: LegMeta<'_>,
        out: &mut Vec<Outbound>,
        events: &mut Vec<Event>,
    ) -> ReplyLatch {
        if data.len() < 2 {
            return ReplyLatch::Accept(None);
        }
        let admitted = self.admit_to_reply_latch(latch, source, data, arrival_micros);
        if admitted == ReplyLatch::Reject {
            return admitted;
        }
        // RFC 5761 demux: ignore RTCP on the echo path (nothing to reflect).
        let packet_type = data[1] & 0x7f;
        if (64..=95).contains(&packet_type) {
            return admitted;
        }
        let Ok(parsed) = RtpPacket::parse(data) else {
            return admitted;
        };
        let stream_ssrc = parsed.ssrc;
        // Detect DTMF so the caller can end the echo test on a digit; do not echo the tone itself.
        if Some(parsed.payload_type) == self.telephone_event_in {
            if let Ok(presses) = self.dtmf.on_packet(parsed.timestamp, parsed.payload) {
                for event in presses {
                    events.push(Event::Dtmf {
                        call_id: leg_meta.call_id.to_string(),
                        from_tag: leg_meta.from_tag.to_string(),
                        to_tag: leg_meta.to_tag.map(str::to_string),
                        conference_id: None,
                        digit: event.digit.to_string(),
                        duration_ms: u32::from(event.duration) / 8,
                        volume: -i32::from(event.volume),
                        source: None,
                    });
                }
            }
            return admitted;
        }
        if self.refuses_payload_type(parsed.payload_type) {
            return admitted;
        }
        // The same preallocated decode scratch `handle` uses (`egress` is a different `Direction`, so no
        // move out of `self` is needed here — the borrows are already disjoint).
        let channels = self.ingress_channels;
        let samples =
            match self
                .ingress
                .decode_at(&mut *self.decoder, &parsed, &mut self.decode_scratch)
            {
                Ok(samples) => samples,
                Err(error) => {
                    self.decode_errors += 1;
                    if self.decode_errors == 1 {
                        tracing::error!(
                            target: "siphon_rtp::media",
                            %error,
                            payload_type = parsed.payload_type,
                            payload_len = parsed.payload.len(),
                            ssrc = stream_ssrc,
                            "echo-path ingress frame failed to decode — audio dropped \
                             (further failures at debug)"
                        );
                    } else {
                        tracing::debug!(
                            target: "siphon_rtp::media",
                            %error,
                            decode_errors = self.decode_errors,
                            "echo-path ingress frame failed to decode — audio dropped"
                        );
                    }
                    return admitted;
                }
            };
        // a payload whose frames an earlier one carried again has nothing new to reflect
        if samples == 0 && self.decoder.last_skipped_ticks() > 0 {
            return admitted;
        }
        // Same single fold at the codec boundary as `handle` — the echo reflect re-encodes mono PCM.
        let samples =
            siphon_rtp_codec::downmix_to_mono(&mut self.decode_scratch[..samples], channels);
        // An armed leg keeps listening under the `echo` verb too: the decoded ingress is the same
        // audio `handle` would have judged, so arming a leg and then putting the call in echo mode
        // must not silently stop the detector.
        let mut decoded = std::mem::take(&mut self.decode_scratch);
        self.detect_record_tone(&decoded[..samples], leg_meta, events);
        self.detect_fax_tone(&decoded[..samples], leg_meta, events);
        egress.emit_pcm(&decoded[..samples], parsed.marker, out);
        std::mem::swap(&mut self.decode_scratch, &mut decoded);
        admitted
    }

    /// Whether `payload_type` is an audio payload type this direction's decoder does not take
    /// (`ingress_audio_payload_type`), counting the refusal.
    fn refuses_payload_type(&mut self, payload_type: u8) -> bool {
        match self.ingress_audio_payload_type {
            Some(expected) if expected != payload_type => {
                self.ingress_payload_refused += 1;
                true
            }
            _ => false,
        }
    }

    /// Repacketize a telephone-event onto the egress stream: keep the event's RTP timestamp (RFC 4733
    /// holds it constant across the event), but stamp the engine's egress SSRC and sequence so the
    /// receiving party sees a coherent stream. The egress telephone-event payload type is used.
    fn relay_telephone_event(&mut self, parsed: &RtpPacket<'_>, out: &mut Vec<Outbound>) {
        let Some(payload_type) = self.telephone_event_out else {
            return; // the receiving party did not negotiate telephone-event — drop (event already emitted)
        };
        let header = RtpHeader {
            marker: parsed.marker,
            payload_type,
            sequence: self.egress_sequence,
            timestamp: parsed.timestamp,
            ssrc: self.egress_ssrc,
        };
        let mut buffer = [0u8; MAX_RTP];
        if let Ok(total) = write_packet(&header, parsed.payload, &mut buffer) {
            self.push_egress(&buffer[..total], out);
            self.advance_egress_sequence();
        }
    }
}

/// Metadata threaded into [`Direction::handle`] so an event extracted from the media names its call
/// and its leg.
///
/// `call_id` / `from_tag` / `to_tag` are the **call**'s identity — the triple [`Event::Dtmf`] has
/// always carried (the call's offerer tag, whichever direction the digit arrived on), kept as-is so
/// that wire shape does not change. `near_tag` / `far_tag` are the **leg**'s: the party this
/// direction decodes and the party on the other side, so an event about one leg's audio
/// ([`Event::BeepDetected`]) can name the leg it heard — the same sender/receiver convention
/// `text_pipeline` uses for [`Event::Text`].
#[derive(Clone, Copy)]
struct LegMeta<'a> {
    call_id: &'a str,
    from_tag: &'a str,
    to_tag: Option<&'a str>,
    /// Tag of the party whose audio this direction decodes.
    near_tag: &'a str,
    /// Tag of the party on the far side of this direction, when the call has one.
    far_tag: Option<&'a str>,
}

/// A media-processing call: two directions plus the call identity for event correlation.
///
/// `process` is pure and synchronous — feed it a redirected datagram, collect the datagrams to send
/// and DTMF events to emit. The async actor (`run_media_call`) wraps it with the datapath I/O.
pub struct MediaCall {
    /// Where each party is observed to send from, shared with [`MediaRegistry`] so the call record
    /// can report the address the pipeline actually replies to rather than the signalled one.
    /// `None` outside the registry (unit tests build a bare `MediaCall`).
    observed: Option<Arc<DashMap<EndpointId, SocketAddr>>>,
    call_id: String,
    from_tag: String,
    to_tag: Option<String>,
    /// Media from party A toward party B.
    a_to_b: Direction,
    /// Media from party B toward party A.
    b_to_a: Direction,
    /// Latch each party's observed source so the reverse direction replies symmetrically (RFC 3550):
    /// party A's (the `a_to_b` ingress) and party B's (the `b_to_a` ingress), apart so one hop of a
    /// call can be `asymmetric` while the other still learns.
    latch: (bool, bool),
    /// Echo-test mode: reflect each party's ingress audio straight back to itself instead of
    /// forwarding it to the peer ([`MediaControl::Echo`]). Off for normal calls.
    echo: bool,
    /// Companion (non-muxed) RTCP relays, for a secure-transcode leg whose RTCP rides its own port
    /// (RFC 5761). Empty for a muxed call — muxed RTCP is (de)crypted/relayed inside [`Direction::handle`].
    rtcp: Vec<RtcpRelay>,
    /// An active raw-RTP pcap capture (`MediaControl::StartRecording`). Each accepted ingress datagram
    /// on either RTP leg is copied byte-for-byte to the sink; the engine owns the drain task that
    /// frames + streams it to disk. `None` unless recording — the actor's per-packet cost is one
    /// bounded `try_send` per captured packet, and dropping under backpressure keeps recording from
    /// ever stalling the media path.
    capture: Option<PcapCapture>,
    /// The owning controller's `rtcp_app` queue, for APP packets read out of either party's audio
    /// RTCP. `None` outside the engine (unit tests build a bare `MediaCall`).
    app_events: Option<AppEventQueue>,
    /// The traffic of the party whose endpoint this call borrows from a data-only call's association,
    /// counted by the actor ([`actor`]) because the endpoint's own counters are the whole association's.
    borrowed_traffic: Option<(EndpointId, Arc<crate::leg_traffic::LegTraffic>)>,
    /// The parties whose DTLS handshake has not keyed their leg yet ([`dtls_keys`]).
    awaited_keys: dtls_keys::AwaitedKeys,
}

/// The sink + per-leg engine-local addresses for an active raw-RTP pcap capture. The local address
/// is the synthetic destination stamped in the captured frame's 5-tuple (the engine socket the
/// datagram arrived on), so the pcap dissects as `peer → engine`.
pub struct PcapCapture {
    /// The bounded channel the accepted ingress datagrams are streamed to (drained by the engine).
    pub sender: flume::Sender<CapturedPacket>,
    /// Engine-local address of leg A's ingress endpoint (capture destination for A's packets).
    pub a_local: SocketAddr,
    /// Engine-local address of leg B's ingress endpoint (capture destination for B's packets).
    pub b_local: SocketAddr,
}

impl MediaCall {
    /// Whether this actor learns each party's source, A's then B's (tests: what a rebuild installed).
    #[cfg(test)]
    pub(crate) fn learns_sources(&self) -> (bool, bool) {
        self.latch
    }

    /// Set each party's learning apart: A's, then B's. A party that does not learn replies to its
    /// signalled address only (an `asymmetric` leg), while the other keeps the posture it was built
    /// with.
    #[must_use]
    pub fn with_leg_latch(mut self, near: bool, far: bool) -> Self {
        self.latch = (near, far);
        self
    }

    /// Deliver the RTCP APP packets of either party's audio RTCP to `queue`.
    #[must_use]
    pub fn with_app_events(mut self, queue: Option<AppEventQueue>) -> Self {
        self.app_events = queue;
        self
    }

    /// Install the call's shared SDES-SRTP leg for a **secure + transcoding** topology: the *far*
    /// party (B) is the secure (`RTP/SAVP`) peer, A is plaintext. The A→B egress is encrypted and the
    /// B→A ingress is decrypted against the one shared [`SecureLeg`] (single-owner actor ⇒ the `Mutex`
    /// is uncontended). RTCP rides the same leg (SecureLeg auto-demuxes SRTCP).
    #[must_use]
    pub fn with_far_secure_leg(mut self, leg: Arc<Mutex<SecureLeg>>) -> Self {
        self.a_to_b.secure_egress = Some(leg.clone());
        self.b_to_a.secure_ingress = Some(leg);
        self
    }

    /// Publish this call's latched sources into `observed`, keyed by the *ingress* endpoint of the
    /// party they belong to.
    ///
    /// The pipeline has always steered its own egress correctly; what it could not do was say so.
    /// `Engine::observed_remote` reads the datapath's latch, which is never written for a `Redirect`
    /// leg, so every transcoded call reported the party's **signalled** address in its CDR however
    /// far the media had moved. A leg whose audio is crossing somewhere the record does not mention
    /// is how a wrong-destination fault stays invisible until someone takes a host capture.
    #[must_use]
    pub fn observing(mut self, observed: Arc<DashMap<EndpointId, SocketAddr>>) -> Self {
        self.observed = Some(observed);
        self
    }

    /// Record where a party is observed to send from, for the call record. A no-op when the call was
    /// built outside the registry, and written only on a change so the per-packet path does not
    /// touch the shared map in the steady state.
    fn note_observed(&self, endpoint: EndpointId, source: SocketAddr) {
        if let Some(observed) = &self.observed {
            if observed.get(&endpoint).map(|seen| *seen) != Some(source) {
                observed.insert(endpoint, source);
            }
        }
    }

    /// Install **both** parties' SDES-SRTP legs for a secure↔secure transcoding call
    /// (`PipelineKind::SrtpTranscryptMedia`).
    ///
    /// Each direction decrypts under the party it faces and encrypts under the party it forwards to,
    /// so the two legs are crossed between the directions: A→B decrypts with A's leg and encrypts
    /// with B's, B→A the mirror. The engine is the cryptographic far side of both parties and
    /// neither key is ever presented to the other, exactly as on the transcrypt bridge — what
    /// differs is that the plaintext between the two transforms reaches the pipeline, which is the
    /// whole point: it is what a recording, a prompt, the DSP and a codec change attach to.
    ///
    /// Distinct from [`MediaCall::with_far_secure_leg`], which puts **one** leg on `a_to_b`'s egress
    /// and `b_to_a`'s ingress because A is plaintext. Using that here would leave A's ingress
    /// undecrypted and A's egress in the clear — the pipeline would decode ciphertext as audio and
    /// answer a secure caller unencrypted.
    #[must_use]
    pub fn with_both_secure_legs(
        mut self,
        near: Arc<Mutex<SecureLeg>>,
        far: Arc<Mutex<SecureLeg>>,
    ) -> Self {
        self.a_to_b.secure_ingress = Some(near.clone());
        self.a_to_b.secure_egress = Some(far.clone());
        self.b_to_a.secure_ingress = Some(far);
        self.b_to_a.secure_egress = Some(near);
        self
    }

    /// Install the **offerer's** SDES-SRTP leg on a two-party call whose callee is plaintext
    /// (`PipelineKind::SrtpOffererMedia`): A→B decrypts what A sends, B→A encrypts what goes back to
    /// A, and B's side stays in the clear. The mirror of [`MediaCall::with_far_secure_leg`].
    #[must_use]
    pub fn with_near_secure_leg(mut self, near: Arc<Mutex<SecureLeg>>) -> Self {
        self.a_to_b.secure_ingress = Some(near.clone());
        self.b_to_a.secure_egress = Some(near);
        self
    }

    /// Mark this call's far (B) leg as **DTLS-keyed-later**: the topology is the same as
    /// [`MediaCall::with_far_secure_leg`], but the [`SecureLeg`] does not exist yet because the DTLS
    /// handshake (RFC 5764) has not completed. Until [`MediaCall::attach_secure_leg`] delivers it,
    /// both directions facing B **drop** media rather than treat SRTP as plaintext — decoding
    /// ciphertext as G.711 would emit noise at the peer and leak keystream-shaped audio, so an unkeyed
    /// secure direction must be inert, not permissive.
    #[must_use]
    pub fn with_far_secure_pending(mut self) -> Self {
        self.a_to_b.secure_pending = true;
        self.b_to_a.secure_pending = true;
        self.awaited_keys.callee = true;
        self
    }

    /// Mark this call's **caller** (A) as DTLS-keyed-later (`PipelineKind::DtlsOffererMedia`): the
    /// topology of [`MediaCall::with_near_secure_leg`], but the handshake (RFC 5764) has not produced
    /// the leg yet. Both directions stay inert until [`MediaCall::attach_caller_secure_leg`] delivers
    /// it, for the reason [`MediaCall::with_far_secure_pending`] gives: A's ingress would otherwise be
    /// decoded as plaintext, and B's audio would reach A in the clear.
    #[must_use]
    pub fn with_caller_secure_pending(mut self) -> Self {
        self.a_to_b.secure_pending = true;
        self.b_to_a.secure_pending = true;
        self.awaited_keys.caller = true;
        self
    }

    /// Install the caller's DTLS-derived [`SecureLeg`] on a two-party call whose callee is plaintext,
    /// on the directions [`MediaCall::with_near_secure_leg`] names — A→B decrypts, B→A encrypts —
    /// and open both, unless the callee's own handshake is still to key its leg
    /// (`PipelineKind::DtlsBothMedia`, see the `dtls_keys` module). A's RTCP rides its muxed RTP port (a DTLS
    /// offerer is refused without `a=rtcp-mux`), so there is no companion relay to key.
    pub fn attach_caller_secure_leg(&mut self, leg: Arc<Mutex<SecureLeg>>) {
        self.a_to_b.secure_ingress = Some(leg.clone());
        self.b_to_a.secure_egress = Some(leg.clone());
        self.key_landed(dtls_keys::KeyedSide::Caller);
        for relay in &mut self.rtcp {
            relay.attach_secure_leg(&leg);
        }
    }

    /// Mark a **single-leg** call's one party as secure, keyed later by the DTLS handshake.
    ///
    /// The single-leg twin of [`MediaCall::with_far_secure_pending`], and it gates the same way:
    /// until the leg arrives, both directions drop rather than treat SRTP as plaintext.
    #[must_use]
    pub fn with_near_secure_pending(mut self) -> Self {
        self.mark_near_secure_pending();
        self
    }

    /// Follow an RFC 8445 selection on `endpoint` (§8.1.1): every direction receiving on it now
    /// accepts only the selected remote's address, and every direction sending from it sends there.
    /// The datapath's own ICE gate already admits only that source; narrowing the pipeline's gate
    /// to match keeps the two in step when the selection moves (an ICE restart, RFC 8445 §9).
    pub fn ice_selected(&mut self, endpoint: EndpointId, remote: SocketAddr) {
        for direction in [&mut self.a_to_b, &mut self.b_to_a] {
            if direction.ingress_endpoint == endpoint {
                direction.accepted_source = SourceFilter::Exact(remote.ip());
            }
            if direction.egress_endpoint == endpoint {
                direction.egress_dst = remote;
                direction.awaiting_ice = false;
            }
        }
        for relay in &mut self.rtcp {
            if relay.ingress_endpoint == endpoint {
                relay.accepted_source = SourceFilter::Exact(remote.ip());
            }
            // A relay that sends toward the selected leg (a plain party's RTCP port carried to a
            // multiplexed ICE leg) follows the pair too: RFC 8445 §8.1.1 sends everything on the
            // component to the selected remote.
            if relay.egress_endpoint == endpoint {
                relay.egress_dst = remote;
            }
        }
        self.note_observed(endpoint, remote);
    }

    /// Hold every direction sending from `endpoint` until [`MediaCall::ice_selected`] names a pair.
    /// Applied before the actor is registered, for the same reason as
    /// [`MediaCall::with_near_secure_pending`]: a control message would race the first tick.
    #[must_use]
    pub fn with_egress_awaiting_ice(mut self, endpoint: EndpointId) -> Self {
        for direction in [&mut self.a_to_b, &mut self.b_to_a] {
            if direction.egress_endpoint == endpoint {
                direction.awaiting_ice = true;
            }
        }
        self
    }

    /// As [`MediaCall::with_near_secure_pending`], on an actor that is already running — the DTLS
    /// case, where the pipeline is promoted before the handshake has produced a key.
    pub fn mark_near_secure_pending(&mut self) {
        self.a_to_b.secure_pending = true;
        self.b_to_a.secure_pending = true;
    }

    /// Install the [`SecureLeg`] for a **single-leg** (`answer_local`) call, where the one party is
    /// the secure side.
    ///
    /// Distinct from [`MediaCall::attach_secure_leg`], which keys the two-leg shape — A plaintext, B
    /// secure — by putting the leg on `a_to_b`'s *egress* and `b_to_a`'s *ingress*. A single-leg call
    /// has no second party: both of its directions face the same caller on the same endpoint, and the
    /// caller is the secure side, so the same direction both decrypts what arrives and encrypts what
    /// leaves. Reusing the two-leg method here would key exactly one half of each direction and leave
    /// an IVR that decrypted the caller and answered it in the clear.
    pub fn attach_near_secure_leg(&mut self, leg: Arc<Mutex<SecureLeg>>) {
        for direction in [&mut self.a_to_b, &mut self.b_to_a] {
            direction.secure_ingress = Some(leg.clone());
            direction.secure_egress = Some(leg.clone());
            direction.secure_pending = false;
        }
        for relay in &mut self.rtcp {
            relay.attach_secure_leg(&leg);
        }
    }

    /// Install the far (B) leg's [`SecureLeg`] once the DTLS handshake has produced it
    /// ([`MediaControl::AttachSecureLeg`]), keying the same two directions
    /// [`MediaCall::with_far_secure_leg`] does and clearing the pending gate so media starts flowing,
    /// unless the caller's own handshake is still to key its leg (see the `dtls_keys` module). Also keys any
    /// companion (non-muxed) RTCP relays, which share the one leg.
    pub fn attach_secure_leg(&mut self, leg: Arc<Mutex<SecureLeg>>) {
        self.a_to_b.secure_egress = Some(leg.clone());
        self.b_to_a.secure_ingress = Some(leg.clone());
        self.key_landed(dtls_keys::KeyedSide::Callee);
        for relay in &mut self.rtcp {
            relay.attach_secure_leg(&leg);
        }
    }

    /// The call's **far-facing** SDES-SRTP leg — so the registry can retain a handle to it after the
    /// actor takes ownership of the `MediaCall`, and read the leg's SRTP rollover for an HA
    /// checkpoint or a renegotiation (RFC 3711 §3.3.1). `None` for a plaintext transcode / relay
    /// call (no secure leg).
    ///
    /// On a secure-transcode (`SrtpMedia`) call the `a_to_b` egress and `b_to_a` ingress share the
    /// one `Arc` (set together by [`MediaCall::with_far_secure_leg`]), so the A→B egress handle is
    /// the whole story. On a secure↔secure (`SrtpTranscryptMedia`) call it is only *half* of it —
    /// the near party has its own leg, read through [`MediaCall::near_secure_leg`]. A caller that
    /// needs both (an HA checkpoint) must take both or refuse; taking this one alone would record a
    /// secure↔secure call as a far-secure one and silently demote the caller to plaintext.
    #[must_use]
    pub fn far_secure_leg(&self) -> Option<Arc<Mutex<SecureLeg>>> {
        self.a_to_b.secure_egress.clone()
    }

    /// The leg on A's *ingress*: the near party's own [`SecureLeg`] on a secure↔secure
    /// (`SrtpTranscryptMedia`) call, put there by [`MediaCall::with_both_secure_legs`].
    ///
    /// `None` on `SrtpMedia` and on a plaintext call, where A is not a secure party. A single-leg
    /// (`answer_local`) DTLS call does end up with a leg here too, but only once its handshake
    /// completes and [`MediaCall::attach_near_secure_leg`] runs — after the registry has read this,
    /// so what the registry retains is the two-leg case alone.
    #[must_use]
    pub fn near_secure_leg(&self) -> Option<Arc<Mutex<SecureLeg>>> {
        self.a_to_b.secure_ingress.clone()
    }

    /// Build a call from its two directions and identity.
    #[must_use]
    pub fn new(
        call_id: impl Into<String>,
        from_tag: impl Into<String>,
        to_tag: Option<String>,
        a_to_b: DirectionConfig,
        b_to_a: DirectionConfig,
        latch: bool,
    ) -> Self {
        Self {
            call_id: call_id.into(),
            from_tag: from_tag.into(),
            to_tag,
            observed: None,
            a_to_b: Direction::new(a_to_b),
            b_to_a: Direction::new(b_to_a),
            latch: (latch, latch),
            echo: false,
            rtcp: Vec::new(),
            capture: None,
            app_events: None,
            borrowed_traffic: None,
            awaited_keys: dtls_keys::AwaitedKeys::default(),
        }
    }

    /// Attach companion (non-muxed) RTCP relays for a secure-transcode leg — the RTCP endpoints whose
    /// datagrams the actor SRTCP-(de)crypts and forwards without transcoding (RFC 5761 keeps RTCP on
    /// its own port). Their ingress endpoints must be redirected to this actor and routed in the
    /// [`MediaRegistry`] (see [`MediaCall::rtcp_endpoints`]).
    #[must_use]
    pub fn with_rtcp_relays(mut self, relays: Vec<RtcpRelay>) -> Self {
        self.rtcp = relays;
        self
    }

    /// The companion-RTCP endpoints this call routes (empty unless [`MediaCall::with_rtcp_relays`]),
    /// so the registry can direct their redirected datagrams to this actor.
    #[must_use]
    pub fn rtcp_endpoints(&self) -> Vec<EndpointId> {
        self.rtcp
            .iter()
            .map(|relay| relay.ingress_endpoint)
            .collect()
    }

    /// Build a **relay-only** call: both directions forward their ingress RTP verbatim to the peer
    /// (no transcode). Used when a plain passthrough relay is promoted to userspace so a SIPREC raw
    /// tee can be attached to a leg (the in-kernel `Forward` fast path has no userspace tap). The
    /// per-direction source gate + symmetric latch are re-enforced exactly as the `Forward` rule did
    /// (RTPBleed defence — the Redirect path bypasses the datapath gate, docs/security-and-nat.md §4).
    #[must_use]
    pub fn new_relay(
        call_id: impl Into<String>,
        from_tag: impl Into<String>,
        to_tag: Option<String>,
        a_to_b: RelayConfig,
        b_to_a: RelayConfig,
        latch: bool,
    ) -> Self {
        Self {
            call_id: call_id.into(),
            from_tag: from_tag.into(),
            to_tag,
            observed: None,
            a_to_b: Direction::new_relay(a_to_b),
            b_to_a: Direction::new_relay(b_to_a),
            latch: (latch, latch),
            echo: false,
            rtcp: Vec::new(),
            capture: None,
            app_events: None,
            borrowed_traffic: None,
            awaited_keys: dtls_keys::AwaitedKeys::default(),
        }
    }

    /// The endpoints this call owns (for registry routing and teardown).
    #[must_use]
    pub fn endpoints(&self) -> [EndpointId; 2] {
        [self.a_to_b.ingress_endpoint, self.b_to_a.ingress_endpoint]
    }

    /// Whether this is a relay-only call (a promoted passthrough leg, no transcode). Lets the engine
    /// keep its media-only guards (silence / play / DTMF require a transcoding call) correct after a
    /// passthrough call is promoted for SIPREC.
    /// Attach the telemetry tap every ingress of this call publishes its received RTCP to.
    fn set_rtcp_tap(&mut self, tap: Option<flume::Sender<ObservedRtcp>>) {
        for relay in &mut self.rtcp {
            relay.rtcp_tap.clone_from(&tap);
        }
        self.a_to_b.rtcp_tap.clone_from(&tap);
        self.b_to_a.rtcp_tap = tap;
    }

    #[must_use]
    pub fn is_relay_only(&self) -> bool {
        self.a_to_b.relay_only && self.b_to_a.relay_only
    }

    /// Process one redirected datagram, gating its source and latching the reverse direction's
    /// destination, then transcoding/relaying it. Returns `true` when the packet passed its source gate
    /// and was acted on — the caller stamps media-activity for the timeout sweep only on that (a spoofed
    /// spray dropped by the gate must never keep an idle path alive, mirroring the conference actor).
    pub fn process(
        &mut self,
        packet: &RxPacket,
        out: &mut Vec<Outbound>,
        events: &mut Vec<Event>,
    ) -> Ingress {
        let accepted = self.process_packet(packet, out, events);
        // An overlay that drained inside the egress emit path reports its own completion. Done here
        // rather than at each emit site because the emit path has no event vector in scope.
        self.drain_overlay_finishes(events);
        accepted
    }

    /// The body of [`MediaCall::process`], split out so the overlay-completion drain wraps every
    /// return path rather than being repeated at each one.
    fn process_packet(
        &mut self,
        packet: &RxPacket,
        out: &mut Vec<Outbound>,
        events: &mut Vec<Event>,
    ) -> Ingress {
        // The call identity is the same whichever direction the packet arrived on; the *leg* identity
        // is not, so `near_tag` / `far_tag` are flipped per branch below. A single-leg call (no
        // to-tag) has only the offerer, so both sides fall back to its tag.
        let call_meta = LegMeta {
            call_id: &self.call_id,
            from_tag: &self.from_tag,
            to_tag: self.to_tag.as_deref(),
            near_tag: &self.from_tag,
            far_tag: self.to_tag.as_deref(),
        };
        if packet.endpoint == self.a_to_b.ingress_endpoint {
            // A→B decodes party A: the near leg is the offerer.
            let meta = call_meta;
            // Party A's media: gate A's source; the B→A direction now knows where to reply to A.
            if !self.a_to_b.accepted_source.accepts(packet.source.ip()) {
                self.a_to_b.refusals.log(
                    Refusal::UnsignalledSource,
                    self.a_to_b.refusal_context(&self.call_id, packet.source),
                );
                return Ingress::Refused;
            }
            // Raw-RTP pcap capture (accepted A→B ingress, post source-gate, before any transcode).
            self.capture_ingress(true, packet.source, packet.arrival, &packet.data);
            let admitted = if self.echo {
                // Echo A back to A: decode on a_to_b (faces A), re-encode on b_to_a (egress faces A).
                if packet.data.len() < 2 {
                    Err(Dropped::Malformed)
                } else {
                    Ok(self.a_to_b.echo_into(
                        &mut self.b_to_a,
                        &packet.data,
                        packet.source,
                        self.latch.0,
                        packet.arrival,
                        meta,
                        out,
                        events,
                    ))
                }
            } else {
                // Cancel A's uplink echo against what the engine last sent *toward* A — the `b_to_a`
                // egress reference ring (§"Reference/near-end plumbing"). Disjoint field borrows
                // (`a_to_b` receiver, `b_to_a` reference) hand it across with no lock, as `echo_into`.
                let admitted = self.a_to_b.handle(
                    &packet.data,
                    packet.source,
                    self.latch.0,
                    packet.arrival,
                    meta,
                    self.b_to_a.echo_reference.as_mut(),
                    out,
                    events,
                );
                // RFC 4867 §4.3.1: A's Codec Mode Request steers the mode of the stream sent *back* to
                // A (the b_to_a egress encoder), and CMR 15 withdraws it. No-op for a fixed-rate codec.
                let request = self.a_to_b.decoder.last_mode_request();
                let request = request.unwrap_or(NO_MODE_REQUEST);
                self.b_to_a.encoder.request_mode(request);
                admitted
            };
            // Symmetric-RTP latch (docs/security-and-nat.md §4 layer 3; RFC 3550 §8), decided inside
            // the direction after SRTP auth and before the packet was consumed. A new source that
            // could not prove it is A's stream was dropped there, so it reached nobody and is not
            // activity; an accepted stream aims the B→A reply at A's latched source.
            let admitted = match admitted {
                Ok(admitted) => admitted,
                Err(dropped) => {
                    return self.a_to_b.peer_drop(dropped, &self.call_id, packet.source);
                }
            };
            match admitted {
                ReplyLatch::Reject => {
                    self.a_to_b.refusals.log(
                        Refusal::NewSource,
                        self.a_to_b.refusal_context(&self.call_id, packet.source),
                    );
                    return Ingress::Refused;
                }
                ReplyLatch::Accept(Some(dst)) => {
                    self.b_to_a.egress_dst = dst;
                    self.note_observed(self.a_to_b.ingress_endpoint, dst);
                }
                ReplyLatch::Accept(None) => {}
            }
            // Passive per-leg RTT (RFC 3550 §6.4.1) from the plaintext RTCP this leg relays: the
            // engine↔A round trip feeds A's one-way delay so its MOS gains the delay term. A secure
            // (SRTCP) leg's RTCP is opaque here, so its RTT stays absent (the CDR marks it honestly).
            if self.a_to_b.secure_ingress.is_none() && is_rtcp_datagram(&packet.data) {
                self.observe_rtcp_rtt(true, &packet.data, packet.arrival);
            }
            Ingress::Accepted
        } else if packet.endpoint == self.b_to_a.ingress_endpoint {
            // B→A decodes party B: the near leg is the answerer (the offerer when there is no to-tag).
            let meta = LegMeta {
                near_tag: self.to_tag.as_deref().unwrap_or(&self.from_tag),
                far_tag: Some(&self.from_tag),
                ..call_meta
            };
            if !self.b_to_a.accepted_source.accepts(packet.source.ip()) {
                self.b_to_a.refusals.log(
                    Refusal::UnsignalledSource,
                    self.b_to_a.refusal_context(&self.call_id, packet.source),
                );
                return Ingress::Refused;
            }
            // Raw-RTP pcap capture (accepted B→A ingress, post source-gate, before any transcode).
            self.capture_ingress(false, packet.source, packet.arrival, &packet.data);
            let admitted = if self.echo {
                if packet.data.len() < 2 {
                    Err(Dropped::Malformed)
                } else {
                    Ok(self.b_to_a.echo_into(
                        &mut self.a_to_b,
                        &packet.data,
                        packet.source,
                        self.latch.1,
                        packet.arrival,
                        meta,
                        out,
                        events,
                    ))
                }
            } else {
                // Symmetric: cancel B's uplink echo against the `a_to_b` egress reference (what the
                // engine last sent toward B).
                let admitted = self.b_to_a.handle(
                    &packet.data,
                    packet.source,
                    self.latch.1,
                    packet.arrival,
                    meta,
                    self.a_to_b.echo_reference.as_mut(),
                    out,
                    events,
                );
                // Symmetric: B's CMR steers the a_to_b egress encoder (the stream sent back to B).
                let request = self.b_to_a.decoder.last_mode_request();
                let request = request.unwrap_or(NO_MODE_REQUEST);
                self.a_to_b.encoder.request_mode(request);
                admitted
            };
            // Symmetric-RTP latch for the A→B reply, mirroring the A branch: a rejected B source was
            // dropped inside the direction, and an accepted B stream aims `a_to_b.egress_dst` at B's
            // latched source (docs/security-and-nat.md §4 layer 3; RFC 3550 §8).
            let admitted = match admitted {
                Ok(admitted) => admitted,
                Err(dropped) => {
                    return self.b_to_a.peer_drop(dropped, &self.call_id, packet.source);
                }
            };
            match admitted {
                ReplyLatch::Reject => {
                    self.b_to_a.refusals.log(
                        Refusal::NewSource,
                        self.b_to_a.refusal_context(&self.call_id, packet.source),
                    );
                    return Ingress::Refused;
                }
                ReplyLatch::Accept(Some(dst)) => {
                    self.a_to_b.egress_dst = dst;
                    self.note_observed(self.b_to_a.ingress_endpoint, dst);
                }
                ReplyLatch::Accept(None) => {}
            }
            // Passive per-leg RTT, mirrored for the B leg (engine↔B round trip).
            if self.b_to_a.secure_ingress.is_none() && is_rtcp_datagram(&packet.data) {
                self.observe_rtcp_rtt(false, &packet.data, packet.arrival);
            }
            Ingress::Accepted
        } else if let Some(relay) = self
            .rtcp
            .iter()
            .position(|relay| relay.ingress_endpoint == packet.endpoint)
        {
            // Companion (non-muxed) RTCP on a secure-transcode leg: gate the source (RTPBleed) then
            // SRTCP-(de)crypt and relay it untranscoded toward the peer's RTCP port.
            self.relay_companion(relay, packet, out)
        } else {
            // Not one of this call's endpoints: the dispatcher routed it here by mistake, and it goes
            // nowhere.
            Ingress::Refused
        }
    }

    /// Passively derive per-leg round-trip time from the plaintext RTCP the transcode path relays
    /// (RFC 3550 §6.4.1), so a relay/transcode call's MOS gains its one-way-delay term (the CDR marks
    /// it `mos_basis=full`) instead of loss+jitter only. `from_a` is `true` for party A's inbound RTCP
    /// (it arrived on the `a_to_b` leg), `false` for party B's.
    ///
    /// A round trip spans both legs, so this lives on the `MediaCall` (which owns both directions), not
    /// a single [`Direction`]. The engine↔party RTT for one party is reconstructed from the RTCP it
    /// relays *to and from* that party:
    ///
    /// - A **Sender Report** carries the NTP timestamp the *receiving* party will echo back as `LSR` in
    ///   its next reception report. When it arrives (about to be relayed to the peer), record it against
    ///   the **peer's** ingress leg — the leg that will later process that echo — keyed by NTP-middle-32
    ///   ([`IngressStats::record_sent_report`]), with the relay time ≈ its arrival.
    /// - A **reception block** from a party (in its SR or RR) reports on the engine's egress stream
    ///   toward that party (the *opposite* leg's egress SSRC) and echoes `LSR`/`DLSR`. Matching it
    ///   against the recorded relay time yields the engine↔party RTT
    ///   ([`IngressStats::record_reception_report`]), stored on that party's own ingress leg.
    ///
    /// `arrival_micros` is the datapath's logical receive time, so the RTT stays deterministic. Only
    /// the plaintext relay path is observed — a secure (SRTCP) leg's RTCP is opaque here (the plaintext
    /// exists only inside [`Direction::handle`]), so its RTT stays absent, which the CDR reports honestly.
    fn observe_rtcp_rtt(&mut self, from_a: bool, data: &[u8], arrival_micros: u64) {
        let Ok(compound) = siphon_rtp_media::rtcp::parse_compound(data) else {
            return;
        };
        for packet in compound {
            let blocks = match packet {
                siphon_rtp_media::rtcp::RtcpPacket::SenderReport(report) => {
                    // The SR's NTP is what the *peer* echoes as LSR — record it on the peer's ingress
                    // leg (which processes that echo) as the engine's relay time for this SR.
                    if from_a {
                        self.b_to_a
                            .ingress
                            .record_sent_report(report.ntp_timestamp, arrival_micros);
                    } else {
                        self.a_to_b
                            .ingress
                            .record_sent_report(report.ntp_timestamp, arrival_micros);
                    }
                    report.reports
                }
                siphon_rtp_media::rtcp::RtcpPacket::ReceiverReport(report) => report.reports,
                siphon_rtp_media::rtcp::RtcpPacket::Other { .. } => continue,
            };
            // A reception block from this party reports on the engine's egress toward it (the *opposite*
            // leg's egress SSRC); matching its echoed LSR/DLSR yields the engine↔party RTT, stored on
            // this party's own ingress leg.
            for block in &blocks {
                if from_a {
                    let egress_ssrc = self.b_to_a.egress_ssrc;
                    self.a_to_b
                        .ingress
                        .record_reception_report(egress_ssrc, block, arrival_micros);
                } else {
                    let egress_ssrc = self.a_to_b.egress_ssrc;
                    self.b_to_a
                        .ingress
                        .record_reception_report(egress_ssrc, block, arrival_micros);
                }
            }
        }
    }

    /// Enable or disable echo-test mode (`Command::Echo`): when on, each party's ingress audio is
    /// reflected straight back to itself instead of being forwarded to the peer.
    pub fn set_echo(&mut self, echo: bool) {
        self.echo = echo;
    }

    /// Toggle comfort-silence on both egress directions (`Command::SilenceMedia`).
    pub fn set_silenced(&mut self, silenced: bool) {
        self.a_to_b.silenced = silenced;
        self.b_to_a.silenced = silenced;
    }

    /// Hold the decoders to the one audio payload type the call's offer numbered: the pipeline has a
    /// single decoder per direction, and RFC 3264 §6.1 lets the peer send any format it answered.
    /// A packet on another payload type is refused and counted rather than decoded as the wrong
    /// codec, which is a stated limitation of a call answered with several formats.
    pub fn set_ingress_audio_payload_type(&mut self, payload_type: Option<u8>) {
        self.a_to_b.ingress_audio_payload_type = payload_type;
        self.b_to_a.ingress_audio_payload_type = payload_type;
    }

    /// How many ingress packets the audio payload type filter
    /// ([`Self::set_ingress_audio_payload_type`]) has refused, across both directions.
    #[must_use]
    pub fn ingress_payload_refusals(&self) -> u64 {
        self.a_to_b.ingress_payload_refused + self.b_to_a.ingress_payload_refused
    }

    /// Block (`blocked = true`) or resume (`false`) relaying one leg's RFC 4733 telephone-events
    /// (`Command::BlockDtmf`). `source_a` selects the blocked source leg: `true` ⇒ leg A. It is set on
    /// the leg's **ingress** direction (leg A's telephone-events arrive on `a_to_b`), so A's DTMF is
    /// dropped toward B while B's is unaffected. Detection still fires — the controller sees the digit.
    pub fn set_dtmf_blocked(&mut self, source_a: bool, blocked: bool) {
        self.ingress_direction(source_a).dtmf_blocked = blocked;
    }

    /// Replace the payload-type translation of a relay-only call (`MediaControl::SetPayloadTypeMap`).
    pub fn set_payload_type_map(&mut self, a_to_b: Vec<(u8, u8)>, b_to_a: Vec<(u8, u8)>) {
        self.a_to_b.payload_type_map = a_to_b;
        self.b_to_a.payload_type_map = b_to_a;
    }

    /// Begin a raw-RTP pcap capture (`MediaControl::StartRecording`): every accepted ingress datagram
    /// on either leg is copied byte-for-byte to the sink. Replacing an existing capture drops the old
    /// sink, closing its channel so the engine's drain task finalizes that file.
    pub fn start_recording(&mut self, capture: PcapCapture) {
        self.capture = Some(capture);
    }

    /// Stop a raw-RTP pcap capture (`MediaControl::StopRecording`): drop the sink so the engine's
    /// drain task sees the channel close and finalizes the file. A no-op if not recording.
    pub fn stop_recording(&mut self) {
        self.capture = None;
    }

    /// Whether a raw-RTP pcap capture is active (test/observability helper).
    #[must_use]
    pub fn is_recording(&self) -> bool {
        self.capture.is_some()
    }

    /// Begin lawful-interception content delivery on both legs (`Command::AttachX3`).
    ///
    /// `taps` is `(leg A ingress taps, leg B ingress taps)`, one tap per delivery on the call, each already carrying its target-relative
    /// [`siphon_rtp_li::PayloadDirection`] — see [`crate::x3::ingress_directions`]. Both ingress taps
    /// together cover both directions of the call, so there is no egress tap: what leg B sends is
    /// what leg A receives.
    ///
    /// The taps replace whatever was installed: the set is always the whole of the call's deliveries
    /// (see `Engine::install_x3_taps`), so a delivery left out of it is a delivery that has ended.
    pub fn start_x3(&mut self, taps: (X3Taps, X3Taps)) {
        let (leg_a, leg_b) = taps;
        self.a_to_b.x3 = leg_a;
        self.b_to_a.x3 = leg_b;
        self.derive_x3_toward();
    }

    /// Stop lawful-interception content delivery (`Command::DetachX3`): drop both taps so the
    /// delivery task sees its channel close, drains what is buffered, and finishes. A no-op if this
    /// call is not under interception.
    pub fn stop_x3(&mut self) {
        self.a_to_b.x3 = X3Taps::default();
        self.b_to_a.x3 = X3Taps::default();
        self.a_to_b.x3_egress = X3Taps::default();
        self.derive_x3_toward();
    }

    /// Whether this call is under lawful-interception content delivery (test/observability helper).
    #[must_use]
    pub fn is_intercepted(&self) -> bool {
        !self.a_to_b.x3.is_empty()
            || !self.b_to_a.x3.is_empty()
            || !self.a_to_b.x3_egress.is_empty()
    }

    /// Copy one accepted ingress datagram to the pcap sink, if recording. `leg_a` selects the capture
    /// destination (leg A's or leg B's engine-local address). Bounded, drop-on-full: a recording is
    /// best-effort and must never backpressure the media path.
    fn capture_ingress(&self, leg_a: bool, source: SocketAddr, arrival: u64, data: &[u8]) {
        let Some(capture) = &self.capture else {
            return;
        };
        let destination = if leg_a {
            capture.a_local
        } else {
            capture.b_local
        };
        let packet =
            CapturedPacket::new(source, destination, Bytes::copy_from_slice(data), arrival);
        if capture.sender.try_send(packet).is_err() {
            tracing::debug!("pcap capture dropped a packet (sink full or closed)");
        }
    }

    /// The egress direction that plays toward party A (`toward_a = true`) or party B.
    fn direction_toward(&mut self, toward_a: bool) -> &mut Direction {
        if toward_a {
            &mut self.b_to_a // its egress socket faces A
        } else {
            &mut self.a_to_b // its egress socket faces B
        }
    }

    /// Start a prompt / announcement / tone toward a party (`Command::PlayMedia`), **superseding**
    /// that party's egress audio for as long as it runs.
    ///
    /// The request carries the source at its own rate (or, for a tone, the cadence to synthesise);
    /// the [`Playback`] is built here because only the direction knows the egress clock — a tone
    /// renders at that rate directly, a prompt gets a resampler when it differs. `play_id` is the
    /// accept's playback id, carried on the eventual [`Event::PlayFinished`]; `gain` and
    /// `duration_cap_ms` are the control plane's `gain_decibels` and `duration_ms`.
    ///
    /// If a prior prompt is still playing on this direction it is superseded now — a
    /// `PlayFinished{Superseded}` for its `play_id` is pushed onto `events`, so a controller awaiting
    /// the old prompt resolves (not completed) rather than hanging. Overlays are untouched: an
    /// overlay is not a prompt on the same slot, it rides whatever the egress carries.
    pub fn start_play_audio(
        &mut self,
        toward_a: bool,
        request: PlayRequest,
        gain: Gain,
        duration_cap_ms: Option<u64>,
        play_id: u64,
        events: &mut Vec<Event>,
    ) -> Result<(), PlaybackError> {
        let (superseded, result) = {
            let direction = self.direction_toward(toward_a);
            let playback = request.into_playback(direction, gain, play_id, duration_cap_ms);
            match playback {
                // Build first, replace second: a request that cannot be built (a rate the resampler
                // refuses) must not kill the prompt that is already playing.
                Ok(playback) => {
                    // Taking the prior injection stops any in-flight prompt / DTMF on this
                    // direction; only a prompt (with a `play_id`) is reported, as `Superseded`.
                    let superseded = Self::take_finished_play(direction, PlayEndReason::Superseded);
                    direction.injection = Some(Injection::Audio(playback));
                    (superseded, Ok(()))
                }
                Err(error) => (None, Err(error)),
            }
        };
        if let Some(finished) = superseded {
            events.push(self.play_finished_event(finished));
        }
        result
    }

    /// Start an **overlay** playback toward a party (`Command::PlayMedia` with `overlay`): mixed
    /// under whatever that party's egress is already carrying, rather than replacing it.
    ///
    /// Rejects with [`PlaybackError::NoFreeOverlaySlot`] when the direction's four slots are all in
    /// use — the existing overlays keep running untouched, because displacing one would leave the
    /// controller holding a `play_id` for audio that silently stopped.
    pub fn start_play_overlay(
        &mut self,
        toward_a: bool,
        request: PlayRequest,
        gain: Gain,
        duration_cap_ms: Option<u64>,
        play_id: u64,
    ) -> Result<(), PlaybackError> {
        let direction = self.direction_toward(toward_a);
        let playback = request.into_playback(direction, gain, play_id, duration_cap_ms)?;
        direction.overlay.start(playback)
    }

    /// Stop exactly one playback by its `play_id` — the superseding prompt or a single overlay, on
    /// either direction — leaving everything else running. Pushes that playback's
    /// `PlayFinished{Stopped}` onto `events`. Returns whether any playback held the id.
    pub fn stop_play_id(&mut self, play_id: u64, events: &mut Vec<Event>) -> bool {
        let mut finished = None;
        for toward_a in [true, false] {
            let direction = self.direction_toward(toward_a);
            // The superseding prompt first: it is the one a controller is most likely to name.
            if matches!(&direction.injection, Some(Injection::Audio(playback)) if playback.play_id() == play_id)
            {
                finished = Self::take_finished_play(direction, PlayEndReason::Stopped);
                break;
            }
            if let Some(overlay) = direction.overlay.stop(play_id) {
                finished = Some(FinishedPlay {
                    play_id: overlay.play_id,
                    reason: PlayEndReason::Stopped,
                    played_ms: overlay.played_ms,
                });
                break;
            }
        }
        match finished {
            Some(finished) => {
                events.push(self.play_finished_event(finished));
                true
            }
            None => false,
        }
    }

    /// Retune a running playback's playout gain (`Command::SetPlayGain`), on either direction and
    /// whether it supersedes or overlays. Returns whether any playback held the id.
    pub fn set_play_gain(&mut self, play_id: u64, gain: Gain) -> bool {
        for toward_a in [true, false] {
            let direction = self.direction_toward(toward_a);
            if let Some(Injection::Audio(playback)) = direction.injection.as_mut() {
                if playback.play_id() == play_id {
                    playback.set_gain(gain);
                    return true;
                }
            }
            if direction.overlay.set_gain(play_id, gain) {
                return true;
            }
        }
        false
    }

    /// Turn every overlay that drained during the last packet / tick into its own
    /// [`Event::PlayFinished`]`{ Completed }`.
    ///
    /// Overlays end deep inside the egress emit path, where the event vector is not in scope, so
    /// they are staged on the direction and drained here — once per processed packet and once per
    /// playout tick, which is every path that can emit an egress frame.
    fn drain_overlay_finishes(&mut self, events: &mut Vec<Event>) {
        for toward_a in [true, false] {
            let staged = {
                let direction = self.direction_toward(toward_a);
                if direction.overlay_finished.is_empty() {
                    continue;
                }
                std::mem::take(&mut direction.overlay_finished)
            };
            for overlay in &staged {
                events.push(self.play_finished_event(FinishedPlay {
                    play_id: overlay.play_id,
                    reason: PlayEndReason::Completed,
                    played_ms: overlay.played_ms,
                }));
            }
            // Hand the (now drained) buffer back so its capacity is reused and the next completion
            // still costs no allocation.
            let direction = self.direction_toward(toward_a);
            let mut staged = staged;
            staged.clear();
            direction.overlay_finished = staged;
        }
    }

    /// Start a DTMF sequence toward a party (`Command::PlayDtmf`): `digits` is played as one RFC 4733
    /// event per digit, each `duration_ms` long, separated by `pause_ms` of silence.
    ///
    /// The outcome is reported rather than swallowed. A leg that negotiated no `telephone-event`
    /// payload type has nowhere to put the digits, and the engine answering `ok` there is
    /// indistinguishable — to the controller and to the user — from the far end ignoring them.
    pub fn start_play_dtmf(
        &mut self,
        toward_a: bool,
        digits: &str,
        duration_ms: u32,
        volume: u8,
        pause_ms: u32,
        events: &mut Vec<Event>,
    ) -> PlayDtmfOutcome {
        let direction = self.direction_toward(toward_a);
        let Some(payload_type) = direction.telephone_event_out else {
            return PlayDtmfOutcome::NoTelephoneEvent;
        };
        let clock_rate = direction.egress_sample_rate;
        let ptime = direction.egress_ptime_ms() as u8;
        let Some(sequence) =
            DtmfSequence::new(digits, duration_ms, volume, clock_rate, ptime, pause_ms)
        else {
            return PlayDtmfOutcome::InvalidDigits;
        };
        // The digits replace whatever injection is in flight on this direction. A burst moves the
        // clock on by the ticks it occupied when it ends (RFC 4733 §2.5.1.2), so the base is read
        // AFTER the take, and a prompt it displaces is reported as superseded.
        let superseded = Self::take_finished_play(direction, PlayEndReason::Superseded);
        let base_timestamp = direction.egress_timestamp;
        direction.injection = Some(Injection::Dtmf {
            sequence,
            payload_type,
            base_timestamp,
            ticks: 0,
        });
        if let Some(finished) = superseded {
            events.push(self.play_finished_event(finished));
        }
        PlayDtmfOutcome::Started
    }

    /// Stop any prompt / DTMF injection on both directions (`Command::StopMedia`). A `play_media`
    /// prompt in flight is reported as `PlayFinished{Stopped}` on `events` — an explicit stop is a
    /// valid end of the playout, so a controller awaiting the prompt resolves (not completed) rather
    /// than hanging.
    ///
    /// The engine's own tone ([`is_engine_play`]) is not the controller's to stop and keeps playing.
    pub fn stop_play(&mut self, events: &mut Vec<Event>) {
        self.end_all_plays(PlayEndReason::Stopped, true, events);
    }

    /// End every playback as [`Self::stop_play`] does, reporting `reason`; the engine's own tone
    /// keeps playing here too.
    pub fn end_play(&mut self, reason: PlayEndReason, events: &mut Vec<Event>) {
        self.end_all_plays(reason, true, events);
    }

    /// Report every in-flight `play_media` prompt as ended by the leg's teardown
    /// (`PlayFinished{Error}`), draining the injections, the engine's own tone too. Called when the
    /// actor exits (leg torn down / mailbox closed) so a controller awaiting a prompt that will
    /// never finish is released.
    pub fn finish_pending_plays(&mut self, events: &mut Vec<Event>) {
        self.end_all_plays(PlayEndReason::Error, false, events);
    }

    /// Take (stop) every injection **and every overlay** on both directions, emitting a
    /// `PlayFinished{reason}` for each that was a `play_media` playback. Shared by
    /// [`Self::stop_play`] and [`Self::finish_pending_plays`], so a call-wide stop and a teardown
    /// both release a controller awaiting any of them — an overlay left unreported would hang an
    /// await exactly as an unreported prompt would.
    ///
    /// `spare_engine` keeps an engine tone ([`is_engine_play`]) playing: it is the superseding
    /// injection only, never an overlay.
    fn end_all_plays(
        &mut self,
        reason: PlayEndReason,
        spare_engine: bool,
        events: &mut Vec<Event>,
    ) {
        let mut ended: Vec<FinishedPlay> = Vec::new();
        for toward_a in [true, false] {
            let direction = self.direction_toward(toward_a);
            let engine_tone = matches!(&direction.injection, Some(Injection::Audio(playback)) if is_engine_play(playback.play_id()));
            if !(spare_engine && engine_tone) {
                if let Some(finished) = Self::take_finished_play(direction, reason) {
                    ended.push(finished);
                }
            }
            let mut overlays = std::mem::take(&mut direction.overlay_finished);
            direction.overlay.stop_all(&mut overlays);
            for overlay in overlays.drain(..) {
                ended.push(FinishedPlay {
                    play_id: overlay.play_id,
                    reason,
                    played_ms: overlay.played_ms,
                });
            }
            self.direction_toward(toward_a).overlay_finished = overlays;
        }
        for finished in ended {
            events.push(self.play_finished_event(finished));
        }
    }

    /// Take a direction's in-flight injection (stopping it), reporting it as a [`FinishedPlay`] for
    /// `reason` only when it was a `play_media` prompt (a DTMF burst carries no `play_id`, an empty
    /// direction nothing).
    fn take_finished_play(
        direction: &mut Direction,
        reason: PlayEndReason,
    ) -> Option<FinishedPlay> {
        match direction.injection.take() {
            Some(Injection::Audio(playback)) => Some(FinishedPlay {
                play_id: playback.play_id(),
                reason,
                played_ms: playback.played_ms(),
            }),
            Some(Injection::Dtmf { ticks, .. }) => {
                direction.advance_timestamp_past_burst(ticks);
                None
            }
            _ => None,
        }
    }

    /// Build the [`Event::PlayFinished`] for a just-ended prompt, keyed by this call's identifiers
    /// (the same `call_id` / `from_tag` / `to_tag` triple as [`Event::Dtmf`]).
    fn play_finished_event(&self, finished: FinishedPlay) -> Event {
        Event::PlayFinished {
            conference_id: None,
            call_id: self.call_id.clone(),
            from_tag: self.from_tag.clone(),
            to_tag: self.to_tag.clone(),
            play_id: finished.play_id,
            reason: finished.reason,
            played_ms: Some(finished.played_ms),
        }
    }

    /// The direction whose **ingress** decodes a leg's audio: leg A's RTP is decoded by `a_to_b`
    /// (its ingress faces A), leg B's by `b_to_a`. SIPREC forks a source leg's decoded audio, so it
    /// taps the direction that decodes that leg — not the one whose egress faces it (RFC 7866 §6).
    fn ingress_direction(&mut self, source_a: bool) -> &mut Direction {
        if source_a {
            &mut self.a_to_b
        } else {
            &mut self.b_to_a
        }
    }

    /// Attach a SIPREC / monitor fork sink to a source leg's decoded ingress audio
    /// ([`MediaControl::AddFork`]). `source_a` selects which leg is forked: `true` ⇒ leg A's audio,
    /// `false` ⇒ leg B's. The sink (an [`super::engine`]-built `RtpForkSink`) re-encodes each decoded
    /// frame toward the subscriber; the engine drains its output channel to the datapath.
    pub fn add_fork(&mut self, source_a: bool, sink: Box<dyn MediaSink>) {
        let direction = self.ingress_direction(source_a);
        direction.prepare_relay_tap();
        direction.forks.push(sink);
    }

    /// Attach a sink to a party's **egress** audio — what that party hears, rather than what it sent.
    /// `toward_a` selects the direction the way every other egress op does.
    pub fn add_egress_fork(&mut self, toward_a: bool, sink: Box<dyn MediaSink>) {
        let direction = self.direction_toward(toward_a);
        direction.prepare_relay_tap();
        direction.egress_taps.push(sink);
    }

    /// Detach the egress taps a direction carries under `tag`, leaving any others attached — the
    /// egress twin of [`MediaCall::remove_forks_tagged`].
    pub fn remove_egress_forks_tagged(&mut self, toward_a: bool, tag: &str) {
        let direction = self.direction_toward(toward_a);
        direction.flush_source_mix(Some(tag));
        for tap in &mut direction.egress_taps {
            if tap.tag() == Some(tag) {
                tap.finish();
            }
        }
        direction.egress_taps.retain(|tap| tap.tag() != Some(tag));
        direction.forget_heard(tag);
    }

    /// Detach every fork on a source leg's ingress ([`MediaControl::RemoveFork`]). Finalizes each sink
    /// (a no-op for `RtpForkSink`) and drops it, closing its output channel so the engine's drain task
    /// exits cleanly.
    pub fn remove_forks(&mut self, source_a: bool) {
        let direction = self.ingress_direction(source_a);
        direction.flush_source_mix(None);
        for fork in &mut direction.forks {
            fork.finish();
        }
        direction.forks.clear();
    }

    /// Detach only the forks a source leg carries under `tag` ([`MediaControl::RemoveForkTagged`]),
    /// leaving every other sink on that leg attached. This is what lets a WS tee (tagged with its
    /// stream id) be detached mid-call without tearing down a SIPREC subscription forking the same leg
    /// — [`Self::remove_forks`] clears them all, which is right at teardown and wrong for a detach.
    pub fn remove_forks_tagged(&mut self, source_a: bool, tag: &str) {
        let direction = self.ingress_direction(source_a);
        direction.flush_source_mix(Some(tag));
        for fork in &mut direction.forks {
            if fork.tag() == Some(tag) {
                fork.finish();
            }
        }
        direction.forks.retain(|fork| fork.tag() != Some(tag));
    }

    /// Number of forks attached to a source leg's ingress (test/observability helper).
    #[must_use]
    pub fn fork_count(&self, source_a: bool) -> usize {
        if source_a {
            self.a_to_b.forks.len()
        } else {
            self.b_to_a.forks.len()
        }
    }

    /// Attach a SIPREC / monitor **raw-RTP tee** to a source leg's ingress ([`MediaControl::AddRawTee`]).
    /// `source_a` selects the leg: `true` ⇒ leg A's ingress, `false` ⇒ leg B's. Each accepted ingress
    /// datagram is copied byte-for-byte toward the SRS (the leg's negotiated codec, RFC 7866 §6) — no
    /// decode/re-encode, so it works for any codec the engine cannot encode (e.g. AMR-WB).
    pub fn add_raw_tee(&mut self, source_a: bool, tee: RawTee) {
        self.ingress_direction(source_a).raw_tee.push(tee);
    }

    /// Remove the raw tee for a specific subscriber endpoint on a source leg's ingress
    /// ([`MediaControl::RemoveRawTee`]). Removing one subscriber leaves any others intact (MPTY: one
    /// subscription may tap several legs, and a leg may carry several subscriptions).
    pub fn remove_raw_tee(&mut self, source_a: bool, subscriber_endpoint: EndpointId) {
        self.ingress_direction(source_a)
            .raw_tee
            .retain(|tee| tee.subscriber_endpoint != subscriber_endpoint);
    }

    /// Number of raw-tee targets on a source leg's ingress (test/observability helper).
    #[must_use]
    pub fn raw_tee_count(&self, source_a: bool) -> usize {
        if source_a {
            self.a_to_b.raw_tee.len()
        } else {
            self.b_to_a.raw_tee.len()
        }
    }

    /// Advance one playout tick: emit any active injection's egress packet (a prompt that drains this
    /// tick appends its [`Event::PlayFinished`] `Completed` to `events`), else — on a comfort-idle
    /// single-leg leg — one continuous comfort-noise frame. Comfort is suppressed while the `echo` verb
    /// reflects (`echo_into` already emits the reflected stream on the packet path; a second egress
    /// stream on the same SSRC would collide), so the idle stream and the echo reflect never coexist.
    pub fn tick(&mut self, out: &mut Vec<Outbound>, events: &mut Vec<Event>) {
        let comfort_enabled = !self.echo;
        if let Some(finished) = self.a_to_b.tick_egress(comfort_enabled, out) {
            events.push(self.play_finished_event(finished));
        }
        if let Some(finished) = self.b_to_a.tick_egress(comfort_enabled, out) {
            events.push(self.play_finished_event(finished));
        }
        // An overlay that drained inside the emit path above reports its own completion.
        self.drain_overlay_finishes(events);
    }

    /// Append this call's periodic per-leg [`Event::CallQuality`] reports (RFC 3550 §6.4.1 loss/jitter
    /// with an ITU-T G.107 MOS) — the 2-party transcode counterpart to the conference per-participant
    /// quality report. One event per direction that has received audio: the `a_to_b` ingress measures
    /// what party A (the offerer, `from_tag`) sent, the `b_to_a` ingress what party B (`to_tag`) sent.
    /// A direction with no inbound stream yet, or a leg whose tag is unknown, contributes nothing.
    /// Reads the accumulated estimates only — no per-packet or per-frame work, so it is safe on the
    /// ~5 s cadence the actor drives it at.
    pub fn build_quality_events(&self, out: &mut Vec<Event>) {
        if let Some(event) = self.a_to_b.quality_event(&self.call_id, &self.from_tag) {
            out.push(event);
        }
        if let Some(to_tag) = self.to_tag.as_deref() {
            if let Some(event) = self.b_to_a.quality_event(&self.call_id, to_tag) {
                out.push(event);
            }
        }
    }

    /// Fold both directions' current quality into their running `QualityAggregate`s for the call's
    /// end-of-call CDR. Driven on the same ~5 s cadence as [`Self::build_quality_events`]; `at_ms` is
    /// the call-relative age of the sample, carried through to the min/max timestamps in the summary.
    pub fn accumulate_quality(&mut self, at_ms: u64) {
        self.a_to_b.accumulate_quality(at_ms);
        self.b_to_a.accumulate_quality(at_ms);
    }

    /// This call's per-direction end-of-call quality (RFC 3550 reception stats + running G.107 MOS) for
    /// the CDR — `a_to_b` measures what the offerer (`from_tag`) sent, `b_to_a` what the answerer
    /// (`to_tag`) sent. Requested by the engine over the actor mailbox ([`MediaControl::Report`]) at
    /// teardown, before the task is aborted.
    pub fn final_quality(&self) -> FinalCallQuality {
        FinalCallQuality {
            a_to_b: self.a_to_b.quality_snapshot(),
            b_to_a: self.b_to_a.quality_snapshot(),
        }
    }

    /// Whether either direction has an active injection (the actor only needs the ticker while so).
    #[must_use]
    pub fn has_injection(&self) -> bool {
        self.a_to_b.injection.is_some() || self.b_to_a.injection.is_some()
    }

    /// Whether either direction has an overlay playback running. The playout tick must keep running
    /// while so: an overlay under a *silent* party (ringback toward a leg that is receiving nothing)
    /// has no packet clock of its own and is carried entirely by the tick.
    #[must_use]
    pub fn has_overlay(&self) -> bool {
        self.a_to_b.overlay.is_active() || self.b_to_a.overlay.is_active()
    }

    /// How many overlay slots a direction currently holds (test / observability helper).
    #[must_use]
    pub fn overlay_count(&self, toward_a: bool) -> usize {
        if toward_a {
            self.b_to_a.overlay.active_count()
        } else {
            self.a_to_b.overlay.active_count()
        }
    }

    /// Whether the actor must run the playout tick this cycle: an active injection, an active
    /// overlay, or a comfort-idle single-leg leg that is not currently reflecting (`echo` off) — the
    /// latter emits a continuous comfort-noise stream, so the tick fires every cycle for the life of
    /// the leg. An overlay must keep the tick alive even on an otherwise silent direction, because
    /// that is the only clock carrying it.
    #[must_use]
    pub fn needs_egress_tick(&self) -> bool {
        self.has_injection()
            || self.has_overlay()
            || self.is_split()
            || self.a_to_b.join_pending()
            || self.b_to_a.join_pending()
            || (!self.echo && self.a_to_b.comfort.is_some())
    }

    /// Mark this call as a **single-leg** local-answer / IVR call whose caller-facing egress idles on
    /// comfort noise instead of looping the caller's audio back (self-echo). Only `a_to_b` faces the
    /// caller — [`MediaCall::process`] runs the `a_to_b` branch for the shared endpoint and prompts
    /// inject there (`toward_a = false`) — so comfort idles on `a_to_b`. `cn_pt` is the negotiated CN
    /// egress payload type (`None` ⇒ audio-encoded low-level noise); see the `ComfortNoise` type.
    #[must_use]
    pub fn with_comfort_idle(mut self, cn_pt: Option<u8>) -> Self {
        self.a_to_b.enable_comfort_idle(cn_pt);
        self
    }
}

/// What a [`MediaControl::PlayDtmf`] did, reported back to the control plane.
///
/// The engine used to answer `play_dtmf` from whether the message reached the actor's mailbox, which
/// meant a leg that negotiated no `telephone-event` payload type was accepted and nothing was sent.
/// On a PBX that is a feature code forwarded to a carrier, an attended-transfer helper or a flow step
/// navigating a remote menu, and a silent no-op there reads as the far end ignoring the digits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlayDtmfOutcome {
    /// The sequence is queued on the leg's egress.
    Started,
    /// The leg negotiated no RFC 4733 `telephone-event` payload type, so there is nothing to carry
    /// the digits. In-band (Goertzel) generation as a fallback is a later, separate detector.
    NoTelephoneEvent,
    /// The digit string was empty or held a non-DTMF character. The engine validates the code before
    /// dispatching, so this is a defensive guard rather than a reachable control-plane answer.
    InvalidDigits,
}

/// A control message to a running [`MediaCall`] actor.
pub enum MediaControl {
    /// Move every attachment out of this actor, for an engine that is about to replace it with a
    /// processing one. The actor keeps relaying, with nothing attached, until it is deregistered.
    TakeAttachments {
        reply: tokio::sync::oneshot::Sender<CarriedAttachments>,
    },
    /// Replace egress audio with silence (`true`) or resume (`false`).
    Silence(bool),
    /// Drop egress audio (`true`) or resume (`false`).
    Block(bool),
    /// Whether the single-leg caller will receive media at all (`false` for a `sendonly` or
    /// `inactive` offer) — see [`MediaCall::set_peer_receives`].
    PeerReceives(bool),
    /// A single-leg caller answered a later offer of the engine's ([`MediaCall::answer_peer`]).
    AnswerPeer(PeerAnswer),
    /// Whether the party at each side of a two-party relay will receive media at all, each
    /// direction on its own (RFC 3264 §6.1): a hold or a direction change on one party of a joined
    /// call must not stop the other party's stream. See [`MediaCall::set_egress_gates`].
    SetEgressGates { toward_a: bool, toward_b: bool },
    /// Echo each party's ingress audio back to itself (`true`) or resume normal forwarding (`false`).
    Echo(bool),
    /// Watch the caller's decoded audio for fax tones (`ProfileFlags::fax_detection`), carrying the
    /// call's SIP `Call-ID` for the events.
    ArmFaxDetection { sip_call_id: Option<String> },
    /// Block (`blocked = true`) or resume (`false`) relaying one leg's RFC 4733 telephone-events
    /// (`block DTMF`). `source_a` selects the blocked source leg (`true` ⇒ leg A). Detection still
    /// fires while blocked, so the controller sees the digit — only the peer-bound relay is dropped.
    BlockDtmf { source_a: bool, blocked: bool },
    /// Replace how a relay-only call carries each party's payload types (RFC 3264 §8.3.2): for each
    /// direction `(number the sender uses, number the receiver expects)`, empty when they agree.
    SetPayloadTypeMap {
        a_to_b: Vec<(u8, u8)>,
        b_to_a: Vec<(u8, u8)>,
    },
    /// Play a prompt / announcement / tone toward a party (`toward_a`).
    ///
    /// The request carries the source at its own rate (or a tone cadence to synthesise); the actor
    /// resolves it against the target direction's egress clock, which is the only place that knows
    /// it. `play_id` is the accept's playback id, carried on the [`Event::PlayFinished`] emitted
    /// when the playback ends. `overlay` mixes it under the party's live egress instead of
    /// superseding it, in which case `reply` carries the accept/reject — an over-cap overlay is a
    /// controller-visible error, not a silent drop.
    PlayAudio {
        toward_a: bool,
        request: Box<PlayRequest>,
        overlay: bool,
        gain: Gain,
        duration_cap_ms: Option<u64>,
        play_id: u64,
        /// Present only for an overlay start, whose rejection the control plane must answer with.
        /// A superseding start stays fire-and-forget, exactly as it has always been.
        reply: Option<tokio::sync::oneshot::Sender<Result<(), PlaybackError>>>,
        /// The state of the URL fetch this start comes from, when it comes from one: a start whose
        /// fetch was cancelled ([`FETCH_CANCELLED`]) before the actor began it is refused, so a fetch
        /// that outran the cancel (a takeover's detach) never plays into the reconnected call.
        fetch: Option<Arc<std::sync::atomic::AtomicU8>>,
    },
    /// Play a DTMF sequence toward a party: `digits` is the (validated) multi-digit code, each digit
    /// played `duration_ms` long with `pause_ms` of inter-digit silence (RFC 4733 telephone-events).
    /// `reply` carries the actor's verdict, so a leg with no negotiated telephone-event payload type
    /// is answered as an error rather than as a success that sends nothing.
    PlayDtmf {
        toward_a: bool,
        digits: String,
        duration_ms: u32,
        volume: u8,
        pause_ms: u32,
        reply: tokio::sync::oneshot::Sender<PlayDtmfOutcome>,
    },
    /// Stop every prompt / DTMF injection **and every overlay** on both directions.
    StopPlay,
    /// End every prompt, injection and overlay as [`Self::StopPlay`] does, reporting each
    /// `play_media` playback with this reason (`fax` when a fax is armed on the call).
    EndPlay(PlayEndReason),
    /// Stop exactly one playback by its `play_id` (a superseding prompt or a single overlay),
    /// leaving the rest running. `reply` carries whether any playback held that id, so the control
    /// plane can answer an unknown id with an error rather than a hollow success.
    StopPlayId {
        play_id: u64,
        reply: tokio::sync::oneshot::Sender<bool>,
    },
    /// Retune a running playback's playout gain (`set_play_gain`). `reply` carries whether any
    /// playback held that id.
    SetPlayGain {
        play_id: u64,
        gain: Gain,
        reply: tokio::sync::oneshot::Sender<bool>,
    },
    /// Begin lawful-interception content delivery (ETSI TS 103 221-2 X3) on both legs. The tuple is
    /// `(leg A ingress tap, leg B ingress tap)`, each carrying its own target-relative direction.
    StartX3(Box<(X3Taps, X3Taps)>),
    /// Begin lawful-interception delivery on a single-leg call: `(ingress tap, egress tap)`, the first
    /// for what the caller sends and the second for what the engine sends it.
    StartX3SingleLeg(Box<(X3Taps, X3Taps)>),
    /// Stop lawful-interception content delivery, closing the delivery task's channel. Idempotent.
    StopX3,
    /// Attach a SIPREC / monitor fork to a source leg's decoded ingress audio (`source_a` selects
    /// leg A vs leg B). The engine builds the `RtpForkSink` and owns the matching output channel +
    /// drain task (RFC 7866 SIPREC; the subscriber is send-only — engine → SRS — no inbound media).
    AddFork {
        source_a: bool,
        sink: Box<dyn MediaSink>,
    },
    /// Detach every fork on a source leg's ingress, closing their output channels.
    RemoveFork { source_a: bool },
    /// Detach only the forks a source leg carries under `tag`, leaving the others attached — how a WS
    /// tee detaches without disturbing a SIPREC subscription forking the same leg.
    RemoveForkTagged { source_a: bool, tag: String },
    /// Attach a sink to a party's **egress** audio (what it hears), rather than its ingress.
    AddEgressFork {
        toward_a: bool,
        sink: Box<dyn MediaSink>,
    },
    /// Detach the egress taps a direction carries under `tag`.
    RemoveEgressForkTagged { toward_a: bool, tag: String },
    /// Attach a SIPREC / monitor **raw-RTP tee** to a source leg's ingress (`source_a` selects leg A
    /// vs leg B). The leg's original ingress RTP is copied byte-for-byte toward the SRS — its
    /// negotiated codec, no re-encode (RFC 7866 §6). Send-only: the engine installs no inbound flow on
    /// the subscriber endpoint, so there is no RTPBleed surface.
    AddRawTee { source_a: bool, tee: RawTee },
    /// Remove the raw tee for a subscriber endpoint on a source leg's ingress.
    RemoveRawTee {
        source_a: bool,
        subscriber_endpoint: EndpointId,
    },
    /// Begin a raw-RTP pcap capture (`start recording`): every accepted ingress datagram on either
    /// leg is copied to `capture.sender`. The engine owns the drain task that frames + streams it to
    /// disk (so the actor never blocks on I/O).
    StartRecording { capture: PcapCapture },
    /// Stop the raw-RTP pcap capture (`stop recording`): drop the sink so the drain task finalizes.
    StopRecording,
    /// Begin a spool capture of the call's decrypted ingress (`start_capture`, or the offer's
    /// `capture` flag): see [`ActorCapture`].
    StartCapture(Box<ActorCapture>),
    /// End the spool capture: the actor's taps go and the relays the capture added go with them.
    StopCapture,
    /// Snapshot the call's end-of-call quality (per-direction MOS / loss / jitter) and return it over
    /// `reply`, without stopping the actor. The engine sends this at teardown to build the call's CDR
    /// before the task is aborted; the reply is best-effort (dropped if the actor is already gone, in
    /// which case the engine logs a counters-only CDR).
    Report {
        reply: tokio::sync::oneshot::Sender<FinalCallQuality>,
    },
    /// Hand the call's legs to another owner and stop ([`MediaCall::surrender`]): reply with each
    /// party's SRTP contexts, the source gate in force on each ingress and the call's final quality,
    /// then exit. Sent by `conference_seat`, which seats one party in a room.
    Surrender {
        reply: tokio::sync::oneshot::Sender<SurrenderedCall>,
    },
    /// Deliver the far (B) leg's [`SecureLeg`] once its DTLS handshake completed (RFC 5764), keying
    /// the directions that face B and clearing the pending gate so media starts flowing. Sent by the
    /// handshake task, which cannot key the pipeline at answer time because no key exists yet.
    AttachSecureLeg { leg: Arc<Mutex<SecureLeg>> },
    /// Install the [`SecureLeg`] for a **single-leg** call, where the one party is the secure side
    /// and each direction both decrypts and encrypts against it.
    AttachNearSecureLeg { leg: Arc<Mutex<SecureLeg>> },
    /// Install the **caller's** DTLS-derived [`SecureLeg`] on a two-party call toward a plaintext
    /// callee: A→B decrypts, B→A encrypts.
    AttachCallerSecureLeg { leg: Arc<Mutex<SecureLeg>> },
    /// Mark a **single-leg** call's party as DTLS-keyed-later: both directions drop rather than treat
    /// SRTP as plaintext until [`MediaControl::AttachNearSecureLeg`] delivers the leg.
    MarkNearSecurePending,
    /// An RFC 8445 agent selected a candidate pair for `endpoint` (§8.1.1): the pipeline's gate on
    /// that endpoint narrows to the selected remote and its egress toward that party follows it.
    IceSelected {
        endpoint: EndpointId,
        remote: SocketAddr,
    },
    /// Follow whatever pair the datapath holds as selected for `endpoint` now, read when the actor
    /// takes this message: the seed of an actor built after a full agent's selection was reported.
    /// Reading it here rather than carrying it keeps it ordered behind a selection the sweep reported
    /// meanwhile, which the datapath adopted before reporting (RFC 8445 §8.1.1, §9).
    IceSeed { endpoint: EndpointId },
    /// The bridge has let go of a held call: continue its egress streams, adopt its taps and, unless a
    /// DTLS key is still to come, start taking media (media_pipeline/secure_hold.rs).
    ResumeHeld(Box<HeldResume>),
    /// Remove the plaintext taps labelled `tag` a held call carries (media_pipeline/secure_hold.rs).
    RemovePlainTap { tag: String },
    /// Ask whether a prompt or an overlay is playing on either direction (answered on `reply`).
    PromptState {
        reply: tokio::sync::oneshot::Sender<bool>,
    },
    /// Isolate the two parties and play each its playout queue (media_pipeline/split.rs).
    SplitAttach(Box<split::SplitAttach>),
    /// Give channels that carry the other party a sink that carries the bot, on a takeover that is
    /// on already and still at generation `issued` (media_pipeline/split.rs).
    AddHeard {
        issued: u64,
        /// Whether the taken party is the offerer (its egress is toward A).
        toward_a: bool,
        heard: split::HeardSinks,
        /// Set by the actor when the sinks were adopted (the takeover is current), so the sender can
        /// refuse a tap that would stay on the other party's voice.
        adopted: Arc<std::sync::atomic::AtomicBool>,
    },
    /// Take a split's forks (labelled `tag`) off and end the isolation, **if** the split is still the
    /// one `epoch` was issued under; a stale one, applied late after its sender gave up, is ignored
    /// (media_pipeline/split.rs).
    SplitDetach {
        epoch: u64,
        tag: String,
        /// Whether the detach ends every prompt toward the parties first, as the takeover's does (set
        /// only by a takeover's own detach; a split's, and an attach that is undone, stop nothing).
        stop_plays: bool,
        reply: Option<tokio::sync::oneshot::Sender<split::DetachOutcome>>,
    },
    /// Isolate both parties now, silent until [`MediaControl::SplitAttach`] arrives. `epoch` is the
    /// split's generation, read by every later control that would lift the isolation.
    SplitIsolate {
        epoch: Arc<std::sync::atomic::AtomicU64>,
    },
    /// Reply once every control sent before this one has been applied (media_pipeline/split.rs).
    Barrier {
        reply: tokio::sync::oneshot::Sender<()>,
    },
    /// Mix a bot into what the parties hear, on top of the relay (media_pipeline/join.rs).
    JoinAttach(Box<join::JoinAttach>),
    /// Take a join's bot off, **if** the join is still the one `epoch` was issued under; a stale
    /// one, applied late after its sender gave up, is ignored (media_pipeline/join.rs).
    JoinDetach {
        epoch: u64,
        reply: Option<tokio::sync::oneshot::Sender<split::DetachOutcome>>,
    },
    /// Tear the call down: flush recordings and exit the actor loop.
    Stop,
}

/// A message into a [`MediaCall`] actor's single mailbox: a redirected datagram or a control op.
pub enum MediaInput {
    /// A datagram redirected by the datapath for one of this call's endpoints.
    Packet(RxPacket),
    /// A control operation from the engine.
    Control(MediaControl),
}

/// The registry of media-processing calls: routes redirected datagrams to the owning actor's mailbox
/// and holds each call's control handle for teardown. Mirrors the [`crate::srtp_bridge::SrtpBridge`]
/// "registry + dispatcher" shape so the single redirect dispatcher can route by [`EndpointId`].
#[derive(Default)]
pub struct MediaRegistry {
    /// Endpoint → the owning call actor's mailbox (the dispatcher's routing table).
    routes: DashMap<EndpointId, flume::Sender<MediaInput>>,
    /// Call-id → control handle (mailbox + endpoints), for control verbs and teardown.
    calls: DashMap<String, CallHandle>,
    /// Endpoint → where that party's media is observed to come from, published by each running call
    /// as its symmetric-RTP latch adopts a source. Shared with the actors (an `Arc` per call) because
    /// the actor owns its `MediaCall` and the control path cannot read into it; the call record needs
    /// the address the pipeline actually replies to, not the one that was signalled.
    observed: Arc<DashMap<EndpointId, SocketAddr>>,
    /// The userspace RTCP relays of kernel-relayed floor calls. Routed through this registry so the
    /// one `media` handle the redirect dispatcher already holds reaches them; kept apart from
    /// `calls` so a relay is never mistaken for a media actor (`is_media_call`, promotion).
    rtcp_relays: crate::rtcp_relay::RtcpRelayRegistry,
    /// Calls with a split bridge on them: an actor registered for one starts isolated.
    split_calls: DashMap<String, Arc<std::sync::atomic::AtomicU64>>,
    /// The calls whose split is a takeover, with the labels of the taps that stand for the other
    /// party's voice in it (see [`MediaRegistry::ensure_takeover_view`]).
    takeover_views: DashMap<String, TakeoverView>,
    /// The calls whose single leg a `join_leg` relay carries: the relay's actor and which party of it
    /// the call's leg is (`true`: A). Their attachment controls follow it (see [`joined_route`]).
    joined_routes: DashMap<String, (String, bool)>,
    /// Test probe: whether each call's actor was registered with its egress already withheld, which is
    /// the state it takes its first playout tick in.
    #[cfg(test)]
    started_withholding: DashMap<String, bool>,
}

/// A takeover's view of a call: which party the bot took and the labels of the taps that stand for
/// the other party's voice in it.
struct TakeoverView {
    taken_is_offerer: bool,
    heard: Vec<String>,
}

/// A handle to a running media-call actor.
struct CallHandle {
    mailbox: flume::Sender<MediaInput>,
    endpoints: [EndpointId; 2],
    /// Companion (non-muxed) RTCP endpoints routed to this actor, if any (secure-transcode leg).
    rtcp_endpoints: Vec<EndpointId>,
    task: tokio::task::JoinHandle<()>,
    /// `true` for a promoted passthrough relay (no transcode) — distinguishes it from a transcoding
    /// call so the engine's silence/play/DTMF guards stay correct.
    relay_only: bool,
    /// The call's far-facing SDES-SRTP leg for a secure-transcode (`SrtpMedia`) or secure↔secure
    /// (`SrtpTranscryptMedia`) call — retained so an HA checkpoint or a renegotiation can read its
    /// live SRTP rollover (RFC 3711 §3.3.1), which the running actor otherwise owns exclusively.
    /// `None` for a plaintext transcode / relay call.
    secure_leg: Option<Arc<Mutex<SecureLeg>>>,
    /// The near party's own leg, on a secure↔secure call only. A renegotiation has to carry **both**
    /// parties' rollovers: rebuilding the pipeline restarts whichever counter it does not seed, and
    /// a restarted ROC makes that party's SRTP unverifiable at the peer (RFC 3711 §3.3.1). The
    /// transcrypt bridge learned this already; the transcode twin holds two legs for the same reason.
    near_secure_leg: Option<Arc<Mutex<SecureLeg>>>,
}

impl MediaRegistry {
    /// Media-call actors currently registered, relay-only promotions included. A read-only leak probe:
    /// it drains to zero once every call is gone, which the loadgen soak asserts after its drain.
    #[must_use]
    pub fn call_count(&self) -> usize {
        self.calls.len()
    }

    /// Endpoints currently routed to a media actor. Drains with the calls, like [`Self::call_count`].
    #[must_use]
    pub fn route_count(&self) -> usize {
        self.routes.len()
    }

    /// Whether the registry routes datagrams for `endpoint` (the dispatcher's predicate).
    #[must_use]
    pub fn owns(&self, endpoint: EndpointId) -> bool {
        self.routes.contains_key(&endpoint) || self.rtcp_relays.owns(endpoint)
    }

    /// The userspace RTCP relays of kernel-relayed floor calls.
    #[must_use]
    pub fn rtcp_relays(&self) -> &crate::rtcp_relay::RtcpRelayRegistry {
        &self.rtcp_relays
    }

    /// Test-only: the two ingress endpoints a registered call routes. They are **equal** for an
    /// offer-only single-leg self-echo call (both directions face the caller on one endpoint) and
    /// **distinct** for a 2-leg call — the structural difference the echo tests assert on.
    #[cfg(test)]
    pub(crate) fn call_endpoints(&self, call_id: &str) -> Option<[EndpointId; 2]> {
        self.calls.get(call_id).map(|handle| handle.endpoints)
    }

    /// Tell the call that owns `endpoint` that ICE selected `remote` for it
    /// ([`MediaControl::IceSelected`]). Returns whether a call owns the endpoint.
    pub fn ice_selected(&self, endpoint: EndpointId, remote: SocketAddr) -> bool {
        self.routes.get(&endpoint).is_some_and(|mailbox| {
            mailbox
                .try_send(MediaInput::Control(MediaControl::IceSelected {
                    endpoint,
                    remote,
                }))
                .is_ok()
        })
    }

    /// Route a redirected datagram to its owning call actor (drop on a full or closed mailbox —
    /// late media is worthless).
    pub fn dispatch(&self, packet: RxPacket) {
        if let Some(mailbox) = self.routes.get(&packet.endpoint) {
            if mailbox.try_send(MediaInput::Packet(packet)).is_err() {
                tracing::trace!("media-call mailbox full or closed; dropping redirected datagram");
            }
        } else {
            self.rtcp_relays.dispatch(packet);
        }
    }

    /// Whether `call_id`'s actor was registered with its egress already withheld (test probe).
    #[cfg(test)]
    pub fn started_withholding_egress(&self, call_id: &str) -> Option<bool> {
        self.started_withholding
            .get(call_id)
            .map(|started| *started)
    }

    /// Register a built [`MediaCall`] and spawn its actor over `datapath`, with `events` as the
    /// owner's async event sink (DTMF events are pushed there). Returns once the actor is spawned, with
    /// the identity of the registration ([`Self::stop_registration`]).
    pub fn register<D>(
        &self,
        call: MediaCall,
        datapath: D,
        events: Option<flume::Sender<Event>>,
    ) -> tokio::task::Id
    where
        D: Datapath + Clone + Send + 'static,
    {
        let mut call = call;
        call.set_rtcp_tap(datapath.rtcp_tap());
        let call_id = call.call_id.clone();
        let endpoints = call.endpoints();
        let rtcp_endpoints = call.rtcp_endpoints();
        let relay_only = call.is_relay_only();
        // Clone out the shared secure leg (if any) before the actor takes ownership of the `MediaCall`,
        // so an HA checkpoint can reach its SRTP rollover (RFC 3711 §3.3.1). The `Arc` is the same
        // instance the actor holds — reads are a brief, uncontended lock.
        let secure_leg = call.far_secure_leg();
        let near_secure_leg = call.near_secure_leg();
        // Re-registering a call id **replaces** its actor, so retire the displaced one first: a
        // `DashMap::insert` would only drop its `CallHandle`, and dropping a `JoinHandle` *detaches*
        // the task rather than aborting it — the old actor would keep running forever, unreachable but
        // still holding its codec state, jitter buffers and fork sinks. Stop it and drop its routes before the new ones go in, so an overlapping endpoint is
        // re-pointed rather than orphaned.
        self.deregister(&call_id);
        // The takeover's view is read once, here, after the displaced actor is gone: a label added from
        // now on is sent to a call with no actor (and refused) or to the new one, whose own add mutes it.
        if let Some(epoch) = self.split_calls.get(&call_id) {
            match self.takeover_views.get(&call_id) {
                Some(view) => {
                    call.begin_takeover(epoch.clone(), view.taken_is_offerer, view.heard.clone());
                }
                None => call.begin_split(epoch.clone()),
            }
        }
        #[cfg(test)]
        self.started_withholding.insert(
            call_id.clone(),
            !call.a_to_b.peer_receives && !call.b_to_a.peer_receives,
        );
        let (mailbox, inbox) = flume::bounded(1024);
        for endpoint in endpoints
            .iter()
            .copied()
            .chain(rtcp_endpoints.iter().copied())
        {
            self.routes.insert(endpoint, mailbox.clone());
        }
        let call = call.observing(self.observed.clone());
        let task = tokio::spawn(run_media_call(call, inbox, datapath, events));
        let registration = task.id();
        self.calls.insert(
            call_id,
            CallHandle {
                mailbox,
                endpoints,
                rtcp_endpoints,
                task,
                relay_only,
                secure_leg,
                near_secure_leg,
            },
        );
        registration
    }

    /// Whether `call_id` is registered in the media slow path at all (transcoding **or** a promoted
    /// relay-only call). A SIPREC raw tee can attach to either, so `subscribe_request` checks this.
    #[must_use]
    pub fn is_media_call(&self, call_id: &str) -> bool {
        self.calls.contains_key(call_id)
    }

    /// Where a redirected endpoint's party is observed to send from, once this call's symmetric-RTP
    /// latch has adopted a source. `None` before the first accepted packet and on a party that sends
    /// from exactly the address it signalled — in both, the signalled address is what the pipeline
    /// replies to, so a caller falls back to it.
    #[must_use]
    pub fn latched_source(&self, endpoint: EndpointId) -> Option<SocketAddr> {
        self.observed.get(&endpoint).map(|latched| *latched)
    }

    /// Snapshot the live SRTP rollover of a secure-transcode (`SrtpMedia`) call's shared [`SecureLeg`]
    /// for an HA checkpoint — the per-SSRC ROC + outbound SRTCP index that are estimated from observed
    /// packets and so cannot be re-derived from the SDES keys on a standby (RFC 3711 §3.3.1 / §3.4).
    /// `None` if the call is unknown or is not a secure-transcode call. The lock is held only for the
    /// snapshot copy (no `.await` under it), so it never blocks the actor's per-packet path materially.
    #[must_use]
    pub fn rollover_snapshot(&self, call_id: &str) -> Option<SecureLegRollover> {
        let handle = self.calls.get(call_id)?;
        let leg = handle.secure_leg.as_ref()?;
        let guard = leg.lock().ok()?;
        Some(guard.rollover_snapshot())
    }

    /// The **near** party's live SRTP rollover on a secure↔secure (`SrtpTranscryptMedia`) call, the
    /// twin of [`MediaRegistry::rollover_snapshot`]. `None` on every shape where A is not itself a
    /// secure party, so a caller can ask unconditionally and seed whatever comes back.
    #[must_use]
    pub fn near_rollover_snapshot(&self, call_id: &str) -> Option<SecureLegRollover> {
        let handle = self.calls.get(call_id)?;
        let leg = handle.near_secure_leg.as_ref()?;
        let guard = leg.lock().ok()?;
        Some(guard.rollover_snapshot())
    }

    /// Whether `call_id` is a **transcoding** media call (decode/re-encode), i.e. registered and not
    /// relay-only. The silence/play/DTMF verbs need a transcoding call (they own the egress codec); a
    /// promoted passthrough relay forwards opaque payloads and cannot synthesize audio.
    #[must_use]
    pub fn is_transcoding_call(&self, call_id: &str) -> bool {
        self.calls
            .get(call_id)
            .is_some_and(|handle| !handle.relay_only)
    }

    /// Count of live **transcoding** media calls (excludes promoted relay-only passthrough calls) —
    /// the expensive, decode/re-encode subset the cluster `load` command reports so a dispatcher can
    /// weight a node's real cost above its raw call count.
    #[must_use]
    pub fn transcode_call_count(&self) -> usize {
        self.calls
            .iter()
            .filter(|entry| !entry.value().relay_only)
            .count()
    }

    /// Whether `call_id` is a promoted relay-only call (a passthrough leg taken to userspace for a
    /// SIPREC raw tee). Used to decide whether `unsubscribe` should demote it back to in-kernel
    /// `Forward` once its last subscription is gone.
    #[must_use]
    pub fn is_relay_call(&self, call_id: &str) -> bool {
        self.calls
            .get(call_id)
            .is_some_and(|handle| handle.relay_only)
    }

    /// Snapshot a live media call's end-of-call quality for the CDR (per-direction MOS / loss / jitter),
    /// by asking its actor over the mailbox. `None` if the call is unknown (e.g. a plain in-kernel relay
    /// with no actor), its mailbox is closed, or the actor does not answer within `timeout` — a slow or
    /// already-aborted actor must never stall teardown, so the engine then logs a counters-only CDR.
    pub async fn final_quality(
        &self,
        call_id: &str,
        timeout: std::time::Duration,
    ) -> Option<FinalCallQuality> {
        let mailbox = self.calls.get(call_id)?.mailbox.clone();
        let (reply_tx, reply_rx) = tokio::sync::oneshot::channel();
        if mailbox
            .try_send(MediaInput::Control(MediaControl::Report {
                reply: reply_tx,
            }))
            .is_err()
        {
            return None;
        }
        tokio::time::timeout(timeout, reply_rx).await.ok()?.ok()
    }

    /// Whether a prompt or an overlay is playing on `call_id`, by asking its actor; `None` when the
    /// call has no actor or it does not answer within [`split::CONTROL_CONFIRM_TIMEOUT`].
    pub async fn prompt_playing(&self, call_id: &str) -> Option<bool> {
        let mailbox = self.calls.get(call_id)?.mailbox.clone();
        let (reply, answered) = tokio::sync::oneshot::channel();
        // The send waits for room in a full mailbox, so it is inside the bound with the reply: a
        // stalled actor must not hold the caller (and the call's lane) forever.
        let asked = async {
            mailbox
                .send_async(MediaInput::Control(MediaControl::PromptState { reply }))
                .await
                .ok()?;
            answered.await.ok()
        };
        tokio::time::timeout(split::CONTROL_CONFIRM_TIMEOUT, asked)
            .await
            .ok()?
    }

    /// Tear a call's actor down: stop it, drop its routes, and let it run its teardown before the
    /// task is aborted.
    ///
    /// The grace period is the whole point. This used to send `Stop` and call `abort()` on the very
    /// next line, which is a race the abort essentially always wins: the actor is parked on its
    /// mailbox, the abort drops that future, and **everything after the actor's loop never runs**.
    /// That teardown is where a prompt still in flight is reported finished, so a controller
    /// awaiting it was never released. (Recordings stream to disk from their own writer tasks and
    /// are ended from the engine's registry, so they do not depend on it.)
    ///
    /// The wait runs on a detached task so this stays synchronous for its callers, and falls back to
    /// an immediate abort when there is no runtime to spawn on.
    pub fn deregister(&self, call_id: &str) {
        let Some(mut task) = self.detach_actor(call_id) else {
            return;
        };
        match tokio::runtime::Handle::try_current() {
            Ok(runtime) => {
                runtime.spawn(async move {
                    if tokio::time::timeout(ACTOR_TEARDOWN_GRACE, &mut task)
                        .await
                        .is_err()
                    {
                        // A wedged actor must not outlive its call, recording or not.
                        task.abort();
                    }
                });
            }
            Err(_) => task.abort(),
        }
    }

    /// [`Self::deregister`], but returning only once the actor has exited — for handing the leg to
    /// something else that must never run alongside it. Two owners of one secure leg would encrypt
    /// under the same SRTP index (RFC 3711 §9.1), and two senders on one endpoint would interleave two
    /// RTP sequence series toward one peer (RFC 3550 §5.1).
    pub async fn stop(&self, call_id: &str) {
        let Some(mut task) = self.detach_actor(call_id) else {
            return;
        };
        if tokio::time::timeout(ACTOR_TEARDOWN_GRACE, &mut task)
            .await
            .is_err()
        {
            task.abort();
            let _ = task.await;
        }
    }

    /// The identity of the actor registered under `call_id` right now, to stop that registration
    /// and no other later ([`Self::stop_registration`]).
    #[cfg(test)]
    #[must_use]
    pub fn registration_of(&self, call_id: &str) -> Option<tokio::task::Id> {
        self.calls.get(call_id).map(|handle| handle.task.id())
    }

    /// [`Self::stop`] for one registration: a no-op when `call_id` has been registered again since
    /// (a call created under the id owns its own actor, which is not the caller's to stop).
    pub async fn stop_registration(&self, call_id: &str, registration: tokio::task::Id) {
        let Some(mut task) = self.detach_actor_matching(call_id, Some(registration)) else {
            return;
        };
        if tokio::time::timeout(ACTOR_TEARDOWN_GRACE, &mut task)
            .await
            .is_err()
        {
            task.abort();
            let _ = task.await;
        }
    }

    /// Remove `call_id`'s actor from the registry and its routes, and tell it to stop; the caller
    /// decides whether to wait for it.
    fn detach_actor(&self, call_id: &str) -> Option<tokio::task::JoinHandle<()>> {
        self.detach_actor_matching(call_id, None)
    }

    /// [`Self::detach_actor`], only for the registration `only` names when it is given.
    fn detach_actor_matching(
        &self,
        call_id: &str,
        only: Option<tokio::task::Id>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        let (_, handle) = self.calls.remove_if(call_id, |_, handle| {
            only.is_none_or(|id| handle.task.id() == id)
        })?;
        // Dropped first (`dispatch` holds a route while it queues), so no packet queues behind `Stop`.
        for endpoint in handle
            .endpoints
            .iter()
            .copied()
            .chain(handle.rtcp_endpoints.iter().copied())
        {
            self.routes.remove(&endpoint);
            // What this call learned dies with it: a re-used endpoint id must start from its own
            // signalled address, never from the previous call's peer.
            self.observed.remove(&endpoint);
        }
        let _ = handle
            .mailbox
            .try_send(MediaInput::Control(MediaControl::Stop));
        Some(handle.task)
    }
}

/// RFC 5761 demux: a datagram whose second byte's payload-type field is in `64..=95` is RTCP (never a
/// valid RTP payload type at that offset), so the muxed RTP/RTCP flow can tell them apart.
pub(crate) fn is_rtcp_datagram(data: &[u8]) -> bool {
    data.len() >= 2 && (64..=95).contains(&(data[1] & 0x7f))
}

/// A µ-law ↔ A-law transcoding call, for the engine's own unit tests of how a call is built.
#[cfg(test)]
pub(crate) fn test_call() -> MediaCall {
    tests::ulaw_alaw_call()
}

#[cfg(test)]
mod tests {
    // Test seam: reaches the private registry, so it lives here rather than above the gate.
    impl MediaRegistry {
        /// Swap `call_id`'s control mailbox for one nobody reads and hand back its receiver: an actor
        /// that is registered but no longer serving its mailbox, as one stuck in a long step is.
        pub(crate) fn stall_mailbox(&self, call_id: &str) -> Option<flume::Receiver<MediaInput>> {
            let mut handle = self.calls.get_mut(call_id)?;
            let (mailbox, unread) = flume::bounded(1024);
            handle.mailbox = mailbox;
            Some(unread)
        }
    }

    use super::*;
    use siphon_rtp_media::wav::WavRecorder;

    use siphon_rtp_codec::g711::G711;
    use siphon_rtp_codec::g722::G722;
    use siphon_rtp_codec::l16::L16;

    const A_ADDR: &str = "127.0.0.2:5000";
    const B_ADDR: &str = "127.0.0.3:6000";

    fn addr(text: &str) -> SocketAddr {
        text.parse().expect("addr")
    }

    fn endpoint(id: u64) -> EndpointId {
        EndpointId(id)
    }

    impl MediaCall {
        /// Test shorthand for the historical `play_media`: a superseding recorded prompt at unity
        /// gain with no duration cap — the shape every pre-overlay test used.
        pub(crate) fn start_prompt(
            &mut self,
            toward_a: bool,
            player: PcmPlayer,
            play_id: u64,
            events: &mut Vec<Event>,
        ) {
            let started = self.start_play_audio(
                toward_a,
                PlayRequest::Pcm(Box::new(player)),
                Gain::unity(),
                None,
                play_id,
                events,
            );
            assert!(started.is_ok(), "the test prompt must start: {started:?}");
        }
    }

    /// Build a µ-law(A) ↔ A-law(B) transcoding call, both legs 8 kHz/20 ms.
    pub(crate) fn ulaw_alaw_call() -> MediaCall {
        ulaw_alaw_call_on(1, 2)
    }

    /// The same call wired to a chosen pair of engine endpoints, for tests that need two registrations
    /// with *different* endpoint sets.
    fn ulaw_alaw_call_on(a_endpoint: u64, b_endpoint: u64) -> MediaCall {
        let a_to_b = DirectionConfig {
            ingress_endpoint: endpoint(a_endpoint), // A's engine socket
            accepted_source: SourceFilter::Exact(addr(A_ADDR).ip()),
            egress_endpoint: endpoint(b_endpoint), // B's engine socket
            egress_dst: addr(B_ADDR),
            decoder: Box::new(G711::ulaw()),
            encoder: Box::new(G711::alaw()),
            egress_ssrc: 0xB000_0001,
            egress_payload_type: 8,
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
        };
        let b_to_a = DirectionConfig {
            ingress_endpoint: endpoint(b_endpoint),
            accepted_source: SourceFilter::Exact(addr(B_ADDR).ip()),
            egress_endpoint: endpoint(a_endpoint),
            egress_dst: addr(A_ADDR),
            decoder: Box::new(G711::alaw()),
            encoder: Box::new(G711::ulaw()),
            egress_ssrc: 0xA000_0001,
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
        };
        MediaCall::new(
            "call-1",
            "tag-a",
            Some("tag-b".into()),
            a_to_b,
            b_to_a,
            true,
        )
    }

    /// The pending-key gate must cover **egress that the pipeline synthesises itself**, not just
    /// relayed ingress. A prompt, comfort noise, a relayed telephone-event or an echo reflect all
    /// reach the wire through `push_egress`, so an unkeyed DTLS peer must receive none of them —
    /// otherwise the engine puts the other party's cleartext on a link that negotiated encryption.
    #[test]
    fn an_unkeyed_single_leg_secure_call_emits_no_comfort_noise() {
        // A single-leg IVR's idle egress is a *continuous* comfort-noise stream, produced by the
        // playout tick with no ingress needed. On a secure offerer that stream must not start before
        // the `SecureLeg` lands — and `answer_local` promotes the actor first and keys it after, so
        // there is a real window. Before the actor was gated at construction, comfort noise went out
        // in the clear in that window: the leak the whole secure-offerer path exists to prevent.
        //
        // The single-leg gate is its own (`with_near_secure_pending` / `attach_near_secure_leg`),
        // because both directions face the same caller and each must both decrypt and encrypt.
        let mut call = ulaw_alaw_call()
            .with_comfort_idle(None)
            .with_near_secure_pending();
        let mut out = Vec::new();
        let mut events = Vec::new();
        for _ in 0..50 {
            call.tick(&mut out, &mut events);
        }
        assert!(
            out.is_empty(),
            "comfort noise reached an unkeyed secure caller: {} datagram(s) escaped",
            out.len()
        );

        // Once the key lands the same call emits normally — a hold, not a mute.
        let key = siphon_rtp_srtp::sdes::SrtpKeyMaterial::from_inline_bytes(&[7u8; 30])
            .expect("30 bytes");
        call.attach_near_secure_leg(Arc::new(Mutex::new(SecureLeg::new(&key, &key))));
        out.clear();
        for _ in 0..5 {
            call.tick(&mut out, &mut events);
        }
        assert!(
            !out.is_empty(),
            "after the key is attached the comfort-idle egress must resume"
        );
    }

    #[test]
    fn an_ice_leg_sends_nothing_until_its_agent_selects_and_then_sends_to_the_pair() {
        // RFC 8445 §12: the signalled address is only a candidate, so a single-leg pipeline whose
        // caller runs ICE holds its comfort-idle egress until the agent selects, then aims it at the
        // selected pair rather than at the `c=` it was built with.
        let (a_endpoint, b_endpoint) = (1, 2);
        let mut call = ulaw_alaw_call_on(a_endpoint, b_endpoint)
            .with_comfort_idle(None)
            .with_egress_awaiting_ice(endpoint(a_endpoint))
            .with_egress_awaiting_ice(endpoint(b_endpoint));
        let mut out = Vec::new();
        let mut events = Vec::new();
        for _ in 0..50 {
            call.tick(&mut out, &mut events);
        }
        assert!(
            out.is_empty(),
            "{} datagram(s) left before selection",
            out.len()
        );

        let selected = addr("198.51.100.7:40000");
        call.ice_selected(endpoint(a_endpoint), selected);
        call.ice_selected(endpoint(b_endpoint), selected);
        for _ in 0..5 {
            call.tick(&mut out, &mut events);
        }
        assert!(
            !out.is_empty(),
            "the egress resumes once a pair is selected"
        );
        assert!(
            out.iter().all(|datagram| datagram.dst == selected),
            "every datagram goes to the selected pair"
        );
        assert_eq!(
            call.a_to_b.accepted_source,
            SourceFilter::Exact(selected.ip()),
            "the pipeline's gate narrows to the selected remote"
        );
    }

    #[test]
    fn an_ice_selection_moves_the_companion_rtcp_relay_that_sends_toward_the_leg() {
        // RFC 8445 §8.1.1: everything on the component goes to the selected remote, so a plain
        // party's RTCP port carried to an ICE leg follows the pair with the media.
        let (plain_rtcp, secure_rtp) = (endpoint(3), endpoint(2));
        let signalled = addr("203.0.113.9:6001");
        let relay = RtcpRelay::new(
            plain_rtcp,
            SourceFilter::Exact(addr("127.0.0.2:5001").ip()),
            secure_rtp,
            signalled,
        );
        let mut call = ulaw_alaw_call().with_rtcp_relays(vec![relay]);
        let selected = addr("198.51.100.7:40000");
        call.ice_selected(secure_rtp, selected);
        assert_eq!(
            call.rtcp[0].egress_dst, selected,
            "the relay follows the pair"
        );
        call.ice_selected(endpoint(1), addr("198.51.100.8:40002"));
        assert_eq!(
            call.rtcp[0].egress_dst, selected,
            "a selection on another endpoint leaves it alone"
        );
    }

    /// A relay of a party's RTCP port whose gates are open, built beside a call whose A party has an
    /// open gate too (`symmetric`).
    fn symmetric_party_with_rtcp_port() -> MediaCall {
        let relay = RtcpRelay::new(
            endpoint(3),
            SourceFilter::Any,
            endpoint(4),
            addr("127.0.0.3:6001"),
        )
        .from_party(true);
        let mut call = ulaw_alaw_call()
            .with_leg_latch(true, true)
            .with_rtcp_relays(vec![relay]);
        call.a_to_b.accepted_source = SourceFilter::Any;
        call
    }

    fn receiver_report_of(ssrc: u32) -> Vec<u8> {
        let mut report = vec![0x80, 201, 0x00, 0x01];
        report.extend_from_slice(&ssrc.to_be_bytes());
        report
    }

    /// RFC 3550 §8, docs/security-and-nat.md §4: RTCP never latches a source, so on an open gate it is
    /// admitted only from the IP the party's RTP has locked to, and from nowhere before that.
    #[test]
    fn an_open_gate_admits_a_partys_rtcp_only_from_the_ip_its_rtp_locked_to() {
        let (own, stranger) = ("127.0.0.2:5001", "127.0.0.9:5001");
        let mut call = symmetric_party_with_rtcp_port();
        let (mut out, mut events) = (Vec::new(), Vec::new());
        let report = receiver_report_of(0x0A0A_0A0A);
        assert_eq!(
            call.process(&rx(3, own, report.clone()), &mut out, &mut events),
            Ingress::Refused,
            "nothing has locked: RTCP is dropped, even from the signalled party"
        );
        assert!(out.is_empty());
        call.process(&rx(1, A_ADDR, ulaw_rtp(1, 0xFF)), &mut out, &mut events);
        out.clear();
        assert_eq!(
            call.process(&rx(3, stranger, report.clone()), &mut out, &mut events),
            Ingress::Refused,
            "a stranger beside the locked stream is dropped"
        );
        assert!(out.is_empty());
        assert_eq!(
            call.process(&rx(3, own, report.clone()), &mut out, &mut events),
            Ingress::Accepted
        );
        assert_eq!(out.len(), 1, "the locked party's RTCP is relayed");
        assert_eq!(out[0].endpoint, endpoint(4));
        assert_eq!(
            word(&out[0].data, 4),
            0xB000_0001,
            "under the SSRC the re-originated stream is read by (RFC 3550 §6.4.1)"
        );
    }

    /// An ICE leg's gate is narrowed to the selected pair (RFC 8445 §8.1.1), and RTCP follows it.
    #[test]
    fn an_ice_selection_narrows_a_partys_rtcp_to_the_selected_ip() {
        let mut call = symmetric_party_with_rtcp_port();
        let selected = addr("198.51.100.7:40000");
        call.ice_selected(endpoint(1), selected);
        let (mut out, mut events) = (Vec::new(), Vec::new());
        let report = receiver_report_of(0x0A0A_0A0A);
        assert_eq!(
            call.process(
                &rx(3, "198.51.100.9:40001", report.clone()),
                &mut out,
                &mut events
            ),
            Ingress::Refused
        );
        assert_eq!(
            call.process(&rx(3, "198.51.100.7:40001", report), &mut out, &mut events),
            Ingress::Accepted
        );
        assert_eq!(out.len(), 1);
    }

    /// RFC 4961, RFC 3550 §6.4.1: the party's RTCP port is learned once, from an admitted datagram
    /// whose first report carries the SSRC its RTP latched on; until then a destination that names no
    /// place gets nothing, a report of another SSRC teaches nothing, and a later source moves nothing.
    #[test]
    fn a_partys_rtcp_port_is_learned_once_from_its_own_ssrc() {
        let unknown = addr("0.0.0.0:0");
        let mut call = symmetric_party_with_rtcp_port()
            .with_plain_rtcp_port(false, Some((endpoint(3), unknown)));
        let (mut out, mut events) = (Vec::new(), Vec::new());
        let towards_a = receiver_report_of(0x0B0B_0B0B);
        call.process(&rx(2, B_ADDR, towards_a.clone()), &mut out, &mut events);
        assert!(
            out.is_empty(),
            "B's RTCP is not sent to a port nobody has named"
        );
        call.process(&rx(1, A_ADDR, ulaw_rtp(1, 0xFF)), &mut out, &mut events);
        out.clear();
        let mut towards = |from: &str, ssrc: u32| {
            let mut out = Vec::new();
            call.process(
                &rx(3, from, receiver_report_of(ssrc)),
                &mut out,
                &mut events,
            );
            out.clear();
            call.process(&rx(2, B_ADDR, towards_a.clone()), &mut out, &mut events);
            out.first().map(|datagram| datagram.dst)
        };
        assert_eq!(
            towards("127.0.0.2:5555", 0x0A0A_0A0A),
            None,
            "a report of another SSRC is no proof the port is the party's"
        );
        assert_eq!(
            towards("127.0.0.2:5555", 0x1234_5678),
            Some(addr("127.0.0.2:5555")),
            "B's RTCP goes to the port A's own RTCP came from"
        );
        assert_eq!(
            towards("127.0.0.2:6666", 0x1234_5678),
            Some(addr("127.0.0.2:5555")),
            "a later source, even of the same SSRC and IP, moves nothing"
        );
    }

    /// A party that does not learn (`asymmetric`) keeps its RTCP on the port it signalled.
    #[test]
    fn a_party_that_does_not_learn_keeps_its_rtcp_port() {
        let signalled = addr("127.0.0.2:5001");
        let mut call = symmetric_party_with_rtcp_port()
            .with_leg_latch(false, true)
            .with_plain_rtcp_port(false, Some((endpoint(3), signalled)));
        // It learns nothing, so its RTP gate is the signalled address.
        call.a_to_b.accepted_source = SourceFilter::Exact(addr(A_ADDR).ip());
        let (mut out, mut events) = (Vec::new(), Vec::new());
        call.process(&rx(1, A_ADDR, ulaw_rtp(1, 0xFF)), &mut out, &mut events);
        call.process(
            &rx(3, "127.0.0.2:5555", receiver_report_of(0x1234_5678)),
            &mut out,
            &mut events,
        );
        out.clear();
        call.process(
            &rx(2, B_ADDR, receiver_report_of(0x0B0B_0B0B)),
            &mut out,
            &mut events,
        );
        assert_eq!(out.first().map(|datagram| datagram.dst), Some(signalled));
    }

    /// RFC 5761 §4, RFC 7983: a companion RTCP relay carries RTCP and nothing else. An RTP-shaped
    /// datagram from the locked source is dropped and counted, never sealed or forwarded.
    #[test]
    fn a_companion_rtcp_relay_drops_a_datagram_that_is_not_rtcp() {
        let mut call = symmetric_party_with_rtcp_port();
        let (mut out, mut events) = (Vec::new(), Vec::new());
        call.process(&rx(1, A_ADDR, ulaw_rtp(1, 0xFF)), &mut out, &mut events);
        out.clear();
        assert_eq!(
            call.process(
                &rx(3, "127.0.0.2:5555", ulaw_rtp(2, 0xFF)),
                &mut out,
                &mut events
            ),
            Ingress::DroppedFromPeer
        );
        assert!(out.is_empty());
    }

    /// A subnet gate exists for carriers that split RTP and RTCP across nearby addresses: a
    /// neighbour in the block is admitted for RTCP after the party's RTP has latched, as before.
    #[test]
    fn a_subnet_gate_admits_rtcp_from_a_neighbouring_ip_after_rtp_latched() {
        let mut call = symmetric_party_with_rtcp_port();
        call.a_to_b.accepted_source = SourceFilter::Subnet(addr("127.0.0.0:0").ip(), 24);
        let (mut out, mut events) = (Vec::new(), Vec::new());
        call.process(&rx(1, A_ADDR, ulaw_rtp(1, 0xFF)), &mut out, &mut events);
        let report = receiver_report_of(0x1234_5678);
        assert_eq!(
            call.process(
                &rx(3, "127.0.0.9:5555", report.clone()),
                &mut out,
                &mut events
            ),
            Ingress::Accepted,
            "a neighbour in the block is admitted once the stream has latched"
        );
        assert_eq!(
            call.process(&rx(3, "198.51.100.9:5555", report), &mut out, &mut events),
            Ingress::Refused,
            "an address outside the block is not"
        );
    }

    /// A source that has not passed the gates is refused whatever it sends, which is no sign of
    /// life; a datagram of an admitted source that is not RTCP is dropped and counts as live.
    #[test]
    fn a_strangers_non_rtcp_is_refused_and_no_sign_of_life() {
        let mut call = symmetric_party_with_rtcp_port();
        let (mut out, mut events) = (Vec::new(), Vec::new());
        call.process(&rx(1, A_ADDR, ulaw_rtp(1, 0xFF)), &mut out, &mut events);
        out.clear();
        let stranger = call.process(
            &rx(3, "127.0.0.9:5555", ulaw_rtp(2, 0xFF)),
            &mut out,
            &mut events,
        );
        assert_eq!(stranger, Ingress::Refused);
        assert!(
            !stranger.is_live(),
            "a spray must not hold an idle call open"
        );
        let admitted = call.process(
            &rx(3, "127.0.0.2:5555", ulaw_rtp(3, 0xFF)),
            &mut out,
            &mut events,
        );
        assert_eq!(admitted, Ingress::DroppedFromPeer);
        assert!(out.is_empty());
    }

    /// A plain party's RTCP from another port of its own IP is a forgery unless it carries the SSRC
    /// its RTP latched on, and once the port is learned only that address is admitted.
    #[test]
    fn a_plain_partys_rtcp_is_admitted_on_its_ssrc_and_then_from_the_learned_port_only() {
        let mut call = symmetric_party_with_rtcp_port()
            .with_plain_rtcp_port(false, Some((endpoint(3), addr("127.0.0.2:5001"))));
        let (mut out, mut events) = (Vec::new(), Vec::new());
        call.process(&rx(1, A_ADDR, ulaw_rtp(1, 0xFF)), &mut out, &mut events);
        out.clear();
        let wrong = receiver_report_of(0x0A0A_0A0A);
        let right = receiver_report_of(0x1234_5678);
        assert_eq!(
            call.process(
                &rx(3, "127.0.0.2:5555", wrong.clone()),
                &mut out,
                &mut events
            ),
            Ingress::Refused,
            "before the port is learned, another SSRC is refused"
        );
        assert!(out.is_empty());
        assert_eq!(
            call.process(
                &rx(3, "127.0.0.2:5555", right.clone()),
                &mut out,
                &mut events
            ),
            Ingress::Accepted
        );
        out.clear();
        assert_eq!(
            call.process(&rx(3, "127.0.0.2:6666", right), &mut out, &mut events),
            Ingress::Refused,
            "and another port is refused whatever it carries"
        );
        assert!(out.is_empty());
    }

    /// A party that has sent no RTP has no SSRC to prove: its receiver reports are heard on the gates
    /// and teach nothing, so a receive-only party keeps its RTCP flowing on the signalled port.
    #[test]
    fn a_plain_party_that_sends_no_rtp_is_heard_on_the_gates_and_teaches_nothing() {
        let signalled = addr("127.0.0.2:5001");
        let mut call = symmetric_party_with_rtcp_port()
            .with_plain_rtcp_port(false, Some((endpoint(3), signalled)));
        call.a_to_b.accepted_source = SourceFilter::Exact(addr(A_ADDR).ip());
        let (mut out, mut events) = (Vec::new(), Vec::new());
        assert_eq!(
            call.process(
                &rx(3, "127.0.0.2:5555", receiver_report_of(0x0A0A_0A0A)),
                &mut out,
                &mut events
            ),
            Ingress::Accepted
        );
        out.clear();
        call.process(
            &rx(2, B_ADDR, receiver_report_of(0x0B0B_0B0B)),
            &mut out,
            &mut events,
        );
        assert_eq!(out.first().map(|datagram| datagram.dst), Some(signalled));
    }

    /// The RTP latch follows a same-SSRC rebind to another IP; the RTCP port learned on the old IP
    /// is then learned again under the same proof, and not before.
    #[test]
    fn a_rebind_of_the_rtp_latch_frees_the_rtcp_port_to_be_learned_again() {
        let mut call = symmetric_party_with_rtcp_port()
            .with_plain_rtcp_port(false, Some((endpoint(3), addr("127.0.0.2:5001"))));
        let (mut out, mut events) = (Vec::new(), Vec::new());
        call.process(&rx(1, A_ADDR, ulaw_rtp(1, 0xFF)), &mut out, &mut events);
        let right = receiver_report_of(0x1234_5678);
        call.process(
            &rx(3, "127.0.0.2:5555", right.clone()),
            &mut out,
            &mut events,
        );
        // The same SSRC, first from another port of the same IP, then from another IP.
        for (sequence, rtp_from, rtcp_from) in [
            (2, "127.0.0.2:5100", "127.0.0.2:5777"),
            (3, "127.0.0.7:5000", "127.0.0.7:5888"),
        ] {
            call.process(
                &rx(1, rtp_from, ulaw_rtp(sequence, 0xFF)),
                &mut out,
                &mut events,
            );
            out.clear();
            assert_eq!(
                call.process(&rx(3, rtcp_from, right.clone()), &mut out, &mut events),
                Ingress::Accepted,
                "the rebound party's RTCP, of its SSRC, is learned from its new address"
            );
            out.clear();
            call.process(
                &rx(2, B_ADDR, receiver_report_of(0x0B0B_0B0B)),
                &mut out,
                &mut events,
            );
            assert_eq!(
                out.first().map(|datagram| datagram.dst),
                Some(addr(rtcp_from))
            );
        }
    }

    /// RFC 3550 §6.1, §6.4.1: a Sender Report with its SDES relayed beside a transcoding direction
    /// leaves under the egress SSRC and is otherwise as it came, as on the multiplexed port.
    #[test]
    fn a_sender_report_with_sdes_is_renamed_and_otherwise_intact_on_a_companion_relay() {
        let mut call = symmetric_party_with_rtcp_port();
        let (mut out, mut events) = (Vec::new(), Vec::new());
        call.process(&rx(1, A_ADDR, ulaw_rtp(1, 0xFF)), &mut out, &mut events);
        out.clear();
        let mut compound = vec![0x80, 200, 0, 6];
        compound.extend_from_slice(&0x1234_5678u32.to_be_bytes());
        compound.extend_from_slice(&[7u8; 20]);
        compound.extend_from_slice(&[0x81, 202, 0, 3]);
        compound.extend_from_slice(&0x1234_5678u32.to_be_bytes());
        compound.extend_from_slice(&[1, 3, b'a', b'b', b'c', 0, 0, 0]);
        assert_eq!(
            call.process(
                &rx(3, "127.0.0.2:5555", compound.clone()),
                &mut out,
                &mut events
            ),
            Ingress::Accepted
        );
        assert_eq!(out.len(), 1);
        let sent = &out[0].data;
        assert_eq!(sent.len(), compound.len());
        assert_eq!(sent[..4], compound[..4]);
        assert_eq!(word(sent, 4), 0xB000_0001, "the SR is of the egress stream");
        assert_eq!(
            sent[8..],
            compound[8..],
            "report blocks and SDES as received"
        );
    }

    #[test]
    fn a_dtls_caller_is_keyed_on_the_directions_that_face_it() {
        // `DtlsOffererMedia`: pending on both directions until the handshake, then A's leg decrypts
        // A→B ingress and encrypts B→A egress, and B's side stays in the clear. Keying it with the
        // callee topology would encrypt toward the plaintext callee and hand A B's audio in the clear.
        let mut call = ulaw_alaw_call().with_caller_secure_pending();
        assert!(call.a_to_b.secure_pending && call.b_to_a.secure_pending);
        let key = siphon_rtp_srtp::sdes::SrtpKeyMaterial::from_inline_bytes(&[9u8; 30])
            .expect("30 bytes");
        let leg = Arc::new(Mutex::new(SecureLeg::new(&key, &key)));
        call.attach_caller_secure_leg(leg.clone());
        assert!(!call.a_to_b.secure_pending && !call.b_to_a.secure_pending);
        assert!(call
            .a_to_b
            .secure_ingress
            .as_ref()
            .is_some_and(|ingress| Arc::ptr_eq(ingress, &leg)));
        assert!(call
            .b_to_a
            .secure_egress
            .as_ref()
            .is_some_and(|egress| Arc::ptr_eq(egress, &leg)));
        assert!(call.a_to_b.secure_egress.is_none(), "B is plaintext");
        assert!(call.b_to_a.secure_ingress.is_none(), "B is plaintext");
    }

    /// `DtlsBothMedia`: both parties are keyed by their own handshake, in either order. A direction
    /// opens only once its ingress and its egress leg are both keyed (RFC 5764: no key, no traffic),
    /// whichever party's handshake finished first.
    #[test]
    fn a_call_keyed_on_both_parties_opens_only_once_both_legs_arrive() {
        for caller_first in [true, false] {
            let mut call = ulaw_alaw_call()
                .with_caller_secure_pending()
                .with_far_secure_pending();
            let caller_key = siphon_rtp_srtp::sdes::SrtpKeyMaterial::from_inline_bytes(&[4u8; 30])
                .expect("30 bytes");
            let callee_key = siphon_rtp_srtp::sdes::SrtpKeyMaterial::from_inline_bytes(&[5u8; 30])
                .expect("30 bytes");
            let caller = Arc::new(Mutex::new(SecureLeg::new(&caller_key, &caller_key)));
            let callee = Arc::new(Mutex::new(SecureLeg::new(&callee_key, &callee_key)));
            if caller_first {
                call.attach_caller_secure_leg(caller.clone());
            } else {
                call.attach_secure_leg(callee.clone());
            }
            assert!(
                call.a_to_b.secure_pending && call.b_to_a.secure_pending,
                "one keyed party opens nothing (caller first: {caller_first})"
            );
            if caller_first {
                call.attach_secure_leg(callee.clone());
            } else {
                call.attach_caller_secure_leg(caller.clone());
            }
            assert!(
                !call.a_to_b.secure_pending && !call.b_to_a.secure_pending,
                "both keyed opens both directions (caller first: {caller_first})"
            );
            let same = |slot: &Option<Arc<Mutex<SecureLeg>>>, leg: &Arc<Mutex<SecureLeg>>| {
                slot.as_ref().is_some_and(|held| Arc::ptr_eq(held, leg))
            };
            assert!(same(&call.a_to_b.secure_ingress, &caller), "A→B opens A's");
            assert!(same(&call.a_to_b.secure_egress, &callee), "A→B seals B's");
            assert!(same(&call.b_to_a.secure_ingress, &callee), "B→A opens B's");
            assert!(same(&call.b_to_a.secure_egress, &caller), "B→A seals A's");
        }
    }

    #[test]
    fn a_one_sided_dtls_call_still_opens_on_its_one_key() {
        // The existing one-sided kinds are untouched: their other party is never awaited.
        let key =
            siphon_rtp_srtp::sdes::SrtpKeyMaterial::from_inline_bytes(&[6u8; 30]).expect("bytes");
        let mut callee_side = ulaw_alaw_call().with_far_secure_pending();
        callee_side.attach_secure_leg(Arc::new(Mutex::new(SecureLeg::new(&key, &key))));
        assert!(!callee_side.a_to_b.secure_pending && !callee_side.b_to_a.secure_pending);
        let mut caller_side = ulaw_alaw_call().with_caller_secure_pending();
        caller_side.attach_caller_secure_leg(Arc::new(Mutex::new(SecureLeg::new(&key, &key))));
        assert!(!caller_side.a_to_b.secure_pending && !caller_side.b_to_a.secure_pending);
        // A hold gate lifted by a DTLS key, as before: the key opens a held one-sided call.
        let mut held = ulaw_alaw_call().gated_for_hold().with_far_secure_pending();
        held.attach_secure_leg(Arc::new(Mutex::new(SecureLeg::new(&key, &key))));
        assert!(!held.a_to_b.secure_pending && !held.b_to_a.secure_pending);
    }

    #[test]
    fn an_unkeyed_dtls_leg_emits_nothing_even_from_an_injected_prompt() {
        let mut call = ulaw_alaw_call().with_far_secure_pending();
        let mut out = Vec::new();
        let mut events = Vec::new();

        // A prompt toward the still-unkeyed secure party B, then many playout ticks.
        call.start_prompt(false, prompt_player(50), 1, &mut events);
        for _ in 0..50 {
            call.tick(&mut out, &mut events);
        }
        assert!(
            out.is_empty(),
            "an injected prompt must not reach a peer whose DTLS handshake has not keyed the leg: \
             {} datagram(s) escaped",
            out.len()
        );

        // Once the key lands, the same call emits normally — the gate is a hold, not a mute.
        let key = siphon_rtp_srtp::sdes::SrtpKeyMaterial::from_inline_bytes(&[3u8; 30])
            .expect("30 bytes");
        call.attach_secure_leg(Arc::new(Mutex::new(SecureLeg::new(&key, &key))));
        out.clear();
        for _ in 0..5 {
            call.tick(&mut out, &mut events);
        }
        assert!(
            !out.is_empty(),
            "after AttachSecureLeg the prompt must play out to the now-keyed peer"
        );
    }

    /// `register` returns the identity of the registration it made, the one `registration_of`
    /// reports and `stop_registration` stops; a later registration of the same id has another.
    #[tokio::test]
    async fn register_returns_the_identity_of_its_registration() {
        use siphon_rtp_datapath::udp::UdpLoopbackDatapath;

        let registry = MediaRegistry::default();
        let datapath = UdpLoopbackDatapath::new();
        let first = registry.register(ulaw_alaw_call(), datapath.clone(), None);
        assert_eq!(registry.registration_of("call-1"), Some(first));
        let second = registry.register(ulaw_alaw_call_on(11, 12), datapath, None);
        assert_ne!(first, second);
        assert_eq!(registry.registration_of("call-1"), Some(second));
        registry.stop_registration("call-1", first).await;
        assert!(registry.is_media_call("call-1"), "a stale id stops nothing");
    }

    /// Re-registering a call id must **retire** the displaced actor, not detach it. Dropping a
    /// `JoinHandle` leaves the task running, so without the explicit retire an actor rebuilt in place
    /// (`upgrade_relay_to_processing`, a re-answer) would keep a whole second pipeline alive forever —
    /// unreachable, but still holding its codec state, jitter buffers and fork sinks.
    #[tokio::test]
    async fn re_registering_a_call_id_retires_the_displaced_actor() {
        use siphon_rtp_datapath::udp::UdpLoopbackDatapath;

        let registry = MediaRegistry::default();
        let datapath = UdpLoopbackDatapath::new();
        registry.register(ulaw_alaw_call(), datapath.clone(), None);
        let first = registry
            .calls
            .get("call-1")
            .expect("registered")
            .task
            .abort_handle();
        assert!(!first.is_finished(), "the first actor is running");

        // Register a second actor under the same call id on a **different** endpoint set. This is the
        // case that orphans: an overlapping endpoint's route would be replaced (dropping the old
        // mailbox clone), but a route the new actor does not claim keeps a sender alive forever, so the
        // old actor's `recv_async` never ends and its task runs on undetected.
        registry.register(ulaw_alaw_call_on(11, 12), datapath, None);
        for _ in 0..200 {
            if first.is_finished() {
                break;
            }
            tokio::task::yield_now().await;
        }
        assert!(
            first.is_finished(),
            "the displaced actor was detached instead of retired (an orphan pipeline)"
        );

        // The replacement is live on its own endpoints, and the displaced actor's stale routes are gone
        // (a datagram for an old endpoint must not resolve to a retired actor).
        assert!(registry.owns(endpoint(11)));
        assert!(registry.owns(endpoint(12)));
        assert!(
            !registry.owns(endpoint(1)),
            "stale route dropped with the old actor"
        );
        assert!(
            !registry.owns(endpoint(2)),
            "stale route dropped with the old actor"
        );
        assert!(registry.is_media_call("call-1"));
        registry.deregister("call-1");
        assert!(!registry.owns(endpoint(11)), "routes released on teardown");
    }

    /// The leak probes the loadgen soak reads: one registered call is one call and two routes, and
    /// both drain to zero with the call.
    #[tokio::test]
    async fn call_and_route_counts_follow_registration_and_teardown() {
        use siphon_rtp_datapath::udp::UdpLoopbackDatapath;

        let registry = MediaRegistry::default();
        assert_eq!((registry.call_count(), registry.route_count()), (0, 0));
        registry.register(ulaw_alaw_call(), UdpLoopbackDatapath::new(), None);
        assert_eq!(registry.call_count(), 1, "one actor");
        assert_eq!(registry.route_count(), 2, "one route per party endpoint");
        registry.deregister("call-1");
        assert_eq!((registry.call_count(), registry.route_count()), (0, 0));
    }

    fn ulaw_rtp(sequence: u16, payload_byte: u8) -> Vec<u8> {
        let header = RtpHeader {
            marker: false,
            payload_type: 0,
            sequence,
            timestamp: u32::from(sequence) * 160,
            ssrc: 0x1234_5678,
        };
        let payload = [payload_byte; 160];
        let mut buffer = vec![0u8; 12 + payload.len()];
        let len = write_packet(&header, &payload, &mut buffer).expect("write");
        buffer.truncate(len);
        buffer
    }

    fn rx(endpoint_id: u64, source: &str, data: Vec<u8>) -> RxPacket {
        RxPacket {
            endpoint: endpoint(endpoint_id),
            source: addr(source),
            arrival: 0,
            data: Bytes::from(data),
        }
    }

    /// A stand-in for a wideband, long-frame, possibly-stereo codec — what Opus is on the wire, with
    /// none of the codec. One payload byte expands to a whole frame of that value (interleaved across
    /// `channels`, so a stereo frame carries `frame × channels` values), and encode compresses a frame
    /// back to a single byte while recording exactly what PCM it was handed.
    ///
    /// Everything the media path cares about is faithful: the native rate, the frame duration, the
    /// channel count, and the interleaved layout of `Decoder::decode`'s output (the channel contract
    /// in `siphon_rtp_codec`). A real 48 kHz / 60 ms payload is a few hundred bytes, so a compact
    /// payload keeps the fixture inside the 1500-byte RTP scratch just as Opus would.
    #[derive(Clone)]
    struct WidebandCodec {
        sample_rate_hz: u32,
        ptime_ms: u8,
        channels: u8,
        /// Every PCM frame handed to `encode`, for the assertions.
        encoded: Arc<Mutex<Vec<Vec<i16>>>>,
    }

    impl WidebandCodec {
        fn new(sample_rate_hz: u32, ptime_ms: u8, channels: u8) -> Self {
            Self {
                sample_rate_hz,
                ptime_ms,
                channels,
                encoded: Arc::new(Mutex::new(Vec::new())),
            }
        }

        fn codec_params(&self) -> siphon_rtp_codec::CodecParams {
            siphon_rtp_codec::CodecParams {
                sample_rate_hz: self.sample_rate_hz,
                channels: self.channels,
                ptime_ms: self.ptime_ms,
            }
        }

        /// The interleaved `i16` count of one frame, per the channel contract.
        fn values(&self) -> usize {
            self.codec_params().frame_values()
        }
    }

    impl Decoder for WidebandCodec {
        fn params(&self) -> siphon_rtp_codec::CodecParams {
            self.codec_params()
        }
        fn frame_samples(&self) -> usize {
            self.values()
        }
        fn decode(
            &mut self,
            payload: &[u8],
            out: &mut [i16],
        ) -> Result<usize, siphon_rtp_codec::CodecError> {
            let values = self.values();
            if out.len() < values {
                return Err(siphon_rtp_codec::CodecError::OutputTooSmall {
                    needed: values,
                    have: out.len(),
                });
            }
            // A hostile / truncated payload errors, exactly as a real codec's bitstream parse does.
            let Some(&first) = payload.first() else {
                return Err(siphon_rtp_codec::CodecError::Malformed("empty payload"));
            };
            let base = i16::from(first) * 100;
            // Interleaved: channel 0 carries `base`, channel 1 carries `-base`, so a correct
            // stereo→mono fold is visibly 0 and an incorrect one is not.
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
            let values = self.values();
            out[..values].fill(0);
            Ok(values)
        }
    }

    impl Encoder for WidebandCodec {
        fn params(&self) -> siphon_rtp_codec::CodecParams {
            self.codec_params()
        }
        fn frame_samples(&self) -> usize {
            self.values()
        }
        fn encode(
            &mut self,
            pcm: &[i16],
            out: &mut [u8],
        ) -> Result<usize, siphon_rtp_codec::CodecError> {
            if pcm.len() != self.values() {
                return Err(siphon_rtp_codec::CodecError::BadFrameSize {
                    expected: self.values(),
                    got: pcm.len(),
                });
            }
            if out.is_empty() {
                return Err(siphon_rtp_codec::CodecError::OutputTooSmall { needed: 1, have: 0 });
            }
            if let Ok(mut log) = self.encoded.lock() {
                log.push(pcm.to_vec());
            }
            out[0] = 0x42;
            Ok(1)
        }
    }

    /// A one-direction (A→B) call between two [`WidebandCodec`]s, returning the call plus the egress
    /// encoder's PCM log. The B→A direction mirrors it so the struct is complete; only A→B is driven.
    fn wideband_call(
        ingress: WidebandCodec,
        egress: WidebandCodec,
    ) -> (MediaCall, Arc<Mutex<Vec<Vec<i16>>>>) {
        let encoded = egress.encoded.clone();
        let a_to_b = DirectionConfig {
            ingress_endpoint: endpoint(1),
            accepted_source: SourceFilter::Exact(addr(A_ADDR).ip()),
            egress_endpoint: endpoint(2),
            egress_dst: addr(B_ADDR),
            decoder: Box::new(ingress.clone()),
            encoder: Box::new(egress.clone()),
            egress_ssrc: 0xB000_0001,
            egress_payload_type: 111,
            telephone_event_in: None,
            comfort_noise_in: None,
            telephone_event_out: None,
            noise_suppression: false,
            echo: EchoProfile::default(),
            beep_detection: false,
            beep_cadence_guard_ms: None,
            produce_echo_reference: false,
            ingress_mos_codec: siphon_rtp_hep::mos::Codec::Opus,
            ingress_codec: None,
        };
        let b_to_a = DirectionConfig {
            ingress_endpoint: endpoint(2),
            accepted_source: SourceFilter::Exact(addr(B_ADDR).ip()),
            egress_endpoint: endpoint(1),
            egress_dst: addr(A_ADDR),
            decoder: Box::new(egress),
            encoder: Box::new(ingress),
            egress_ssrc: 0xA000_0001,
            egress_payload_type: 111,
            telephone_event_in: None,
            comfort_noise_in: None,
            telephone_event_out: None,
            noise_suppression: false,
            echo: EchoProfile::default(),
            beep_detection: false,
            beep_cadence_guard_ms: None,
            produce_echo_reference: false,
            ingress_mos_codec: siphon_rtp_hep::mos::Codec::Opus,
            ingress_codec: None,
        };
        let call = MediaCall::new(
            "wideband",
            "tag-a",
            Some("tag-b".into()),
            a_to_b,
            b_to_a,
            true,
        );
        (call, encoded)
    }

    /// One RTP packet on payload type 111 whose timestamp advances by `frame_samples` at 48 kHz.
    fn wideband_rtp(sequence: u16, frame_samples: u32, payload_byte: u8) -> Vec<u8> {
        let header = RtpHeader {
            marker: false,
            payload_type: 111,
            sequence,
            timestamp: u32::from(sequence) * frame_samples,
            ssrc: 0x0111_0111,
        };
        let mut buffer = vec![0u8; 13];
        let len = write_packet(&header, &[payload_byte], &mut buffer).expect("write");
        buffer.truncate(len);
        buffer
    }

    #[test]
    fn long_48khz_frames_survive_the_pipeline() {
        // RFC 7587 §6.1 allows ptime up to 120 ms, and RFC 6716 §3.2 lets one packet carry 120 ms
        // regardless of the negotiated ptime: 48 kHz × 60 ms = 2880 samples, × 120 ms = 5760. Both
        // exceeded the old 1920-sample (48 kHz × 40 ms) frame ceiling, so `decode` answered
        // `OutputTooSmall` and the frame was dropped with no error, while `egress_frame_samples` was
        // clamped to 1920 — de-syncing the egress RTP timestamp step from real time.
        for ptime_ms in [20u8, 40, 60, 120] {
            let frame = 48u32 * u32::from(ptime_ms);
            let (mut call, encoded) = wideband_call(
                WidebandCodec::new(48_000, ptime_ms, 1),
                WidebandCodec::new(48_000, ptime_ms, 1),
            );
            // The egress framing follows the codec, not the ceiling.
            assert_eq!(
                call.a_to_b.egress_frame_samples, frame,
                "{ptime_ms} ms egress frame"
            );
            assert_eq!(
                call.a_to_b.egress_timestamp_increment, frame,
                "{ptime_ms} ms timestamp step must advance one real frame at 48 kHz"
            );
            assert_eq!(call.a_to_b.egress_ptime_ms(), u32::from(ptime_ms));

            let mut out = Vec::new();
            let mut events = Vec::new();
            for sequence in 0..3u16 {
                call.process(
                    &rx(1, A_ADDR, wideband_rtp(sequence, frame, 3)),
                    &mut out,
                    &mut events,
                );
            }
            // Three ingress frames in, three egress packets out — nothing silently dropped.
            assert_eq!(out.len(), 3, "{ptime_ms} ms: every frame must be relayed");
            let timestamps: Vec<u32> = out
                .iter()
                .map(|datagram| {
                    RtpPacket::parse(&datagram.data)
                        .expect("parse egress")
                        .timestamp
                })
                .collect();
            assert_eq!(
                timestamps,
                vec![0, frame, 2 * frame],
                "{ptime_ms} ms: the egress timestamp must advance one frame per packet"
            );
            // The encoder saw whole frames of the decoded value (base = 3 × 100).
            let log = encoded.lock().expect("log");
            assert_eq!(log.len(), 3);
            for pcm in log.iter() {
                assert_eq!(pcm.len(), frame as usize, "{ptime_ms} ms encode frame");
                assert!(pcm.iter().all(|&sample| sample == 300));
            }
        }
    }

    #[test]
    fn stereo_ingress_is_folded_to_mono_at_the_codec_boundary() {
        // A multi-channel decoder (a stereo Opus ingress — RFC 7587 §6.1 `sprop-stereo=1`) hands back
        // interleaved PCM; the media path is mono, so the frame is folded once, right after decode.
        // The fixture's channels carry +base and -base, so a correct fold is exactly 0 and a missing
        // one would leave the raw interleaved values (and twice the sample count).
        let (mut call, encoded) = wideband_call(
            WidebandCodec::new(48_000, 20, 2),
            WidebandCodec::new(48_000, 20, 1),
        );
        assert_eq!(call.a_to_b.ingress_channels, 2);
        // 20 ms at 48 kHz is 960 samples per channel — the mono egress frame, not the 1920
        // interleaved values the decoder produced.
        assert_eq!(call.a_to_b.egress_frame_samples, 960);
        assert_eq!(call.a_to_b.egress_timestamp_increment, 960);

        let mut out = Vec::new();
        let mut events = Vec::new();
        for sequence in 0..2u16 {
            call.process(
                &rx(1, A_ADDR, wideband_rtp(sequence, 960, 5)),
                &mut out,
                &mut events,
            );
        }
        assert_eq!(out.len(), 2, "both stereo frames must be relayed");
        let log = encoded.lock().expect("log");
        assert_eq!(log.len(), 2);
        for pcm in log.iter() {
            assert_eq!(pcm.len(), 960, "the egress frame is mono, 960 samples");
            assert!(
                pcm.iter().all(|&sample| sample == 0),
                "the +base/-base channels must fold to 0"
            );
        }
    }

    #[test]
    fn an_undecodable_frame_is_counted_not_silently_dropped() {
        // A decode failure loses audio, so it must be visible: the first is logged at `error!` and
        // every one is counted (the fixture decoder rejects an empty payload, as a real codec's
        // bitstream parse rejects a hostile packet). Before this, `handle` swallowed the error.
        let (mut call, encoded) = wideband_call(
            WidebandCodec::new(48_000, 20, 1),
            WidebandCodec::new(48_000, 20, 1),
        );
        let header = RtpHeader {
            marker: false,
            payload_type: 111,
            sequence: 1,
            timestamp: 960,
            ssrc: 0x0111_0111,
        };
        let mut buffer = vec![0u8; 12];
        let len = write_packet(&header, &[], &mut buffer).expect("write");
        buffer.truncate(len);

        let mut out = Vec::new();
        let mut events = Vec::new();
        assert_eq!(call.a_to_b.decode_errors, 0);
        call.process(&rx(1, A_ADDR, buffer.clone()), &mut out, &mut events);
        call.process(&rx(1, A_ADDR, buffer), &mut out, &mut events);
        assert_eq!(
            call.a_to_b.decode_errors, 2,
            "every undecodable frame must be counted"
        );
        assert!(out.is_empty(), "an undecodable frame emits nothing");
        assert!(
            encoded.lock().expect("log").is_empty(),
            "nothing reaches the encoder"
        );
        // A good frame after the failures still transcodes — the counter is observability, not a gate.
        call.process(
            &rx(1, A_ADDR, wideband_rtp(2, 960, 7)),
            &mut out,
            &mut events,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(call.a_to_b.decode_errors, 2);
        // The end-of-call snapshot carries it, so a harness reading the call's quality sees frames the
        // engine dropped before numbering its egress stream.
        let snapshot = call.final_quality();
        assert_eq!(snapshot.a_to_b.decode_errors, 2);
        assert_eq!(snapshot.b_to_a.decode_errors, 0);
    }

    #[test]
    fn a_lost_end_and_the_next_events_only_end_packet_are_both_reported_to_the_controller() {
        // A's End is lost; B's only surviving packet is its End. The controller must get both digits
        // from that one packet: nothing may be left waiting for an event packet that never comes.
        let mut call = ulaw_alaw_call();
        let event = |sequence: u16, timestamp: u32, code: u8, end: bool, duration: u16| {
            let header = RtpHeader {
                marker: false,
                payload_type: 101,
                sequence,
                timestamp,
                ssrc: 0x1234_5678,
            };
            let [high, low] = duration.to_be_bytes();
            let payload = [code, if end { 0x8A } else { 0x0A }, high, low];
            let mut buffer = vec![0u8; 12 + payload.len()];
            let len = write_packet(&header, &payload, &mut buffer).expect("write");
            buffer.truncate(len);
            buffer
        };
        let (mut out, mut events) = (Vec::new(), Vec::new());
        call.process(
            &rx(1, A_ADDR, event(1, 1000, 1, false, 160)),
            &mut out,
            &mut events,
        );
        call.process(
            &rx(1, A_ADDR, event(2, 1000, 1, false, 480)),
            &mut out,
            &mut events,
        );
        call.process(
            &rx(1, A_ADDR, event(3, 2000, 2, true, 800)),
            &mut out,
            &mut events,
        );
        let digits: Vec<(String, u32)> = events
            .iter()
            .filter_map(|event| match event {
                Event::Dtmf {
                    digit, duration_ms, ..
                } => Some((digit.clone(), *duration_ms)),
                _ => None,
            })
            .collect();
        assert_eq!(digits, [("1".to_string(), 60), ("2".to_string(), 100)]);
    }

    #[test]
    fn audio_on_a_payload_type_the_decoder_does_not_take_is_refused_and_counted() {
        // RFC 3264 §6.1 lets a peer send any format it answered, and the pipeline holds one decoder:
        // a packet on another payload type must never reach it.
        let mut call = ulaw_alaw_call();
        call.set_ingress_audio_payload_type(Some(0));
        let on = |payload_type: u8, sequence: u16| {
            let header = RtpHeader {
                marker: false,
                payload_type,
                sequence,
                timestamp: u32::from(sequence) * 160,
                ssrc: 0x1234_5678,
            };
            let mut buffer = vec![0u8; 12 + 160];
            let len = write_packet(&header, &[0x55; 160], &mut buffer).expect("write");
            buffer.truncate(len);
            buffer
        };
        let (mut out, mut events) = (Vec::new(), Vec::new());
        call.process(&rx(1, A_ADDR, on(8, 1)), &mut out, &mut events);
        call.process(&rx(1, A_ADDR, on(8, 2)), &mut out, &mut events);
        assert!(out.is_empty(), "a PCMA packet is not decoded as PCMU");
        assert_eq!(call.ingress_payload_refusals(), 2);
        call.process(&rx(1, A_ADDR, on(0, 3)), &mut out, &mut events);
        assert_eq!(out.len(), 1, "the selected payload type still transcodes");
        assert_eq!(call.ingress_payload_refusals(), 2);
    }

    /// A µ-law RTP packet with a caller-chosen SSRC (RFC 3550 §5.1) — drives the SSRC-consistent
    /// symmetric-latch tests, which must distinguish a NAT rebind from a hijack by SSRC.
    fn ulaw_rtp_with_ssrc(sequence: u16, ssrc: u32) -> Vec<u8> {
        let header = RtpHeader {
            marker: false,
            payload_type: 0,
            sequence,
            timestamp: u32::from(sequence) * 160,
            ssrc,
        };
        let payload = [0x40u8; 160];
        let mut buffer = vec![0u8; 12 + payload.len()];
        let len = write_packet(&header, &payload, &mut buffer).expect("write");
        buffer.truncate(len);
        buffer
    }

    #[test]
    fn symmetric_latch_moves_reply_only_on_matching_ssrc() {
        // The reverse (B→A) reply follows a genuine NAT rebind — a new source carrying the same RTP
        // SSRC — but a spray from a new source with a *different* SSRC cannot steal it
        // (docs/security-and-nat.md §4 layer 3; RFC 3550 §8). The userspace-transcode analogue of the
        // datapath `symmetric_latch_follows_ssrc_rebind_but_rejects_hijack` test.
        let mut call = ulaw_alaw_call();
        // A symmetric-NAT A leg accepts any source, so the SSRC — not the source IP — decides.
        call.a_to_b.accepted_source = SourceFilter::Any;
        let mut out = Vec::new();
        let mut events = Vec::new();

        const STREAM: u32 = 0x0A0A_0A0A;
        // A's stream from its first source latches the B→A reply to it.
        call.process(
            &rx(1, "127.0.0.2:5000", ulaw_rtp_with_ssrc(1, STREAM)),
            &mut out,
            &mut events,
        );
        assert_eq!(
            call.b_to_a.egress_dst,
            addr("127.0.0.2:5000"),
            "the first accepted source latches the reply"
        );

        // A spray from a NEW source carrying a DIFFERENT SSRC is a hijack: dropped, not merely kept
        // from moving the reply. Nothing reaches B, and it does not count as activity.
        out.clear();
        assert!(
            !call
                .process(
                    &rx(1, "127.0.0.9:5000", ulaw_rtp_with_ssrc(2, 0x9999_9999)),
                    &mut out,
                    &mut events,
                )
                .is_live(),
            "a rejected source is not activity"
        );
        assert!(
            out.is_empty(),
            "a wrong-SSRC source's media never reaches B"
        );
        assert_eq!(
            call.b_to_a.egress_dst,
            addr("127.0.0.2:5000"),
            "a wrong-SSRC source cannot steal the reply direction"
        );

        // The SAME SSRC from a new source is a genuine NAT rebind — the reply follows it.
        call.process(
            &rx(1, "127.0.0.5:5000", ulaw_rtp_with_ssrc(3, STREAM)),
            &mut out,
            &mut events,
        );
        assert_eq!(
            call.b_to_a.egress_dst,
            addr("127.0.0.5:5000"),
            "a same-SSRC rebind re-latches the reply"
        );
    }

    #[test]
    fn forged_srtp_packet_does_not_move_the_reply_direction() {
        use siphon_rtp_srtp::sdes::SrtpKeyMaterial;
        // B2: on a secure-transcode leg the reverse egress must be re-pointed only *after* SRTP auth.
        // A forged, auth-failing packet from the gated IP must not steal the reply direction toward B.
        let engine_key = SrtpKeyMaterial::from_inline_bytes(&[7u8; 30]).expect("engine key");
        let b_key = SrtpKeyMaterial::from_inline_bytes(&[9u8; 30]).expect("b key");
        let actor_leg = Arc::new(Mutex::new(SecureLeg::new(&engine_key, &b_key)));
        let mut peer_leg = SecureLeg::new(&b_key, &engine_key); // the secure peer B

        // µ-law↔µ-law transcode; B (endpoint 2) is the secure peer, so `b_to_a` decrypts ingress and
        // `a_to_b` encrypts egress toward B (exactly what `with_far_secure_leg` wires).
        let direction =
            |ingress: u64, src: &str, egress: u64, dst: &str, ssrc: u32| DirectionConfig {
                ingress_endpoint: endpoint(ingress),
                accepted_source: SourceFilter::Exact(addr(src).ip()),
                egress_endpoint: endpoint(egress),
                egress_dst: addr(dst),
                decoder: Box::new(G711::ulaw()),
                encoder: Box::new(G711::ulaw()),
                egress_ssrc: ssrc,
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
                ingress_codec: None,
            };
        let mut call = MediaCall::new(
            "secure",
            "tag-a",
            Some("tag-b".into()),
            direction(1, A_ADDR, 2, B_ADDR, 0xB000_0001),
            direction(2, B_ADDR, 1, A_ADDR, 0xA000_0001),
            true,
        )
        .with_far_secure_leg(actor_leg.clone());
        let mut out = Vec::new();
        let mut events = Vec::new();

        // An authentic B packet (encrypted by the peer) from a fresh source port latches the A→B
        // reply toward it — proving the symmetric latch still works on a secure leg.
        let b_plain = ulaw_rtp_with_ssrc(1, 0xB0B0_B0B0);
        let mut b_srtp = Vec::new();
        peer_leg
            .protect(&b_plain, &mut b_srtp)
            .expect("peer encrypt");
        assert_eq!(
            call.process(&rx(2, "127.0.0.3:7000", b_srtp), &mut out, &mut events),
            Ingress::Accepted
        );
        assert_eq!(
            call.a_to_b.egress_dst,
            addr("127.0.0.3:7000"),
            "an authentic B stream latches the reply toward B"
        );

        // A forged packet from the same gated IP (different port) that FAILS SRTP auth must not move
        // the reply — it is dropped before the latch (the B2 fix: latch after auth, not before).
        out.clear();
        let forged = ulaw_rtp_with_ssrc(2, 0xB0B0_B0B0); // never SRTP-protected → auth fails
        let verdict = call.process(&rx(2, "127.0.0.3:9999", forged), &mut out, &mut events);
        assert_eq!(
            call.a_to_b.egress_dst,
            addr("127.0.0.3:7000"),
            "a forged, auth-failing packet must not steal the reply direction (B2)"
        );
        assert!(out.is_empty(), "a forged packet is dropped, not forwarded");
        // Counted as a drop — it used to read as admitted — while still keeping the signalled peer's
        // path alive, so a rekey glitch cannot get a live call reaped.
        assert_eq!(verdict, Ingress::DroppedFromPeer);

        // From an address the SDP never signalled: refused outright, and not liveness.
        out.clear();
        let spoofed = call.process(
            &rx(2, "127.0.0.99:7000", ulaw_rtp_with_ssrc(3, 0xB0B0_B0B0)),
            &mut out,
            &mut events,
        );
        assert_eq!(spoofed, Ingress::Refused);
        assert!(out.is_empty());
    }

    /// A G.722 RTP packet: PT 9, a 160-byte payload (20 ms of codes), timestamp on the 8 kHz RTP
    /// clock (RFC 3551 §4.5.2 — 160 timestamp units per 20 ms despite 16 kHz audio).
    fn g722_rtp(sequence: u16) -> Vec<u8> {
        let header = RtpHeader {
            marker: false,
            payload_type: 9,
            sequence,
            timestamp: u32::from(sequence) * 160,
            ssrc: 0x1234_5678,
        };
        let payload = [0x55u8; 160];
        let mut buffer = vec![0u8; 12 + payload.len()];
        let len = write_packet(&header, &payload, &mut buffer).expect("write");
        buffer.truncate(len);
        buffer
    }

    #[test]
    fn transcodes_ulaw_to_alaw_for_the_far_leg() {
        let mut call = ulaw_alaw_call();
        let mut out = Vec::new();
        let mut events = Vec::new();
        call.process(&rx(1, A_ADDR, ulaw_rtp(100, 0xFF)), &mut out, &mut events);

        assert_eq!(out.len(), 1, "one transcoded packet toward B");
        let datagram = &out[0];
        assert_eq!(datagram.endpoint, endpoint(2), "sent from B's socket");
        let packet = RtpPacket::parse(&datagram.data).expect("parse");
        assert_eq!(packet.payload_type, 8, "re-encoded as A-law (PT 8)");
        assert_eq!(packet.ssrc, 0xB000_0001, "stamped with the A→B egress SSRC");
        assert_eq!(packet.payload.len(), 160);
        // µ-law 0xFF and A-law decode of that sample differ at the byte level → genuinely transcoded.
        assert_ne!(packet.payload, &[0xFFu8; 160][..]);
        assert!(events.is_empty());
    }

    #[test]
    fn quality_aggregate_tracks_min_avg_max_with_timestamps() {
        let mut aggregate = QualityAggregate::default();
        assert_eq!(aggregate.samples(), 0);
        assert!(aggregate.mos_average().is_none(), "no samples ⇒ no mean");
        assert!(aggregate.mos_min().is_none());

        // Three samples: a good open, a dip at 10 s, a peak at 15 s.
        aggregate.record(4.2, 5.0, 0.0, 5_000);
        aggregate.record(3.0, 12.0, 8.0, 10_000);
        aggregate.record(4.4, 2.0, 1.0, 15_000);

        assert_eq!(aggregate.samples(), 3);
        let mean = aggregate.mos_average().expect("mean");
        assert!(
            (mean - (4.2 + 3.0 + 4.4) / 3.0).abs() < 1e-4,
            "arithmetic mean MOS, got {mean}"
        );
        assert!((aggregate.mos_min().expect("min") - 3.0).abs() < 1e-6);
        assert_eq!(
            aggregate.mos_min_at_ms(),
            10_000,
            "the worst MOS is timestamped at its sample time"
        );
        assert!((aggregate.mos_max().expect("max") - 4.4).abs() < 1e-6);
        assert_eq!(aggregate.mos_max_at_ms(), 15_000);
        assert!(
            (aggregate.jitter_ms_max() - 12.0).abs() < 1e-6,
            "peak jitter across the call"
        );
        assert!(
            (aggregate.loss_percent_max() - 8.0).abs() < 1e-6,
            "peak loss across the call"
        );
    }

    #[test]
    fn accumulate_quality_folds_live_estimates_into_the_call_aggregate() {
        // Drive a real 2-party transcode call with a lossy, jittered ingress stream, fold two periodic
        // quality samples, and confirm the running aggregate captured a degraded mean MOS on the
        // inbound direction while the silent reverse direction folded nothing.
        let mut call = ulaw_alaw_call();
        let mut out = Vec::new();
        let mut events = Vec::new();
        for (sequence, arrival) in [(0u16, 0u64), (1, 20_000), (3, 75_000), (4, 85_000)] {
            call.process(
                &rx_at(1, A_ADDR, arrival, ulaw_rtp(sequence, 0x40)),
                &mut out,
                &mut events,
            );
        }

        call.accumulate_quality(5_000);
        call.accumulate_quality(10_000);

        // The end-of-call snapshot the engine reads for the CDR.
        let quality = call.final_quality();
        assert_eq!(
            quality.a_to_b.mos_samples, 2,
            "two samples folded on the direction that received audio"
        );
        assert!(
            quality.a_to_b.packets_received > 0,
            "the inbound packets were counted"
        );
        let mean = quality.a_to_b.mos_average.expect("mean");
        assert!(
            mean > 1.0 && mean < 3.5,
            "20% loss ⇒ a degraded mean MOS in (1, 3.5), got {mean}"
        );
        assert!(quality.a_to_b.loss_percent > 0.0, "loss captured");
        assert!(
            quality.a_to_b.loss_percent_max > 0.0,
            "peak loss captured across samples"
        );
        assert_eq!(
            quality.b_to_a.mos_samples, 0,
            "B→A never received a packet ⇒ nothing folded"
        );
    }

    #[test]
    fn passive_rtt_from_relayed_rtcp_feeds_the_leg_mos_delay() {
        // RFC 3550 §6.4.1: the engine reconstructs the engine↔party round-trip time from the plaintext
        // RTCP it relays — a Sender Report forwarded to a party, echoed as LSR/DLSR in that party's next
        // reception report. Deterministic on the logical clock (never `Instant::now()`).
        let mut call = ulaw_alaw_call();
        let mut out = Vec::new();
        let mut events = Vec::new();

        // 1) B's Sender Report (NTP middle-32 = 0x1234_5678) is relayed toward A at t = 1.0 s.
        const NTP_B: u64 = 0xABCD_1234_5678_9ABC;
        let mut sr_b = [0u8; 64];
        let len = siphon_rtp_media::rtcp::write_sender_report(
            0xBBBB_BBBB,
            NTP_B,
            0,
            0,
            0,
            &[],
            &mut sr_b,
        )
        .expect("write B SR");
        call.process(
            &rx_at(2, B_ADDR, 1_000_000, sr_b[..len].to_vec()),
            &mut out,
            &mut events,
        );

        // 2) A's reception report (carried in an SR) echoes that SR — LSR = 0x1234_5678, DLSR = 0.5 s —
        //    on the stream A receives (the engine's A-facing egress SSRC), arriving at t = 1.6 s.
        let a_report = siphon_rtp_media::rtcp::ReceptionReport {
            ssrc: 0xA000_0001, // b_to_a.egress_ssrc — the stream A receives from the engine
            fraction_lost: 0,
            cumulative_lost: 0,
            extended_highest_seq: 0,
            jitter: 0,
            last_sr: 0x1234_5678,  // middle 32 bits of NTP_B
            delay_last_sr: 32_768, // 0.5 s in 1/65536 s units
        };
        let mut sr_a = [0u8; 64];
        let len = siphon_rtp_media::rtcp::write_sender_report(
            0xAAAA_AAAA,
            0,
            0,
            0,
            0,
            std::slice::from_ref(&a_report),
            &mut sr_a,
        )
        .expect("write A SR+RR");
        call.process(
            &rx_at(1, A_ADDR, 1_600_000, sr_a[..len].to_vec()),
            &mut out,
            &mut events,
        );

        // RTT = arrival(1.6 s) − DLSR(0.5 s) − relay_time(1.0 s) = 100 ms on A's leg (RFC 3550 §6.4.1).
        let quality = call.final_quality();
        assert_eq!(
            quality.a_to_b.rtt_ms,
            Some(100.0),
            "engine↔A RTT reconstructed from the relayed SR/RR exchange"
        );
        assert_eq!(
            quality.b_to_a.rtt_ms, None,
            "B never reported back ⇒ no RTT on the B leg (CDR marks it loss+jitter-only)"
        );
    }

    /// The relayed report must arrive under the SSRC the receiving party actually gets media from.
    ///
    /// The transcode path re-originates RTP under its own `egress_ssrc`, so party A has never seen
    /// B's SSRC. Relaying B's Sender Report verbatim put the media and the reports about that media
    /// under two different source identities, and RFC 3550 §6.4.1 makes that consequential rather
    /// than cosmetic: LSR is defined as the NTP of the most recent SR **from source SSRC_n**, so a
    /// conforming A files the relayed SR under a source it receives no RTP from, and its report block
    /// for the stream it *does* receive carries `LSR = 0`. The engine then has nothing to match and
    /// the passive round-trip estimate is uncomputable — against a strictly conforming endpoint, not
    /// an unusual one.
    ///
    /// `passive_rtt_from_relayed_rtcp_feeds_the_leg_mos_delay` above does not catch it: it writes A's
    /// block with the engine's egress SSRC *and* B's LSR together, which is the pairing only an
    /// endpoint that echoes the last SR regardless of source produces. This asserts on the wire
    /// instead, where the ambiguity does not exist.
    #[test]
    fn a_relayed_report_carries_the_ssrc_the_receiving_party_sees_media_from() {
        let mut call = ulaw_alaw_call();
        let mut out = Vec::new();
        let mut events = Vec::new();

        const B_SSRC: u32 = 0xBBBB_BBBB;
        // The engine's A-facing egress SSRC — what A's RTP actually arrives under.
        const A_FACING_EGRESS_SSRC: u32 = 0xA000_0001;

        let mut sender_report = [0u8; 64];
        let len = siphon_rtp_media::rtcp::write_sender_report(
            B_SSRC,
            0xABCD_1234_5678_9ABC,
            0,
            0,
            0,
            &[],
            &mut sender_report,
        )
        .expect("write B SR");
        call.process(
            &rx_at(2, B_ADDR, 1_000_000, sender_report[..len].to_vec()),
            &mut out,
            &mut events,
        );

        let forwarded = out
            .iter()
            .find(|packet| {
                siphon_rtp_media::rtcp::demux(&packet.data)
                    == Some(siphon_rtp_media::rtcp::MuxKind::Rtcp)
            })
            .expect("B's RTCP must be relayed toward A");
        let parsed =
            siphon_rtp_media::rtcp::parse_compound(&forwarded.data).expect("parse relayed RTCP");
        let sender_ssrc = parsed
            .iter()
            .find_map(|packet| match packet {
                siphon_rtp_media::rtcp::RtcpPacket::SenderReport(report) => Some(report.ssrc),
                _ => None,
            })
            .expect("the relayed compound must still contain the Sender Report");
        assert_eq!(
            sender_ssrc, A_FACING_EGRESS_SSRC,
            "the relayed SR must arrive under the SSRC A receives media from, not the far party's \
             ({B_SSRC:#010x}) — a conforming A keys LSR per source SSRC, so relaying it verbatim \
             leaves it reporting LSR = 0 for the only stream it actually has"
        );
    }

    /// An APP part in a party's audio RTCP compound (3GPP TS 24.380 §8) reaches the controller as
    /// `rtcp_app` on the audio stream, in order, and the compound is relayed to the other party
    /// exactly as the SSRC rewrite always left it.
    #[test]
    fn app_in_a_relayed_audio_rtcp_compound_is_reported_and_still_relayed() {
        let mut call = ulaw_alaw_call();
        let mut out = Vec::new();
        let mut events = Vec::new();
        let mut compound = [0u8; 128];
        let mut length = siphon_rtp_media::rtcp::write_sender_report(
            0xBBBB_BBBB,
            0xABCD_1234_5678_9ABC,
            0,
            0,
            0,
            &[],
            &mut compound,
        )
        .expect("write SR");
        for subtype in [3u8, 4] {
            length += siphon_rtp_media::rtcp::write_app(
                subtype,
                0xBBBB_BBBB,
                *b"MCPT",
                &[0, 0, 0, subtype],
                &mut compound[length..],
            )
            .expect("write APP");
        }
        call.process(
            &rx_at(2, B_ADDR, 1_000_000, compound[..length].to_vec()),
            &mut out,
            &mut events,
        );
        let apps: Vec<(u8, RtcpAppStream)> = events
            .iter()
            .filter_map(|event| match event {
                Event::RtcpApp {
                    subtype, stream, ..
                } => Some((*subtype, *stream)),
                _ => None,
            })
            .collect();
        assert_eq!(
            apps,
            [(3, RtcpAppStream::Audio), (4, RtcpAppStream::Audio)],
            "one event per APP packet, in order"
        );
        let Some(Event::RtcpApp {
            call_id, from_tag, ..
        }) = events.first()
        else {
            panic!("an rtcp_app event");
        };
        assert_eq!(call_id.as_deref(), Some(call.call_id.as_str()));
        assert_eq!(from_tag, call.to_tag.as_deref().unwrap_or(&call.from_tag));
        let relayed = out
            .iter()
            .find(|packet| {
                siphon_rtp_media::rtcp::demux(&packet.data)
                    == Some(siphon_rtp_media::rtcp::MuxKind::Rtcp)
            })
            .expect("the compound is still relayed to the other party");
        assert_eq!(
            siphon_rtp_media::rtcp::app_packets(&relayed.data)
                .filter(Result::is_ok)
                .count(),
            2,
            "the APP parts travel on with the compound"
        );
    }

    /// The rewrite must not corrupt what it does not understand. SDES, BYE and APP carry no report
    /// sender SSRC at that offset, and a truncated compound must be relayed exactly as it arrived
    /// rather than half-edited.
    #[test]
    fn the_report_ssrc_rewrite_leaves_other_rtcp_untouched() {
        use siphon_rtp_media::rtcp::rewrite_report_sender_ssrc;

        // A minimal SDES (PT 202): version 2, one chunk, length 1 word past the header.
        let mut sdes = vec![
            0x81u8, 202, 0x00, 0x02, 0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x00, 0x00, 0x00,
        ];
        let original = sdes.clone();
        assert_eq!(rewrite_report_sender_ssrc(&mut sdes, 0x1234_5678), 0);
        assert_eq!(sdes, original, "a non-report packet must be left alone");

        // Truncated: the header claims more than the buffer holds.
        let mut truncated = vec![0x80u8, 200, 0x00, 0xFF, 0xDE, 0xAD, 0xBE, 0xEF];
        let original = truncated.clone();
        assert_eq!(rewrite_report_sender_ssrc(&mut truncated, 0x1234_5678), 0);
        assert_eq!(
            truncated, original,
            "a malformed compound must be relayed verbatim, never half-rewritten"
        );

        // A well-formed SR is rewritten, and only in its sender-SSRC word.
        let mut report = [0u8; 64];
        let len = siphon_rtp_media::rtcp::write_sender_report(
            0xBBBB_BBBB,
            0xABCD_1234_5678_9ABC,
            42,
            7,
            9,
            &[],
            &mut report,
        )
        .expect("write SR");
        let mut buffer = report[..len].to_vec();
        assert_eq!(rewrite_report_sender_ssrc(&mut buffer, 0x0A0A_0A0A), 1);
        let parsed = siphon_rtp_media::rtcp::parse_compound(&buffer).expect("parse");
        match &parsed[0] {
            siphon_rtp_media::rtcp::RtcpPacket::SenderReport(rewritten) => {
                assert_eq!(rewritten.ssrc, 0x0A0A_0A0A);
                // Everything else survives — the NTP especially, since it is what the peer echoes
                // back as LSR and the whole round-trip estimate hangs off it.
                assert_eq!(rewritten.ntp_timestamp, 0xABCD_1234_5678_9ABC);
                assert_eq!(rewritten.rtp_timestamp, 42);
                assert_eq!(rewritten.packet_count, 7);
                assert_eq!(rewritten.octet_count, 9);
            }
            other => panic!("expected a sender report, got {other:?}"),
        }
    }

    #[test]
    fn transcode_call_reports_call_quality_with_loss_and_jitter() {
        // A 2-party transcode call reports RFC 3550 loss/jitter + G.107 MOS on the control channel,
        // keyed by `call_id` (not `conference_id`) — the transcode counterpart to a conference
        // participant's quality report.
        let mut call = ulaw_alaw_call();
        let mut out = Vec::new();
        let mut events = Vec::new();
        // A→B ingress (endpoint 1): sequence 0,1,3,4 — packet 2 is lost (expected 5, received 4 ⇒
        // 20%). Arrivals drift off the 20 ms RTP pacing so a positive interarrival jitter accrues.
        for (sequence, arrival) in [(0u16, 0u64), (1, 20_000), (3, 75_000), (4, 85_000)] {
            call.process(
                &rx_at(1, A_ADDR, arrival, ulaw_rtp(sequence, 0x40)),
                &mut out,
                &mut events,
            );
        }
        // No DTMF/control events on the packet path; quality is a separate periodic emit.
        assert!(events.is_empty(), "no per-packet events for ordinary audio");

        let mut quality = Vec::new();
        call.build_quality_events(&mut quality);
        assert_eq!(
            quality.len(),
            1,
            "only A→B has an inbound stream ⇒ one quality event"
        );
        match &quality[0] {
            Event::CallQuality {
                conference_id,
                call_id,
                from_tag,
                jitter_ms,
                loss_percent,
                mos,
            } => {
                assert!(
                    conference_id.is_none(),
                    "a 2-party call carries no conference_id"
                );
                assert_eq!(call_id.as_deref(), Some("call-1"), "keyed by call_id");
                assert_eq!(from_tag, "tag-a", "measured on A's ingress (a_to_b)");
                // expected = 5 (seq 0..=4), received = 4 ⇒ 1 lost ⇒ 20%.
                assert!(
                    (*loss_percent - 20.0).abs() < 1e-9,
                    "1 of 5 packets lost ⇒ 20%, got {loss_percent}"
                );
                assert!(
                    *jitter_ms > 0.0,
                    "drifting arrivals ⇒ jitter, got {jitter_ms}"
                );
                // 20% loss on G.711 collapses the MOS well below a clean call (~2.6 on the E-model).
                assert!(
                    *mos > 1.0 && *mos < 3.5,
                    "20% loss ⇒ degraded MOS in (1, 3.5), got {mos}"
                );
            }
            other => panic!("expected CallQuality, got {other:?}"),
        }
    }

    #[test]
    fn transcode_call_quality_names_each_leg_by_its_tag() {
        // Clean audio on both legs ⇒ one quality event per direction, each keyed by `call_id` and
        // named by the sending leg's tag (A = `from_tag`, B = `to_tag`), both with a high MOS.
        let mut call = ulaw_alaw_call();
        let mut out = Vec::new();
        let mut events = Vec::new();
        for sequence in 0..4u16 {
            let arrival = u64::from(sequence) * 20_000;
            call.process(
                &rx_at(1, A_ADDR, arrival, ulaw_rtp(sequence, 0x40)),
                &mut out,
                &mut events,
            );
            call.process(
                &rx_at(2, B_ADDR, arrival, ulaw_rtp(sequence, 0x40)),
                &mut out,
                &mut events,
            );
        }
        let mut quality = Vec::new();
        call.build_quality_events(&mut quality);
        assert_eq!(quality.len(), 2, "one quality event per direction");
        let mut tags: Vec<&str> = Vec::new();
        for event in &quality {
            let Event::CallQuality {
                conference_id,
                call_id,
                from_tag,
                loss_percent,
                mos,
                ..
            } = event
            else {
                panic!("expected CallQuality, got {event:?}");
            };
            assert!(conference_id.is_none());
            assert_eq!(call_id.as_deref(), Some("call-1"));
            assert_eq!(*loss_percent, 0.0, "in-order ⇒ no loss");
            assert!(*mos > 4.0, "clean call ⇒ good MOS, got {mos}");
            tags.push(from_tag);
        }
        tags.sort_unstable();
        assert_eq!(tags, ["tag-a", "tag-b"], "each leg named by its own tag");
    }

    /// Build a µ-law(A) → A-law(B) transcoding call whose **A→B egress** encoder packetizes at
    /// `egress_ptime_ms`, so the repacketizer must re-frame A's 20 ms ingress to that egress ptime.
    pub(crate) fn ulaw_to_alaw_egress_ptime(egress_ptime_ms: u8) -> MediaCall {
        use siphon_rtp_codec::g711::Variant;
        let a_to_b = DirectionConfig {
            ingress_endpoint: endpoint(1),
            accepted_source: SourceFilter::Exact(addr(A_ADDR).ip()),
            egress_endpoint: endpoint(2),
            egress_dst: addr(B_ADDR),
            decoder: Box::new(G711::ulaw()),
            encoder: Box::new(G711::new(Variant::Alaw, egress_ptime_ms)),
            egress_ssrc: 0xB000_0001,
            egress_payload_type: 8,
            telephone_event_in: None,
            comfort_noise_in: None,
            telephone_event_out: None,
            noise_suppression: false,
            echo: EchoProfile::default(),
            beep_detection: false,
            beep_cadence_guard_ms: None,
            produce_echo_reference: false,
            ingress_mos_codec: siphon_rtp_hep::mos::Codec::G711,
            ingress_codec: None,
        };
        let b_to_a = DirectionConfig {
            ingress_endpoint: endpoint(2),
            accepted_source: SourceFilter::Exact(addr(B_ADDR).ip()),
            egress_endpoint: endpoint(1),
            egress_dst: addr(A_ADDR),
            decoder: Box::new(G711::alaw()),
            encoder: Box::new(G711::ulaw()),
            egress_ssrc: 0xA000_0001,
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
            ingress_codec: None,
        };
        MediaCall::new(
            "call-ptime",
            "tag-a",
            Some("tag-b".into()),
            a_to_b,
            b_to_a,
            true,
        )
    }

    /// A µ-law RTP packet of `samples` bytes (one sample/byte at 8 kHz) with an explicit marker bit.
    fn ulaw_rtp_frame(sequence: u16, payload_byte: u8, samples: usize, marker: bool) -> Vec<u8> {
        let header = RtpHeader {
            marker,
            payload_type: 0,
            sequence,
            timestamp: u32::from(sequence) * samples as u32,
            ssrc: 0x1234_5678,
        };
        let payload = vec![payload_byte; samples];
        let mut buffer = vec![0u8; 12 + payload.len()];
        let len = write_packet(&header, &payload, &mut buffer).expect("write");
        buffer.truncate(len);
        buffer
    }

    #[test]
    fn repacketizes_two_20ms_ingress_frames_into_one_40ms_egress_packet() {
        // A→B egress ptime overridden to 40 ms: two 20 ms µ-law frames in → one 40 ms A-law packet out.
        let mut call = ulaw_to_alaw_egress_ptime(40);
        let mut out = Vec::new();
        let mut events = Vec::new();

        // First 20 ms frame buffers — it is not yet a full 40 ms egress frame.
        call.process(&rx(1, A_ADDR, ulaw_rtp(1, 0xFF)), &mut out, &mut events);
        assert!(
            out.is_empty(),
            "first 20 ms frame buffered, no egress packet yet"
        );

        // Second 20 ms frame completes a 40 ms egress frame → exactly one packet.
        call.process(&rx(1, A_ADDR, ulaw_rtp(2, 0xFF)), &mut out, &mut events);
        assert_eq!(
            out.len(),
            1,
            "two 20 ms ingress frames → one 40 ms egress packet"
        );
        let packet = RtpPacket::parse(&out[0].data).expect("parse");
        assert_eq!(packet.payload_type, 8, "re-encoded as A-law");
        assert_eq!(
            packet.payload.len(),
            320,
            "40 ms at 8 kHz = 320 samples (summed frame count)"
        );
        assert_eq!(packet.sequence, 0, "first egress sequence");
        assert_eq!(packet.timestamp, 0, "first egress timestamp");

        // Two more frames make the next 40 ms packet: sequence +1, timestamp +320 (RFC 3550 §5.1).
        out.clear();
        call.process(&rx(1, A_ADDR, ulaw_rtp(3, 0xFF)), &mut out, &mut events);
        assert!(out.is_empty());
        call.process(&rx(1, A_ADDR, ulaw_rtp(4, 0xFF)), &mut out, &mut events);
        assert_eq!(out.len(), 1);
        let next = RtpPacket::parse(&out[0].data).expect("parse");
        assert_eq!(
            next.sequence, 1,
            "sequence increments by 1 per egress packet"
        );
        assert_eq!(
            next.timestamp, 320,
            "timestamp advances by the 40 ms egress sample count (RFC 3550 §5.1)"
        );
    }

    #[test]
    fn repacketizes_one_20ms_ingress_frame_into_two_10ms_egress_packets() {
        // A→B egress ptime overridden to 10 ms: one 20 ms µ-law frame in → two 10 ms A-law packets out.
        let mut call = ulaw_to_alaw_egress_ptime(10);
        let mut out = Vec::new();
        let mut events = Vec::new();
        call.process(&rx(1, A_ADDR, ulaw_rtp(1, 0xFF)), &mut out, &mut events);
        assert_eq!(
            out.len(),
            2,
            "one 20 ms ingress frame → two 10 ms egress packets"
        );
        let first = RtpPacket::parse(&out[0].data).expect("parse");
        let second = RtpPacket::parse(&out[1].data).expect("parse");
        assert_eq!(first.payload.len(), 80, "10 ms at 8 kHz");
        assert_eq!(second.payload.len(), 80);
        assert_eq!(
            second.sequence,
            first.sequence.wrapping_add(1),
            "two sequence numbers, +1"
        );
        assert_eq!(
            second.timestamp.wrapping_sub(first.timestamp),
            80,
            "10 ms apart in the 8 kHz egress clock"
        );
    }

    #[test]
    fn fractional_30ms_ingress_to_20ms_egress_loses_no_samples_across_the_stream() {
        // A→B egress ptime 20 ms (default), ingress 30 ms (240-sample µ-law): a fractional 3:2 ratio
        // that buffers across packets. Over the stream the egress packet count and contiguous RTP
        // timestamps prove no samples are lost or duplicated (byte-accounted).
        let mut call = ulaw_to_alaw_egress_ptime(20);
        let mut out = Vec::new();
        let mut events = Vec::new();
        let ingress_frames = 8u16;
        for sequence in 1..=ingress_frames {
            call.process(
                &rx(1, A_ADDR, ulaw_rtp_frame(sequence, 0x40, 240, false)),
                &mut out,
                &mut events,
            );
        }
        // 8 × 240 = 1920 egress samples ÷ 160 (20 ms) = exactly 12 egress packets, 0 leftover.
        assert_eq!(
            out.len(),
            12,
            "1920 egress samples re-framed into twelve 20 ms packets"
        );
        for (index, datagram) in out.iter().enumerate() {
            let packet = RtpPacket::parse(&datagram.data).expect("parse");
            assert_eq!(
                packet.payload.len(),
                160,
                "each egress packet is a full 20 ms frame"
            );
            assert_eq!(packet.sequence, index as u16, "contiguous egress sequence");
            assert_eq!(
                packet.timestamp,
                index as u32 * 160,
                "contiguous egress timestamps — no samples dropped or duplicated"
            );
        }
    }

    /// Build a G.722 ↔ G.722 call whose A→B egress packetizes at `egress_ptime_ms`. G.722 samples
    /// 16 kHz but clocks RTP at 8 kHz (RFC 3551 §4.5.2), so the egress timestamp steps by ptime × 8 kHz.
    fn g722_call(egress_ptime_ms: u8) -> MediaCall {
        let a_to_b = DirectionConfig {
            ingress_endpoint: endpoint(1),
            accepted_source: SourceFilter::Exact(addr(A_ADDR).ip()),
            egress_endpoint: endpoint(2),
            egress_dst: addr(B_ADDR),
            decoder: Box::new(G722::new(20)),
            encoder: Box::new(G722::new(egress_ptime_ms)),
            egress_ssrc: 0xB000_0009,
            egress_payload_type: 9,
            telephone_event_in: None,
            comfort_noise_in: None,
            telephone_event_out: None,
            noise_suppression: false,
            echo: EchoProfile::default(),
            beep_detection: false,
            beep_cadence_guard_ms: None,
            produce_echo_reference: false,
            ingress_mos_codec: siphon_rtp_hep::mos::Codec::G711,
            ingress_codec: None,
        };
        let b_to_a = DirectionConfig {
            ingress_endpoint: endpoint(2),
            accepted_source: SourceFilter::Exact(addr(B_ADDR).ip()),
            egress_endpoint: endpoint(1),
            egress_dst: addr(A_ADDR),
            decoder: Box::new(G722::new(20)),
            encoder: Box::new(G722::new(20)),
            egress_ssrc: 0xA000_0009,
            egress_payload_type: 9,
            telephone_event_in: None,
            comfort_noise_in: None,
            telephone_event_out: None,
            noise_suppression: false,
            echo: EchoProfile::default(),
            beep_detection: false,
            beep_cadence_guard_ms: None,
            produce_echo_reference: false,
            ingress_mos_codec: siphon_rtp_hep::mos::Codec::G711,
            ingress_codec: None,
        };
        MediaCall::new(
            "call-g722",
            "tag-a",
            Some("tag-b".into()),
            a_to_b,
            b_to_a,
            true,
        )
    }

    #[test]
    fn g722_egress_timestamp_uses_the_8khz_rtp_clock_not_the_16khz_sample_rate() {
        // A→B egress ptime overridden to 40 ms: four 20 ms G.722 frames → two 40 ms egress packets.
        let mut call = g722_call(40);
        let mut out = Vec::new();
        for sequence in 1..=4 {
            call.process(
                &rx(1, A_ADDR, g722_rtp(sequence)),
                &mut out,
                &mut Vec::new(),
            );
        }
        assert_eq!(
            out.len(),
            2,
            "four 20 ms G.722 frames → two 40 ms egress packets"
        );
        let first = RtpPacket::parse(&out[0].data).expect("parse");
        let second = RtpPacket::parse(&out[1].data).expect("parse");
        // 40 ms × 8000 Hz ÷ 1000 = 320 ts units — NOT 40 × 16000 ÷ 1000 = 640 (RFC 3551 §4.5.2).
        assert_eq!(
            second.timestamp.wrapping_sub(first.timestamp),
            320,
            "G.722 advances the 8 kHz RTP clock (ptime × 8000 ÷ 1000), not the 16 kHz sample rate"
        );
        assert_eq!(
            first.payload.len(),
            320,
            "40 ms of G.722 codes (2 samples/byte at 16 kHz)"
        );
    }

    #[test]
    fn egress_marker_follows_the_ingress_talkspurt_not_a_blind_copy() {
        // 1:1 20 ms transcode: the egress marker must track the sender's talkspurt boundary
        // (RFC 3550 §5.1), never a blind per-packet copy.
        let mut call = ulaw_to_alaw_egress_ptime(20);
        let mut out = Vec::new();
        let mut events = Vec::new();

        // Mid-stream (no marker) → egress marker clear.
        call.process(
            &rx(1, A_ADDR, ulaw_rtp_frame(1, 0xFF, 160, false)),
            &mut out,
            &mut events,
        );
        assert_eq!(out.len(), 1);
        assert!(
            !RtpPacket::parse(&out[0].data).expect("parse").marker,
            "no talkspurt marker to copy"
        );

        // Talkspurt restart (marker set) → the next egress packet carries the marker.
        out.clear();
        call.process(
            &rx(1, A_ADDR, ulaw_rtp_frame(2, 0xFF, 160, true)),
            &mut out,
            &mut events,
        );
        assert_eq!(out.len(), 1);
        assert!(
            RtpPacket::parse(&out[0].data).expect("parse").marker,
            "talkspurt start propagated"
        );

        // Continuation (no marker) → the marker is not sticky.
        out.clear();
        call.process(
            &rx(1, A_ADDR, ulaw_rtp_frame(3, 0xFF, 160, false)),
            &mut out,
            &mut events,
        );
        assert_eq!(out.len(), 1);
        assert!(
            !RtpPacket::parse(&out[0].data).expect("parse").marker,
            "marker cleared after one packet"
        );
    }

    #[test]
    fn buffered_talkspurt_marker_rides_to_the_first_full_egress_frame() {
        // A marked ingress frame that only buffers (20 ms into a 40 ms egress) must not lose its
        // talkspurt marker — it rides to the first egress packet that carries the talkspurt start.
        let mut call = ulaw_to_alaw_egress_ptime(40);
        let mut out = Vec::new();
        let mut events = Vec::new();
        call.process(
            &rx(1, A_ADDR, ulaw_rtp_frame(1, 0xFF, 160, true)),
            &mut out,
            &mut events,
        );
        assert!(
            out.is_empty(),
            "marked frame buffered, no egress packet yet"
        );
        call.process(
            &rx(1, A_ADDR, ulaw_rtp_frame(2, 0xFF, 160, false)),
            &mut out,
            &mut events,
        );
        assert_eq!(out.len(), 1);
        assert!(
            RtpPacket::parse(&out[0].data).expect("parse").marker,
            "the buffered talkspurt marker rides to the first full 40 ms egress packet"
        );
    }

    /// An AMR-WB RTP packet (PT 96) carrying `payload`, with the 16 kHz RTP clock (320 ts units per
    /// 20 ms frame).
    #[cfg(feature = "amr")]
    fn amr_wb_rtp(sequence: u16, payload: &[u8]) -> Vec<u8> {
        let header = RtpHeader {
            marker: false,
            payload_type: 96,
            sequence,
            timestamp: u32::from(sequence) * 320,
            ssrc: 0x1234_5678,
        };
        let mut buffer = vec![0u8; 12 + payload.len()];
        let len = write_packet(&header, payload, &mut buffer).expect("write");
        buffer.truncate(len);
        buffer
    }

    /// The BGCF/SBC PSTN-breakout core: a VoLTE AMR-WB (16 kHz) leg transcoded to a PSTN G.711a
    /// (8 kHz) leg through the media slow path — decode → 16→8 kHz resample → re-encode. Drives the
    /// real `process()` (the same call the live actor makes at run_media_call:1116), so it proves the
    /// transcode+resample chain deterministically, independent of the async datapath. Feature-gated
    /// on `amr` (patent-licensed — docs/codec-licensing.md).
    #[cfg(feature = "amr")]
    #[test]
    fn transcodes_amr_wb_to_g711a_with_resampling() {
        use siphon_rtp_codec::factory::{decoder_for, encoder_for, CodecSpec};

        // Encode 20 ms of 16 kHz PCM into an RFC 4867 octet-aligned AMR-WB payload (VoLTE wire form).
        let mut amr_encoder =
            encoder_for(&CodecSpec::new(96, "AMR-WB", 16000, 1, 20)).expect("amr-wb encoder");
        let pcm: Vec<i16> = (0..320)
            .map(|i| ((i as f32 * 0.20).sin() * 6000.0) as i16)
            .collect();
        let mut amr_payload = vec![0u8; 256];
        let written = amr_encoder
            .encode(&pcm, &mut amr_payload)
            .expect("encode amr-wb");
        amr_payload.truncate(written);
        assert!(written > 0, "AMR-WB encoder produced a payload");

        let a_to_b = DirectionConfig {
            ingress_endpoint: endpoint(1),
            accepted_source: SourceFilter::Exact(addr(A_ADDR).ip()),
            egress_endpoint: endpoint(2),
            egress_dst: addr(B_ADDR),
            decoder: decoder_for(&CodecSpec::new(96, "AMR-WB", 16000, 1, 20))
                .expect("amr-wb decoder"),
            encoder: encoder_for(&CodecSpec::new(8, "PCMA", 8000, 1, 20)).expect("pcma encoder"),
            egress_ssrc: 0xB000_0008,
            egress_payload_type: 8,
            telephone_event_in: None,
            comfort_noise_in: None,
            telephone_event_out: None,
            noise_suppression: false,
            echo: EchoProfile::default(),
            beep_detection: false,
            beep_cadence_guard_ms: None,
            produce_echo_reference: false,
            ingress_mos_codec: siphon_rtp_hep::mos::Codec::G711,
            ingress_codec: None,
        };
        let b_to_a = DirectionConfig {
            ingress_endpoint: endpoint(2),
            accepted_source: SourceFilter::Exact(addr(B_ADDR).ip()),
            egress_endpoint: endpoint(1),
            egress_dst: addr(A_ADDR),
            decoder: decoder_for(&CodecSpec::new(8, "PCMA", 8000, 1, 20)).expect("pcma decoder"),
            encoder: encoder_for(&CodecSpec::new(96, "AMR-WB", 16000, 1, 20))
                .expect("amr-wb encoder"),
            egress_ssrc: 0xA000_0060,
            egress_payload_type: 96,
            telephone_event_in: None,
            comfort_noise_in: None,
            telephone_event_out: None,
            noise_suppression: false,
            echo: EchoProfile::default(),
            beep_detection: false,
            beep_cadence_guard_ms: None,
            produce_echo_reference: false,
            ingress_mos_codec: siphon_rtp_hep::mos::Codec::G711,
            ingress_codec: None,
        };
        let mut call = MediaCall::new(
            "amr-call",
            "tag-a",
            Some("tag-b".into()),
            a_to_b,
            b_to_a,
            true,
        );
        let mut out = Vec::new();
        let mut events = Vec::new();
        call.process(
            &rx(1, A_ADDR, amr_wb_rtp(1, &amr_payload)),
            &mut out,
            &mut events,
        );

        assert_eq!(out.len(), 1, "one transcoded G.711a packet toward B");
        let datagram = &out[0];
        assert_eq!(
            datagram.endpoint,
            endpoint(2),
            "sent from B's engine socket"
        );
        let packet = RtpPacket::parse(&datagram.data).expect("parse");
        assert_eq!(packet.payload_type, 8, "re-encoded as G.711a (PT 8)");
        assert_eq!(packet.payload.len(), 160, "20 ms at 8 kHz, 1 byte/sample");
        assert_eq!(packet.ssrc, 0xB000_0008, "stamped with the A→B egress SSRC");
        assert!(
            packet.payload.iter().any(|&byte| byte != 0xD5),
            "transcoded G.711a carries non-silence audio"
        );
    }

    /// A peer that sends each AMR-WB frame again in the next packet (RFC 4867 §4.3.2, `max-red`
    /// §8.1; the RTP timestamp is that of the packet's first frame) is decoded once per frame by the
    /// two-leg pipeline: the G.711a it sends on is byte-identical to the stream with no repeats, and
    /// a packet that holds nothing new sends nothing.
    #[cfg(feature = "amr")]
    #[test]
    fn amr_wb_frames_sent_again_in_a_later_packet_are_transcoded_once() {
        use siphon_rtp_codec::factory::{decoder_for, encoder_for, AmrParams, CodecSpec};

        let amr = CodecSpec::new(96, "AMR-WB", 16000, 1, 20).with_amr_params(Some(AmrParams {
            octet_align: Some(true),
            max_red: Some(40),
            ..AmrParams::default()
        }));
        let pcma = CodecSpec::new(8, "PCMA", 8000, 1, 20);
        let direction = |decoder: &CodecSpec, encoder: &CodecSpec, from: u64, to: u64| {
            let (source, destination) = if from == 1 {
                (A_ADDR, B_ADDR)
            } else {
                (B_ADDR, A_ADDR)
            };
            DirectionConfig {
                ingress_endpoint: endpoint(from),
                accepted_source: SourceFilter::Exact(addr(source).ip()),
                egress_endpoint: endpoint(to),
                egress_dst: addr(destination),
                decoder: decoder_for(decoder).expect("decoder"),
                encoder: encoder_for(encoder).expect("encoder"),
                egress_ssrc: 0xB000_0000 + to as u32,
                egress_payload_type: encoder.payload_type,
                telephone_event_in: None,
                comfort_noise_in: None,
                telephone_event_out: None,
                noise_suppression: false,
                echo: EchoProfile::default(),
                beep_detection: false,
                beep_cadence_guard_ms: None,
                produce_echo_reference: false,
                ingress_mos_codec: siphon_rtp_hep::mos::Codec::G711,
                ingress_codec: None,
            }
        };
        let new_call = || {
            MediaCall::new(
                "amr-redundant",
                "tag-a",
                Some("tag-b".into()),
                direction(&amr, &pcma, 1, 2),
                direction(&pcma, &amr, 2, 1),
                true,
            )
        };

        // single-frame octet-aligned payloads of one encoder: CMR octet, ToC octet, bits
        let mut encoder = encoder_for(&amr).expect("amr-wb encoder");
        let frames: Vec<Vec<u8>> = (0..6)
            .map(|step| {
                let pcm: Vec<i16> = (0..320)
                    .map(|n| (((step * 320 + n) as f32 * 0.20).sin() * 6000.0) as i16)
                    .collect();
                let mut payload = vec![0u8; 256];
                let written = encoder.encode(&pcm, &mut payload).expect("encode");
                payload.truncate(written);
                payload
            })
            .collect();
        let packet = |sequence: u16, timestamp: u32, payload: &[u8]| {
            let header = RtpHeader {
                marker: false,
                payload_type: 96,
                sequence,
                timestamp,
                ssrc: 0x1234_5678,
            };
            let mut buffer = vec![0u8; 12 + payload.len()];
            let len = write_packet(&header, payload, &mut buffer).expect("write");
            buffer.truncate(len);
            buffer
        };
        let heard = |call: &mut MediaCall, packets: &[Vec<u8>]| -> Vec<Vec<u8>> {
            let mut egress = Vec::new();
            for datagram in packets {
                let mut out = Vec::new();
                call.process(&rx(1, A_ADDR, datagram.clone()), &mut out, &mut Vec::new());
                egress.extend(out.iter().map(|sent| {
                    RtpPacket::parse(&sent.data)
                        .expect("parse")
                        .payload
                        .to_vec()
                }));
            }
            egress
        };

        let plain: Vec<Vec<u8>> = frames
            .iter()
            .enumerate()
            .map(|(n, frame)| packet(n as u16, 9_000 + n as u32 * 320, frame))
            .collect();
        let mut redundant: Vec<Vec<u8>> = (0..frames.len())
            .map(|n| match n.checked_sub(1) {
                None => packet(0, 9_000, &frames[0]),
                Some(previous) => {
                    // frame `previous` again ahead of frame `n`
                    let mut payload = vec![
                        frames[previous][0],
                        frames[previous][1] | 0x80,
                        frames[n][1],
                    ];
                    payload.extend_from_slice(&frames[previous][2..]);
                    payload.extend_from_slice(&frames[n][2..]);
                    packet(n as u16, 9_000 + previous as u32 * 320, &payload)
                }
            })
            .collect();
        // and the last packet once more under a new sequence number: nothing in it is new
        let last = frames.len() - 1;
        let mut payload = vec![
            frames[last - 1][0],
            frames[last - 1][1] | 0x80,
            frames[last][1],
        ];
        payload.extend_from_slice(&frames[last - 1][2..]);
        payload.extend_from_slice(&frames[last][2..]);
        redundant.push(packet(
            last as u16 + 1,
            9_000 + (last as u32 - 1) * 320,
            &payload,
        ));

        let reference = heard(&mut new_call(), &plain);
        let with_repeats = heard(&mut new_call(), &redundant);
        assert_eq!(reference.len(), frames.len());
        assert_eq!(
            with_repeats, reference,
            "each frame decoded once, and a packet with nothing new sends nothing"
        );
    }

    /// A µ-law packet with an explicit timestamp and SSRC, for the egress-clock tests.
    fn ulaw_rtp_at(sequence: u16, timestamp: u32, ssrc: u32) -> Vec<u8> {
        let header = RtpHeader {
            marker: false,
            payload_type: 0,
            sequence,
            timestamp,
            ssrc,
        };
        let payload = [0x7Eu8; 160];
        let mut buffer = vec![0u8; 12 + payload.len()];
        let len = write_packet(&header, &payload, &mut buffer).expect("write");
        buffer.truncate(len);
        buffer
    }

    /// The egress timestamps of the transcoded packets `packets` (sequence, timestamp, SSRC) produce.
    fn egress_timestamps(packets: &[(u16, u32, u32)]) -> Vec<u32> {
        let mut call = ulaw_alaw_call();
        let mut timestamps = Vec::new();
        for &(sequence, timestamp, ssrc) in packets {
            let mut out = Vec::new();
            let mut events = Vec::new();
            call.process(
                &rx(1, A_ADDR, ulaw_rtp_at(sequence, timestamp, ssrc)),
                &mut out,
                &mut events,
            );
            for datagram in out {
                timestamps.push(RtpPacket::parse(&datagram.data).expect("parse").timestamp);
            }
        }
        timestamps
    }

    fn steps(timestamps: &[u32]) -> Vec<u32> {
        timestamps
            .windows(2)
            .map(|pair| pair[1].wrapping_sub(pair[0]))
            .collect()
    }

    /// A sender in discontinuous transmission (an AMR phone between talkspurts, RFC 4867 §4.3.2)
    /// sends nothing, or a SID frame now and then, for stretches of its media clock. The egress
    /// clock has to cover the same stretch: stamped one frame after the last packet instead, the
    /// silence is cut out of the timeline and the receiver's jitter buffer runs dry every time.
    #[test]
    fn a_silence_the_sender_did_not_send_keeps_its_length_on_the_egress_clock() {
        let timestamps = egress_timestamps(&[
            (1, 160, 0x1234_5678),
            (2, 320, 0x1234_5678),
            (3, 1600, 0x1234_5678),
            (4, 1760, 0x1234_5678),
        ]);
        assert_eq!(steps(&timestamps), vec![160, 1280, 160], "{timestamps:?}");
    }

    /// A packet the network lost is 20 ms of audio that happened: the next packet is stamped where
    /// its audio belongs, not one frame after the last one received.
    #[test]
    fn a_lost_packet_keeps_its_place_on_the_egress_clock() {
        let timestamps = egress_timestamps(&[
            (1, 160, 0x1234_5678),
            (2, 320, 0x1234_5678),
            (4, 640, 0x1234_5678),
        ]);
        assert_eq!(steps(&timestamps), vec![160, 320], "{timestamps:?}");
    }

    /// A new stream (another SSRC: the far end restarted it) starts a new ingress clock, and a jump
    /// no talkspurt gap could explain is a clock reset, not silence: neither moves the egress clock
    /// by more than the frame.
    #[test]
    fn a_new_stream_or_a_clock_jump_is_not_taken_for_silence() {
        let new_stream = egress_timestamps(&[
            (1, 160, 0x1234_5678),
            (2, 320, 0x1234_5678),
            (900, 5_000_000, 0x0BAD_CAFE),
        ]);
        assert_eq!(steps(&new_stream), vec![160, 160], "{new_stream:?}");
        let jump = egress_timestamps(&[
            (1, 160, 0x1234_5678),
            (2, 320, 0x1234_5678),
            (3, 320 + 8000 * 120, 0x1234_5678),
        ]);
        assert_eq!(steps(&jump), vec![160, 160], "{jump:?}");
        let backwards = egress_timestamps(&[
            (1, 1600, 0x1234_5678),
            (2, 1760, 0x1234_5678),
            (3, 160, 0x1234_5678),
        ]);
        assert_eq!(steps(&backwards), vec![160, 160], "{backwards:?}");
    }

    /// The gap is measured on the ingress RTP clock and spent on the egress one.
    #[test]
    fn an_ingress_gap_is_converted_between_rtp_clocks() {
        assert_eq!(
            super::ingress_clock::rescale_ticks(1280, 8_000, 8_000),
            1280
        );
        assert_eq!(
            super::ingress_clock::rescale_ticks(7680, 48_000, 8_000),
            1280
        );
        assert_eq!(
            super::ingress_clock::rescale_ticks(2560, 16_000, 8_000),
            1280
        );
        assert_eq!(
            super::ingress_clock::rescale_ticks(1280, 8_000, 16_000),
            2560
        );
        assert_eq!(super::ingress_clock::rescale_ticks(1280, 0, 8_000), 0);
    }

    /// G.729 Annex B end to end on the transcode path: a µ-law leg carrying silence is re-encoded
    /// as G.729 with discontinuous transmission, and the frames the encoder declines to send have to
    /// produce no RTP packet at all. A packet with an empty payload would defeat the saving and hand
    /// the peer a frame it cannot classify.
    ///
    /// The egress clock still has to advance across the gap — the audio happened whether or not it
    /// was sent — while the sequence number must not, because a skipped frame is not a lost one and
    /// counting it as loss would corrupt the peer's RFC 3550 §6.4.1 reception report.
    #[cfg(feature = "g729")]
    #[test]
    fn g729_discontinuous_transmission_sends_nothing_for_a_silent_frame() {
        use siphon_rtp_codec::factory::{decoder_for, encoder_for, CodecSpec};

        let g729 = CodecSpec::new(18, "G729", 8000, 1, 20);
        assert!(g729.annex_b, "RFC 3555 §4.1.13: absent annexb means yes");
        let ulaw = CodecSpec::new(0, "PCMU", 8000, 1, 20);

        let a_to_b = DirectionConfig {
            ingress_endpoint: endpoint(1),
            accepted_source: SourceFilter::Exact(addr(A_ADDR).ip()),
            egress_endpoint: endpoint(2),
            egress_dst: addr(B_ADDR),
            decoder: decoder_for(&ulaw).expect("ulaw decoder"),
            encoder: encoder_for(&g729).expect("g729 encoder"),
            egress_ssrc: 0xB000_0012,
            egress_payload_type: 18,
            telephone_event_in: None,
            comfort_noise_in: None,
            telephone_event_out: None,
            noise_suppression: false,
            echo: EchoProfile::default(),
            beep_detection: false,
            beep_cadence_guard_ms: None,
            produce_echo_reference: false,
            ingress_mos_codec: siphon_rtp_hep::mos::Codec::G711,
            ingress_codec: None,
        };
        let b_to_a = DirectionConfig {
            ingress_endpoint: endpoint(2),
            accepted_source: SourceFilter::Exact(addr(B_ADDR).ip()),
            egress_endpoint: endpoint(1),
            egress_dst: addr(A_ADDR),
            decoder: decoder_for(&g729).expect("g729 decoder"),
            encoder: encoder_for(&ulaw).expect("ulaw encoder"),
            egress_ssrc: 0xA000_0000,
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
            ingress_codec: None,
        };
        let mut call = MediaCall::new(
            "g729b-call",
            "tag-a",
            Some("tag-b".into()),
            a_to_b,
            b_to_a,
            true,
        );

        // A µ-law packet carrying `samples` of the given PCM, so the test can send real silence and
        // then real audio without the constant-byte payload the other helpers build (a constant
        // µ-law byte is DC, which the encoder's own high-pass removes — it would be silence too).
        fn ulaw_pcm_rtp(sequence: u16, pcm: &[i16]) -> Vec<u8> {
            use siphon_rtp_codec::factory::{encoder_for, CodecSpec};
            let mut encoder =
                encoder_for(&CodecSpec::new(0, "PCMU", 8000, 1, 20)).expect("ulaw encoder");
            let mut payload = vec![0u8; pcm.len()];
            let written = encoder.encode(pcm, &mut payload).expect("encode");
            payload.truncate(written);
            let header = RtpHeader {
                marker: false,
                payload_type: 0,
                sequence,
                timestamp: u32::from(sequence) * 160,
                ssrc: 0x1234_5678,
            };
            let mut buffer = vec![0u8; 12 + payload.len()];
            let length = write_packet(&header, &payload, &mut buffer).expect("write");
            buffer.truncate(length);
            buffer
        }

        let silence = [0_i16; 160];
        let speech: Vec<i16> = (0..160)
            .map(|i| {
                let f = i as f32;
                (((f * 0.21).sin() + 0.5 * (f * 0.63).sin()) * 9000.0) as i16
            })
            .collect();

        let mut lengths = Vec::new();
        let mut sequences = Vec::new();
        let mut timestamps = Vec::new();
        let feed = |call: &mut MediaCall, sequence: u16, pcm: &[i16]| {
            let mut out = Vec::new();
            let mut events = Vec::new();
            call.process(
                &rx(1, A_ADDR, ulaw_pcm_rtp(sequence, pcm)),
                &mut out,
                &mut events,
            );
            out
        };

        // Forty packets of true silence, then ten of a loud two-tone — the first stretch is what
        // discontinuous transmission is for, the second is what has to come back.
        for sequence in 1..=50_u16 {
            let pcm: &[i16] = if sequence <= 40 { &silence } else { &speech };
            for datagram in feed(&mut call, sequence, pcm) {
                let packet = RtpPacket::parse(&datagram.data).expect("parse");
                lengths.push(packet.payload.len());
                sequences.push(packet.sequence);
                timestamps.push(packet.timestamp);
            }
        }

        assert!(
            lengths.len() < 50,
            "every frame was still transmitted: {lengths:?}"
        );
        assert!(
            lengths.contains(&2),
            "the background was never described: {lengths:?}"
        );
        assert!(lengths.contains(&20), "speech never resumed: {lengths:?}");
        assert!(
            lengths.iter().all(|&length| length > 0),
            "an empty payload reached the wire: {lengths:?}"
        );

        // Contiguous sequence numbers across the gaps: a frame the sender skipped is not one the
        // network lost, and a gap here would show up in the peer's reception report as loss.
        for pair in sequences.windows(2) {
            assert_eq!(
                pair[1],
                pair[0].wrapping_add(1),
                "the sequence skipped: {sequences:?}"
            );
        }
        // ...and a timestamp that kept the media clock across them.
        for pair in timestamps.windows(2) {
            let step = pair[1].wrapping_sub(pair[0]);
            assert!(
                step >= 160 && step % 160 == 0,
                "the egress clock did not keep time across the gap: {timestamps:?}"
            );
        }
        assert!(
            timestamps
                .windows(2)
                .any(|pair| pair[1].wrapping_sub(pair[0]) > 160),
            "no frame was actually skipped: {timestamps:?}"
        );
    }

    /// RFC 4867 §4.3.1: a Codec Mode Request on the A→B stream steers the mode of the AMR-WB stream
    /// the engine sends *back* to A (the b_to_a egress encoder), and CMR 15 withdraws the request.
    /// Proves the cross-direction wiring in `process()`.
    #[cfg(feature = "amr")]
    #[test]
    fn amr_wb_cmr_steers_the_reverse_direction_encoder() {
        use siphon_rtp_codec::factory::{decoder_for, encoder_for, AmrParams, CodecSpec};

        // An octet-aligned stream (`octet-align=1`), so the CMR is the high nibble of the first
        // octet and the frame type sits in the second (RFC 4867 §4.4).
        let spec = || {
            CodecSpec::new(96, "AMR-WB", 16000, 1, 20).with_amr_params(Some(AmrParams {
                octet_align: Some(true),
                ..AmrParams::default()
            }))
        };
        let amr_dir =
            |ingress: u64, src: &str, egress: u64, dst: &str, ssrc: u32| DirectionConfig {
                ingress_endpoint: endpoint(ingress),
                accepted_source: SourceFilter::Exact(addr(src).ip()),
                egress_endpoint: endpoint(egress),
                egress_dst: addr(dst),
                decoder: decoder_for(&spec()).expect("dec"),
                encoder: encoder_for(&spec()).expect("enc"),
                egress_ssrc: ssrc,
                egress_payload_type: 96,
                telephone_event_in: None,
                comfort_noise_in: None,
                telephone_event_out: None,
                noise_suppression: false,
                echo: EchoProfile::default(),
                beep_detection: false,
                beep_cadence_guard_ms: None,
                produce_echo_reference: false,
                ingress_mos_codec: siphon_rtp_hep::mos::Codec::G711,
                ingress_codec: None,
            };

        // A payload at the default mode; flip its CMR nibble to request mode 0 for the B→A stream.
        let mut encoder = encoder_for(&spec()).expect("enc");
        let pcm: Vec<i16> = (0..320)
            .map(|i| ((i as f32 * 0.2).sin() * 6000.0) as i16)
            .collect();
        let mut a_payload = vec![0u8; 256];
        let len_a = encoder.encode(&pcm, &mut a_payload).expect("encode");
        a_payload.truncate(len_a);
        a_payload[0] = 0x00; // CMR = 0 (request mode 0)
                             // B's payload carries no request (CMR 15, as emitted).
        let mut b_payload = vec![0u8; 256];
        let len_b = encoder.encode(&pcm, &mut b_payload).expect("encode");
        b_payload.truncate(len_b);

        let mut call = MediaCall::new(
            "cmr",
            "tag-a",
            Some("tag-b".into()),
            amr_dir(1, A_ADDR, 2, B_ADDR, 0xB000_0060),
            amr_dir(2, B_ADDR, 1, A_ADDR, 0xA000_0060),
            true,
        );
        let mut out = Vec::new();
        let mut events = Vec::new();

        // A→B carries CMR 0 → the toward-A encoder switches to mode 0.
        call.process(
            &rx(1, A_ADDR, amr_wb_rtp(1, &a_payload)),
            &mut out,
            &mut events,
        );
        out.clear();
        // B→A: the reverse egress toward A is now encoded at the requested mode 0.
        call.process(
            &rx(2, B_ADDR, amr_wb_rtp(1, &b_payload)),
            &mut out,
            &mut events,
        );
        assert_eq!(out.len(), 1, "one AMR-WB packet toward A");
        let packet = RtpPacket::parse(&out[0].data).expect("parse");
        assert_eq!(packet.payload_type, 96, "AMR-WB toward A");
        assert_eq!(
            (packet.payload[1] >> 3) & 0x0F,
            0,
            "toward-A egress adapted to the CMR-requested mode 0"
        );

        // A then sends CMR 15, no request: the cap is lifted and the stream toward A returns to
        // the highest mode (3GPP TS 26.114 §7.5.2.1.2.1).
        a_payload[0] = 0xF0;
        call.process(
            &rx(1, A_ADDR, amr_wb_rtp(2, &a_payload)),
            &mut out,
            &mut events,
        );
        out.clear();
        call.process(
            &rx(2, B_ADDR, amr_wb_rtp(2, &b_payload)),
            &mut out,
            &mut events,
        );
        let packet = RtpPacket::parse(&out[0].data).expect("parse");
        assert_eq!(
            (packet.payload[1] >> 3) & 0x0F,
            8,
            "the request is withdrawn"
        );
    }

    /// An AMR-WB RTP packet (PT 96) with an explicit timestamp and SSRC.
    #[cfg(feature = "amr")]
    fn amr_wb_rtp_stream(sequence: u16, timestamp: u32, ssrc: u32, payload: &[u8]) -> Vec<u8> {
        let header = RtpHeader {
            marker: false,
            payload_type: 96,
            sequence,
            timestamp,
            ssrc,
        };
        let mut buffer = vec![0u8; 12 + payload.len()];
        let len = write_packet(&header, payload, &mut buffer).expect("write");
        buffer.truncate(len);
        buffer
    }

    /// An octet-aligned AMR-WB pair of directions (`max-red` declared), A to B and back.
    #[cfg(feature = "amr")]
    fn amr_wb_call(name: &str) -> MediaCall {
        use siphon_rtp_codec::factory::{decoder_for, encoder_for, AmrParams, CodecSpec};
        let spec = || {
            CodecSpec::new(96, "AMR-WB", 16000, 1, 20).with_amr_params(Some(AmrParams {
                octet_align: Some(true),
                max_red: Some(40),
                ..AmrParams::default()
            }))
        };
        let direction =
            |ingress: u64, src: &str, egress: u64, dst: &str, ssrc: u32| DirectionConfig {
                ingress_endpoint: endpoint(ingress),
                accepted_source: SourceFilter::Exact(addr(src).ip()),
                egress_endpoint: endpoint(egress),
                egress_dst: addr(dst),
                decoder: decoder_for(&spec()).expect("dec"),
                encoder: encoder_for(&spec()).expect("enc"),
                egress_ssrc: ssrc,
                egress_payload_type: 96,
                telephone_event_in: None,
                comfort_noise_in: None,
                telephone_event_out: None,
                noise_suppression: false,
                echo: EchoProfile::default(),
                beep_detection: false,
                beep_cadence_guard_ms: None,
                produce_echo_reference: false,
                ingress_mos_codec: siphon_rtp_hep::mos::Codec::G711,
                ingress_codec: None,
            };
        MediaCall::new(
            name,
            "tag-a",
            Some("tag-b".into()),
            direction(1, A_ADDR, 2, B_ADDR, 0xB000_0070),
            direction(2, B_ADDR, 1, A_ADDR, 0xA000_0070),
            true,
        )
    }

    /// One encoded octet-aligned AMR-WB frame payload.
    #[cfg(feature = "amr")]
    fn amr_wb_frame(step: usize) -> Vec<u8> {
        use siphon_rtp_codec::factory::{encoder_for, AmrParams, CodecSpec};
        let spec = CodecSpec::new(96, "AMR-WB", 16000, 1, 20).with_amr_params(Some(AmrParams {
            octet_align: Some(true),
            ..AmrParams::default()
        }));
        let mut encoder = encoder_for(&spec).expect("enc");
        let pcm: Vec<i16> = (0..320)
            .map(|n| (((step * 320 + n) as f32 * 0.2).sin() * 6000.0) as i16)
            .collect();
        let mut payload = vec![0u8; 256];
        let written = encoder.encode(&pcm, &mut payload).expect("encode");
        payload.truncate(written);
        payload
    }

    /// RFC 4867 §4.3.1: the CMR of a payload that repeats frames already heard is still the sender's
    /// current request. A's repeat carrying CMR 15 withdraws the request A's first packet made, and
    /// the stream sent back to A returns to the highest mode.
    #[cfg(feature = "amr")]
    #[test]
    fn a_repeat_only_packet_still_updates_the_codec_mode_request() {
        let mut call = amr_wb_call("cmr-repeat");
        let mut frame = amr_wb_frame(0);
        let mut out = Vec::new();
        let mut events = Vec::new();
        frame[0] = 0x00; // CMR 0
        call.process(
            &rx(1, A_ADDR, amr_wb_rtp_stream(1, 640, 0x1234_5678, &frame)),
            &mut out,
            &mut events,
        );
        frame[0] = 0xF0; // the same frame again, CMR 15: no request
        call.process(
            &rx(1, A_ADDR, amr_wb_rtp_stream(2, 640, 0x1234_5678, &frame)),
            &mut out,
            &mut events,
        );
        out.clear();
        call.process(
            &rx(2, B_ADDR, amr_wb_rtp(1, &amr_wb_frame(1))),
            &mut out,
            &mut events,
        );
        let packet = RtpPacket::parse(&out[0].data).expect("parse");
        assert_eq!(
            (packet.payload[1] >> 3) & 0x0F,
            8,
            "the request A withdrew in a repeat-only packet is gone"
        );
    }

    /// A new SSRC is a new stream (RFC 3550 §8.2): its timestamps are unrelated to the last one's, so
    /// it must not be read as repeats of frames the old one carried.
    #[cfg(feature = "amr")]
    #[test]
    fn a_new_ssrc_starting_at_a_lower_timestamp_is_not_taken_for_repeats() {
        let mut call = amr_wb_call("ssrc-restart");
        let mut sent = 0usize;
        let mut feed = |call: &mut MediaCall, sequence: u16, timestamp: u32, ssrc: u32| {
            let mut out = Vec::new();
            call.process(
                &rx(
                    1,
                    A_ADDR,
                    amr_wb_rtp_stream(sequence, timestamp, ssrc, &amr_wb_frame(sequence.into())),
                ),
                &mut out,
                &mut Vec::new(),
            );
            sent += out.len();
        };
        for n in 0..3u16 {
            feed(&mut call, n, 8_000 + u32::from(n) * 320, 0x1111_1111);
        }
        for n in 0..40u16 {
            feed(&mut call, 3 + n, u32::from(n) * 320, 0x2222_2222);
        }
        assert_eq!(sent, 43, "every frame of both streams went out");
    }

    /// The conventional dynamic payload type a WebRTC peer offers Opus on (RFC 7587 §7 makes it
    /// dynamic; 111 is what browsers use).
    const OPUS_PT: u8 = 111;

    /// An Opus RTP packet (PT 111) carrying `payload`. RFC 7587 §4.1: the RTP timestamp advances at
    /// 48 kHz for every mode and every sample rate, so a 20 ms frame steps it by 960.
    fn opus_rtp(sequence: u16, payload: &[u8]) -> Vec<u8> {
        let header = RtpHeader {
            marker: false,
            payload_type: OPUS_PT,
            sequence,
            timestamp: u32::from(sequence) * 960,
            ssrc: 0x0111_0111,
        };
        let mut buffer = vec![0u8; 12 + payload.len()];
        let len = write_packet(&header, payload, &mut buffer).expect("write");
        buffer.truncate(len);
        buffer
    }

    /// A **bidirectional** Opus (48 kHz) ↔ G.711a (8 kHz) transcoding call: the WebRTC-trunk /
    /// voice-AI shape Opus exists for, with both halves of RFC 6716 in the path. A→B decodes Opus
    /// and re-encodes G.711a; B→A decodes G.711a and re-encodes Opus, so the same `MediaCall` proves
    /// each direction independently of the other.
    fn opus_to_g711a_call(ptime_ms: u8) -> MediaCall {
        use siphon_rtp_codec::factory::{decoder_for, encoder_for, CodecSpec};

        let a_to_b = DirectionConfig {
            ingress_endpoint: endpoint(1),
            accepted_source: SourceFilter::Exact(addr(A_ADDR).ip()),
            egress_endpoint: endpoint(2),
            egress_dst: addr(B_ADDR),
            // Exactly what the engine builds for a negotiated Opus leg — `CodecSpec::new` pins the
            // clock at 48 kHz and the rtpmap channel count at 2 (RFC 7587 §4.1/§7); the audio
            // channel count comes from `sprop-stereo`, which is absent here, i.e. mono.
            decoder: decoder_for(&CodecSpec::new(OPUS_PT, "opus", 48_000, 2, ptime_ms))
                .expect("opus decoder"),
            encoder: encoder_for(&CodecSpec::new(8, "PCMA", 8000, 1, 20)).expect("pcma encoder"),
            egress_ssrc: 0xB000_0111,
            egress_payload_type: 8,
            telephone_event_in: None,
            comfort_noise_in: None,
            telephone_event_out: None,
            noise_suppression: false,
            echo: EchoProfile::default(),
            beep_detection: false,
            beep_cadence_guard_ms: None,
            produce_echo_reference: false,
            ingress_mos_codec: siphon_rtp_hep::mos::Codec::Opus,
            ingress_codec: None,
        };
        let b_to_a = DirectionConfig {
            ingress_endpoint: endpoint(2),
            accepted_source: SourceFilter::Exact(addr(B_ADDR).ip()),
            egress_endpoint: endpoint(1),
            egress_dst: addr(A_ADDR),
            decoder: decoder_for(&CodecSpec::new(8, "PCMA", 8000, 1, 20)).expect("pcma decoder"),
            // The other half: the PSTN side's 8 kHz audio re-encoded as Opus at 48 kHz, so this
            // direction also exercises the 8→48 kHz resample the engine does for a WebRTC peer.
            encoder: encoder_for(&CodecSpec::new(OPUS_PT, "opus", 48_000, 2, ptime_ms))
                .expect("opus encoder"),
            egress_ssrc: 0xA000_0111,
            egress_payload_type: OPUS_PT,
            telephone_event_in: None,
            comfort_noise_in: None,
            telephone_event_out: None,
            noise_suppression: false,
            echo: EchoProfile::default(),
            beep_detection: false,
            beep_cadence_guard_ms: None,
            produce_echo_reference: false,
            ingress_mos_codec: siphon_rtp_hep::mos::Codec::G711,
            ingress_codec: None,
        };
        MediaCall::new(
            "opus-call",
            "tag-a",
            Some("tag-b".into()),
            a_to_b,
            b_to_a,
            true,
        )
    }

    /// Deterministic speech-like PCM at `rate_hz`: a pitch pulse train through a resonance plus
    /// noise, so a codec's mode / bandwidth / VAD decisions take realistic branches.
    fn speech_pcm(samples: usize, rate_hz: u32) -> Vec<i16> {
        let period = (rate_hz / 200) as usize; // 5 ms pitch period
        let mut state = 24_680u32;
        let mut history = [0.0f32; 2];
        (0..samples)
            .map(|index| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let noise = ((state >> 20) as i32 - 2048) as f32 * 1.5;
                let pulse = if index % period == 0 { 6000.0 } else { 0.0 };
                let value = pulse + noise + 1.5 * history[0] - 0.85 * history[1];
                history[1] = history[0];
                history[0] = value;
                value.clamp(-24_000.0, 24_000.0) as i16
            })
            .collect()
    }

    /// A G.711a RTP packet (PT 8) carrying one 20 ms frame of `pcm` (160 samples at 8 kHz).
    fn alaw_speech_rtp(sequence: u16, pcm: &[i16]) -> Vec<u8> {
        let mut encoder = G711::alaw();
        let mut payload = [0u8; 160];
        let written = encoder.encode(pcm, &mut payload).expect("encode A-law");
        let header = RtpHeader {
            marker: false,
            payload_type: 8,
            sequence,
            timestamp: u32::from(sequence) * 160,
            ssrc: 0x0888_0888,
        };
        let mut buffer = vec![0u8; 12 + written];
        let len = write_packet(&header, &payload[..written], &mut buffer).expect("write");
        buffer.truncate(len);
        buffer
    }

    /// Decode `packets` with this crate's own [`OpusDecoder`], returning the total sample count and
    /// the summed energy — proof that what the pipeline emitted is real, decodable Opus audio rather
    /// than a well-sized blob.
    fn decode_opus_stream(packets: &[Vec<u8>]) -> (usize, i64) {
        use siphon_rtp_codec::opus::decoder::{OpusDecoder, MAX_PACKET_SAMPLES};

        let mut decoder = OpusDecoder::new(48_000, 1).expect("opus decoder");
        let mut pcm = vec![0i16; MAX_PACKET_SAMPLES];
        let mut samples = 0usize;
        let mut energy = 0i64;
        for packet in packets {
            let written = decoder
                .decode(Some(packet), &mut pcm, MAX_PACKET_SAMPLES, false)
                .expect("decode the engine's own Opus egress");
            samples += written;
            energy += pcm[..written]
                .iter()
                .map(|&sample| i64::from(sample) * i64::from(sample))
                .sum::<i64>();
        }
        (samples, energy)
    }

    /// Build `frames` real Opus packets carrying a deterministic 48 kHz signal.
    ///
    /// CELT-only, fullband, code 0 (RFC 6716 §3.2.2): a config-31 TOC byte followed by one CELT
    /// frame *is* a complete Opus packet, and this crate's CELT encoder is vector-gated, so the
    /// fixture is real Opus audio without needing the (gitignored) official vectors or an Opus
    /// encoder that does not exist yet.
    fn opus_packets(frames: usize) -> Vec<Vec<u8>> {
        use siphon_rtp_codec::opus::celt::encoder::{CeltEncoder, RateControl};

        const CELT_FB_20MS: usize = 960;
        let mut encoder = CeltEncoder::new().expect("celt encoder");
        encoder.set_bitrate(64_000);
        encoder.set_rate_control(RateControl::ConstrainedVbr);
        let mut state = 0x5EED_u32;
        let pcm: Vec<f32> = (0..CELT_FB_20MS * frames)
            .map(|index| {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let noise = ((state >> 16) as f32 / 32768.0 - 1.0) * 0.02;
                let time = index as f32;
                0.35 * (time * 0.031).sin() + 0.18 * (time * 0.097).sin() + noise
            })
            .collect();
        let mut payload = vec![0u8; 1275];
        (0..frames)
            .map(|index| {
                let written = encoder
                    .encode(
                        &pcm[index * CELT_FB_20MS..(index + 1) * CELT_FB_20MS],
                        CELT_FB_20MS,
                        &mut payload,
                    )
                    .expect("encode");
                let mut packet = Vec::with_capacity(1 + written);
                packet.push(31 << 3); // config 31 (CELT fullband 20 ms), mono, code 0
                packet.extend_from_slice(&payload[..written]);
                packet
            })
            .collect()
    }

    /// The WebRTC-trunk / voice-AI core: an Opus (48 kHz) leg transcoded to a PSTN G.711a (8 kHz)
    /// leg through the media slow path — decode → 48→8 kHz resample → re-encode. Drives the real
    /// `process()`, the same call the live actor makes, so it proves the Opus decoder is genuinely
    /// wired into the datapath and not merely constructible.
    #[test]
    fn transcodes_opus_to_g711a_with_resampling() {
        let packets = opus_packets(6);
        let mut call = opus_to_g711a_call(20);
        let mut out = Vec::new();
        let mut events = Vec::new();
        for (index, packet) in packets.iter().enumerate() {
            call.process(
                &rx(1, A_ADDR, opus_rtp(index as u16 + 1, packet)),
                &mut out,
                &mut events,
            );
        }

        assert!(
            out.len() >= packets.len() - 1,
            "each 20 ms Opus packet yields a 20 ms G.711a packet (± the resampler's first frame), \
             got {} for {} packets",
            out.len(),
            packets.len()
        );
        let mut audible = 0usize;
        for datagram in &out {
            assert_eq!(
                datagram.endpoint,
                endpoint(2),
                "sent from B's engine socket"
            );
            assert_eq!(datagram.dst, addr(B_ADDR));
            let packet = RtpPacket::parse(&datagram.data).expect("parse");
            assert_eq!(packet.payload_type, 8, "re-encoded as G.711a (PT 8)");
            assert_eq!(packet.payload.len(), 160, "20 ms at 8 kHz, 1 byte/sample");
            assert_eq!(packet.ssrc, 0xB000_0111, "stamped with the A→B egress SSRC");
            // 0xD5 is A-law digital silence; anything else is decoded Opus audio.
            if packet.payload.iter().any(|&byte| byte != 0xD5) {
                audible += 1;
            }
        }
        assert!(
            audible >= out.len() - 1,
            "the transcoded G.711a must carry the decoded Opus audio, not silence ({audible} of \
             {} packets had signal)",
            out.len()
        );
    }

    /// Packet loss on the Opus leg: the far side must still receive a full 20 ms G.711a frame,
    /// synthesized by the Opus PLC (RFC 6716 §4.4) rather than by a gap or a mute. Exercises the
    /// same `Decoder::conceal` the jitter buffer drives.
    #[test]
    fn conceals_a_lost_opus_frame_into_the_g711a_egress() {
        use siphon_rtp_codec::factory::{decoder_for, CodecSpec};

        let packets = opus_packets(4);
        let mut decoder =
            decoder_for(&CodecSpec::new(OPUS_PT, "opus", 48_000, 2, 20)).expect("opus decoder");
        let mut pcm = vec![0i16; decoder.frame_samples()];
        for packet in &packets {
            decoder.decode(packet, &mut pcm).expect("decode");
        }
        let mut concealed = vec![0i16; decoder.frame_samples()];
        let written = decoder.conceal(&mut concealed).expect("conceal");
        assert_eq!(written, 960, "one 20 ms frame at 48 kHz");
        let energy: i64 = concealed[..written]
            .iter()
            .map(|&sample| i64::from(sample) * i64::from(sample))
            .sum();
        assert!(
            energy > 1_000_000,
            "concealment must extrapolate the signal, not emit silence (energy {energy})"
        );
    }

    /// The official RFC 6716 test vectors (gitignored, see CONTRIBUTING.md) pushed through the same
    /// transcoding `Direction` — real libopus-encoded SILK / Hybrid / CELT packets, not our own
    /// encode. Skips with a notice when the vector set is absent, like every other vector gate.
    #[test]
    fn transcodes_an_official_opus_vector_to_g711a() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../reference/opus/opus_testvectors/testvector01.bit");
        let Ok(bytes) = std::fs::read(&path) else {
            eprintln!(
                "skipping: {} absent (the RFC 6716 vectors are gitignored — see CONTRIBUTING.md)",
                path.display()
            );
            return;
        };
        // `opus_demo` `.bit` framing: repeated [u32 BE length][u32 BE reference range][payload].
        let mut payloads: Vec<Vec<u8>> = Vec::new();
        let mut offset = 0usize;
        while offset + 8 <= bytes.len() {
            let length = u32::from_be_bytes([
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
            ]) as usize;
            offset += 8;
            if offset + length > bytes.len() {
                break;
            }
            payloads.push(bytes[offset..offset + length].to_vec());
            offset += length;
        }
        assert!(!payloads.is_empty(), "the vector file carried no packets");

        let mut call = opus_to_g711a_call(20);
        let mut out = Vec::new();
        let mut events = Vec::new();
        for (index, payload) in payloads.iter().take(200).enumerate() {
            call.process(
                &rx(1, A_ADDR, opus_rtp(index as u16 + 1, payload)),
                &mut out,
                &mut events,
            );
        }

        assert!(
            !out.is_empty(),
            "the official vector must transcode to G.711a packets"
        );
        let mut audible = 0usize;
        for datagram in &out {
            let packet = RtpPacket::parse(&datagram.data).expect("parse");
            assert_eq!(packet.payload_type, 8);
            assert_eq!(packet.payload.len(), 160);
            if packet.payload.iter().any(|&byte| byte != 0xD5) {
                audible += 1;
            }
        }
        assert!(
            audible * 2 > out.len(),
            "most of the transcoded vector must be audio, not silence ({audible} of {} packets)",
            out.len()
        );
    }

    /// The other direction of the WebRTC-trunk / voice-AI case: a PSTN G.711a (8 kHz) leg re-encoded
    /// toward an Opus (48 kHz) peer through the real `process()` — decode → 8→48 kHz resample →
    /// Opus encode. Validated by decoding the engine's own egress with this crate's `OpusDecoder`
    /// and reading the TOC, not by counting bytes: a well-sized blob that is not Opus would pass a
    /// length check and fail a real peer.
    #[test]
    fn transcodes_g711a_to_opus_with_resampling() {
        let pcm = speech_pcm(160 * 12, 8_000);
        let mut call = opus_to_g711a_call(20);
        let mut out = Vec::new();
        let mut events = Vec::new();
        for index in 0..12u16 {
            call.process(
                &rx(
                    2,
                    B_ADDR,
                    alaw_speech_rtp(
                        index + 1,
                        &pcm[usize::from(index) * 160..usize::from(index + 1) * 160],
                    ),
                ),
                &mut out,
                &mut events,
            );
        }

        assert!(
            out.len() >= 11,
            "each 20 ms G.711a packet yields a 20 ms Opus packet (± the resampler's first frame), \
             got {} for 12 packets",
            out.len()
        );
        let mut payloads = Vec::new();
        let mut previous_timestamp = None;
        for datagram in &out {
            assert_eq!(
                datagram.endpoint,
                endpoint(1),
                "sent from A's engine socket"
            );
            assert_eq!(datagram.dst, addr(A_ADDR));
            let packet = RtpPacket::parse(&datagram.data).expect("parse");
            assert_eq!(packet.payload_type, OPUS_PT, "re-encoded as Opus (PT 111)");
            assert_eq!(packet.ssrc, 0xA000_0111, "stamped with the B→A egress SSRC");
            // RFC 7587 §4.1: the RTP timestamp advances at 48 kHz whatever the PCM rate, so a 20 ms
            // packet steps it by 960 — not by the 160 the 8 kHz ingress leg used.
            if let Some(previous) = previous_timestamp {
                assert_eq!(
                    packet.timestamp.wrapping_sub(previous),
                    960,
                    "a 20 ms Opus packet steps the RTP clock by 960 (RFC 7587 §4.1)"
                );
            }
            previous_timestamp = Some(packet.timestamp);

            // RFC 6716 §3.1: the TOC must describe a mono, single-frame packet.
            let toc = siphon_rtp_codec::opus::packet::Toc::parse(packet.payload[0]);
            assert_eq!(toc.channels(), 1, "the engine's Opus egress is mono");
            assert_eq!(toc.frame_code, 0, "one 20 ms frame per packet");
            payloads.push(packet.payload.to_vec());
        }

        // The decisive check: our own RFC 6716 decoder reads the engine's egress back as audio.
        let (samples, energy) = decode_opus_stream(&payloads);
        assert_eq!(
            samples,
            payloads.len() * 960,
            "every emitted packet must decode to a full 20 ms frame at 48 kHz"
        );
        assert!(
            energy > 1_000_000,
            "the transcoded Opus must carry the G.711a speech, not silence (energy {energy})"
        );
    }

    /// The VoLTE→WebRTC leg of the same story: an AMR-WB (16 kHz) leg re-encoded toward an Opus
    /// (48 kHz) peer through the real `process()` — decode → 16→48 kHz resample → Opus encode.
    /// Feature-gated on `amr` (patent-licensed — docs/codec-licensing.md).
    #[cfg(feature = "amr")]
    #[test]
    fn transcodes_amr_wb_to_opus_with_resampling() {
        use siphon_rtp_codec::factory::{decoder_for, encoder_for, CodecSpec};

        // Real RFC 4867 octet-aligned AMR-WB payloads, from this crate's bit-exact encoder.
        let pcm = speech_pcm(320 * 12, 16_000);
        let mut amr_encoder =
            encoder_for(&CodecSpec::new(96, "AMR-WB", 16000, 1, 20)).expect("amr-wb encoder");
        let mut amr_payload = vec![0u8; 256];
        let payloads: Vec<Vec<u8>> = (0..12)
            .map(|index| {
                let written = amr_encoder
                    .encode(&pcm[index * 320..(index + 1) * 320], &mut amr_payload)
                    .expect("encode amr-wb");
                amr_payload[..written].to_vec()
            })
            .collect();

        let a_to_b = DirectionConfig {
            ingress_endpoint: endpoint(1),
            accepted_source: SourceFilter::Exact(addr(A_ADDR).ip()),
            egress_endpoint: endpoint(2),
            egress_dst: addr(B_ADDR),
            decoder: decoder_for(&CodecSpec::new(96, "AMR-WB", 16000, 1, 20))
                .expect("amr-wb decoder"),
            encoder: encoder_for(&CodecSpec::new(OPUS_PT, "opus", 48_000, 2, 20))
                .expect("opus encoder"),
            egress_ssrc: 0xB000_0111,
            egress_payload_type: OPUS_PT,
            telephone_event_in: None,
            comfort_noise_in: None,
            telephone_event_out: None,
            noise_suppression: false,
            echo: EchoProfile::default(),
            beep_detection: false,
            beep_cadence_guard_ms: None,
            produce_echo_reference: false,
            ingress_mos_codec: siphon_rtp_hep::mos::Codec::AmrWb,
            ingress_codec: None,
        };
        let b_to_a = DirectionConfig {
            ingress_endpoint: endpoint(2),
            accepted_source: SourceFilter::Exact(addr(B_ADDR).ip()),
            egress_endpoint: endpoint(1),
            egress_dst: addr(A_ADDR),
            decoder: decoder_for(&CodecSpec::new(OPUS_PT, "opus", 48_000, 2, 20))
                .expect("opus decoder"),
            encoder: encoder_for(&CodecSpec::new(96, "AMR-WB", 16000, 1, 20))
                .expect("amr-wb encoder"),
            egress_ssrc: 0xA000_0060,
            egress_payload_type: 96,
            telephone_event_in: None,
            comfort_noise_in: None,
            telephone_event_out: None,
            noise_suppression: false,
            echo: EchoProfile::default(),
            beep_detection: false,
            beep_cadence_guard_ms: None,
            produce_echo_reference: false,
            ingress_mos_codec: siphon_rtp_hep::mos::Codec::Opus,
            ingress_codec: None,
        };
        let mut call = MediaCall::new(
            "amr-opus-call",
            "tag-a",
            Some("tag-b".into()),
            a_to_b,
            b_to_a,
            true,
        );
        let mut out = Vec::new();
        let mut events = Vec::new();
        for (index, payload) in payloads.iter().enumerate() {
            call.process(
                &rx(1, A_ADDR, amr_wb_rtp(index as u16 + 1, payload)),
                &mut out,
                &mut events,
            );
        }

        assert!(
            out.len() >= payloads.len() - 1,
            "each 20 ms AMR-WB packet yields a 20 ms Opus packet, got {} for {}",
            out.len(),
            payloads.len()
        );
        let mut opus_payloads = Vec::new();
        for datagram in &out {
            let packet = RtpPacket::parse(&datagram.data).expect("parse");
            assert_eq!(packet.payload_type, OPUS_PT, "re-encoded as Opus (PT 111)");
            let toc = siphon_rtp_codec::opus::packet::Toc::parse(packet.payload[0]);
            assert_eq!(toc.channels(), 1);
            assert_eq!(toc.frame_code, 0);
            opus_payloads.push(packet.payload.to_vec());
        }
        let (samples, energy) = decode_opus_stream(&opus_payloads);
        assert_eq!(samples, opus_payloads.len() * 960);
        assert!(
            energy > 1_000_000,
            "the transcoded Opus must carry the AMR-WB speech, not silence (energy {energy})"
        );
    }

    /// A minimal RTCP sender-report-shaped datagram (version 2, PT 200) carrying `ssrc` — the shape
    /// [`is_rtcp`] classifies as RTCP and the SRTCP contexts (de)crypt.
    fn rtcp_sr(ssrc: u32) -> Vec<u8> {
        let mut packet = vec![0x80, 200, 0x00, 0x00];
        packet.extend_from_slice(&ssrc.to_be_bytes());
        packet.extend_from_slice(&[0x33; 16]);
        packet
    }

    #[test]
    fn non_muxed_srtcp_is_relayed_through_the_shared_secure_leg() {
        use siphon_rtp_srtp::sdes::SrtpKeyMaterial;

        // The engine's leg (actor) and the far peer B's leg are key-inverses of one another.
        let engine_key = SrtpKeyMaterial::from_inline_bytes(&[7u8; 30]).expect("engine key");
        let b_key = SrtpKeyMaterial::from_inline_bytes(&[9u8; 30]).expect("b key");
        let actor_leg = Arc::new(Mutex::new(SecureLeg::new(&engine_key, &b_key)));
        let mut peer_leg = SecureLeg::new(&b_key, &engine_key); // stands in for the secure peer B

        // Trivial RTP directions (unused by the RTCP path) on endpoints 1/2; RTCP on 3 (A) / 4 (B).
        let g711 = |ingress: u64, src: &str, egress: u64, dst: &str| DirectionConfig {
            ingress_endpoint: endpoint(ingress),
            accepted_source: SourceFilter::Exact(addr(src).ip()),
            egress_endpoint: endpoint(egress),
            egress_dst: addr(dst),
            decoder: Box::new(G711::ulaw()),
            encoder: Box::new(G711::ulaw()),
            egress_ssrc: 0x1111_1111,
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
            ingress_codec: None,
        };
        let a_rtcp = "127.0.0.2:5001";
        let b_rtcp = "127.0.0.3:6001";
        let relays = vec![
            // A's RTCP (plaintext) → encrypt toward secure B.
            RtcpRelay::new(
                endpoint(3),
                SourceFilter::Exact(addr(a_rtcp).ip()),
                endpoint(4),
                addr(b_rtcp),
            )
            .with_secure_egress(actor_leg.clone()),
            // B's SRTCP → decrypt toward plaintext A.
            RtcpRelay::new(
                endpoint(4),
                SourceFilter::Exact(addr(b_rtcp).ip()),
                endpoint(3),
                addr(a_rtcp),
            )
            .with_secure_ingress(actor_leg.clone()),
        ];
        let mut call = MediaCall::new(
            "srtcp",
            "tag-a",
            Some("tag-b".into()),
            g711(1, A_ADDR, 2, B_ADDR),
            g711(2, B_ADDR, 1, A_ADDR),
            true,
        )
        .with_far_secure_leg(actor_leg.clone())
        .with_rtcp_relays(relays);
        assert_eq!(call.rtcp_endpoints(), vec![endpoint(3), endpoint(4)]);

        let mut out = Vec::new();
        let mut events = Vec::new();

        // B → A: B encrypts an RTCP SR with its key; the actor decrypts and relays plaintext to A.
        let b_rtcp_plain = rtcp_sr(0xB0B0_B0B0);
        let mut b_srtcp = Vec::new();
        peer_leg
            .protect(&b_rtcp_plain, &mut b_srtcp)
            .expect("peer encrypt SRTCP");
        call.process(&rx(4, b_rtcp, b_srtcp), &mut out, &mut events);
        assert_eq!(out.len(), 1, "one RTCP toward A");
        assert_eq!(out[0].endpoint, endpoint(3));
        assert_eq!(out[0].dst, addr(a_rtcp));
        assert_eq!(
            &out[0].data[..],
            &b_rtcp_plain[..],
            "decrypted plaintext RTCP toward A"
        );

        // A → B: A's plaintext RTCP is encrypted (SRTCP) toward B; the peer recovers it.
        out.clear();
        let a_rtcp_plain = rtcp_sr(0xA0A0_A0A0);
        call.process(&rx(3, a_rtcp, a_rtcp_plain.clone()), &mut out, &mut events);
        assert_eq!(out.len(), 1, "one SRTCP toward B");
        assert_eq!(out[0].endpoint, endpoint(4));
        assert_eq!(out[0].dst, addr(b_rtcp));
        assert_ne!(
            &out[0].data[..],
            &a_rtcp_plain[..],
            "toward B it is encrypted (SRTCP)"
        );
        let mut recovered = Vec::new();
        peer_leg
            .unprotect(&out[0].data, &mut recovered)
            .expect("peer decrypt SRTCP");
        assert_eq!(recovered, a_rtcp_plain, "B recovers A's RTCP");

        // An off-source RTCP is dropped by the RTPBleed gate on the RTCP endpoint.
        out.clear();
        call.process(&rx(4, "127.0.0.9:7000", rtcp_sr(1)), &mut out, &mut events);
        assert!(out.is_empty(), "unsignalled RTCP source dropped");
    }

    #[test]
    fn far_secure_leg_is_exposed_only_for_a_secure_call() {
        use siphon_rtp_srtp::sdes::SrtpKeyMaterial;

        let g711 = |ingress: u64, src: &str, egress: u64, dst: &str| DirectionConfig {
            ingress_endpoint: endpoint(ingress),
            accepted_source: SourceFilter::Exact(addr(src).ip()),
            egress_endpoint: endpoint(egress),
            egress_dst: addr(dst),
            decoder: Box::new(G711::ulaw()),
            encoder: Box::new(G711::ulaw()),
            egress_ssrc: 0x1111_1111,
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
            ingress_codec: None,
        };

        // A plaintext transcode call exposes no secure leg — an HA checkpoint has no SRTP rollover to
        // read (`rollover_snapshot` returns `None`, so `build_secure_media_snapshot` yields no secure
        // section).
        let plain = MediaCall::new(
            "plain",
            "tag-a",
            Some("tag-b".into()),
            g711(1, A_ADDR, 2, B_ADDR),
            g711(2, B_ADDR, 1, A_ADDR),
            true,
        );
        assert!(
            plain.far_secure_leg().is_none(),
            "a plaintext call has no shared secure leg"
        );

        // A secure-transcode call exposes the *same* shared leg both directions crypt against, so the
        // registry can retain it and checkpoint its rollover after the actor takes ownership.
        let local = SrtpKeyMaterial::from_inline_bytes(&[3u8; 30]).expect("local key");
        let remote = SrtpKeyMaterial::from_inline_bytes(&[4u8; 30]).expect("remote key");
        let leg = Arc::new(Mutex::new(SecureLeg::new(&local, &remote)));
        let secure = MediaCall::new(
            "secure",
            "tag-a",
            Some("tag-b".into()),
            g711(1, A_ADDR, 2, B_ADDR),
            g711(2, B_ADDR, 1, A_ADDR),
            true,
        )
        .with_far_secure_leg(leg.clone());
        let exposed = secure.far_secure_leg().expect("secure leg exposed");
        assert!(
            Arc::ptr_eq(&exposed, &leg),
            "the exact shared leg instance is returned"
        );
    }

    #[test]
    fn secure_egress_encrypts_relayed_telephone_event() {
        // Regression: a repacketized RFC 4733 telephone-event toward a secure (RTP/SAVP) peer must be
        // encrypted — it previously bypassed `push_egress` and leaked plaintext DTMF on the wire.
        use siphon_rtp_srtp::sdes::SrtpKeyMaterial;
        use siphon_rtp_srtp::SrtpContext;

        let local = SrtpKeyMaterial::from_inline_bytes(&[1u8; 30]).expect("local key");
        let remote = SrtpKeyMaterial::from_inline_bytes(&[2u8; 30]).expect("remote key");
        let leg = Arc::new(Mutex::new(SecureLeg::new(&local, &remote)));

        let direction =
            |ingress: u64, src: &str, egress: u64, dst: &str, ssrc: u32| DirectionConfig {
                ingress_endpoint: endpoint(ingress),
                accepted_source: SourceFilter::Exact(addr(src).ip()),
                egress_endpoint: endpoint(egress),
                egress_dst: addr(dst),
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
            };
        let mut call = MediaCall::new(
            "te",
            "a",
            Some("b".into()),
            direction(1, A_ADDR, 2, B_ADDR, 0xB000_0101), // A→B: plaintext in, secure egress
            direction(2, B_ADDR, 1, A_ADDR, 0xA000_0101),
            true,
        )
        .with_far_secure_leg(leg);

        // A plaintext telephone-event (PT 101, RFC 4733 4-byte event) from A.
        let header = RtpHeader {
            marker: true,
            payload_type: 101,
            sequence: 1,
            timestamp: 160,
            ssrc: 0x1234_5678,
        };
        let mut buffer = vec![0u8; 12 + 4];
        let len = write_packet(&header, &[0x05, 0x0A, 0x01, 0x40], &mut buffer).expect("write");
        buffer.truncate(len);

        let mut out = Vec::new();
        let mut events = Vec::new();
        call.process(&rx(1, A_ADDR, buffer.clone()), &mut out, &mut events);

        let egress = out
            .iter()
            .find(|outbound| outbound.endpoint == endpoint(2))
            .expect("an egress packet toward the secure peer B");
        assert_ne!(
            &egress.data[..],
            &buffer[..],
            "egress must not be the plaintext telephone-event"
        );
        // It is valid SRTP, decryptable with the engine's outbound (local) key to the event packet.
        let mut decrypt = SrtpContext::from_key_material(&local);
        let mut plain = Vec::new();
        decrypt
            .unprotect(&egress.data, &mut plain)
            .expect("egress is valid SRTP");
        let parsed = RtpPacket::parse(&plain).expect("decrypted telephone-event");
        assert_eq!(
            parsed.payload_type, 101,
            "egress is the repacketized telephone-event"
        );
    }

    /// A µ-law(A) ↔ A-law(B) call with the record-tone detector armed on both legs, with the cadence
    /// guard shortened so the test does not have to synthesise 4.5 s of trailing silence per case.
    fn beep_armed_call(cadence_guard_ms: Option<u32>) -> MediaCall {
        let direction =
            |ingress: u64, source: &str, egress: u64, destination: &str| DirectionConfig {
                ingress_endpoint: endpoint(ingress),
                accepted_source: SourceFilter::Exact(addr(source).ip()),
                egress_endpoint: endpoint(egress),
                egress_dst: addr(destination),
                decoder: Box::new(G711::ulaw()),
                encoder: Box::new(G711::ulaw()),
                egress_ssrc: 0xB000_0BEE,
                egress_payload_type: 0,
                telephone_event_in: None,
                comfort_noise_in: None,
                telephone_event_out: None,
                noise_suppression: false,
                echo: EchoProfile::default(),
                beep_detection: true,
                beep_cadence_guard_ms: cadence_guard_ms,
                produce_echo_reference: false,
                ingress_mos_codec: siphon_rtp_hep::mos::Codec::G711,
                ingress_codec: None,
            };
        MediaCall::new(
            "call-beep",
            "tag-a",
            Some("tag-b".into()),
            direction(1, A_ADDR, 2, B_ADDR),
            direction(2, B_ADDR, 1, A_ADDR),
            true,
        )
    }

    /// One 20 ms µ-law RTP packet (160 samples) carrying `pcm`.
    fn ulaw_rtp_pcm(sequence: u16, ssrc: u32, pcm: &[i16]) -> Vec<u8> {
        let mut encoder = G711::ulaw();
        let mut payload = [0u8; 160];
        let written = encoder.encode(pcm, &mut payload).expect("µ-law encode");
        let header = RtpHeader {
            marker: false,
            payload_type: 0,
            sequence,
            timestamp: u32::from(sequence) * 160,
            ssrc,
        };
        let mut buffer = vec![0u8; 12 + written];
        let len = write_packet(&header, &payload[..written], &mut buffer).expect("write");
        buffer.truncate(len);
        buffer
    }

    /// 8 kHz PCM: `silence_before_ms` of silence, then a `frequency_hz` tone for `tone_ms`, then
    /// `silence_after_ms` of silence — split into 20 ms (160-sample) frames.
    fn beep_frames(
        silence_before_ms: u32,
        frequency_hz: f32,
        tone_ms: u32,
        silence_after_ms: u32,
    ) -> Vec<Vec<i16>> {
        let mut pcm = Vec::new();
        let samples = |milliseconds: u32| (8_000u32 * milliseconds / 1000) as usize;
        pcm.extend(std::iter::repeat_n(0i16, samples(silence_before_ms)));
        let step = 2.0 * std::f32::consts::PI * frequency_hz / 8_000.0;
        let mut phase = 0.0f32;
        for _ in 0..samples(tone_ms) {
            pcm.push((8000.0 * phase.sin()) as i16);
            phase += step;
        }
        pcm.extend(std::iter::repeat_n(0i16, samples(silence_after_ms)));
        pcm.chunks(160).map(<[i16]>::to_vec).collect()
    }

    #[test]
    fn an_armed_leg_reports_the_record_tone_it_heard_exactly_once() {
        // The detector is only real if the event actually reaches the control channel, so drive the
        // whole ingress path — source gate, decode, fold, detect — through `MediaCall::process` and
        // read the events it emits (the same `Vec<Event>` `run_media_call` forwards to the sink).
        let mut call = beep_armed_call(Some(320));
        let mut out = Vec::new();
        let mut events = Vec::new();
        let mut sequence = 0u16;
        // Party B plays the 1400 ms... a 1400 Hz, 400 ms record tone (ITU-T E.180 recording-warning
        // frequency), preceded and followed by silence.
        for frame in beep_frames(200, 1400.0, 400, 900) {
            call.process(
                &rx(2, B_ADDR, ulaw_rtp_pcm(sequence, 0x0B0B_0B0B, &frame)),
                &mut out,
                &mut events,
            );
            sequence = sequence.wrapping_add(1);
        }

        let detections: Vec<&Event> = events
            .iter()
            .filter(|event| matches!(event, Event::BeepDetected { .. }))
            .collect();
        assert_eq!(
            detections.len(),
            1,
            "exactly one beep event per tone, got {events:?}"
        );
        match detections[0] {
            Event::BeepDetected {
                call_id,
                from_tag,
                to_tag,
                frequency_hz,
                duration_ms,
                offset_ms,
            } => {
                assert_eq!(call_id, "call-beep");
                assert_eq!(from_tag, "tag-b", "the leg the tone was heard on");
                assert_eq!(to_tag.as_deref(), Some("tag-a"), "the far side of that leg");
                assert!(
                    (frequency_hz - 1400.0).abs() < 20.0,
                    "reported {frequency_hz} Hz, expected ≈1400"
                );
                assert!(
                    duration_ms.abs_diff(400) <= 48,
                    "reported {duration_ms} ms, expected ≈400"
                );
                assert!(
                    offset_ms.abs_diff(200) <= 48,
                    "reported offset {offset_ms} ms, expected ≈200"
                );
            }
            other => panic!("expected BeepDetected, got {other:?}"),
        }

        // The latch: a second tone on the same leg produces no second event for the life of the call.
        events.clear();
        for frame in beep_frames(200, 1000.0, 400, 900) {
            call.process(
                &rx(2, B_ADDR, ulaw_rtp_pcm(sequence, 0x0B0B_0B0B, &frame)),
                &mut out,
                &mut events,
            );
            sequence = sequence.wrapping_add(1);
        }
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, Event::BeepDetected { .. })),
            "the beep event fires once per leg per call, got {events:?}"
        );
    }

    #[test]
    fn an_armed_offerer_leg_names_itself_as_the_leg_that_beeped() {
        // The mirror of the case above: a tone on A must be reported with A's tag, so a controller can
        // tell which party reached a machine.
        let mut call = beep_armed_call(Some(320));
        let mut out = Vec::new();
        let mut events = Vec::new();
        for (sequence, frame) in beep_frames(200, 1000.0, 400, 900).into_iter().enumerate() {
            call.process(
                &rx(
                    1,
                    A_ADDR,
                    ulaw_rtp_pcm(sequence as u16, 0x0A0A_0A0A, &frame),
                ),
                &mut out,
                &mut events,
            );
        }
        let found = events
            .iter()
            .find_map(|event| match event {
                Event::BeepDetected {
                    from_tag, to_tag, ..
                } => Some((from_tag.clone(), to_tag.clone())),
                _ => None,
            })
            .expect("a beep event on the A leg");
        assert_eq!(found, ("tag-a".to_string(), Some("tag-b".to_string())));
    }

    /// The answering-machine case: the machine's tone reaches the party a prompt is being played
    /// to, and the detector on that party's leg still hears it.
    #[test]
    fn a_record_tone_is_detected_while_a_prompt_plays_toward_the_other_party() {
        let mut call = beep_armed_call(Some(320));
        // A prompt toward B withholds what A says from B; A's leg is the one the tone arrives on.
        call.start_prompt(false, prompt_player(200), 1, &mut Vec::new());
        assert!(call.has_injection());
        let mut out = Vec::new();
        let mut events = Vec::new();
        for (sequence, frame) in beep_frames(200, 1400.0, 400, 900).into_iter().enumerate() {
            call.process(
                &rx(
                    1,
                    A_ADDR,
                    ulaw_rtp_pcm(sequence as u16, 0x0A0A_0A0A, &frame),
                ),
                &mut out,
                &mut events,
            );
        }
        assert!(call.has_injection(), "the prompt was still playing");
        assert!(out.is_empty(), "none of A's audio was transcoded to B");
        let heard: Vec<&Event> = events
            .iter()
            .filter(|event| matches!(event, Event::BeepDetected { .. }))
            .collect();
        assert_eq!(heard.len(), 1, "the tone is reported once: {events:?}");
    }

    /// The far-end reference the canceller of A's uplink reads is what B's audio sent toward A. A
    /// prompt toward B must not stop A's uplink being decoded, or the reference is never drained.
    #[test]
    fn the_echo_reference_is_drained_while_a_prompt_plays_toward_the_other_party() {
        let direction =
            |ingress: u64, source: &str, egress: u64, destination: &str, cancels: bool| {
                DirectionConfig {
                    ingress_endpoint: endpoint(ingress),
                    accepted_source: SourceFilter::Exact(addr(source).ip()),
                    egress_endpoint: endpoint(egress),
                    egress_dst: addr(destination),
                    decoder: Box::new(G711::ulaw()),
                    encoder: Box::new(G711::ulaw()),
                    egress_ssrc: 0xB000_0EC0,
                    egress_payload_type: 0,
                    telephone_event_in: None,
                    comfort_noise_in: None,
                    telephone_event_out: None,
                    noise_suppression: false,
                    echo: EchoProfile {
                        enabled: cancels,
                        ..EchoProfile::default()
                    },
                    beep_detection: false,
                    beep_cadence_guard_ms: None,
                    produce_echo_reference: !cancels,
                    ingress_mos_codec: siphon_rtp_hep::mos::Codec::G711,
                    ingress_codec: None,
                }
            };
        // A's uplink (a_to_b) cancels against b_to_a's egress, which is what A hears.
        let mut call = MediaCall::new(
            "call-echo",
            "tag-a",
            Some("tag-b".into()),
            direction(1, A_ADDR, 2, B_ADDR, true),
            direction(2, B_ADDR, 1, A_ADDR, false),
            true,
        );
        assert!(call.a_to_b.echo_canceller.is_some(), "A's uplink cancels");
        call.start_prompt(false, prompt_player(200), 1, &mut Vec::new());
        let level = |call: &MediaCall| call.b_to_a.echo_reference.as_ref().map(|r| r.length);
        let mut out = Vec::new();
        for sequence in 0..40u16 {
            let frame = vec![1000i16; 160];
            call.process(
                &rx(2, B_ADDR, ulaw_rtp_pcm(sequence, 0x0B0B_0B0B, &frame)),
                &mut out,
                &mut Vec::new(),
            );
            assert_eq!(level(&call), Some(160), "B's frame is the reference");
            call.process(
                &rx(1, A_ADDR, ulaw_rtp_pcm(sequence, 0x0A0A_0A0A, &frame)),
                &mut out,
                &mut Vec::new(),
            );
            assert_eq!(level(&call), Some(0), "A's uplink decoded and drained it");
        }
    }

    #[test]
    fn an_unarmed_call_never_reports_a_record_tone() {
        // The same audio through the default (unarmed) transcode call: no detector, no event, and the
        // transcode itself is unaffected.
        let mut call = ulaw_alaw_call();
        let mut out = Vec::new();
        let mut events = Vec::new();
        for (sequence, frame) in beep_frames(200, 1400.0, 400, 900).into_iter().enumerate() {
            call.process(
                &rx(
                    1,
                    A_ADDR,
                    ulaw_rtp_pcm(sequence as u16, 0x0A0A_0A0A, &frame),
                ),
                &mut out,
                &mut events,
            );
        }
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, Event::BeepDetected { .. })),
            "beep detection must be opt-in, got {events:?}"
        );
        assert!(!out.is_empty(), "the call still relays its audio");
    }

    #[test]
    fn an_armed_leg_ignores_a_cadenced_tone_with_the_default_guard() {
        // The default guard is what keeps in-band ringback / busy from reading as a record tone. Drive
        // a 425 Hz 0.5 s on / 0.5 s off busy cadence through the whole pipeline and require silence
        // from the control plane.
        let mut call = beep_armed_call(None);
        let mut out = Vec::new();
        let mut events = Vec::new();
        let mut sequence = 0u16;
        for _ in 0..8 {
            for frame in beep_frames(0, 425.0, 500, 500) {
                call.process(
                    &rx(2, B_ADDR, ulaw_rtp_pcm(sequence, 0x0B0B_0B0B, &frame)),
                    &mut out,
                    &mut events,
                );
                sequence = sequence.wrapping_add(1);
            }
        }
        // Plus 5 s of trailing silence, so nothing is merely still held inside the guard.
        for frame in beep_frames(5_000, 425.0, 0, 0) {
            call.process(
                &rx(2, B_ADDR, ulaw_rtp_pcm(sequence, 0x0B0B_0B0B, &frame)),
                &mut out,
                &mut events,
            );
            sequence = sequence.wrapping_add(1);
        }
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, Event::BeepDetected { .. })),
            "a cadenced busy tone must not be reported as a record tone, got {events:?}"
        );
    }

    #[test]
    fn an_armed_leg_keeps_listening_in_echo_mode() {
        // `MediaControl::Echo` reuses the call's existing directions, so an armed leg switched into
        // echo mode must still report a record tone — otherwise arming a leg and then echo-testing it
        // would silently disarm the detector.
        let mut call = beep_armed_call(Some(320));
        call.set_echo(true);
        let mut out = Vec::new();
        let mut events = Vec::new();
        for (sequence, frame) in beep_frames(200, 1400.0, 400, 900).into_iter().enumerate() {
            call.process(
                &rx(
                    1,
                    A_ADDR,
                    ulaw_rtp_pcm(sequence as u16, 0x0A0A_0A0A, &frame),
                ),
                &mut out,
                &mut events,
            );
        }
        assert!(
            events
                .iter()
                .any(|event| matches!(event, Event::BeepDetected { .. })),
            "the echo path must keep feeding the detector, got {events:?}"
        );
    }

    #[test]
    fn a_detector_at_an_unsupported_codec_rate_is_left_off_rather_than_mis_measured() {
        // The detector supports the 8/16 kHz telephony rates; a leg at any other rate is left
        // unwatched (logged at `warn`) instead of reporting frequencies scaled by the wrong bin width.
        assert!(build_record_tone_detector(8_000, None).is_some());
        assert!(build_record_tone_detector(16_000, Some(1_500)).is_some());
        assert!(build_record_tone_detector(48_000, None).is_none());
        // An override that cannot describe a guard is rejected the same way — never silently ignored.
        assert!(build_record_tone_detector(8_000, Some(0)).is_some());
    }

    #[test]
    fn egress_sequence_and_timestamp_advance_per_packet() {
        let mut call = ulaw_alaw_call();
        let mut out = Vec::new();
        let mut events = Vec::new();
        call.process(&rx(1, A_ADDR, ulaw_rtp(1, 0x00)), &mut out, &mut events);
        call.process(&rx(1, A_ADDR, ulaw_rtp(2, 0x00)), &mut out, &mut events);
        let first = RtpPacket::parse(&out[0].data).expect("first");
        let second = RtpPacket::parse(&out[1].data).expect("second");
        assert_eq!(first.sequence, 0);
        assert_eq!(second.sequence, 1);
        assert_eq!(first.timestamp, 0);
        assert_eq!(second.timestamp, 160, "one 8 kHz/20 ms frame");
    }

    #[test]
    fn g722_egress_timestamp_steps_at_8khz_rtp_clock() {
        // A G.722 leg decodes 320 PCM samples per 20 ms frame, but its RTP timestamp clock is
        // 8 kHz (RFC 3551 §4.5.2), so the synthesized egress timestamp must advance by 160 — not
        // 320 — per packet. This proves Phase 0's RTP-clock-vs-native-rate split composes with the
        // codec's `rtp_clock_rate_hz()` end to end through the transcode path.
        let a_to_b = DirectionConfig {
            ingress_endpoint: endpoint(1),
            accepted_source: SourceFilter::Exact(addr(A_ADDR).ip()),
            egress_endpoint: endpoint(2),
            egress_dst: addr(B_ADDR),
            decoder: Box::new(G722::new(20)),
            encoder: Box::new(G722::new(20)),
            egress_ssrc: 0xB000_0009,
            egress_payload_type: 9,
            telephone_event_in: None,
            comfort_noise_in: None,
            telephone_event_out: None,
            noise_suppression: false,
            echo: EchoProfile::default(),
            beep_detection: false,
            beep_cadence_guard_ms: None,
            produce_echo_reference: false,
            ingress_mos_codec: siphon_rtp_hep::mos::Codec::G711,
            ingress_codec: None,
        };
        let b_to_a = DirectionConfig {
            ingress_endpoint: endpoint(2),
            accepted_source: SourceFilter::Any,
            egress_endpoint: endpoint(1),
            egress_dst: addr(A_ADDR),
            decoder: Box::new(G722::new(20)),
            encoder: Box::new(G722::new(20)),
            egress_ssrc: 0xA000_0009,
            egress_payload_type: 9,
            telephone_event_in: None,
            comfort_noise_in: None,
            telephone_event_out: None,
            noise_suppression: false,
            echo: EchoProfile::default(),
            beep_detection: false,
            beep_cadence_guard_ms: None,
            produce_echo_reference: false,
            ingress_mos_codec: siphon_rtp_hep::mos::Codec::G711,
            ingress_codec: None,
        };
        let mut call = MediaCall::new("g722", "tag-a", Some("tag-b".into()), a_to_b, b_to_a, true);
        let mut out = Vec::new();
        let mut events = Vec::new();
        call.process(&rx(1, A_ADDR, g722_rtp(1)), &mut out, &mut events);
        call.process(&rx(1, A_ADDR, g722_rtp(2)), &mut out, &mut events);

        assert_eq!(
            out.len(),
            2,
            "one transcoded G.722 packet per ingress frame"
        );
        let first = RtpPacket::parse(&out[0].data).expect("first");
        let second = RtpPacket::parse(&out[1].data).expect("second");
        assert_eq!(first.payload_type, 9, "re-encoded as G.722 (PT 9)");
        assert_eq!(
            first.payload.len(),
            160,
            "320 PCM samples → 160 G.722 bytes"
        );
        assert_eq!(first.timestamp, 0);
        assert_eq!(
            second.timestamp, 160,
            "G.722 egress advances at the 8 kHz RTP clock (160/frame), not the 320-sample count"
        );
    }

    #[test]
    fn drops_packets_from_an_unsignalled_source() {
        let mut call = ulaw_alaw_call();
        let mut out = Vec::new();
        let mut events = Vec::new();
        // An attacker on a different IP sprays A's endpoint — gated out before any transcode.
        call.process(
            &rx(1, "127.0.0.9:5000", ulaw_rtp(1, 0xFF)),
            &mut out,
            &mut events,
        );
        assert!(out.is_empty(), "off-source packet must not be forwarded");
    }

    #[test]
    fn latches_observed_source_for_symmetric_reply() {
        let mut call = ulaw_alaw_call();
        let mut out = Vec::new();
        let mut events = Vec::new();
        // B sends from a different *port* than signalled (symmetric NAT). The A→B direction must
        // now target B's observed source. Use the signalled IP so the gate passes.
        let observed = "127.0.0.3:44444";
        call.process(&rx(2, observed, alaw_rtp(1, 0x55)), &mut out, &mut events);
        // Now A sends; its packet should go to B's observed (latched) source.
        out.clear();
        call.process(&rx(1, A_ADDR, ulaw_rtp(1, 0xFF)), &mut out, &mut events);
        assert_eq!(
            out[0].dst,
            addr(observed),
            "A→B latched to B's observed source"
        );
    }

    fn alaw_rtp(sequence: u16, payload_byte: u8) -> Vec<u8> {
        let header = RtpHeader {
            marker: false,
            payload_type: 8,
            sequence,
            timestamp: u32::from(sequence) * 160,
            ssrc: 0x8765_4321,
        };
        let payload = [payload_byte; 160];
        let mut buffer = vec![0u8; 12 + payload.len()];
        let len = write_packet(&header, &payload, &mut buffer).expect("write");
        buffer.truncate(len);
        buffer
    }

    const HELD_PARTY: u32 = 0x1111_1111;

    fn held_report(ntp: u64, packets: u32, octets: u32) -> Vec<u8> {
        let mut out = [0u8; 28];
        let length = siphon_rtp_media::rtcp::write_sender_report(
            HELD_PARTY,
            ntp,
            0,
            packets,
            octets,
            &[],
            &mut out,
        )
        .expect("fits");
        out[..length].to_vec()
    }

    fn held_rtp(ssrc: u32, sequence: u16, timestamp: u32) -> Vec<u8> {
        let mut packet = vec![0x80, 0];
        packet.extend_from_slice(&sequence.to_be_bytes());
        packet.extend_from_slice(&timestamp.to_be_bytes());
        packet.extend_from_slice(&ssrc.to_be_bytes());
        packet.extend_from_slice(&[0xFF; 160]);
        packet
    }

    fn word(data: &[u8], at: usize) -> u32 {
        u32::from_be_bytes([data[at], data[at + 1], data[at + 2], data[at + 3]])
    }

    /// Relay `sent` through a bridge flow after `packet` of its stream, as the bridge does: the
    /// packet count it went out with, committed once sent, or `None` when it was withheld.
    fn through_bridge(
        track: &crate::egress_track::EgressTrack,
        packet: Option<Vec<u8>>,
        sent: &[u8],
    ) -> Option<u32> {
        if let Some(packet) = packet {
            let _ = track.admit(&packet);
            track.commit();
        }
        let mut scratch = Vec::new();
        let (relayed, commit) =
            crate::egress_track::translate_report(Some(track), None, sent, &mut scratch)?;
        let packets = word(relayed, 20);
        track.commit_report(commit);
        Some(packets)
    }

    /// A bridge flow whose party reported 1000, restarted its numbering and its counts, and whose 6
    /// went out as 1006 (RFC 3550 §6.4.1).
    fn bridge_that_relayed_1006() -> crate::egress_track::EgressTrack {
        let bridge = crate::egress_track::EgressTrack::guarded();
        assert_eq!(
            through_bridge(
                &bridge,
                Some(held_rtp(HELD_PARTY, 5_000, 800_000)),
                &held_report(1 << 40, 1_000, 160_000)
            ),
            Some(1_000)
        );
        assert_eq!(
            through_bridge(
                &bridge,
                Some(held_rtp(HELD_PARTY, 100, 5_000)),
                &held_report(2 << 40, 6, 960)
            ),
            Some(1_006)
        );
        bridge
    }

    /// The datapath took everything `call` queued in `out`.
    fn all_sent(call: &mut MediaCall, out: &[Outbound]) {
        for index in 0..out.len() {
            call.datagram_outcome(index, true);
        }
    }

    /// What the hold of `bridge` hands the actor for A's stream toward B.
    fn held_toward_b(bridge: &crate::egress_track::EgressTrack) -> HeldResume {
        let sender_totals = bridge.sender_totals();
        HeldResume {
            toward_a: HeldEgress::default(),
            toward_b: HeldEgress {
                last: bridge.seal(),
                ..HeldEgress::default()
            },
            taps_a: HeldTaps {
                sender_totals,
                ..HeldTaps::default()
            },
            taps_b: HeldTaps::default(),
            ungate: true,
        }
    }

    /// RFC 3550 §6.4.1: the counts of a Sender Report are totals for as long as the SSRC is sent,
    /// and the actor that holds a bridged call relays the party's reports under the SSRC the bridge
    /// was sending. The bridge had carried the party's counts on from a restart (its 6 went out as
    /// 1006): what the actor relays is held to the same totals, and what it hands back has moved
    /// with what it relayed.
    #[test]
    fn a_held_partys_sender_reports_carry_on_from_the_totals_the_bridge_relayed() {
        use crate::egress_track::EgressTrack;
        let bridge = bridge_that_relayed_1006();
        let mut call = ulaw_alaw_call().gated_for_hold();
        call.resume_held(held_toward_b(&bridge));
        let mut out = Vec::new();
        let mut events = Vec::new();
        call.process(
            &rx(1, A_ADDR, held_report(3 << 40, 7, 1_120)),
            &mut out,
            &mut events,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(word(&out[0].data, 4), HELD_PARTY, "the continued SSRC");
        assert_eq!(
            (word(&out[0].data, 20), word(&out[0].data, 24)),
            (1_007, 161_120),
            "B has read 1006 of this SSRC"
        );
        all_sent(&mut call, &out);
        // A report that would take B's totals back is not relayed (RFC 3550 §7.2).
        out.clear();
        call.process(
            &rx(1, A_ADDR, held_report(4 << 40, 6, 960)),
            &mut out,
            &mut events,
        );
        assert!(out.is_empty(), "1006 is below the 1007 B has read");
        // Released: the flow that takes the stream back carries on from what the actor relayed.
        let [a_side, _] = call.held_back();
        let released = EgressTrack::continuing(Some(a_side.next));
        released.guard();
        released.adopt_sender_totals(&a_side.taps.sender_totals);
        assert_eq!(
            through_bridge(
                &released,
                Some(held_rtp(HELD_PARTY, 101, 5_160)),
                &held_report(5 << 40, 8, 1_280)
            ),
            Some(1_008)
        );
    }

    /// The totals are of what the receiver was sent (RFC 3550 §6.4.1): a compound the datapath
    /// refused has moved nothing, and the same report is relayed when it can be sent.
    #[tokio::test]
    async fn a_held_partys_report_the_datapath_refused_moves_no_totals() {
        use siphon_rtp_datapath::udp::UdpLoopbackDatapath;
        let bridge = bridge_that_relayed_1006();
        let mut call = ulaw_alaw_call().gated_for_hold();
        call.resume_held(held_toward_b(&bridge));
        let mut out = Vec::new();
        let mut events = Vec::new();
        let report = held_report(3 << 40, 7, 1_120);
        call.process(&rx(1, A_ADDR, report.clone()), &mut out, &mut events);
        assert_eq!(out.len(), 1);
        // The datapath has no such endpoint: the send fails.
        let datapath = UdpLoopbackDatapath::new();
        let mut refused = 0;
        super::actor::send_counted(&datapath, &mut out, None, |index, sent| {
            refused += usize::from(!sent);
            call.datagram_outcome(index, sent);
        })
        .await;
        assert_eq!(refused, 1);
        // Had the first try been recorded, this would be a repeat and withheld.
        call.process(&rx(1, A_ADDR, report), &mut out, &mut events);
        assert_eq!(out.len(), 1, "the report is relayed once it can be sent");
        assert_eq!(word(&out[0].data, 20), 1_007);
    }

    /// A held direction that was handed no track for its party's reports cannot say what the
    /// receiver has read under the SSRC it sends them by: no Sender Report is sent under it (RFC
    /// 3550 §6.4.1, §7.2). A compound without one is not affected.
    #[test]
    fn a_held_direction_without_a_report_track_withholds_sender_reports_only() {
        let mut call = ulaw_alaw_call().gated_for_hold();
        // The gate is lifted with nothing resumed.
        call.a_to_b.secure_pending = false;
        call.b_to_a.secure_pending = false;
        let mut out = Vec::new();
        let mut events = Vec::new();
        call.process(
            &rx(1, A_ADDR, held_report(3 << 40, 7, 1_120)),
            &mut out,
            &mut events,
        );
        assert!(out.is_empty(), "a sender report under a rewritten SSRC");
        let mut receiver_report = [0u8; 8];
        let length =
            siphon_rtp_media::rtcp::write_receiver_report(HELD_PARTY, &[], &mut receiver_report)
                .expect("fits");
        call.process(
            &rx(1, A_ADDR, receiver_report[..length].to_vec()),
            &mut out,
            &mut events,
        );
        assert_eq!(out.len(), 1, "a receiver report goes on");
    }

    /// The companion relay of a held call is open before the directions are (it has no gate of
    /// its own on a plain leg): until the hold hands the party's track over, a Sender Report on it
    /// is withheld as on the muxed port (RFC 3550 §6.4.1, §7.2), and a Receiver Report goes on.
    #[test]
    fn a_held_partys_sender_report_on_its_rtcp_port_is_withheld_until_its_track_is_handed_over() {
        let (a_rtcp, b_rtcp) = ("127.0.0.2:5001", "127.0.0.3:6001");
        let relay = RtcpRelay::new(
            endpoint(3),
            SourceFilter::Exact(addr(a_rtcp).ip()),
            endpoint(4),
            addr(b_rtcp),
        )
        .from_party(true);
        let mut call = ulaw_alaw_call()
            .with_rtcp_relays(vec![relay])
            .gated_for_hold();
        let mut out = Vec::new();
        let mut events = Vec::new();
        call.process(
            &rx(3, a_rtcp, held_report(3 << 40, 7, 1_120)),
            &mut out,
            &mut events,
        );
        assert!(out.is_empty(), "a sender report before the track");
        assert_eq!(call.a_to_b.rtcp_withheld(), 1, "and it is counted");
        let mut receiver_report = [0u8; 8];
        let length =
            siphon_rtp_media::rtcp::write_receiver_report(HELD_PARTY, &[], &mut receiver_report)
                .expect("fits");
        let sent = receiver_report[..length].to_vec();
        call.process(&rx(3, a_rtcp, sent.clone()), &mut out, &mut events);
        assert_eq!(out.len(), 1, "a receiver report goes on");
        assert_eq!(&out[0].data[..], &sent[..], "as it was received");
    }

    /// A party that keeps RTCP on a port of its own (RFC 5761 §5.1.1) has its reports relayed by
    /// the companion relay, not by the direction that carries its RTP: the same totals hold there.
    #[test]
    fn a_held_partys_sender_reports_on_a_separate_rtcp_port_carry_on_from_the_same_totals() {
        let bridge = bridge_that_relayed_1006();
        let (a_rtcp, b_rtcp) = ("127.0.0.2:5001", "127.0.0.3:6001");
        let relay = RtcpRelay::new(
            endpoint(3),
            SourceFilter::Exact(addr(a_rtcp).ip()),
            endpoint(4),
            addr(b_rtcp),
        )
        .from_party(true);
        let mut call = ulaw_alaw_call()
            .with_rtcp_relays(vec![relay])
            .gated_for_hold();
        call.resume_held(held_toward_b(&bridge));
        let mut out = Vec::new();
        let mut events = Vec::new();
        call.process(
            &rx(3, a_rtcp, held_report(3 << 40, 7, 1_120)),
            &mut out,
            &mut events,
        );
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].endpoint, endpoint(4));
        assert_eq!(
            (word(&out[0].data, 20), word(&out[0].data, 24)),
            (1_007, 161_120),
            "B has read 1006 of this SSRC"
        );
        all_sent(&mut call, &out);
        // And the direction's own path counts on from what the relay sent, not from 1006 again.
        out.clear();
        call.process(
            &rx(1, A_ADDR, held_report(4 << 40, 8, 1_280)),
            &mut out,
            &mut events,
        );
        assert_eq!(word(&out[0].data, 20), 1_008);
    }

    /// A flow that lost count of what it gave up cannot place the reports of a stream that came
    /// back to it (RFC 3550 §7.2), and withholds them. The actor that holds the call knows no more.
    #[test]
    fn a_held_stream_whose_totals_the_bridge_had_lost_stays_unplaceable_in_the_actor() {
        let bridge = crate::egress_track::EgressTrack::guarded();
        // Seventeen streams, each restarted: eight are followed, eight remembered, the first is gone.
        for ssrc in 1u32..=17 {
            let _ = bridge.admit(&held_rtp(ssrc, 5_000, 800_000));
            bridge.commit();
            let _ = bridge.admit(&held_rtp(ssrc, 100, 5_000));
            bridge.commit();
        }
        // It comes back and is the stream the hold continues.
        let report = |ntp: u64, packets: u32| {
            let mut sent = held_report(ntp, packets, 800);
            sent[4..8].copy_from_slice(&1u32.to_be_bytes());
            sent
        };
        assert_eq!(
            through_bridge(&bridge, Some(held_rtp(1, 200, 9_000)), &report(1 << 40, 5)),
            None,
            "the bridge withholds it"
        );
        let mut call = ulaw_alaw_call().gated_for_hold();
        call.resume_held(held_toward_b(&bridge));
        let mut out = Vec::new();
        let mut events = Vec::new();
        call.process(&rx(1, A_ADDR, report(2 << 40, 6)), &mut out, &mut events);
        assert!(
            out.is_empty(),
            "relayed {:?}",
            out.first().map(|sent| word(&sent.data, 20))
        );
    }

    /// The totals move when the report has left (RFC 3550 §6.4.1 counts what was sent): one the
    /// direction could not send has moved nothing, and the same report is relayed when it can.
    #[test]
    fn a_held_partys_report_that_was_not_sent_moves_no_totals() {
        let bridge = bridge_that_relayed_1006();
        let mut call = ulaw_alaw_call().gated_for_hold();
        call.resume_held(held_toward_b(&bridge));
        let mut out = Vec::new();
        let mut events = Vec::new();
        // The leg toward B is waiting for its ICE check: nothing is sent.
        call.a_to_b.awaiting_ice = true;
        let report = held_report(3 << 40, 7, 1_120);
        call.process(&rx(1, A_ADDR, report.clone()), &mut out, &mut events);
        assert!(out.is_empty());
        call.a_to_b.awaiting_ice = false;
        // Had the first try been recorded, this would be a repeat and withheld.
        call.process(&rx(1, A_ADDR, report), &mut out, &mut events);
        assert_eq!(out.len(), 1, "the report is relayed once it can be sent");
        assert_eq!(word(&out[0].data, 20), 1_007);
    }

    #[test]
    fn relays_rtcp_verbatim() {
        let mut call = ulaw_alaw_call();
        let mut out = Vec::new();
        let mut events = Vec::new();
        // A minimal RTCP Sender Report (PT 200): version 2, PT 200, length 6.
        let rtcp = vec![0x80, 200, 0x00, 0x06, 0xDE, 0xAD, 0xBE, 0xEF];
        call.process(&rx(1, A_ADDR, rtcp.clone()), &mut out, &mut events);
        assert_eq!(out.len(), 1);
        assert_eq!(&out[0].data[..], &rtcp[..], "RTCP relayed untouched");
        assert_eq!(out[0].endpoint, endpoint(2));
    }

    #[test]
    fn block_suppresses_egress_then_resumes() {
        let mut call = ulaw_alaw_call();
        let mut out = Vec::new();
        let mut events = Vec::new();
        call.set_blocked(true);
        call.process(&rx(1, A_ADDR, ulaw_rtp(1, 0xFF)), &mut out, &mut events);
        assert!(out.is_empty(), "blocked: no egress");
        call.set_blocked(false);
        call.process(&rx(1, A_ADDR, ulaw_rtp(2, 0xFF)), &mut out, &mut events);
        assert_eq!(out.len(), 1, "unblocked: egress resumes");
    }

    #[test]
    fn silence_replaces_audio_with_comfort_silence() {
        let mut call = ulaw_alaw_call();
        let mut out = Vec::new();
        let mut events = Vec::new();
        call.set_silenced(true);
        call.process(&rx(1, A_ADDR, ulaw_rtp(1, 0x00)), &mut out, &mut events);
        assert_eq!(out.len(), 1, "silence still emits a packet");
        let packet = RtpPacket::parse(&out[0].data).expect("parse");
        // A-law encoding of all-zero PCM is a constant byte; assert it is uniform (comfort silence).
        assert!(packet.payload.iter().all(|&byte| byte == packet.payload[0]));
    }

    /// A sink that records the presses the actor hands it, standing in for the hosted bridge.
    struct PressLog(std::sync::Arc<std::sync::Mutex<Vec<(char, u32)>>>);

    impl MediaSink for PressLog {
        fn write_pcm(&mut self, _pcm: &[i16]) {}
        fn on_dtmf(&mut self, digit: char, duration_ms: u32) {
            if let Ok(mut presses) = self.0.lock() {
                presses.push((digit, duration_ms));
            }
        }
    }

    #[test]
    fn a_detected_dtmf_press_reaches_the_fork_sinks_of_that_stream_only() {
        let mut call = ulaw_alaw_call();
        let (from_a, from_b) = (Default::default(), Default::default());
        call.add_fork(true, Box::new(PressLog(std::sync::Arc::clone(&from_a))));
        call.add_fork(false, Box::new(PressLog(std::sync::Arc::clone(&from_b))));
        let event_payload = [5u8, 0x80 | 10, 0x03, 0x20];
        let header = RtpHeader {
            marker: true,
            payload_type: 101,
            sequence: 1,
            timestamp: 16000,
            ssrc: 0x1111_2222,
        };
        let mut buffer = vec![0u8; 16];
        let len = write_packet(&header, &event_payload, &mut buffer).expect("write");
        buffer.truncate(len);
        call.process(&rx(1, A_ADDR, buffer), &mut Vec::new(), &mut Vec::new());
        assert_eq!(*from_a.lock().expect("log"), vec![('5', 100)]);
        assert!(from_b.lock().expect("log").is_empty(), "B pressed nothing");
    }

    #[test]
    fn extracts_dtmf_event_and_repacketizes() {
        let mut call = ulaw_alaw_call();
        let mut out = Vec::new();
        let mut events = Vec::new();
        // RFC 4733 telephone-event payload (PT 101): event 5, End bit set, volume 10, duration 800.
        let event_payload = [5u8, 0x80 | 10, 0x03, 0x20]; // E=1, volume=10, duration=0x0320=800
        let header = RtpHeader {
            marker: true,
            payload_type: 101,
            sequence: 1,
            timestamp: 16000,
            ssrc: 0x1111_2222,
        };
        let mut buffer = vec![0u8; 16];
        let len = write_packet(&header, &event_payload, &mut buffer).expect("write");
        buffer.truncate(len);

        call.process(&rx(1, A_ADDR, buffer), &mut out, &mut events);
        assert_eq!(events.len(), 1, "one DTMF event extracted");
        match &events[0] {
            Event::Dtmf {
                digit,
                duration_ms,
                call_id,
                ..
            } => {
                assert_eq!(digit, "5");
                assert_eq!(duration_ms, &100, "800 samples / 8 = 100 ms");
                assert_eq!(call_id, "call-1");
            }
            other => panic!("expected DTMF, got {other:?}"),
        }
        assert_eq!(out.len(), 1, "telephone-event repacketized onto egress");
        let relayed = RtpPacket::parse(&out[0].data).expect("parse");
        assert_eq!(relayed.payload_type, 101);
        assert_eq!(
            relayed.ssrc, 0xB000_0001,
            "stamped with the A→B egress SSRC"
        );
        assert_eq!(relayed.timestamp, 16000, "event RTP timestamp preserved");
    }

    #[test]
    fn echo_reflects_ingress_back_to_the_sender() {
        let mut call = ulaw_alaw_call();
        call.set_echo(true);
        let mut out = Vec::new();
        let mut events = Vec::new();

        // A speaks µ-law toward the engine; with echo on, it must come straight back to A.
        call.process(&rx(1, A_ADDR, ulaw_rtp(100, 0xFF)), &mut out, &mut events);

        assert_eq!(
            out.len(),
            1,
            "exactly one packet, reflected back to the sender"
        );
        let datagram = &out[0];
        assert_eq!(
            datagram.endpoint,
            endpoint(1),
            "echoed out A's own socket, not toward B"
        );
        assert_eq!(datagram.dst, addr(A_ADDR), "echoed back to A's address");
        let packet = RtpPacket::parse(&datagram.data).expect("parse");
        assert_eq!(
            packet.payload_type, 0,
            "re-encoded in A's own codec (µ-law PT 0)"
        );
        assert_eq!(
            packet.ssrc, 0xA000_0001,
            "stamped with the toward-A egress SSRC"
        );
        // Same codec in and out → decode+encode is idempotent, so A hears exactly what it sent.
        assert_eq!(packet.payload, &[0xFFu8; 160][..]);
        assert!(events.is_empty());

        // Toggling echo off restores normal forwarding toward the far leg.
        call.set_echo(false);
        out.clear();
        call.process(&rx(1, A_ADDR, ulaw_rtp(101, 0x00)), &mut out, &mut events);
        assert_eq!(
            out[0].endpoint,
            endpoint(2),
            "echo off → transcoded toward B again"
        );
    }

    #[test]
    fn echo_still_detects_dtmf_without_echoing_the_tone() {
        let mut call = ulaw_alaw_call();
        call.set_echo(true);
        let mut out = Vec::new();
        let mut events = Vec::new();

        // RFC 4733 '#' (event 11), End bit set — the digit the SBC echo test uses to hang up.
        let event_payload = [11u8, 0x80 | 10, 0x03, 0x20];
        let header = RtpHeader {
            marker: true,
            payload_type: 101,
            sequence: 1,
            timestamp: 16000,
            ssrc: 0x1111_2222,
        };
        let mut buffer = vec![0u8; 16];
        let len = write_packet(&header, &event_payload, &mut buffer).expect("write");
        buffer.truncate(len);

        call.process(&rx(1, A_ADDR, buffer), &mut out, &mut events);
        assert_eq!(
            events.len(),
            1,
            "DTMF still surfaces during echo (so '#' can end the test)"
        );
        match &events[0] {
            Event::Dtmf { digit, .. } => assert_eq!(digit, "#"),
            other => panic!("expected DTMF, got {other:?}"),
        }
        assert!(out.is_empty(), "the DTMF tone itself is not echoed back");
    }

    /// Build a single-leg local-answer / IVR call: both directions face caller A on endpoint(1),
    /// µ-law both sides, comfort-idle. `cn_pt` is the negotiated RFC 3389 CN egress payload type (as
    /// `promote_to_processing`'s offer-only branch builds it), or `None` for the audio-noise fallback.
    fn single_leg_call(cn_pt: Option<u8>) -> MediaCall {
        let direction = || DirectionConfig {
            ingress_endpoint: endpoint(1),
            accepted_source: SourceFilter::Exact(addr(A_ADDR).ip()),
            egress_endpoint: endpoint(1), // faces A — both directions do (single leg)
            egress_dst: addr(A_ADDR),
            decoder: Box::new(G711::ulaw()),
            encoder: Box::new(G711::ulaw()),
            egress_ssrc: 0xA000_0001,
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
        };
        MediaCall::new("ivr", "tag-a", None, direction(), direction(), true)
            .with_comfort_idle(cn_pt)
    }

    #[test]
    fn single_leg_handle_does_not_loop_caller_audio_back() {
        // The core fix: a single-leg local answer must never re-encode the caller's decoded ingress
        // back out the caller-facing egress (self-echo). `process` emits nothing from `handle`.
        let mut call = single_leg_call(None);
        let mut out = Vec::new();
        let mut events = Vec::new();
        call.process(&rx(1, A_ADDR, ulaw_rtp(1, 0xFF)), &mut out, &mut events);
        assert!(
            out.is_empty(),
            "single-leg handle must not loop the caller's own audio back"
        );
        // The stream still latched (a following comfort tick / prompt targets the observed source).
        assert!(
            call.needs_egress_tick(),
            "single-leg call idles on the playout tick"
        );
    }

    #[test]
    fn single_leg_idle_tick_emits_audio_comfort_noise_when_cn_not_negotiated() {
        // CN not offered ⇒ audio-encoded low-level noise on the leg's own codec (µ-law PT 0), not the
        // constant byte of encoded digital silence, and never the caller's looped audio.
        let mut call = single_leg_call(None);
        let mut out = Vec::new();
        call.tick(&mut out, &mut Vec::new());
        assert_eq!(out.len(), 1, "one comfort-noise packet per idle tick");
        assert_eq!(out[0].endpoint, endpoint(1), "toward the caller");
        assert_eq!(out[0].dst, addr(A_ADDR));
        let (first_seq, first_ts) = {
            let first = RtpPacket::parse(&out[0].data).expect("parse");
            assert_eq!(
                first.payload_type, 0,
                "audio codec (µ-law), CN not negotiated"
            );
            assert_eq!(first.payload.len(), 160, "a full 20 ms G.711 frame");
            assert!(
                !first.payload.iter().all(|&byte| byte == first.payload[0]),
                "comfort noise varies — not the constant byte of encoded silence"
            );
            (first.sequence, first.timestamp)
        };
        // A second tick continues the stream with the sequence/timestamp advancing (continuous).
        out.clear();
        call.tick(&mut out, &mut Vec::new());
        let second = RtpPacket::parse(&out[0].data).expect("parse");
        assert_eq!(second.sequence, first_seq.wrapping_add(1), "seq +1");
        assert_eq!(
            second.timestamp,
            first_ts.wrapping_add(160),
            "ts advances one 8 kHz/20 ms frame"
        );
    }

    #[test]
    fn single_leg_idle_tick_emits_cn_packet_when_negotiated() {
        // CN negotiated (PT 13) ⇒ a 1-byte RFC 3389 CN packet on that PT, sharing the egress SSRC and
        // advancing seq/ts so a following prompt hands over seamlessly.
        let mut call = single_leg_call(Some(13));
        let mut out = Vec::new();
        call.tick(&mut out, &mut Vec::new());
        assert_eq!(out.len(), 1, "one CN packet per idle tick");
        let (first_seq, first_ts) = {
            let first = RtpPacket::parse(&out[0].data).expect("parse");
            assert_eq!(first.payload_type, 13, "RFC 3389 CN payload type");
            assert_eq!(
                first.payload.len(),
                1,
                "a single -dBov level byte (RFC 3389 §3.1)"
            );
            assert_eq!(first.ssrc, 0xA000_0001, "shares the egress SSRC");
            (first.sequence, first.timestamp)
        };
        out.clear();
        call.tick(&mut out, &mut Vec::new());
        let second = RtpPacket::parse(&out[0].data).expect("parse");
        assert_eq!(second.sequence, first_seq.wrapping_add(1), "seq +1");
        assert_eq!(second.timestamp, first_ts.wrapping_add(160), "ts +160");
    }

    #[test]
    fn single_leg_silenced_tick_emits_digital_silence() {
        // `silence_media` (hold/mute) still works on a comfort-idle leg: digital silence (a constant
        // µ-law byte), not comfort noise and not a CN packet.
        let mut call = single_leg_call(Some(13));
        call.set_silenced(true);
        let mut out = Vec::new();
        call.tick(&mut out, &mut Vec::new());
        assert_eq!(out.len(), 1, "silence still emits a continuous stream");
        let packet = RtpPacket::parse(&out[0].data).expect("parse");
        assert_eq!(
            packet.payload_type, 0,
            "digital silence rides the audio codec"
        );
        assert_eq!(packet.payload.len(), 160);
        assert!(
            packet.payload.iter().all(|&byte| byte == packet.payload[0]),
            "encoded digital silence is a constant byte"
        );
    }

    #[test]
    fn single_leg_player_overrides_comfort_then_resumes() {
        // A prompt overrides the comfort idle; after it drains, comfort resumes — with no self-echo
        // under or after the prompt.
        let mut call = single_leg_call(None);
        // toward_a = false injects on a_to_b (the caller-facing direction), as `start_play` does for a
        // single-leg call.
        call.start_prompt(false, prompt_player(1), 7, &mut Vec::new());
        assert!(call.has_injection(), "the prompt is active");
        let mut out = Vec::new();
        call.tick(&mut out, &mut Vec::new());
        // The injection is checked before comfort, so the tick emits exactly the prompt frame (not the
        // prompt *and* a comfort frame). The prompt is a constant 2000-tone → a constant µ-law byte.
        assert_eq!(
            out.len(),
            1,
            "one packet — the prompt, not prompt + comfort"
        );
        assert_eq!(
            RtpPacket::parse(&out[0].data).expect("parse").payload_type,
            0,
            "the prompt plays in the leg's codec"
        );
        // Next tick drains the 1-frame prompt (Completed); the tick after resumes comfort noise.
        out.clear();
        let mut events = Vec::new();
        call.tick(&mut out, &mut events);
        assert_eq!(expect_one_play_finished(&events).0, 7, "prompt completes");
        assert!(!call.has_injection(), "injection cleared");
        out.clear();
        call.tick(&mut out, &mut Vec::new());
        assert_eq!(out.len(), 1, "comfort resumes after the prompt");
        let resumed = RtpPacket::parse(&out[0].data).expect("parse");
        assert!(
            !resumed
                .payload
                .iter()
                .all(|&byte| byte == resumed.payload[0]),
            "resumed egress is comfort noise (varies), not a stuck prompt or silence"
        );
    }

    #[test]
    fn single_leg_echo_reflects_and_suppresses_comfort() {
        // The `echo` verb opts into the reflect: `process` loops the caller's audio back (as today),
        // and the idle tick emits no comfort (the two would collide on one SSRC). Disabling echo
        // returns to comfort-idle.
        let mut call = single_leg_call(None);
        call.set_echo(true);
        assert!(
            !call.needs_egress_tick(),
            "no comfort tick while echo reflects"
        );
        let mut out = Vec::new();
        call.process(&rx(1, A_ADDR, ulaw_rtp(9, 0xFF)), &mut out, &mut Vec::new());
        assert_eq!(out.len(), 1, "echo reflects the caller's audio");
        assert_eq!(
            RtpPacket::parse(&out[0].data).expect("parse").payload,
            &[0xFFu8; 160][..],
            "reflected in the caller's own codec (µ-law idempotent)"
        );
        // A tick emits nothing while echo is on.
        out.clear();
        call.tick(&mut out, &mut Vec::new());
        assert!(out.is_empty(), "comfort suppressed during echo");
        // Disable echo → comfort resumes, and process no longer reflects.
        call.set_echo(false);
        assert!(call.needs_egress_tick(), "comfort resumes when echo is off");
        out.clear();
        call.tick(&mut out, &mut Vec::new());
        assert_eq!(out.len(), 1, "comfort noise flows again");
    }

    #[test]
    fn single_leg_detects_dtmf_without_echoing_the_tone() {
        // DTMF is still detected on ingress (the SBC collects digits), but the tone is not relayed
        // back to the caller (that would be a self-echo of the caller's own DTMF).
        let mut call = single_leg_call(None);
        let event_payload = [5u8, 0x80 | 10, 0x03, 0x20]; // event 5, End bit, 800-sample duration
        let header = RtpHeader {
            marker: true,
            payload_type: 101,
            sequence: 1,
            timestamp: 16000,
            ssrc: 0x1111_2222,
        };
        let mut buffer = vec![0u8; 16];
        let len = write_packet(&header, &event_payload, &mut buffer).expect("write");
        buffer.truncate(len);
        let mut out = Vec::new();
        let mut events = Vec::new();
        call.process(&rx(1, A_ADDR, buffer), &mut out, &mut events);
        assert_eq!(events.len(), 1, "DTMF detected on ingress");
        match &events[0] {
            Event::Dtmf { digit, .. } => assert_eq!(digit, "5"),
            other => panic!("expected DTMF, got {other:?}"),
        }
        assert!(
            out.is_empty(),
            "the caller's own DTMF tone is not echoed back"
        );
    }

    #[test]
    fn play_audio_injects_prompt_in_the_target_legs_codec() {
        use siphon_rtp_media::fanout::MediaSink as _;
        use siphon_rtp_media::player::{PcmRepeat, WavSource};

        let mut call = ulaw_alaw_call();
        // An 8 kHz mono prompt: 320 samples = 40 ms → 2 frames at 20 ms ptime.
        let mut recorder = WavRecorder::new(8000, 1);
        recorder.write_pcm(&[2000i16; 320]);
        let wav = recorder.into_wav();
        let source = WavSource::parse(&wav).expect("parse wav");
        let player = PcmPlayer::new(&source, PcmRepeat::Times(1), 0);

        call.start_prompt(true, player, 1, &mut Vec::new()); // toward A (b_to_a egress, µ-law PT 0)
        assert!(call.has_injection());

        let mut out = Vec::new();
        call.tick(&mut out, &mut Vec::new());
        assert_eq!(out.len(), 1, "one prompt packet per playout tick");
        let packet = RtpPacket::parse(&out[0].data).expect("parse");
        assert_eq!(out[0].endpoint, endpoint(1), "prompt goes out A's socket");
        assert_eq!(
            packet.payload_type, 0,
            "prompt encoded in A's codec (µ-law)"
        );

        // While the prompt plays toward A, B→A transcode is suppressed (A hears the prompt only).
        out.clear();
        call.process(&rx(2, B_ADDR, alaw_rtp(1, 0x55)), &mut out, &mut Vec::new());
        assert!(
            out.is_empty(),
            "transcode toward A is suppressed during playback"
        );

        // Second tick drains the rest; a third finds the prompt exhausted and clears the injection.
        out.clear();
        call.tick(&mut out, &mut Vec::new());
        assert_eq!(out.len(), 1);
        out.clear();
        let mut events = Vec::new();
        call.tick(&mut out, &mut events);
        assert!(
            !call.has_injection(),
            "injection cleared when the prompt ends"
        );
        // The prompt drained on its own → a single PlayFinished{Completed} for play_id 1.
        assert_eq!(
            expect_one_play_finished(&events),
            (1, PlayEndReason::Completed, Some(40)),
            "40 ms prompt (2 frames × 20 ms) completes with its played duration"
        );
    }

    /// Build an 8 kHz mono prompt of `frames` × 20 ms (160 samples/frame) as a fresh `PcmPlayer`.
    fn prompt_player(frames: usize) -> PcmPlayer {
        use siphon_rtp_media::player::{PcmRepeat, WavSource};
        let mut recorder = WavRecorder::new(8000, 1);
        recorder.write_pcm(&vec![2000i16; 160 * frames.max(1)]);
        let wav = recorder.into_wav();
        let source = WavSource::parse(&wav).expect("parse wav");
        PcmPlayer::new(&source, PcmRepeat::Times(1), 0)
    }

    /// Assert exactly one [`Event::PlayFinished`] was emitted, returning `(play_id, reason,
    /// played_ms)`.
    fn expect_one_play_finished(events: &[Event]) -> (u64, PlayEndReason, Option<u64>) {
        match events {
            [Event::PlayFinished {
                play_id,
                reason,
                played_ms,
                ..
            }] => (*play_id, *reason, *played_ms),
            other => panic!("expected exactly one PlayFinished, got {other:?}"),
        }
    }

    #[test]
    fn play_emits_play_finished_completed_on_drain() {
        let mut call = ulaw_alaw_call();
        // A 2-frame (40 ms) prompt toward A.
        call.start_prompt(true, prompt_player(2), 7, &mut Vec::new());

        let mut out = Vec::new();
        let mut events = Vec::new();
        // Two ticks emit the two frames; no completion event yet (prompt still playing).
        call.tick(&mut out, &mut events);
        call.tick(&mut out, &mut events);
        assert!(
            events.is_empty(),
            "no PlayFinished while the prompt is still playing"
        );
        // The third tick finds the prompt exhausted, clears the injection, and emits Completed.
        out.clear();
        call.tick(&mut out, &mut events);
        assert!(!call.has_injection(), "injection cleared at end of prompt");
        assert_eq!(
            expect_one_play_finished(&events),
            (7, PlayEndReason::Completed, Some(40)),
            "the prompt drains → PlayFinished{{Completed}} with its play_id and played_ms"
        );
    }

    /// An engine tone (a fax sender's CNG) outlives the call-wide stops a controller or a fax arm
    /// sends, and ends only by its own id or with the pipeline.
    #[test]
    fn an_engine_tone_survives_call_wide_stops_and_ends_by_its_own_id() {
        use siphon_rtp_media::tone::{ToneRepeat, ToneSegment};
        let tone = || {
            PlayRequest::Tone(
                ToneSpec::new(
                    &[ToneSegment::single(1100, 500), ToneSegment::silence(3000)],
                    ToneRepeat::Forever,
                )
                .unwrap(),
            )
        };
        let engine = ENGINE_PLAY_IDS + 1;
        let mut call = ulaw_alaw_call();
        let mut events = Vec::new();
        call.start_play_audio(
            true,
            tone(),
            Gain::from_decibels(0),
            None,
            engine,
            &mut events,
        )
        .unwrap();
        call.stop_play(&mut events);
        call.end_play(PlayEndReason::Fax, &mut events);
        assert!(call.has_injection(), "the call-wide stops spare it");
        assert!(events.is_empty(), "{events:?}");
        assert!(
            !call.stop_play_id(ENGINE_PLAY_IDS + 2, &mut events),
            "another arm's id"
        );
        assert!(call.has_injection());
        assert!(call.stop_play_id(engine, &mut events));
        assert!(!call.has_injection());
        assert_eq!(expect_one_play_finished(&events).0, engine);
        // And the pipeline's end takes it with everything else.
        call.start_play_audio(
            true,
            tone(),
            Gain::from_decibels(0),
            None,
            engine,
            &mut Vec::new(),
        )
        .unwrap();
        let mut events = Vec::new();
        call.finish_pending_plays(&mut events);
        assert!(!call.has_injection());
        assert_eq!(
            expect_one_play_finished(&events),
            (engine, PlayEndReason::Error, Some(0))
        );
    }

    #[test]
    fn stop_play_emits_play_finished_stopped() {
        let mut call = ulaw_alaw_call();
        call.start_prompt(true, prompt_player(50), 3, &mut Vec::new()); // a long prompt
        let mut out = Vec::new();
        let mut events = Vec::new();
        call.tick(&mut out, &mut events); // one frame (20 ms) played, prompt far from drained
        assert!(events.is_empty(), "still playing, no completion yet");
        call.stop_play(&mut events);
        assert!(!call.has_injection(), "stop clears the injection");
        assert_eq!(
            expect_one_play_finished(&events),
            (3, PlayEndReason::Stopped, Some(20)),
            "an explicit stop ends the play as Stopped, reporting the 20 ms played so far"
        );
    }

    #[test]
    fn superseding_a_prompt_emits_play_finished_superseded() {
        let mut call = ulaw_alaw_call();
        call.start_prompt(true, prompt_player(50), 1, &mut Vec::new());
        let mut out = Vec::new();
        call.tick(&mut out, &mut Vec::new()); // 20 ms of the first prompt played
                                              // A second play on the same direction replaces the first — the old play_id is reported as
                                              // Superseded so a controller awaiting it resolves rather than hanging forever.
        let mut events = Vec::new();
        call.start_prompt(true, prompt_player(2), 2, &mut events);
        assert_eq!(
            expect_one_play_finished(&events),
            (1, PlayEndReason::Superseded, Some(20)),
            "the superseded prompt is reported for its own play_id, not the new one"
        );
        assert!(call.has_injection(), "the new prompt is now playing");
    }

    #[test]
    fn teardown_emits_play_finished_error_for_an_in_flight_prompt() {
        let mut call = ulaw_alaw_call();
        call.start_prompt(true, prompt_player(50), 9, &mut Vec::new());
        let mut out = Vec::new();
        call.tick(&mut out, &mut Vec::new()); // 20 ms played, prompt far from drained
                                              // The leg is torn down mid-play: the actor reports the in-flight prompt as Error so the engine
                                              // (and siphon-sip) can release a controller awaiting it.
        let mut events = Vec::new();
        call.finish_pending_plays(&mut events);
        assert!(!call.has_injection(), "teardown clears the injection");
        assert_eq!(
            expect_one_play_finished(&events),
            (9, PlayEndReason::Error, Some(20)),
            "a torn-down leg ends its prompt as Error"
        );
    }

    #[test]
    fn a_repeated_prompt_emits_play_finished_once_at_the_very_end() {
        use siphon_rtp_media::player::{PcmRepeat, WavSource};
        let mut call = ulaw_alaw_call();
        // A 1-frame (160-sample) body played twice (repeat_times = 2) → 2 frames, then exhausted.
        let mut recorder = WavRecorder::new(8000, 1);
        recorder.write_pcm(&vec![2000i16; 160]);
        let source = WavSource::parse(&recorder.into_wav()).expect("parse");
        let player = PcmPlayer::new(&source, PcmRepeat::Times(2), 0);
        call.start_prompt(true, player, 5, &mut Vec::new());

        let mut out = Vec::new();
        let mut events = Vec::new();
        // The body plays through twice; no completion until every repeat is done.
        call.tick(&mut out, &mut events);
        call.tick(&mut out, &mut events);
        assert!(
            events.is_empty(),
            "no PlayFinished until every repeat has played"
        );
        // The exhaustion tick fires Completed exactly once, reporting both passes (40 ms).
        call.tick(&mut out, &mut events);
        assert_eq!(
            expect_one_play_finished(&events),
            (5, PlayEndReason::Completed, Some(40)),
            "a repeated prompt reports one Completed at the very end"
        );
    }

    #[test]
    fn play_dtmf_injects_telephone_events_toward_the_target() {
        let mut call = ulaw_alaw_call();
        assert_eq!(
            call.start_play_dtmf(true, "5", 100, 10, 40, &mut Vec::new()),
            PlayDtmfOutcome::Started,
            "A negotiated telephone-event"
        );
        let mut out = Vec::new();
        call.tick(&mut out, &mut Vec::new());
        assert_eq!(out.len(), 1);
        let packet = RtpPacket::parse(&out[0].data).expect("parse");
        assert_eq!(packet.payload_type, 101, "egress telephone-event PT");
        assert_eq!(packet.payload[0], 5, "RFC 4733 event code for '5'");
        assert!(
            packet.marker,
            "first packet of the event carries the marker"
        );
    }

    #[test]
    fn a_dtmf_burst_moves_the_egress_clock_on_by_the_ticks_it_occupied() {
        // RFC 4733 §2.5.1.2, RFC 3550 §5.1: the burst advances the sequence only, so when it ends the
        // timestamp is moved on by one frame per tick it occupied, and the audio after it continues
        // at the stream's clock instead of lagging by the burst's length.
        let mut call = ulaw_alaw_call();
        assert_eq!(
            call.start_play_dtmf(true, "12", 100, 10, 40, &mut Vec::new()),
            PlayDtmfOutcome::Started
        );
        let increment = call.direction_toward(true).egress_timestamp_increment;
        let before = call.direction_toward(true).egress_timestamp;
        let mut ticks = 0u32;
        while call.direction_toward(true).injection.is_some() {
            call.tick(&mut Vec::new(), &mut Vec::new());
            ticks += 1;
            assert!(ticks < 100, "the burst drains");
        }
        assert!(ticks > 10, "a two-digit burst spans many ticks: {ticks}");
        assert_eq!(
            call.direction_toward(true).egress_timestamp,
            before.wrapping_add(increment * ticks),
            "one frame of clock per tick the burst occupied"
        );
    }

    #[test]
    fn a_dtmf_burst_over_a_burst_starts_past_the_end_of_the_first() {
        // RFC 4733 §2.5.1.2: two events never share a timestamp, so the second burst starts at or
        // past the end of the first, which the displaced burst's ticks moved the clock on to.
        let mut call = ulaw_alaw_call();
        let mut events = Vec::new();
        assert_eq!(
            call.start_play_dtmf(true, "1", 100, 10, 40, &mut events),
            PlayDtmfOutcome::Started
        );
        let first_base = match &call.direction_toward(true).injection {
            Some(Injection::Dtmf { base_timestamp, .. }) => *base_timestamp,
            other => panic!("a burst is in flight, got {}", other.is_some()),
        };
        let increment = call.direction_toward(true).egress_timestamp_increment;
        for _ in 0..3 {
            call.tick(&mut Vec::new(), &mut Vec::new());
        }
        assert_eq!(
            call.start_play_dtmf(true, "2", 100, 10, 40, &mut events),
            PlayDtmfOutcome::Started
        );
        let second_base = match &call.direction_toward(true).injection {
            Some(Injection::Dtmf { base_timestamp, .. }) => *base_timestamp,
            other => panic!("a burst is in flight, got {}", other.is_some()),
        };
        assert_eq!(
            second_base,
            first_base.wrapping_add(increment * 3),
            "the second burst starts where the first left the clock"
        );
        assert!(events.is_empty(), "a burst displaces no prompt");
    }

    #[test]
    fn a_dtmf_burst_over_a_prompt_reports_the_prompt_superseded() {
        let mut call = ulaw_alaw_call();
        let spec = ToneSpec::resolve("425/1000*inf").expect("spec parses");
        call.start_play_audio(
            true,
            PlayRequest::Tone(spec),
            Gain::unity(),
            None,
            11,
            &mut Vec::new(),
        )
        .expect("the prompt starts");
        let mut events = Vec::new();
        assert_eq!(
            call.start_play_dtmf(true, "5", 100, 10, 40, &mut events),
            PlayDtmfOutcome::Started
        );
        assert_eq!(
            expect_one_play_finished(&events).0,
            11,
            "the displaced prompt is reported"
        );
        assert_eq!(
            expect_one_play_finished(&events).1,
            PlayEndReason::Superseded
        );
    }

    #[test]
    fn a_stopped_dtmf_burst_moves_the_egress_clock_on_by_the_ticks_it_occupied() {
        let mut call = ulaw_alaw_call();
        assert_eq!(
            call.start_play_dtmf(true, "5", 100, 10, 40, &mut Vec::new()),
            PlayDtmfOutcome::Started
        );
        let increment = call.direction_toward(true).egress_timestamp_increment;
        let before = call.direction_toward(true).egress_timestamp;
        for _ in 0..3 {
            call.tick(&mut Vec::new(), &mut Vec::new());
        }
        call.stop_play(&mut Vec::new());
        assert_eq!(
            call.direction_toward(true).egress_timestamp,
            before.wrapping_add(increment * 3)
        );
    }

    #[test]
    fn play_dtmf_plays_a_multi_digit_code_as_distinct_events() {
        // A multi-digit code "12" injects one RFC 4733 event per digit: event code 1 then 2, each
        // opening with the marker, the second event's timestamp advanced past the first, and an
        // inter-digit gap (no telephone-event) between them. The injection clears when the code drains.
        let mut call = ulaw_alaw_call();
        assert_eq!(
            call.start_play_dtmf(true, "12", 100, 10, 40, &mut Vec::new()),
            PlayDtmfOutcome::Started
        );

        let mut first_event_timestamp = None;
        let mut second_event_timestamp = None;
        let mut saw_gap_after_first = false;
        // Tick well past the whole sequence (2×(5 update + 3 End) + 2 gap ticks = 18) and drain it.
        for _ in 0..40 {
            let mut out = Vec::new();
            call.tick(&mut out, &mut Vec::new());
            for outbound in &out {
                let packet = RtpPacket::parse(&outbound.data).expect("parse");
                assert_eq!(packet.payload_type, 101, "egress telephone-event PT");
                match packet.payload[0] {
                    1 => {
                        if packet.marker {
                            first_event_timestamp = Some(packet.timestamp);
                        }
                    }
                    2 => {
                        if packet.marker {
                            second_event_timestamp = Some(packet.timestamp);
                        }
                    }
                    other => panic!("unexpected DTMF event code {other}"),
                }
            }
            // Once the first digit's marker was seen, a later tick that emits nothing is the gap.
            if first_event_timestamp.is_some() && second_event_timestamp.is_none() && out.is_empty()
            {
                saw_gap_after_first = true;
            }
        }
        let first = first_event_timestamp.expect("digit 1 played");
        let second = second_event_timestamp.expect("digit 2 played");
        assert!(
            second.wrapping_sub(first) > 0,
            "the second digit event starts at a later RTP timestamp"
        );
        assert!(
            saw_gap_after_first,
            "an inter-digit silence gap separated the events"
        );
        assert!(
            !call.has_injection(),
            "the sequence cleared when the code drained"
        );
    }

    #[test]
    fn play_dtmf_fails_without_a_negotiated_telephone_event() {
        // A direction with no egress telephone-event PT cannot carry DTMF.
        let a_to_b = DirectionConfig {
            ingress_endpoint: endpoint(1),
            accepted_source: SourceFilter::Any,
            egress_endpoint: endpoint(2),
            egress_dst: addr(B_ADDR),
            decoder: Box::new(G711::ulaw()),
            encoder: Box::new(G711::ulaw()),
            egress_ssrc: 1,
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
            ingress_codec: None,
        };
        let b_to_a = DirectionConfig {
            ingress_endpoint: endpoint(2),
            accepted_source: SourceFilter::Any,
            egress_endpoint: endpoint(1),
            egress_dst: addr(A_ADDR),
            decoder: Box::new(G711::ulaw()),
            encoder: Box::new(G711::ulaw()),
            egress_ssrc: 2,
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
            ingress_codec: None,
        };
        let mut call = MediaCall::new("c", "a", None, a_to_b, b_to_a, true);
        assert_eq!(
            call.start_play_dtmf(true, "5", 100, 10, 40, &mut Vec::new()),
            PlayDtmfOutcome::NoTelephoneEvent,
            "no telephone-event ⇒ cannot inject, and the actor says which reason"
        );
    }

    #[test]
    fn start_play_dtmf_separates_a_missing_payload_type_from_an_unusable_code() {
        // The two refusals used to be one `false`, which is why the engine could not report either.
        // A leg that *did* negotiate telephone-event still refuses a code with no usable digits, and
        // it must not be reported as a missing payload type.
        let mut call = ulaw_alaw_call();
        assert_eq!(
            call.start_play_dtmf(true, "", 100, 10, 40, &mut Vec::new()),
            PlayDtmfOutcome::InvalidDigits,
            "an empty code is not a missing payload type"
        );
        assert_eq!(
            call.start_play_dtmf(true, "1", 100, 10, 40, &mut Vec::new()),
            PlayDtmfOutcome::Started
        );
    }

    #[test]
    fn a_fork_emits_rtp_alongside_the_transcoded_egress() {
        use siphon_rtp_media::fork::RtpForkSink;

        // Fork leg A's decoded audio to a subscriber as µ-law (PT 0, SSRC 0xFEED_F00D), while A→B
        // still transcodes to A-law. One ingress packet ⇒ one transcoded egress AND one forked RTP.
        let mut call = ulaw_alaw_call();
        let (fork_tx, fork_rx) = flume::bounded(8);
        let sink = RtpForkSink::new(Box::new(G711::ulaw()), fork_tx, 0xFEED_F00D, 0);
        call.add_fork(true, Box::new(sink));
        assert_eq!(call.fork_count(true), 1);

        let mut out = Vec::new();
        let mut events = Vec::new();
        call.process(&rx(1, A_ADDR, ulaw_rtp(100, 0x40)), &mut out, &mut events);

        // The normal transcoded packet toward B is undisturbed (A-law, PT 8, the A→B egress SSRC).
        assert_eq!(out.len(), 1, "one transcoded packet toward B");
        let egress = RtpPacket::parse(&out[0].data).expect("egress parse");
        assert_eq!(egress.payload_type, 8, "B still gets A-law");
        assert_eq!(egress.ssrc, 0xB000_0001);

        // The fork received a well-formed RTP packet with the subscriber's PT/SSRC.
        let forked_bytes = fork_rx.try_recv().expect("one forked packet");
        let forked = RtpPacket::parse(&forked_bytes).expect("fork parse");
        assert_eq!(forked.payload_type, 0, "fork re-encoded as µ-law (PT 0)");
        assert_eq!(
            forked.ssrc, 0xFEED_F00D,
            "fork stamped with the subscriber SSRC"
        );
        assert_eq!(forked.sequence, 0, "fork egress sequence starts at 0");
        assert_eq!(forked.payload.len(), 160);

        // A second ingress packet advances the fork's egress sequence independently of the A→B stream.
        out.clear();
        call.process(&rx(1, A_ADDR, ulaw_rtp(101, 0x40)), &mut out, &mut events);
        let second_bytes = fork_rx.try_recv().expect("second forked packet");
        let second = RtpPacket::parse(&second_bytes).expect("parse");
        assert_eq!(second.sequence, 1, "fork sequence advances per frame");
    }

    #[test]
    fn remove_fork_stops_forwarding_and_keeps_transcode() {
        use siphon_rtp_media::fork::RtpForkSink;

        let mut call = ulaw_alaw_call();
        let (fork_tx, fork_rx) = flume::bounded(8);
        call.add_fork(
            true,
            Box::new(RtpForkSink::new(Box::new(G711::ulaw()), fork_tx, 7, 0)),
        );

        let mut out = Vec::new();
        let mut events = Vec::new();
        call.process(&rx(1, A_ADDR, ulaw_rtp(1, 0x40)), &mut out, &mut events);
        assert!(fork_rx.try_recv().is_ok(), "fork forwarded while attached");

        call.remove_forks(true);
        assert_eq!(call.fork_count(true), 0);
        out.clear();
        call.process(&rx(1, A_ADDR, ulaw_rtp(2, 0x40)), &mut out, &mut events);
        assert_eq!(
            out.len(),
            1,
            "transcode toward B continues after the fork is removed"
        );
        assert!(
            fork_rx.try_recv().is_err(),
            "no more forked packets after remove"
        );
    }

    /// A single RFC 4733 telephone-event RTP packet on PT 101 (digit 5, end bit set) — the fixture
    /// the DTMF tests share. `marker` starts the event, `end` sets the RFC 4733 end bit. `timestamp`
    /// keys the detector's event boundary — each distinct value is a fresh event (RFC 4733 §2.5.1.2).
    fn telephone_event_rtp(sequence: u16, timestamp: u32, marker: bool, end: bool) -> Vec<u8> {
        // event=5, E-bit per `end`, volume 10, duration 0x0320. RFC 4733 §2.3 payload layout.
        let event_payload = [5u8, ((end as u8) << 7) | 10, 0x03, 0x20];
        let header = RtpHeader {
            marker,
            payload_type: 101,
            sequence,
            timestamp,
            ssrc: 0x1111_2222,
        };
        let mut buffer = vec![0u8; 16];
        let len = write_packet(&header, &event_payload, &mut buffer).expect("write");
        buffer.truncate(len);
        buffer
    }

    #[test]
    fn block_dtmf_drops_telephone_event_relay_but_still_emits_the_event() {
        // On a transcoding call, a telephone-event from A with dtmf_blocked is NOT relayed to B
        // (no egress telephone-event), but the control-plane Event::Dtmf still fires (observability).
        // Clearing the block restores the relay.
        let mut call = ulaw_alaw_call();
        call.set_dtmf_blocked(true, true); // block A's DTMF toward B

        let mut out = Vec::new();
        let mut events = Vec::new();
        call.process(
            &rx(1, A_ADDR, telephone_event_rtp(1, 16000, true, true)),
            &mut out,
            &mut events,
        );
        assert_eq!(
            events.len(),
            1,
            "DTMF still detected + emitted while blocked"
        );
        assert!(
            matches!(&events[0], Event::Dtmf { digit, .. } if digit == "5"),
            "the digit is surfaced to the controller"
        );
        assert!(
            out.is_empty(),
            "no telephone-event relayed to B while dtmf_blocked"
        );

        // Unblock: a fresh event (new RTP timestamp) now repacketizes toward B again.
        call.set_dtmf_blocked(true, false);
        out.clear();
        events.clear();
        call.process(
            &rx(1, A_ADDR, telephone_event_rtp(2, 17600, true, true)),
            &mut out,
            &mut events,
        );
        assert_eq!(events.len(), 1, "still detected after unblock");
        assert_eq!(out.len(), 1, "telephone-event relayed to B after unblock");
        let relayed = RtpPacket::parse(&out[0].data).expect("parse");
        assert_eq!(relayed.payload_type, 101, "egress telephone-event PT");
    }

    #[test]
    fn block_dtmf_on_a_relay_drops_telephone_events_by_pt_but_forwards_ordinary_rtp() {
        // A promoted plain relay with dtmf_blocked drops the verbatim forward of the leg's
        // telephone-event PT (still emitting the event) but forwards ordinary RTP untouched.
        let mut call = relay_call();
        assert!(call.is_relay_only());
        call.set_dtmf_blocked(true, true); // block A's DTMF toward B

        // Ordinary audio RTP (PT 0) still relays byte-for-byte.
        let audio = ulaw_rtp(1, 0xAB);
        let mut out = Vec::new();
        let mut events = Vec::new();
        call.process(&rx(1, A_ADDR, audio.clone()), &mut out, &mut events);
        assert_eq!(out.len(), 1, "ordinary RTP still forwarded verbatim");
        assert_eq!(&out[0].data[..], &audio[..], "forwarded byte-for-byte");
        assert!(events.is_empty(), "no DTMF event for ordinary audio");

        // A telephone-event on PT 101 is dropped (not forwarded) but the event fires.
        out.clear();
        events.clear();
        call.process(
            &rx(1, A_ADDR, telephone_event_rtp(2, 16000, true, true)),
            &mut out,
            &mut events,
        );
        assert!(
            out.is_empty(),
            "telephone-event dropped on the blocked relay leg"
        );
        assert_eq!(
            events.len(),
            1,
            "DTMF still detected + emitted on the relay path"
        );

        // Unblock: a fresh telephone-event (new RTP timestamp) is forwarded verbatim again.
        call.set_dtmf_blocked(true, false);
        out.clear();
        events.clear();
        let event = telephone_event_rtp(3, 17600, true, true);
        call.process(&rx(1, A_ADDR, event.clone()), &mut out, &mut events);
        assert_eq!(
            out.len(),
            1,
            "telephone-event forwarded again after unblock"
        );
        assert_eq!(
            &out[0].data[..],
            &event[..],
            "forwarded byte-for-byte after unblock"
        );
    }

    #[test]
    fn a_fork_does_not_disturb_dtmf_extraction() {
        use siphon_rtp_media::fork::RtpForkSink;

        // A telephone-event packet is handled out of band (no decode), so the fork sees nothing, and
        // the DTMF event + repacketization are unchanged with a fork attached (regression guard).
        let mut call = ulaw_alaw_call();
        let (fork_tx, fork_rx) = flume::bounded(8);
        call.add_fork(
            true,
            Box::new(RtpForkSink::new(Box::new(G711::ulaw()), fork_tx, 9, 0)),
        );

        let event_payload = [5u8, 0x80 | 10, 0x03, 0x20];
        let header = RtpHeader {
            marker: true,
            payload_type: 101,
            sequence: 1,
            timestamp: 16000,
            ssrc: 0x1111_2222,
        };
        let mut buffer = vec![0u8; 16];
        let len = write_packet(&header, &event_payload, &mut buffer).expect("write");
        buffer.truncate(len);

        let mut out = Vec::new();
        let mut events = Vec::new();
        call.process(&rx(1, A_ADDR, buffer), &mut out, &mut events);
        assert_eq!(events.len(), 1, "DTMF still extracted with a fork attached");
        assert_eq!(out.len(), 1, "telephone-event still repacketized");
        assert!(
            fork_rx.try_recv().is_err(),
            "the fork only sees decoded audio, not DTMF"
        );
    }

    fn tee(subscriber: u64, srs: &str) -> RawTee {
        RawTee {
            subscriber_endpoint: endpoint(subscriber),
            srs_dst: addr(srs),
        }
    }

    #[test]
    fn raw_tee_copies_leg_a_original_rtp_byte_for_byte_alongside_transcode() {
        // SIPREC raw tee: leg A's ORIGINAL ingress RTP is copied verbatim to the subscriber while the
        // A→B transcode (µ-law → A-law) continues. No re-encode — the SRS sees exactly what A sent.
        let mut call = ulaw_alaw_call();
        call.add_raw_tee(true, tee(99, "127.0.0.9:7000"));
        assert_eq!(call.raw_tee_count(true), 1);

        let original = ulaw_rtp(100, 0x40);
        let mut out = Vec::new();
        let mut events = Vec::new();
        call.process(&rx(1, A_ADDR, original.clone()), &mut out, &mut events);

        // Two outbound: the raw tee (emitted first) and the transcoded packet toward B.
        assert_eq!(out.len(), 2, "one raw tee + one transcoded egress");
        let teed = out
            .iter()
            .find(|o| o.endpoint == endpoint(99))
            .expect("tee outbound");
        assert_eq!(teed.dst, addr("127.0.0.9:7000"), "tee goes to the SRS");
        assert_eq!(
            &teed.data[..],
            &original[..],
            "SRS receives A's ORIGINAL RTP byte-for-byte"
        );
        let to_b = out
            .iter()
            .find(|o| o.endpoint == endpoint(2))
            .expect("transcoded egress");
        let parsed = RtpPacket::parse(&to_b.data).expect("parse");
        assert_eq!(
            parsed.payload_type, 8,
            "B still gets A-law (genuinely transcoded)"
        );
    }

    #[test]
    fn raw_tee_tees_rtcp_and_dtmf_verbatim_too() {
        // The raw tee copies whatever arrives — RTP, RTCP, telephone-event — so the SRS records the
        // leg's actual media stream untouched (RFC 7866 §6).
        let mut call = ulaw_alaw_call();
        call.add_raw_tee(true, tee(99, "127.0.0.9:7000"));

        // An RTCP Sender Report on leg A.
        let rtcp = vec![0x80u8, 200, 0x00, 0x06, 0xDE, 0xAD, 0xBE, 0xEF];
        let mut out = Vec::new();
        call.process(&rx(1, A_ADDR, rtcp.clone()), &mut out, &mut Vec::new());
        let teed = out
            .iter()
            .find(|o| o.endpoint == endpoint(99))
            .expect("tee");
        assert_eq!(&teed.data[..], &rtcp[..], "RTCP tee'd verbatim");
    }

    #[test]
    fn remove_raw_tee_stops_only_the_named_subscriber() {
        // Two subscribers tap leg A; removing one leaves the other intact (MPTY / multi-SRS).
        let mut call = ulaw_alaw_call();
        call.add_raw_tee(true, tee(91, "127.0.0.9:7000"));
        call.add_raw_tee(true, tee(92, "127.0.0.9:8000"));
        assert_eq!(call.raw_tee_count(true), 2);

        call.remove_raw_tee(true, endpoint(91));
        assert_eq!(call.raw_tee_count(true), 1);

        let mut out = Vec::new();
        call.process(&rx(1, A_ADDR, ulaw_rtp(1, 0x40)), &mut out, &mut Vec::new());
        assert!(
            out.iter().all(|o| o.endpoint != endpoint(91)),
            "removed subscriber gets nothing"
        );
        assert!(
            out.iter().any(|o| o.endpoint == endpoint(92)),
            "the other subscriber still tee'd"
        );
    }

    /// A relay-only call (a promoted passthrough leg): both directions forward verbatim, no codecs.
    pub(crate) fn relay_call() -> MediaCall {
        relay_call_on(CodecSpec::new(0, "PCMU", 8000, 1, 20))
    }

    /// A relay-only call whose legs both negotiated `codec`, which the sinks decode.
    fn relay_call_on(codec: CodecSpec) -> MediaCall {
        let a_to_b = RelayConfig {
            ingress_endpoint: endpoint(1),
            accepted_source: SourceFilter::Exact(addr(A_ADDR).ip()),
            egress_endpoint: endpoint(2),
            egress_dst: addr(B_ADDR),
            telephone_event: Some(101),
            tap_codec: Some(codec.clone()),
            payload_type_map: Vec::new(),
        };
        let b_to_a = RelayConfig {
            ingress_endpoint: endpoint(2),
            accepted_source: SourceFilter::Exact(addr(B_ADDR).ip()),
            egress_endpoint: endpoint(1),
            egress_dst: addr(A_ADDR),
            telephone_event: Some(101),
            tap_codec: Some(codec),
            payload_type_map: Vec::new(),
        };
        MediaCall::new_relay("relay", "tag-a", Some("tag-b".into()), a_to_b, b_to_a, true)
    }

    /// What a sink was given: decoded frames (their lengths and whether any sample was not zero)
    /// and frames it was told it missed.
    #[derive(Default)]
    struct SinkLog {
        frames: Vec<(usize, bool)>,
        undecodable: u64,
    }

    struct LoggingSink(Arc<Mutex<SinkLog>>);

    impl MediaSink for LoggingSink {
        fn write_pcm(&mut self, pcm: &[i16]) {
            let mut log = self.0.lock().expect("sink log");
            log.frames
                .push((pcm.len(), pcm.iter().any(|&sample| sample != 0)));
        }
        fn frame_undecodable(&mut self) {
            self.0.lock().expect("sink log").undecodable += 1;
        }
    }

    fn logging_sink() -> (Box<dyn MediaSink>, Arc<Mutex<SinkLog>>) {
        let log = Arc::new(Mutex::new(SinkLog::default()));
        (Box::new(LoggingSink(log.clone())), log)
    }

    /// An RTP packet from A with `payload` under `payload_type`.
    fn rtp_with(payload_type: u8, sequence: u16, payload: &[u8]) -> Vec<u8> {
        let header = RtpHeader {
            marker: false,
            payload_type,
            sequence,
            timestamp: u32::from(sequence) * 160,
            ssrc: 0x0C0C_0C0C,
        };
        let mut buffer = vec![0u8; 12 + payload.len()];
        let len = write_packet(&header, payload, &mut buffer).expect("write");
        buffer.truncate(len);
        buffer
    }

    #[test]
    fn a_relay_with_a_sink_forwards_a_frame_its_sink_cannot_decode() {
        // GSM 06.10 frames are 33 octets (RFC 3551 §4.5.8). A 32-octet payload is not one: the sink
        // is told it missed a frame, and the far party still gets the packet as A sent it.
        let mut call = relay_call_on(CodecSpec::new(3, "GSM", 8000, 1, 20));
        let (sink, log) = logging_sink();
        call.add_fork(true, sink);
        let mut good = [0u8; 33];
        good[0] = 0xD0;
        for (sequence, payload) in [(1u16, &good[..]), (2, &[0xD0; 32][..]), (3, &good[..])] {
            let packet = rtp_with(3, sequence, payload);
            let mut out = Vec::new();
            call.process(&rx(1, A_ADDR, packet.clone()), &mut out, &mut Vec::new());
            assert_eq!(out.len(), 1, "packet {sequence} forwarded");
            assert_eq!(&out[0].data[..], &packet[..], "packet {sequence} verbatim");
        }
        let log = log.lock().expect("sink log");
        assert_eq!(
            log.frames.len(),
            2,
            "both decodable frames reached the sink"
        );
        assert!(log.frames.iter().all(|(samples, _)| *samples == 160));
        assert_eq!(log.undecodable, 1);
        assert_eq!(call.a_to_b.tap.as_ref().map(|tap| tap.undecodable), Some(1));
    }

    #[test]
    fn a_relay_sink_hears_the_decoded_leg_and_the_egress_tap_hears_the_same() {
        let mut call = relay_call();
        let (fork, fork_log) = logging_sink();
        let (egress, egress_log) = logging_sink();
        call.add_fork(true, fork);
        // What B hears on a relay is what A sent.
        call.add_egress_fork(false, egress);
        let packet = ulaw_rtp(4, 0x10);
        let mut out = Vec::new();
        call.process(&rx(1, A_ADDR, packet.clone()), &mut out, &mut Vec::new());
        assert_eq!(&out[0].data[..], &packet[..]);
        for log in [fork_log, egress_log] {
            let log = log.lock().expect("sink log");
            assert_eq!(log.frames, vec![(160, true)]);
            assert_eq!(log.undecodable, 0);
        }
    }

    #[test]
    fn a_relay_sink_is_not_fed_telephone_events_or_rtcp() {
        let mut call = relay_call();
        let (sink, log) = logging_sink();
        call.add_fork(true, sink);
        let event = rtp_with(101, 9, &[1, 0x0A, 0x00, 0xA0]);
        let rtcp = vec![0x80, 200, 0x00, 0x01, 0x12, 0x34, 0x56, 0x78];
        for datagram in [event, rtcp] {
            let mut out = Vec::new();
            call.process(&rx(1, A_ADDR, datagram.clone()), &mut out, &mut Vec::new());
            assert_eq!(&out[0].data[..], &datagram[..], "relayed untouched");
        }
        let log = log.lock().expect("sink log");
        assert!(log.frames.is_empty(), "nothing but the audio PT is decoded");
        assert_eq!(log.undecodable, 0, "nor counted as undecodable");
    }

    #[test]
    fn a_relay_without_a_sink_runs_no_codec() {
        // A relay promoted for a raw tee, a pcap or an X3 tap never builds a decoder.
        let mut call = relay_call();
        call.process(
            &rx(1, A_ADDR, ulaw_rtp(1, 0x10)),
            &mut Vec::new(),
            &mut Vec::new(),
        );
        assert!(call
            .a_to_b
            .tap
            .as_ref()
            .is_some_and(|tap| tap.decoder.is_none()));
    }

    #[test]
    fn taking_the_attachments_leaves_a_bare_relay_and_hands_over_each_one() {
        let mut call = relay_call();
        let (fork, _) = logging_sink();
        let (egress, _) = logging_sink();
        call.add_fork(false, fork);
        call.add_egress_fork(true, egress);
        call.set_dtmf_blocked(true, true);
        let (sender, _capture) = flume::bounded(4);
        call.start_recording(PcapCapture {
            sender,
            a_local: addr(A_ADDR),
            b_local: addr(B_ADDR),
        });
        let taken = call.take_attachments();
        assert_eq!(taken.forks[0].len(), 0);
        assert_eq!(taken.forks[1].len(), 1, "leg B's fork");
        assert_eq!(taken.egress_taps[0].len(), 1, "the tap on what A hears");
        assert_eq!(taken.egress_taps[1].len(), 0);
        assert_eq!(taken.dtmf_blocked, [true, false]);
        assert!(taken.capture.is_some());
        assert_eq!(call.fork_count(false), 0);
        assert!(!call.is_recording());
    }

    #[test]
    fn relay_only_forwards_ingress_verbatim_to_the_peer() {
        // A promoted passthrough relay forwards the ingress RTP byte-for-byte to the peer (no encode).
        let mut call = relay_call();
        assert!(call.is_relay_only());
        let original = ulaw_rtp(7, 0xAB);
        let mut out = Vec::new();
        call.process(&rx(1, A_ADDR, original.clone()), &mut out, &mut Vec::new());
        assert_eq!(out.len(), 1, "one verbatim forward toward B");
        assert_eq!(out[0].endpoint, endpoint(2), "forwarded out B's socket");
        assert_eq!(out[0].dst, addr(B_ADDR));
        assert_eq!(&out[0].data[..], &original[..], "forwarded byte-for-byte");
    }

    #[test]
    fn a_relay_carries_each_direction_on_the_number_its_receiver_expects() {
        // RFC 3264 §8.3.2: A's 101 is B's 96. The marker bit stays the sender's, and a number the map
        // does not hold (the audio) crosses as it came.
        let mut call = relay_call();
        call.set_payload_type_map(vec![(101, 96)], vec![(96, 101)]);
        let mut event = ulaw_rtp(7, 0xAB);
        event[1] = 0x80 | 101;
        let mut out = Vec::new();
        call.process(&rx(1, A_ADDR, event.clone()), &mut out, &mut Vec::new());
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0].data[1],
            0x80 | 96,
            "B receives its own number, marker kept"
        );
        assert_eq!(&out[0].data[2..], &event[2..], "nothing else changes");

        let mut back = ulaw_rtp(8, 0xCD);
        back[1] = 96;
        let mut out = Vec::new();
        call.process(&rx(2, B_ADDR, back), &mut out, &mut Vec::new());
        assert_eq!(out[0].data[1], 101, "A receives its own number");

        let audio = ulaw_rtp(9, 0xEF);
        let mut out = Vec::new();
        call.process(&rx(1, A_ADDR, audio.clone()), &mut out, &mut Vec::new());
        assert_eq!(
            &out[0].data[..],
            &audio[..],
            "an unmapped number is untouched"
        );
    }

    /// Build a redirected datagram with an explicit arrival time (the capture timestamp).
    fn rx_at(endpoint_id: u64, source: &str, arrival: u64, data: Vec<u8>) -> RxPacket {
        RxPacket {
            endpoint: endpoint(endpoint_id),
            source: addr(source),
            arrival,
            data: Bytes::from(data),
        }
    }

    #[test]
    fn recording_captures_accepted_ingress_on_both_legs_with_the_5_tuple() {
        let mut call = relay_call();
        let (sender, sink) = flume::bounded(16);
        call.start_recording(PcapCapture {
            sender,
            a_local: addr("127.0.0.1:10000"),
            b_local: addr("127.0.0.1:10002"),
        });
        assert!(call.is_recording());

        // A→B accepted packet: captured with A's observed source, leg A's engine-local destination,
        // the verbatim RTP bytes, and the arrival timestamp.
        let a_packet = ulaw_rtp(1, 0x40);
        call.process(
            &rx_at(1, A_ADDR, 123, a_packet.clone()),
            &mut Vec::new(),
            &mut Vec::new(),
        );
        let captured = sink.try_recv().expect("A→B datagram captured");
        assert_eq!(
            captured.source,
            addr(A_ADDR),
            "captured source = A's observed addr"
        );
        assert_eq!(
            captured.destination,
            addr("127.0.0.1:10000"),
            "captured destination = leg A's engine-local addr"
        );
        assert_eq!(
            &captured.payload[..],
            &a_packet[..],
            "RTP captured byte-for-byte"
        );
        assert_eq!(
            captured.timestamp_micros, 123,
            "arrival timestamp propagated"
        );

        // B→A accepted packet is captured with leg B's local address.
        let b_packet = alaw_rtp(1, 0x55);
        call.process(
            &rx_at(2, B_ADDR, 456, b_packet.clone()),
            &mut Vec::new(),
            &mut Vec::new(),
        );
        let captured = sink.try_recv().expect("B→A datagram captured");
        assert_eq!(
            captured.destination,
            addr("127.0.0.1:10002"),
            "captured destination = leg B's engine-local addr"
        );
        assert_eq!(captured.timestamp_micros, 456);

        // An off-source packet is gated out *before* capture — the recording never sees it.
        call.process(
            &rx_at(1, "127.0.0.99:5000", 789, ulaw_rtp(2, 0xFF)),
            &mut Vec::new(),
            &mut Vec::new(),
        );
        assert!(
            sink.try_recv().is_err(),
            "off-source packet is gated before capture"
        );

        // After stop_recording, nothing more is captured.
        call.stop_recording();
        assert!(!call.is_recording());
        call.process(
            &rx_at(1, A_ADDR, 1000, ulaw_rtp(3, 0x41)),
            &mut Vec::new(),
            &mut Vec::new(),
        );
        assert!(sink.try_recv().is_err(), "no capture after stop_recording");
    }

    #[test]
    fn relay_only_gates_off_source_and_tees_to_the_srs() {
        let mut call = relay_call();
        call.add_raw_tee(true, tee(99, "127.0.0.9:7000"));

        // Off-source packet on leg A is gated out (RTPBleed defence) — no forward, no tee.
        let mut out = Vec::new();
        call.process(
            &rx(1, "127.0.0.99:5000", ulaw_rtp(1, 0xFF)),
            &mut out,
            &mut Vec::new(),
        );
        assert!(
            out.is_empty(),
            "off-source packet dropped before forward or tee"
        );

        // A signalled packet forwards to B AND tees to the SRS.
        let original = ulaw_rtp(2, 0x40);
        out.clear();
        call.process(&rx(1, A_ADDR, original.clone()), &mut out, &mut Vec::new());
        let to_b = out
            .iter()
            .find(|o| o.endpoint == endpoint(2))
            .expect("relay to B");
        assert_eq!(&to_b.data[..], &original[..], "relayed verbatim to B");
        let teed = out
            .iter()
            .find(|o| o.endpoint == endpoint(99))
            .expect("tee to SRS");
        assert_eq!(&teed.data[..], &original[..], "tee'd verbatim to the SRS");
    }

    #[test]
    fn relay_only_latches_the_observed_source_for_the_reverse_direction() {
        // B replies from an unexpected port (symmetric NAT); the A→B direction latches it.
        let mut call = relay_call();
        let observed = "127.0.0.3:55555";
        let mut out = Vec::new();
        call.process(
            &rx(2, observed, alaw_rtp(1, 0x55)),
            &mut out,
            &mut Vec::new(),
        );
        out.clear();
        call.process(&rx(1, A_ADDR, ulaw_rtp(1, 0xFF)), &mut out, &mut Vec::new());
        assert_eq!(
            out[0].dst,
            addr(observed),
            "A→B latched to B's observed source"
        );
    }

    #[test]
    fn relay_only_block_suppresses_the_forward_but_still_tees() {
        // Block on a promoted relay suppresses the peer forward; the SRS still records the held leg.
        let mut call = relay_call();
        call.add_raw_tee(true, tee(99, "127.0.0.9:7000"));
        call.set_blocked(true);
        let mut out = Vec::new();
        call.process(&rx(1, A_ADDR, ulaw_rtp(1, 0xFF)), &mut out, &mut Vec::new());
        assert!(
            out.iter().all(|o| o.endpoint != endpoint(2)),
            "blocked: no forward to B"
        );
        assert!(
            out.iter().any(|o| o.endpoint == endpoint(99)),
            "but the SRS still gets the media"
        );
    }

    /// An L16↔L16 (lossless) 8 kHz call with noise suppression on the A→B direction only, so an
    /// NS-off run is an exact passthrough and the egress energy comparison isolates the suppressor.
    fn ns_l16_call(noise_suppression: bool) -> MediaCall {
        let a_to_b = DirectionConfig {
            ingress_endpoint: endpoint(1),
            accepted_source: SourceFilter::Exact(addr(A_ADDR).ip()),
            egress_endpoint: endpoint(2),
            egress_dst: addr(B_ADDR),
            decoder: Box::new(L16::new(8000, 20)),
            encoder: Box::new(L16::new(8000, 20)),
            egress_ssrc: 0xB000_0002,
            egress_payload_type: 11,
            telephone_event_in: None,
            comfort_noise_in: None,
            telephone_event_out: None,
            noise_suppression,
            echo: EchoProfile::default(),
            beep_detection: false,
            beep_cadence_guard_ms: None,
            produce_echo_reference: false,
            ingress_mos_codec: siphon_rtp_hep::mos::Codec::G711,
            ingress_codec: None,
        };
        let b_to_a = DirectionConfig {
            ingress_endpoint: endpoint(2),
            accepted_source: SourceFilter::Exact(addr(B_ADDR).ip()),
            egress_endpoint: endpoint(1),
            egress_dst: addr(A_ADDR),
            decoder: Box::new(L16::new(8000, 20)),
            encoder: Box::new(L16::new(8000, 20)),
            egress_ssrc: 0xA000_0002,
            egress_payload_type: 11,
            telephone_event_in: None,
            comfort_noise_in: None,
            telephone_event_out: None,
            noise_suppression: false,
            echo: EchoProfile::default(),
            beep_detection: false,
            beep_cadence_guard_ms: None,
            produce_echo_reference: false,
            ingress_mos_codec: siphon_rtp_hep::mos::Codec::G711,
            ingress_codec: None,
        };
        MediaCall::new("ns-call", "a", None, a_to_b, b_to_a, false)
    }

    /// An L16 RTP packet (PT 11) carrying one 20 ms PCM frame.
    fn l16_rtp(sequence: u16, pcm: &[i16]) -> Vec<u8> {
        use siphon_rtp_codec::Encoder as _;
        let mut encoder = L16::new(8000, 20);
        let mut payload = [0u8; MAX_RTP];
        let payload_len = encoder.encode(pcm, &mut payload).expect("encode L16");
        let header = RtpHeader {
            marker: false,
            payload_type: 11,
            sequence,
            timestamp: u32::from(sequence) * 160,
            ssrc: 0x1234_5678,
        };
        let mut buffer = vec![0u8; 12 + payload_len];
        let written = write_packet(&header, &payload[..payload_len], &mut buffer).expect("write");
        buffer.truncate(written);
        buffer
    }

    #[test]
    fn noise_suppression_attenuates_noise_through_the_media_path() {
        use siphon_rtp_codec::Decoder as _;

        // Deterministic white-noise PCM frames (160 samples @ 8 kHz), identical for both runs.
        let mut state = 0x1234_5678u32;
        let mut noise_sample = || {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            (((state >> 8) as f32 / (1u32 << 24) as f32) - 0.5) * 2.0 * 2000.0
        };
        let frame_count = 200usize;
        let frames: Vec<Vec<i16>> = (0..frame_count)
            .map(|_| (0..160).map(|_| noise_sample() as i16).collect())
            .collect();

        // Total decoded egress energy toward B over the converged region (past the WOLA startup).
        let egress_energy = |noise_suppression: bool| -> f64 {
            let mut call = ns_l16_call(noise_suppression);
            let mut decoder = L16::new(8000, 20);
            let mut energy = 0.0f64;
            for (index, frame) in frames.iter().enumerate() {
                let mut out = Vec::new();
                let mut events = Vec::new();
                call.process(
                    &rx(1, A_ADDR, l16_rtp(index as u16, frame)),
                    &mut out,
                    &mut events,
                );
                if index < 30 {
                    continue; // let the suppressor's noise floor and WOLA converge first
                }
                for datagram in &out {
                    if datagram.endpoint != endpoint(2) {
                        continue;
                    }
                    let packet = RtpPacket::parse(&datagram.data).expect("parse egress");
                    let mut pcm = [0i16; MAX_PCM];
                    let count = decoder
                        .decode(packet.payload, &mut pcm)
                        .expect("decode egress");
                    energy += pcm[..count]
                        .iter()
                        .map(|&sample| f64::from(sample) * f64::from(sample))
                        .sum::<f64>();
                }
            }
            energy
        };

        let off = egress_energy(false);
        let on = egress_energy(true);
        assert!(off > 0.0, "sanity: NS-off passes the noise through");
        // The suppressor removes the bulk of stationary noise on the converged region.
        assert!(
            on < 0.7 * off,
            "noise suppression must attenuate through the pipeline: on {on:.3e} vs off {off:.3e}"
        );
    }

    /// An L16 ↔ L16 (lossless linear-PCM) transcoding call for the ERLE measurement. When `aec` is set,
    /// **only the A→B direction cancels** (A's uplink echo), reading the B→A egress toward A as its
    /// reference; the B→A direction merely *produces* that reference ring (it does not cancel). Driving
    /// a single direction's canceller isolates the cross-direction reference path under test from the
    /// artificial feedback a symmetric echo-only bench would create (in a real call the two references
    /// are different, uncorrelated talkers). L16 makes the decode → re-encode round-trip bit-exact, so
    /// the measured A→B egress is the canceller's true residual — no codec quantization masking the ERLE.
    fn aec_l16_call(aec: bool) -> MediaCall {
        aec_l16_call_with_window(aec, None)
    }

    /// [`aec_l16_call`] with an explicit per-leg search window — the `echo_delay_search_ms` override,
    /// carried the whole way through `DirectionConfig` → `Direction::new` → `build_echo_canceller`.
    fn aec_l16_call_with_window(aec: bool, search_ms: Option<u32>) -> MediaCall {
        let direction = |ingress: u64,
                         src: &str,
                         egress: u64,
                         dst: &str,
                         ssrc: u32,
                         cancel: bool,
                         produce: bool| DirectionConfig {
            ingress_endpoint: endpoint(ingress),
            accepted_source: SourceFilter::Exact(addr(src).ip()),
            egress_endpoint: endpoint(egress),
            egress_dst: addr(dst),
            decoder: Box::new(L16::new(8000, 20)),
            encoder: Box::new(L16::new(8000, 20)),
            egress_ssrc: ssrc,
            egress_payload_type: 11,
            telephone_event_in: None,
            comfort_noise_in: None,
            telephone_event_out: None,
            noise_suppression: false,
            echo: EchoProfile {
                enabled: cancel,
                delay_search_ms: search_ms,
                ..EchoProfile::default()
            },
            beep_detection: false,
            beep_cadence_guard_ms: None,
            produce_echo_reference: produce,
            ingress_mos_codec: siphon_rtp_hep::mos::Codec::G711,
            ingress_codec: None,
        };
        MediaCall::new(
            "aec-call",
            "a",
            Some("b".into()),
            // A→B cancels A's uplink; B→A produces the reference toward A but does not cancel.
            direction(1, A_ADDR, 2, B_ADDR, 0xB000_0003, aec, false),
            direction(2, B_ADDR, 1, A_ADDR, 0xA000_0003, false, aec),
            true,
        )
    }

    /// The reported defect, reproduced through the real datapath rather than in the DSP crate: an
    /// echo returning from a relay-length path (300 ms — a handset behind a mobile network and a
    /// carrier, where the media path is in the loop twice) is **not cancelled** at the default
    /// window, and **is** cancelled once the leg asks for a wider one.
    ///
    /// This is the end-to-end proof that `echo_delay_search_ms` is connected to real behaviour and
    /// not just accepted: the same call, the same audio, the same everything except one profile
    /// field, and the residual energy has to move. It also pins the shape of the failure — the
    /// too-narrow run must still *run*, producing egress with the echo intact, because a canceller
    /// that quietly does nothing is precisely what this reports.
    #[test]
    fn a_relay_length_echo_needs_a_widened_search_window_to_be_cancelled() {
        const FRAMES: usize = 700;
        const FRAME: usize = 160; // 20 ms @ 8 kHz
                                  // 300 ms @ 8 kHz: outside the 256 ms default, inside a 512 ms window.
        const DELAY: usize = 2_400;
        const RIR: [f32; 7] = [0.20, 0.0, -0.10, 0.0, 0.05, 0.0, -0.025];

        let mut state = 0x0EC0_5150u32;
        let mut noise = || {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            ((state >> 8) as f32 / (1u32 << 23) as f32 - 1.0) * 6000.0
        };
        let total = FRAMES * FRAME;
        let far: Vec<i16> = (0..total).map(|_| noise() as i16).collect();
        let echo: Vec<i16> = (0..total)
            .map(|index| {
                let mut accumulator = 0.0f32;
                for (tap_index, &tap) in RIR.iter().enumerate() {
                    if let Some(source) = index.checked_sub(DELAY + tap_index) {
                        accumulator += tap * f32::from(far[source]);
                    }
                }
                accumulator.round().clamp(-32768.0, 32767.0) as i16
            })
            .collect();

        // Residual energy on the A→B egress over the converged tail, for one search window.
        let residual_energy = |search_ms: Option<u32>| -> f64 {
            let mut call = aec_l16_call_with_window(true, search_ms);
            let mut decoder = L16::new(8000, 20);
            let mut out = Vec::new();
            let mut events = Vec::new();
            let mut energy = 0.0f64;
            for frame in 0..FRAMES {
                let window = frame * FRAME..(frame + 1) * FRAME;
                out.clear();
                events.clear();
                call.process(
                    &rx(2, B_ADDR, l16_rtp(frame as u16, &far[window.clone()])),
                    &mut out,
                    &mut events,
                );
                out.clear();
                events.clear();
                call.process(
                    &rx(1, A_ADDR, l16_rtp(frame as u16, &echo[window.clone()])),
                    &mut out,
                    &mut events,
                );
                // The wide window needs three 8192-sample blocks before it even locks, so the
                // lead-in has to outlast that before either run is measured.
                if frame < FRAMES * 3 / 4 {
                    continue;
                }
                for datagram in &out {
                    if datagram.endpoint != endpoint(2) {
                        continue;
                    }
                    let packet = RtpPacket::parse(&datagram.data).expect("parse egress");
                    let mut pcm = [0i16; MAX_PCM];
                    let count = decoder
                        .decode(packet.payload, &mut pcm)
                        .expect("decode egress");
                    energy += pcm[..count]
                        .iter()
                        .map(|&sample| f64::from(sample) * f64::from(sample))
                        .sum::<f64>();
                }
            }
            energy
        };

        let narrow = residual_energy(None); // the 256 ms default: echo is outside it
        let wide = residual_energy(Some(512)); // widened for the relay path
        let erle_db = 10.0 * (narrow / wide).log10();
        if std::env::var_os("DUMP_GOLDEN").is_some() {
            eprintln!(
                "relay echo residual: default {narrow:.3e}, widened {wide:.3e} ({erle_db:.1} dB)"
            );
        }

        assert!(
            narrow > 0.0,
            "sanity: the too-narrow run must still relay — a canceller that finds nothing keeps \
             passing the echo through, which is the whole reason this was invisible"
        );
        assert!(
            erle_db >= 15.0,
            "widening the search window must actually cancel the relay-length echo: {erle_db:.1} dB \
             (default residual {narrow:.3e}, widened {wide:.3e})"
        );
    }

    /// The default search window, stated as a duration and checked at both media rates — because the
    /// thing that made this a defect is that the underlying cap is a *sample* count, so a constant
    /// that reads as "the same everywhere" was silently worth half as much at 16 kHz.
    #[test]
    fn the_default_search_window_is_the_same_duration_at_both_media_rates() {
        for rate in [8_000u32, 16_000] {
            let canceller = build_echo_canceller(
                rate,
                EchoProfile {
                    enabled: true,
                    ..EchoProfile::default()
                },
            )
            .expect("supported media rate");
            let range = canceller
                .delay_search_range()
                .expect("the engine always builds with automatic estimation");
            assert_eq!(
                range as u32,
                rate * AEC_DELAY_SEARCH_MILLIS / 1000,
                "{rate} Hz must search the default window"
            );
        }
    }

    /// A per-leg override reaches the estimator, and one the rate cannot express is **clamped rather
    /// than refused**. The clamp is the load-bearing half: rejecting it here would leave the leg with
    /// no canceller at all, which is worse than a shorter window and is precisely the silent
    /// do-nothing this whole change exists to remove.
    #[test]
    fn a_per_leg_search_window_override_is_applied_and_clamped_never_dropped() {
        // Widened for a relay path: honoured exactly.
        let wide = build_echo_canceller(
            8_000,
            EchoProfile {
                enabled: true,
                delay_search_ms: Some(512),
                ..EchoProfile::default()
            },
        )
        .expect("built");
        assert_eq!(wide.delay_search_range(), Some(4_096));

        // Narrowed for a LAN leg that should not pay for reach it cannot use.
        let narrow = build_echo_canceller(
            16_000,
            EchoProfile {
                enabled: true,
                delay_search_ms: Some(64),
                ..EchoProfile::default()
            },
        )
        .expect("built");
        assert_eq!(narrow.delay_search_range(), Some(1_024));

        // 1000 ms is inside the control-plane bounds but past what 16 kHz can express in the
        // estimator's sample cap. The canceller must still exist, clamped to the reachable window.
        let clamped = build_echo_canceller(
            16_000,
            EchoProfile {
                enabled: true,
                delay_search_ms: Some(AEC_DELAY_SEARCH_MILLIS_MAX),
                ..EchoProfile::default()
            },
        )
        .expect("a request the rate cannot reach must still yield a canceller");
        assert_eq!(
            clamped.delay_search_range(),
            Some(EchoCanceller::MAX_DELAY_SEARCH_SAMPLES),
            "clamped to the cap, not dropped"
        );
        // The same request at 8 kHz needs only 8000 samples, so it is honoured exactly. The
        // rate-dependent ceiling has not gone away — it cannot, the cap is a sample count — it has
        // moved out past the whole useful range: at 16 kHz everything up to 512 ms is now reachable,
        // where before the cap bit at 256 ms, which is inside the range a relayed call needs.
        let unclamped = build_echo_canceller(
            8_000,
            EchoProfile {
                enabled: true,
                delay_search_ms: Some(AEC_DELAY_SEARCH_MILLIS_MAX),
                ..EchoProfile::default()
            },
        )
        .expect("built");
        assert_eq!(unclamped.delay_search_range(), Some(8_000));
        assert_eq!(
            build_echo_canceller(
                16_000,
                EchoProfile {
                    enabled: true,
                    delay_search_ms: Some(512),
                    ..EchoProfile::default()
                }
            )
            .expect("built")
            .delay_search_range(),
            Some(8_192),
            "512 ms at 16 kHz is exactly the cap and must not clamp"
        );
    }

    /// The control-plane bounds. Rejected rather than clamped, because a value outside them is a
    /// controller mistake it can see and fix, and quietly substituting a different window would have
    /// it configuring one thing and running another.
    #[test]
    fn an_out_of_range_search_window_is_refused_at_the_control_plane() {
        let ok = |value: Option<u32>| {
            validate_echo_delay_search_ms(&ProfileFlags {
                echo_delay_search_ms: value,
                ..ProfileFlags::default()
            })
        };
        assert!(ok(None).is_ok(), "unset keeps the engine default");
        assert!(ok(Some(AEC_DELAY_SEARCH_MILLIS_MIN)).is_ok());
        assert!(ok(Some(AEC_DELAY_SEARCH_MILLIS)).is_ok());
        assert!(ok(Some(AEC_DELAY_SEARCH_MILLIS_MAX)).is_ok());

        for bad in [
            0,
            AEC_DELAY_SEARCH_MILLIS_MIN - 1,
            AEC_DELAY_SEARCH_MILLIS_MAX + 1,
            60_000,
        ] {
            let error = ok(Some(bad)).expect_err("{bad} ms must be refused");
            assert!(
                error.contains("echo-delay-search-range"),
                "the reason must be greppable, got {error}"
            );
            assert!(
                error.contains(&bad.to_string()),
                "the reason must name the offending value, got {error}"
            );
        }
    }

    /// Long-tail mode builds a different canceller, not a differently-configured one: no estimator at
    /// all, and a filter sized to span the whole path. The absence of the estimator is the property
    /// worth pinning — it is what removes the lock-on-noise failure, and it is also why such a leg
    /// reports no delay lock, which the build line has to say out loud.
    #[test]
    fn long_tail_mode_builds_a_canceller_with_no_estimator_and_a_path_length_tail() {
        let long_tail = |rate: u32, millis: Option<u32>| {
            build_echo_canceller(
                rate,
                EchoProfile {
                    enabled: true,
                    delay_search_ms: millis,
                    long_tail: true,
                    ..EchoProfile::default()
                },
            )
            .expect("built")
        };

        // Unset takes the long-tail default, which is a *tail* and not a search window.
        let default = long_tail(8_000, None);
        assert!(!default.delay_estimation_enabled());
        assert_eq!(default.delay_search_range(), None);
        assert_eq!(
            default.tail_samples(),
            (8_000 * AEC_LONG_TAIL_MILLIS / 1000) as usize
        );

        // Asked for explicitly, at both media rates: the same milliseconds, different taps.
        assert_eq!(long_tail(8_000, Some(512)).tail_samples(), 4_096);
        assert_eq!(long_tail(16_000, Some(512)).tail_samples(), 8_192);

        // The estimating build is unchanged and still has its estimator — the two postures are
        // genuinely different objects, not one with a flag flipped.
        let estimating = build_echo_canceller(
            8_000,
            EchoProfile {
                enabled: true,
                ..EchoProfile::default()
            },
        )
        .expect("built");
        assert!(estimating.delay_estimation_enabled());
        assert_eq!(
            estimating.tail_samples(),
            (8_000 * AEC_TAIL_MILLIS / 1000) as usize,
            "the estimating build keeps the short residual tail — the estimator removes the bulk"
        );
    }

    /// The post-filter is chained when asked for, and — the part that matters — its absence at an
    /// unsupported rate costs the *post-filter* and not the canceller. Losing an improvement to echo
    /// control is a quality regression; losing echo control is the bug this whole path is about.
    #[test]
    fn residual_suppression_is_chained_when_asked_and_never_costs_the_canceller() {
        let with_residual = |rate: u32| {
            build_echo_canceller(
                rate,
                EchoProfile {
                    enabled: true,
                    residual_suppression: true,
                    ..EchoProfile::default()
                },
            )
        };

        for rate in [8_000u32, 16_000] {
            let canceller = with_residual(rate).expect("built");
            assert!(
                canceller.residual_suppression_enabled(),
                "the post-filter must be chained at {rate} Hz"
            );
            assert!(canceller.residual_suppression_latency_samples().is_some());
        }

        // Not requested ⇒ not chained, so a leg never pays the extra ~32 ms it did not ask for.
        let plain = build_echo_canceller(
            8_000,
            EchoProfile {
                enabled: true,
                ..EchoProfile::default()
            },
        )
        .expect("built");
        assert!(!plain.residual_suppression_enabled());

        // A rate the post-filter does not support (it is 8/16 kHz only) keeps the linear canceller.
        let unsupported = with_residual(32_000);
        if let Some(canceller) = unsupported {
            assert!(
                !canceller.residual_suppression_enabled(),
                "an unsupported rate must drop the post-filter, not silently claim it"
            );
        }

        // And it composes with long-tail mode, which is the combination a hard relay leg wants.
        let both = build_echo_canceller(
            16_000,
            EchoProfile {
                enabled: true,
                delay_search_ms: Some(512),
                long_tail: true,
                residual_suppression: true,
            },
        )
        .expect("built");
        assert!(!both.delay_estimation_enabled());
        assert!(both.residual_suppression_enabled());
        assert_eq!(both.tail_samples(), 8_192);
    }

    /// The posture flags are refused when they would be silently ignored, and the long-tail bound is
    /// the tail's, not the search window's — the same field means two different things and so carries
    /// two different ranges.
    #[test]
    fn the_echo_posture_is_range_checked_against_the_meaning_the_flags_give_it() {
        let check = |profile: ProfileFlags| validate_echo_delay_search_ms(&profile);

        // Inert without a canceller: refused rather than accepted and ignored.
        let error = check(ProfileFlags {
            echo_long_tail: true,
            ..ProfileFlags::default()
        })
        .expect_err("a posture flag without echo_cancellation must be refused");
        assert!(error.contains("echo-posture-without-canceller"), "{error}");
        assert!(check(ProfileFlags {
            echo_residual_suppression: true,
            ..ProfileFlags::default()
        })
        .is_err());

        // With a canceller, both are fine.
        assert!(check(ProfileFlags {
            echo_cancellation: true,
            echo_long_tail: true,
            echo_residual_suppression: true,
            ..ProfileFlags::default()
        })
        .is_ok());

        // In long-tail mode the field is a tail rather than a search window, and each reading is
        // checked against its own bound.
        let as_tail = |millis: u32| {
            check(ProfileFlags {
                echo_cancellation: true,
                echo_long_tail: true,
                echo_delay_search_ms: Some(millis),
                ..ProfileFlags::default()
            })
        };
        let as_window = |millis: u32| {
            check(ProfileFlags {
                echo_cancellation: true,
                echo_delay_search_ms: Some(millis),
                ..ProfileFlags::default()
            })
        };
        assert!(as_tail(AEC_LONG_TAIL_MILLIS_MAX).is_ok());
        assert!(as_tail(AEC_LONG_TAIL_MILLIS_MAX + 1).is_err());
        assert!(as_window(AEC_DELAY_SEARCH_MILLIS_MAX).is_ok());
        assert!(as_window(AEC_DELAY_SEARCH_MILLIS_MAX + 1).is_err());

        // The two ceilings currently coincide, so no *value* can tell the branches apart — this used
        // to lean on a value between them being accepted as a window and refused as a tail, which
        // silently became a tautology the moment the tail ceiling caught up. What still distinguishes
        // them is the refusal text naming the reading it applied, which is also what an operator
        // needs to tell why the number they used yesterday stopped being accepted today. Assert on
        // that instead, so this keeps testing the branch whether or not the bounds agree.
        let tail_error = as_tail(AEC_LONG_TAIL_MILLIS_MAX + 1).expect_err("out of range");
        assert!(tail_error.contains("tail length"), "{tail_error}");
        let window_error = as_window(AEC_DELAY_SEARCH_MILLIS_MAX + 1).expect_err("out of range");
        assert!(
            window_error.contains("searches for the returning echo"),
            "{window_error}"
        );
        assert_ne!(tail_error, window_error);
    }

    /// One flag that contradicts the opaque-relay pin: its name as a controller spells it, and how
    /// to set it on a profile.
    type ConflictingFlag = (&'static str, fn(&mut ProfileFlags));

    /// `fax_passthrough` asserts the payload leaves the engine as it arrived, so every flag that
    /// needs the decoded audio contradicts it — and the refusal names all of them at once, so a
    /// controller does not discover the rule one offer at a time.
    #[test]
    fn a_fax_pinned_profile_refuses_every_flag_that_needs_the_decoded_audio() {
        let pinned = || ProfileFlags {
            fax_passthrough: true,
            ..ProfileFlags::default()
        };
        // A bare pin asks for nothing else, so there is nothing to contradict.
        assert!(validate_fax_passthrough(&pinned()).is_ok());

        let conflicts: [ConflictingFlag; 6] = [
            ("noise_suppression", |profile| {
                profile.noise_suppression = true;
            }),
            ("echo_cancellation", |profile| {
                profile.echo_cancellation = true;
            }),
            ("beep_detection", |profile| profile.beep_detection = true),
            ("record_call", |profile| profile.record_call = true),
            ("ws_uri", |profile| {
                profile.ws_uri = Some("ws://example.invalid/stream".to_string());
            }),
            ("ws_tee", |profile| {
                profile.ws_tee = Some("ws://example.invalid/tee".to_string());
            }),
        ];

        for (name, set) in conflicts {
            let mut profile = pinned();
            set(&mut profile);
            let error = validate_fax_passthrough(&profile).expect_err(name);
            assert!(
                error.contains("fax-passthrough-needs-decoded-audio"),
                "{name}: {error}"
            );
            assert!(error.contains(name), "{name} unnamed in: {error}");

            // Without the pin the same profile is none of this validator's business — it must not
            // start refusing ordinary media-processing calls.
            let mut unpinned = ProfileFlags::default();
            set(&mut unpinned);
            assert!(validate_fax_passthrough(&unpinned).is_ok(), "{name}");
        }

        let mut every_conflict = pinned();
        for (_, set) in conflicts {
            set(&mut every_conflict);
        }
        let error = validate_fax_passthrough(&every_conflict).expect_err("every one conflicts");
        for (name, _) in conflicts {
            assert!(error.contains(name), "{name} missing from: {error}");
        }
    }

    /// The *implicit* route to a decode is a codec directive: nothing asks for a transcode, it falls
    /// out of the two legs ending up on different codecs. A pinned profile refuses the directives
    /// that can cause that, and keeps the keep-list, which cannot.
    #[test]
    fn a_fax_pinned_profile_refuses_codec_manipulation_but_keeps_the_keep_list() {
        let with_flag = |flag: &str| {
            validate_fax_passthrough(&ProfileFlags {
                fax_passthrough: true,
                flags: vec![flag.to_string()],
                ..ProfileFlags::default()
            })
        };
        for flag in [
            "codec-transcode-PCMA",
            "codec-mask-PCMU",
            "codec-consume-PCMU",
            "codec-strip-PCMA",
            "codec-strip-all",
            "codec-offer-PCMU",
        ] {
            let error = with_flag(flag).expect_err(flag);
            assert!(
                error.contains("fax-passthrough-would-transcode"),
                "{flag}: {error}"
            );
            assert!(error.contains(flag), "{flag} unnamed in: {error}");
        }

        // `codec-except-` / `codec-accept-` are a keep-list: they only stop a strip, so they cannot
        // move a leg onto a codec the other side is not on.
        assert!(with_flag("codec-except-PCMU").is_ok());
        assert!(with_flag("codec-accept-PCMU").is_ok());
        // An unrelated flag is left alone.
        assert!(with_flag("symmetric").is_ok());

        // Matched exactly as `parse_codec_flags` matches it. The prefix is case-sensitive there, so
        // this spelling is not a directive at all and refusing it would be a second, stricter rule.
        assert!(with_flag("CODEC-TRANSCODE-PCMA").is_ok());

        // And none of it applies without the pin.
        assert!(validate_fax_passthrough(&ProfileFlags {
            flags: vec!["codec-transcode-PCMA".to_string()],
            ..ProfileFlags::default()
        })
        .is_ok());
    }

    /// The accepted bounds, pinned as literals.
    ///
    /// Every other bound test here reads the constants, so it follows them silently wherever they
    /// go — which is correct for testing the *plumbing* and useless for noticing that the contract
    /// moved. This one fails when the numbers change, which is the point: the range is published to
    /// controllers in the proto docs, the JSON control reference and the cookbook, and those have to
    /// move in the same commit.
    #[test]
    fn the_published_echo_bounds_are_16_to_1000_ms_in_both_readings() {
        let check = |profile: ProfileFlags| validate_echo_delay_search_ms(&profile);
        let at = |millis: u32, long_tail: bool| {
            check(ProfileFlags {
                echo_cancellation: true,
                echo_long_tail: long_tail,
                echo_delay_search_ms: Some(millis),
                ..ProfileFlags::default()
            })
        };
        for long_tail in [false, true] {
            assert!(at(15, long_tail).is_err(), "long_tail={long_tail}");
            assert!(at(16, long_tail).is_ok(), "long_tail={long_tail}");
            assert!(at(1_000, long_tail).is_ok(), "long_tail={long_tail}");
            assert!(at(1_001, long_tail).is_err(), "long_tail={long_tail}");
        }
        // 513–1000 as a tail is the range that used to be refused. A controller validating both
        // readings against one hardcoded 16–1000 accepted it at config load and then watched the
        // engine refuse it on every offer.
        assert!(at(600, true).is_ok());
    }

    #[test]
    fn echo_cancellation_reduces_uplink_echo_on_the_transcode_datapath() {
        // End-to-end proof that the cross-direction reference is wired and the canceller runs on
        // `MediaCall::process`. A committed white far-end stream F is what the engine sends toward A
        // (party B forwards it, so the `b_to_a` egress toward A carries F, captured as A's far-end
        // reference). Party A's uplink is a *pure echo* of F — F convolved with a fixed sparse RIR at a
        // bulk delay, near-end talker silent — so the transcoded egress toward B is the residual echo.
        // With echo cancellation enabled the residual must fall by a large ERLE margin versus an
        // identical AEC-off call (whose egress is the echo unchanged, since L16 is lossless).
        const FRAMES: usize = 500;
        const FRAME: usize = 160; // 20 ms @ 8 kHz
        const DELAY: usize = 24; // bulk echo-path delay (samples), recovered by GCC-PHAT / spanned by the tail
                                 // A fixed, committed room/line impulse response: a few decaying taps (deterministic, no clock).
                                 // Kept below ~0.5 total gain (ERL ≈ 12 dB, the hands-free norm) so the echo never trips the
                                 // canceller's Geigel double-talk pre-screen — a louder-than-far echo would look like near-end.
        const RIR: [f32; 7] = [0.20, 0.0, -0.10, 0.0, 0.05, 0.0, -0.025];

        // Committed white far-end stream (LCG, fixed seed). White ⇒ the reverse direction cannot predict
        // F from the (delayed, correlated-only-at-lag) residual, so the reference toward A stays clean.
        let mut state = 0x0EC0_1234u32;
        let mut noise = || {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            ((state >> 8) as f32 / (1u32 << 23) as f32 - 1.0) * 6000.0
        };
        let total = FRAMES * FRAME;
        let far: Vec<i16> = (0..total).map(|_| noise() as i16).collect();
        // echo[i] = Σ_k RIR[k] · far[i − DELAY − k] (the near-end mic signal, near-end talker silent).
        let echo: Vec<i16> = (0..total)
            .map(|i| {
                let mut acc = 0.0f32;
                for (k, &tap) in RIR.iter().enumerate() {
                    if let Some(idx) = i.checked_sub(DELAY + k) {
                        acc += tap * f32::from(far[idx]);
                    }
                }
                acc.round().clamp(-32768.0, 32767.0) as i16
            })
            .collect();

        // Drive one call and return (Σ echo², Σ residual²) over the converged tail (second half).
        let run = |aec: bool| -> (f64, f64) {
            let mut call = aec_l16_call(aec);
            let mut decoder = L16::new(8000, 20);
            let mut out = Vec::new();
            let mut events = Vec::new();
            let (mut echo_energy, mut residual_energy) = (0.0f64, 0.0f64);
            for frame in 0..FRAMES {
                let window = frame * FRAME..(frame + 1) * FRAME;
                // B forwards the clean far-end F[t] → `b_to_a` egress toward A carries it (the reference).
                out.clear();
                events.clear();
                call.process(
                    &rx(2, B_ADDR, l16_rtp(frame as u16, &far[window.clone()])),
                    &mut out,
                    &mut events,
                );
                // A's uplink = pure echo of F. `a_to_b` cancels it against `b_to_a`'s reference (F[t]).
                out.clear();
                events.clear();
                call.process(
                    &rx(1, A_ADDR, l16_rtp(frame as u16, &echo[window.clone()])),
                    &mut out,
                    &mut events,
                );
                if frame < FRAMES / 2 {
                    continue; // convergence lead-in (delay lock + MDF settle)
                }
                for datagram in &out {
                    if datagram.endpoint != endpoint(2) {
                        continue; // only the a_to_b egress toward B is the residual
                    }
                    let Ok(packet) = RtpPacket::parse(&datagram.data) else {
                        continue;
                    };
                    let mut pcm = [0i16; MAX_PCM];
                    let Ok(count) = decoder.decode(packet.payload, &mut pcm) else {
                        continue;
                    };
                    for &value in &pcm[..count] {
                        residual_energy += f64::from(value) * f64::from(value);
                    }
                }
                for &value in &echo[window] {
                    echo_energy += f64::from(value) * f64::from(value);
                }
            }
            (echo_energy, residual_energy)
        };

        let (echo_on, residual_on) = run(true);
        let (echo_off, residual_off) = run(false);
        // Sanity: the far-end really produced echo, and AEC-off forwards it essentially unchanged
        // (L16 is lossless, so the egress echo energy ≈ the input echo energy).
        assert!(
            echo_on > 0.0 && residual_off > 0.0,
            "the uplink must carry echo"
        );
        let erle_off = 10.0 * (echo_off / residual_off).log10();
        let erle_on = 10.0 * (echo_on / residual_on).log10();
        assert!(
            erle_off.abs() < 1.0,
            "AEC off must forward the echo unchanged (ERLE ≈ 0), got {erle_off:.1} dB"
        );
        assert!(
            erle_on >= 20.0,
            "echo cancellation did not run on the datapath: ERLE on {erle_on:.1} dB \
             (off {erle_off:.1} dB); residual on {residual_on:.0} vs off {residual_off:.0}"
        );
    }

    // ── Overlay playback (`play_media` with `overlay`) ──────────────────────────────────────────

    /// Start a ringback-tone overlay toward A at `gain_decibels`.
    fn start_ringback_overlay(
        call: &mut MediaCall,
        play_id: u64,
        gain_decibels: i32,
    ) -> Result<(), PlaybackError> {
        let spec = ToneSpec::resolve("ringback_eu").expect("preset resolves");
        call.start_play_overlay(
            true,
            PlayRequest::Tone(spec),
            Gain::from_decibels(gain_decibels),
            None,
            play_id,
        )
    }

    /// Push `count` B→A ingress packets through the call and return the payload of each egress
    /// datagram toward A, so two runs can be compared byte-for-byte.
    fn transcode_payloads_toward_a(call: &mut MediaCall, count: u16) -> Vec<Vec<u8>> {
        let mut payloads = Vec::new();
        for sequence in 0..count {
            let mut out = Vec::new();
            call.process(
                &rx(2, B_ADDR, alaw_rtp(sequence, 0x40)),
                &mut out,
                &mut Vec::new(),
            );
            for outbound in &out {
                let packet = RtpPacket::parse(&outbound.data).expect("parse egress");
                payloads.push(packet.payload.to_vec());
            }
        }
        payloads
    }

    #[test]
    fn an_overlay_mixes_under_the_live_transcoded_stream_and_leaves_it_intact_when_stopped() {
        // The whole point of overlay: the party keeps hearing the call while the tone rides under
        // it. Compared against an identical call with no overlay, so the difference is the overlay
        // and nothing else.
        let mut plain = ulaw_alaw_call();
        let baseline = transcode_payloads_toward_a(&mut plain, 6);
        assert!(!baseline.is_empty(), "the transcode path must emit");

        let mut mixed = ulaw_alaw_call();
        start_ringback_overlay(&mut mixed, 1, 0).expect("a slot is free");
        let with_overlay = transcode_payloads_toward_a(&mut mixed, 6);
        assert_eq!(
            with_overlay.len(),
            baseline.len(),
            "an overlay must not change the packet rate — it rides the stream, it does not add one"
        );
        assert!(
            with_overlay != baseline,
            "the overlay must actually be audible in the egress"
        );

        // Stopping the overlay hands the party back exactly the audio it would have had all along.
        let mut events = Vec::new();
        assert!(
            mixed.stop_play_id(1, &mut events),
            "the overlay was running"
        );
        assert_eq!(
            expect_one_play_finished(&events).1,
            PlayEndReason::Stopped,
            "the stopped overlay reports its own end"
        );
        let after_stop = transcode_payloads_toward_a(&mut mixed, 6);
        let plain_continued = transcode_payloads_toward_a(&mut plain, 6);
        assert_eq!(
            after_stop, plain_continued,
            "once the overlay stops the live audio is byte-identical to the un-overlaid call"
        );
    }

    #[test]
    fn an_overlay_carries_the_egress_when_nothing_else_is_producing() {
        // Ringback toward a party that is receiving no media at all (its peer has not answered):
        // there is no transcode frame to ride, so the playout tick must carry the overlay itself.
        let mut call = ulaw_alaw_call();
        assert!(
            !call.needs_egress_tick(),
            "an idle 2-party transcode call needs no playout tick"
        );
        start_ringback_overlay(&mut call, 1, 0).expect("a slot is free");
        assert!(
            call.needs_egress_tick(),
            "an overlay must keep the playout tick alive — it is the only clock carrying it"
        );

        let mut out = Vec::new();
        for _ in 0..5 {
            call.tick(&mut out, &mut Vec::new());
        }
        assert_eq!(out.len(), 5, "one overlay frame per playout tick");
        for outbound in &out {
            assert_eq!(outbound.endpoint, endpoint(1), "toward A's socket");
            let packet = RtpPacket::parse(&outbound.data).expect("parse");
            assert_eq!(packet.payload_type, 0, "encoded in A's codec (µ-law)");
        }
        // Sequence numbers advance by one per packet (RFC 3550 §5.1) — one continuous stream.
        let first = RtpPacket::parse(&out[0].data).expect("parse").sequence;
        for (step, outbound) in out.iter().enumerate() {
            let packet = RtpPacket::parse(&outbound.data).expect("parse");
            assert_eq!(packet.sequence, first.wrapping_add(step as u16));
        }
    }

    #[test]
    fn an_overlay_does_not_add_a_second_stream_while_the_transcode_path_is_producing() {
        // The overlay rides the transcode frame; the tick must not emit a *second* frame in the same
        // ptime, which would put two packets on one SSRC per 20 ms.
        let mut call = ulaw_alaw_call();
        start_ringback_overlay(&mut call, 1, 0).expect("a slot is free");
        let mut out = Vec::new();
        for sequence in 0..10u16 {
            call.process(
                &rx(2, B_ADDR, alaw_rtp(sequence, 0x40)),
                &mut out,
                &mut Vec::new(),
            );
            call.tick(&mut out, &mut Vec::new());
        }
        assert_eq!(
            out.len(),
            10,
            "exactly one egress packet per ingress packet, overlay or not"
        );
    }

    #[test]
    fn two_overlays_at_different_gains_stop_independently_with_their_own_completions() {
        let mut call = ulaw_alaw_call();
        start_ringback_overlay(&mut call, 11, 0).expect("a slot is free");
        start_ringback_overlay(&mut call, 22, -12).expect("a second slot is free");
        assert_eq!(call.overlay_count(true), 2);

        let mut out = Vec::new();
        call.tick(&mut out, &mut Vec::new());
        assert_eq!(out.len(), 1, "both overlays share one egress stream");

        // Stop the quiet one: the loud one keeps running and only the stopped one reports.
        let mut events = Vec::new();
        assert!(call.stop_play_id(22, &mut events));
        assert_eq!(
            expect_one_play_finished(&events),
            (22, PlayEndReason::Stopped, Some(20)),
            "only the stopped overlay reports, with its own played duration"
        );
        assert_eq!(call.overlay_count(true), 1);
        assert!(call.has_overlay(), "the other overlay is untouched");

        // Stop the loud one too.
        let mut events = Vec::new();
        assert!(call.stop_play_id(11, &mut events));
        assert_eq!(expect_one_play_finished(&events).0, 11);
        assert!(!call.has_overlay());
        // A play_id no playback holds is reported as such, never as a hollow success.
        assert!(!call.stop_play_id(11, &mut Vec::new()));
    }

    #[test]
    fn a_fifth_overlay_is_rejected_and_the_four_already_running_are_untouched() {
        let mut call = ulaw_alaw_call();
        for play_id in 0..MAX_OVERLAY_SLOTS as u64 {
            start_ringback_overlay(&mut call, play_id, 0).expect("a slot is free");
        }
        assert_eq!(call.overlay_count(true), MAX_OVERLAY_SLOTS);
        assert_eq!(
            start_ringback_overlay(&mut call, 99, 0),
            Err(PlaybackError::NoFreeOverlaySlot {
                limit: MAX_OVERLAY_SLOTS
            }),
            "an over-cap start is a typed rejection, not a silent drop"
        );
        assert_eq!(
            call.overlay_count(true),
            MAX_OVERLAY_SLOTS,
            "the four running overlays are untouched by the rejection"
        );
        // And they are still audible: the tick still emits.
        let mut out = Vec::new();
        call.tick(&mut out, &mut Vec::new());
        assert_eq!(out.len(), 1);
    }

    #[test]
    fn overlay_gain_changes_what_the_party_hears_and_is_retunable_in_flight() {
        // Two identical calls, the overlay at two levels: the egress must differ. Then retune the
        // loud one down to the quiet one's level and prove it lands on the quiet one's bytes.
        fn overlay_frames(gain_decibels: i32, retune_to: Option<i32>) -> Vec<Vec<u8>> {
            let mut call = ulaw_alaw_call();
            start_ringback_overlay(&mut call, 1, gain_decibels).expect("a slot is free");
            if let Some(gain) = retune_to {
                assert!(call.set_play_gain(1, Gain::from_decibels(gain)));
            }
            let mut out = Vec::new();
            for _ in 0..4 {
                call.tick(&mut out, &mut Vec::new());
            }
            out.iter()
                .map(|outbound| {
                    RtpPacket::parse(&outbound.data)
                        .expect("parse")
                        .payload
                        .to_vec()
                })
                .collect()
        }
        let loud = overlay_frames(0, None);
        let quiet = overlay_frames(-20, None);
        assert!(!loud.is_empty() && loud != quiet, "gain must be audible");
        assert_eq!(
            overlay_frames(0, Some(-20)),
            quiet,
            "retuning a running overlay to -20 dB gives exactly the -20 dB stream"
        );
        // An id no playback holds is reported, not silently accepted.
        let mut call = ulaw_alaw_call();
        assert!(!call.set_play_gain(404, Gain::unity()));
    }

    #[test]
    fn a_superseding_prompt_and_an_overlay_coexist_without_displacing_each_other() {
        let mut call = ulaw_alaw_call();
        start_ringback_overlay(&mut call, 1, -6).expect("a slot is free");
        // Starting a prompt supersedes prompts, not overlays.
        let mut events = Vec::new();
        call.start_prompt(true, prompt_player(4), 2, &mut events);
        assert!(events.is_empty(), "there was no prior prompt to supersede");
        assert!(call.has_injection() && call.has_overlay());

        let mut out = Vec::new();
        call.tick(&mut out, &mut Vec::new());
        assert_eq!(out.len(), 1, "one stream, prompt with the overlay mixed in");
        assert_eq!(
            call.overlay_count(true),
            1,
            "the overlay survived the prompt"
        );

        // Stopping the prompt by id leaves the overlay running.
        let mut events = Vec::new();
        assert!(call.stop_play_id(2, &mut events));
        assert_eq!(expect_one_play_finished(&events).0, 2);
        assert!(!call.has_injection());
        assert!(call.has_overlay(), "the overlay is not a prompt");
    }

    #[test]
    fn a_call_wide_stop_ends_overlays_as_well_as_the_prompt() {
        let mut call = ulaw_alaw_call();
        start_ringback_overlay(&mut call, 1, 0).expect("a slot is free");
        start_ringback_overlay(&mut call, 2, 0).expect("a slot is free");
        call.start_prompt(true, prompt_player(10), 3, &mut Vec::new());

        let mut events = Vec::new();
        call.stop_play(&mut events);
        let mut reported: Vec<u64> = events
            .iter()
            .filter_map(|event| match event {
                Event::PlayFinished {
                    play_id, reason, ..
                } => {
                    assert_eq!(*reason, PlayEndReason::Stopped);
                    Some(*play_id)
                }
                _ => None,
            })
            .collect();
        reported.sort_unstable();
        assert_eq!(
            reported,
            vec![1, 2, 3],
            "a call-wide stop must release every awaiting controller, overlays included"
        );
        assert!(!call.has_overlay() && !call.has_injection());
    }

    #[test]
    fn a_torn_down_leg_reports_its_overlays_as_errored() {
        let mut call = ulaw_alaw_call();
        start_ringback_overlay(&mut call, 5, 0).expect("a slot is free");
        let mut events = Vec::new();
        call.finish_pending_plays(&mut events);
        assert_eq!(
            expect_one_play_finished(&events),
            (5, PlayEndReason::Error, Some(0)),
            "an overlay that dies with the leg releases its controller"
        );
    }

    #[test]
    fn a_duration_capped_overlay_completes_on_its_own_and_reports_once() {
        // An endless tone bounded by `duration_ms`: 60 ms = three 20 ms frames.
        let mut call = ulaw_alaw_call();
        let spec = ToneSpec::resolve("425/1000*inf").expect("spec parses");
        call.start_play_overlay(true, PlayRequest::Tone(spec), Gain::unity(), Some(60), 8)
            .expect("a slot is free");

        let mut out = Vec::new();
        let mut events = Vec::new();
        for _ in 0..3 {
            call.tick(&mut out, &mut events);
        }
        assert_eq!(out.len(), 3, "three 20 ms frames");
        assert_eq!(
            expect_one_play_finished(&events),
            (8, PlayEndReason::Completed, Some(60)),
            "the cap ends the tone with Completed, exactly once"
        );
        assert!(!call.has_overlay());
        // And nothing more is emitted afterwards.
        out.clear();
        call.tick(&mut out, &mut Vec::new());
        assert!(out.is_empty(), "a finished overlay stops producing");
    }

    #[test]
    fn a_blocked_direction_emits_nothing_even_with_an_overlay_running() {
        // `block_media` drops egress entirely; an overlay must not become a way around it.
        let mut call = ulaw_alaw_call();
        call.set_blocked(true);
        start_ringback_overlay(&mut call, 1, 0).expect("a slot is free");
        let mut out = Vec::new();
        for _ in 0..5 {
            call.tick(&mut out, &mut Vec::new());
        }
        assert!(out.is_empty(), "a blocked direction stays silent");
    }

    #[test]
    fn an_unkeyed_dtls_leg_receives_no_overlay_either() {
        // Same gate as the injected prompt: nothing the pipeline synthesises may reach a peer whose
        // DTLS handshake has not keyed the leg.
        let mut call = ulaw_alaw_call().with_far_secure_pending();
        let spec = ToneSpec::resolve("ringback_eu").expect("preset resolves");
        call.start_play_overlay(false, PlayRequest::Tone(spec), Gain::unity(), None, 1)
            .expect("a slot is free");
        let mut out = Vec::new();
        for _ in 0..10 {
            call.tick(&mut out, &mut Vec::new());
        }
        assert!(
            out.is_empty(),
            "an overlay must not reach a peer whose DTLS handshake has not keyed the leg"
        );
    }

    // --- Lawful-interception content delivery (ETSI TS 103 221-2 X3) --------------------------
    //
    // These pin *where* the tap sits. The framing is covered in `siphon-rtp-li` against an
    // independent decoder; what can only be verified here is that the bytes handed to it are the
    // decrypted, accepted ones — the two properties the existing pcap tap does not have.

    /// Install an X3 tap on both legs and hand back the delivery end.
    fn intercept(call: &mut MediaCall, target_is_caller: bool) -> crate::x3::X3Delivery {
        let (factory, delivery) = crate::x3::x3_channel(64);
        let (direction_a, direction_b) = crate::x3::ingress_directions(target_is_caller);
        call.start_x3((
            factory.tap(addr("127.0.0.1:10000"), direction_a).into(),
            factory.tap(addr("127.0.0.1:10002"), direction_b).into(),
        ));
        delivery
    }

    #[test]
    fn x3_on_a_secure_leg_delivers_plaintext_rtp_not_ciphertext() {
        // The defect this exists to prevent: the pcap recorder copies the verbatim wire bytes
        // *before* `Direction::handle` decrypts, so on an SRTP leg it records ciphertext. That is
        // defensible for a debugging capture and disqualifying for interception — the agency has no
        // key. This test fails if the X3 tap ever moves upstream of the decrypt.
        use siphon_rtp_srtp::sdes::SrtpKeyMaterial;
        let engine_key = SrtpKeyMaterial::from_inline_bytes(&[7u8; 30]).expect("engine key");
        let b_key = SrtpKeyMaterial::from_inline_bytes(&[9u8; 30]).expect("b key");
        let actor_leg = Arc::new(Mutex::new(SecureLeg::new(&engine_key, &b_key)));
        let mut peer_leg = SecureLeg::new(&b_key, &engine_key);

        let mut call = ulaw_alaw_call().with_far_secure_leg(actor_leg);
        let delivery = intercept(&mut call, false); // the target is the secure (callee) leg

        let plaintext = ulaw_rtp_with_ssrc(1, 0xB0B0_B0B0);
        let mut ciphertext = Vec::new();
        peer_leg
            .protect(&plaintext, &mut ciphertext)
            .expect("peer encrypt");
        assert_ne!(
            ciphertext, plaintext,
            "the fixture must actually be encrypted"
        );

        call.process(
            &rx(2, B_ADDR, ciphertext.clone()),
            &mut Vec::new(),
            &mut Vec::new(),
        );

        let delivered = delivery.packets.try_recv().expect("a delivered packet");
        assert_eq!(
            delivered.payload, plaintext,
            "X3 must deliver the decrypted RTP, not the wire ciphertext"
        );
        assert_ne!(delivered.payload, ciphertext);
        // …and it must actually parse as RTP, which is what payload format 8 promises.
        let parsed = RtpPacket::parse(&delivered.payload).expect("delivered payload parses as RTP");
        assert_eq!(parsed.ssrc, 0xB0B0_B0B0);
    }

    #[test]
    fn x3_does_not_deliver_a_packet_that_fails_srtp_authentication() {
        // The second defect: the pcap tap fires before the authentication decision, so a forged or
        // replayed packet would reach the agency presented as the target's media. `handle` drops
        // those, and the X3 tap sits after that drop.
        use siphon_rtp_srtp::sdes::SrtpKeyMaterial;
        let engine_key = SrtpKeyMaterial::from_inline_bytes(&[7u8; 30]).expect("engine key");
        let b_key = SrtpKeyMaterial::from_inline_bytes(&[9u8; 30]).expect("b key");
        let actor_leg = Arc::new(Mutex::new(SecureLeg::new(&engine_key, &b_key)));

        let mut call = ulaw_alaw_call().with_far_secure_leg(actor_leg);
        let delivery = intercept(&mut call, false);

        // Never SRTP-protected, so `unprotect` fails. It comes from the gated source, so only the
        // authentication check stands between it and the agency.
        let forged = ulaw_rtp_with_ssrc(1, 0xB0B0_B0B0);
        call.process(&rx(2, B_ADDR, forged), &mut Vec::new(), &mut Vec::new());

        assert!(
            delivery.packets.try_recv().is_err(),
            "a packet failing SRTP authentication must never be delivered as the target's media"
        );
        assert_eq!(delivery.counters.delivered(), 0);
        assert_eq!(
            delivery.counters.dropped(),
            0,
            "a refused packet is not a delivery *loss* — it was never warranted content"
        );
    }

    #[test]
    fn x3_delivers_nothing_before_a_dtls_leg_is_keyed() {
        // The same principle for the DTLS pending gate: until the handshake keys the leg the
        // pipeline cannot tell plaintext from ciphertext, so it drops — and so must delivery.
        let mut call = ulaw_alaw_call().with_far_secure_pending();
        let delivery = intercept(&mut call, false);

        call.process(
            &rx(2, B_ADDR, ulaw_rtp_with_ssrc(1, 0xB0B0_B0B0)),
            &mut Vec::new(),
            &mut Vec::new(),
        );

        assert!(
            delivery.packets.try_recv().is_err(),
            "media arriving before the DTLS handshake keys the leg must not be delivered"
        );
    }

    #[test]
    fn x3_does_not_deliver_a_packet_from_an_unsignalled_source() {
        // The RTPBleed source gate runs before the tap, so an injected stream from an unexpected
        // address is not attributed to the target.
        let mut call = relay_call();
        let delivery = intercept(&mut call, true);

        call.process(
            &rx(1, "127.0.0.9:4000", ulaw_rtp(1, 0xAB)),
            &mut Vec::new(),
            &mut Vec::new(),
        );
        assert!(
            delivery.packets.try_recv().is_err(),
            "a packet from an unsignalled source must not be delivered"
        );

        // The gated source still is.
        call.process(
            &rx(1, A_ADDR, ulaw_rtp(2, 0xAB)),
            &mut Vec::new(),
            &mut Vec::new(),
        );
        assert!(delivery.packets.try_recv().is_ok());
    }

    #[test]
    fn x3_direction_is_relative_to_the_target_leg_not_to_the_call_legs() {
        // TS 103 221-2 §5.2.6: 2 is "sent to the target", 3 is "sent from the target". The engine
        // knows which leg is the caller; only the warrant knows which is the target, so the same
        // two packets must carry opposite directions depending on it.
        for target_is_caller in [true, false] {
            let mut call = relay_call();
            let delivery = intercept(&mut call, target_is_caller);

            call.process(
                &rx(1, A_ADDR, ulaw_rtp(1, 0xAB)),
                &mut Vec::new(),
                &mut Vec::new(),
            );
            call.process(
                &rx(2, B_ADDR, ulaw_rtp(2, 0xCD)),
                &mut Vec::new(),
                &mut Vec::new(),
            );

            let from_leg_a = delivery.packets.try_recv().expect("leg A packet").direction;
            let from_leg_b = delivery.packets.try_recv().expect("leg B packet").direction;

            if target_is_caller {
                assert_eq!(from_leg_a, siphon_rtp_li::PayloadDirection::FromTarget);
                assert_eq!(from_leg_b, siphon_rtp_li::PayloadDirection::ToTarget);
            } else {
                assert_eq!(from_leg_a, siphon_rtp_li::PayloadDirection::ToTarget);
                assert_eq!(from_leg_b, siphon_rtp_li::PayloadDirection::FromTarget);
            }
        }
    }

    #[test]
    fn x3_covers_a_relay_only_call_without_forcing_a_transcode() {
        // The tap sits before the `relay_only` early return, so an intercepted plain relay is
        // delivered while still forwarding its RTP verbatim — no decode, no re-encode.
        let mut call = relay_call();
        assert!(call.is_relay_only());
        let delivery = intercept(&mut call, true);

        let original = ulaw_rtp(7, 0xAB);
        let mut out = Vec::new();
        call.process(&rx(1, A_ADDR, original.clone()), &mut out, &mut Vec::new());

        assert_eq!(
            delivery.packets.try_recv().expect("delivered").payload,
            original
        );
        assert_eq!(out.len(), 1, "the relay still forwards");
        assert_eq!(&out[0].data[..], &original[..], "still byte-for-byte");
    }

    #[test]
    fn x3_stamps_the_observed_source_and_the_engine_local_destination() {
        // The conditional attributes describing the 5-tuple come from these, so a mix-up would
        // misattribute the traffic in the delivered record.
        let mut call = relay_call();
        let delivery = intercept(&mut call, true);

        call.process(
            &rx_at(1, A_ADDR, 123_456, ulaw_rtp(1, 0xAB)),
            &mut Vec::new(),
            &mut Vec::new(),
        );

        let delivered = delivery.packets.try_recv().expect("delivered");
        assert_eq!(delivered.source, addr(A_ADDR), "the peer's observed source");
        assert_eq!(
            delivered.destination,
            addr("127.0.0.1:10000"),
            "leg A's engine-local address"
        );
    }

    #[test]
    fn x3_does_not_deliver_rtcp() {
        // A PDU declares payload format 8, "RTP packet". RTCP on a muxed endpoint is relayed but
        // must not be framed as RTP content.
        let mut call = relay_call();
        let delivery = intercept(&mut call, true);

        // PT 200 (sender report) is inside the RFC 5761 demux range.
        let sender_report = vec![0x80, 200, 0x00, 0x06, 0xde, 0xad, 0xbe, 0xef];
        call.process(
            &rx(1, A_ADDR, sender_report),
            &mut Vec::new(),
            &mut Vec::new(),
        );
        assert!(
            delivery.packets.try_recv().is_err(),
            "RTCP is not X3 content"
        );
    }

    #[test]
    fn stopping_x3_ends_delivery_and_is_idempotent() {
        let mut call = relay_call();
        let delivery = intercept(&mut call, true);
        assert!(call.is_intercepted());

        call.process(
            &rx(1, A_ADDR, ulaw_rtp(1, 0xAB)),
            &mut Vec::new(),
            &mut Vec::new(),
        );
        assert!(delivery.packets.try_recv().is_ok());

        call.stop_x3();
        assert!(!call.is_intercepted());
        call.stop_x3(); // idempotent

        call.process(
            &rx(1, A_ADDR, ulaw_rtp(2, 0xAB)),
            &mut Vec::new(),
            &mut Vec::new(),
        );
        assert!(
            delivery.packets.try_recv().is_err(),
            "no content is delivered after the interception is detached"
        );
    }
}
