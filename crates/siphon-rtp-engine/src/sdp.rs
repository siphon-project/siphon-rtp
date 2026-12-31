//! Minimal SDP parse + connection/port rewrite for the relay walking skeleton.
//!
//! This is **not** a full SDP engine — it does exactly what offer/answer relay needs: find the
//! audio stream's remote RTP/RTCP transport addresses (its `c=` connection line, `m=audio` port,
//! `a=rtcp-mux` / `a=rtcp:` attributes per RFC 5761 / RFC 3605) and rewrite them to engine-
//! allocated endpoints. The richer SDP surface (ICE, DTLS fingerprints, multiple m-lines,
//! bandwidth, direction) layers on later.
//!
//! Both IPv4 (`c=IN IP4`) and IPv6 (`c=IN IP6`) connection lines are recognised (RFC 4566 §5.7);
//! the rewriter emits the addrtype of the engine endpoint's own family, so a v6 call is advertised
//! as `c=IN IP6` and a v4 call as `c=IN IP4`. VoLTE/IMS deployments run IPv6-only access networks,
//! so the relay must follow `IN IP6` end to end.

use std::net::{IpAddr, SocketAddr};

use siphon_rtp_codec::factory::{CodecSpec, EvsParams, OpusParams, OPUS_MAX_PTIME_MS};
use siphon_rtp_ice::{Candidate, IceOptions, END_OF_CANDIDATES_ATTRIBUTE, ICE_MISMATCH_ATTRIBUTE};
use siphon_rtp_srtp::sdes::CryptoAttribute;

mod amr;
mod data_channel;
pub mod data_channel_map;
mod decline;
mod direction;
mod evs;
pub(crate) mod floor;
mod ice_advertisement;
mod key_mgmt;
mod local_offer;
mod offer;
mod origin;
mod receiver_formats;
mod stream_identity;
pub mod t38;
pub use local_offer::{local_audio_offer, LocalOffer, LocalOfferIce, LocalOfferKeying};
pub use offer::{
    conference_seat_offer, webrtc_seat_offer, WebrtcOffer, WebrtcVideoOffer, WEBRTC_AUDIO_MID,
    WEBRTC_DATA_CHANNEL_MID, WEBRTC_VIDEO_MID,
};
pub use origin::{rewrite_origin, set_origin};
pub use receiver_formats::{renumber_to_receiver, Renumbered};

pub(crate) use amr::offered as offered_amr;
pub use amr::{set_policy as set_amr_policy, AmrFmtp, AmrPolicy};
pub use data_channel::*;
pub use decline::{
    decline_unanswered_media, decline_unanswered_streams, decline_unanswered_with_data_channel,
    Answered,
};
pub use direction::{answer_direction, answer_video_direction};
pub(crate) use evs::{offered as offered_evs, OFFERED_PAYLOAD_TYPE as EVS_OFFERED_PAYLOAD_TYPE};
pub use floor::{
    anchor_floor, decline_floor, parse_floor, validate_floor_fmtp, FloorFmtpError, FloorMediaInfo,
    FloorRewrite,
};
pub use ice_advertisement::IceAdvertisement;
pub use key_mgmt::{apply_key_mgmt, terminates_keying};
pub use stream_identity::{own_stream_identity, OwnSsrc};
mod telephone_event;
pub use telephone_event::TelephoneEvent;
pub mod video;
mod video_anchor;
pub use video_anchor::{
    anchor_video, decline_video, first_video_format, flow_directions, keep_passthrough_connection,
    keep_video_format, offers_video, parse_video_stream, VideoKeying, VideoRewrite, VideoStream,
};

/// Default packetization when the SDP carries no `a=ptime` (RFC 3551: 20 ms for telephony codecs).
const DEFAULT_PTIME_MS: u8 = 20;

/// Errors from SDP parsing/rewrite.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SdpError {
    /// No `m=audio` media line was present.
    #[error("no audio media line in SDP")]
    NoAudioMedia,
    /// No addressable `m=image` (T.38) media line was present, on a path that needs one — a fax-only
    /// re-originate reached with something that is not a fax SDP.
    #[error("no image media line in SDP")]
    NoImageMedia,
    /// The `m=audio` line's port field was missing or not a number.
    #[error("malformed m=audio port")]
    MediaPort,
    /// No usable `c=IN IP4`/`c=IN IP6 <addr>` connection line applied to the audio stream
    /// (RFC 4566 §5.7).
    #[error("no connection address for audio stream")]
    ConnectionAddress,
    /// The receiver's agreed formats are not a payload-type table (`receiver_formats`).
    #[error("{0}")]
    ReceiverFormats(#[from] siphon_rtp_proto::ReceiverFormatsError),
    /// Renumbering to the receiver's formats found no free dynamic payload type (RFC 3551 §3).
    #[error("no free dynamic payload type to present a format the receiver has not agreed")]
    NoFreePayloadType,
}

/// Line ending emitted by the rewriter (SDP mandates CRLF; RFC 4566 §5).
const CRLF: &str = "\r\n";

/// The remote audio transport advertised by an SDP, plus its RTCP multiplexing intent and any ICE
/// credentials it offered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MediaInfo {
    /// Remote RTP address (the audio `c=`/`m=audio` transport).
    pub remote_rtp: SocketAddr,
    /// Remote RTCP address: the `a=rtcp:` port if present, else RTP port + 1 (RFC 3550); equal to
    /// `remote_rtp` when `rtcp_mux` is set.
    pub remote_rtcp: SocketAddr,
    /// Whether the stream offered `a=rtcp-mux` (RTP and RTCP share one port, RFC 5761).
    pub rtcp_mux: bool,
    /// Whether the `m=audio` transport is a secure profile (`RTP/SAVP` or `RTP/SAVPF`) — an SRTP stream.
    pub secure: bool,
    /// The direction this party declared for the audio stream (RFC 4566 §6 / RFC 8866 §6.7),
    /// media-level winning over session-level. [`MediaDirection::SendRecv`] when absent.
    pub direction: MediaDirection,
    /// The keyable `a=crypto` lines offered, in order; `first()` is the accepted one (RFC 4568 §5.1.2).
    pub crypto: Vec<CryptoAttribute>,
    /// The peer's DTLS certificate fingerprint (`a=fingerprint`, RFC 8122), present on a DTLS-SRTP
    /// (`UDP/TLS/RTP/SAVP[F]`) offer/answer — it binds the handshake identity to the SDP (RFC 5763 §5).
    pub fingerprint: Option<Fingerprint>,
    /// The peer's DTLS role (`a=setup`, RFC 4145 / RFC 5763) — who initiates the DTLS handshake.
    pub setup: Option<Setup>,
    /// The peer's `a=tls-id` (RFC 8842 §4), which names its DTLS association: a changed value is an
    /// explicit request for a new one (RFC 8842 §3.1). `None` when the SDP carries none.
    pub tls_id: Option<String>,
    /// Whether the `m=audio` transport is a DTLS-keyed profile (`UDP/TLS/RTP/SAVP[F]`, RFC 5764): SRTP
    /// keyed by the DTLS handshake (`a=fingerprint`), not by SDES `a=crypto`. Implies [`Self::secure`].
    pub dtls: bool,
    /// The peer's ICE username fragment (`a=ice-ufrag`), if it offered ICE (RFC 8445).
    pub ice_ufrag: Option<String>,
    /// The peer's ICE password (`a=ice-pwd`), if it offered ICE.
    pub ice_pwd: Option<String>,
    /// The peer's ICE candidates for the audio stream (RFC 8839 §5.1), in offered order.
    /// Unresolvable (mDNS `.local`) and malformed lines are skipped rather than failing the parse,
    /// so one bad candidate never costs us the peer's whole list.
    pub candidates: Vec<Candidate>,
    /// The peer's `a=ice-options` tokens (RFC 8839 §5.6); `trickle` (RFC 8838) is the one that
    /// changes behaviour.
    pub ice_options: IceOptions,
    /// Whether the peer declared its candidate list complete with `a=end-of-candidates`
    /// (RFC 8838 §14). False means more candidates may still trickle in.
    pub end_of_candidates: bool,
    /// Whether the peer advertised `a=ice-lite` (RFC 8839 §5.2). A full agent facing a lite peer is
    /// always the **controlling** agent (RFC 8445 §6.1.1).
    pub ice_lite: bool,
    /// Whether the peer sent `a=ice-mismatch` (RFC 8839 §5.3) — it saw our offer's ICE as altered in
    /// transit, so ICE must not be used on this stream and both sides fall back to the signalled
    /// address.
    pub ice_mismatch: bool,
    /// The `m=audio` payload-type list, in offered order (the codec priority order).
    pub payload_types: Vec<u8>,
    /// `a=rtpmap` entries for the audio stream (payload type → encoding name / clock / channels).
    pub rtpmaps: Vec<RtpMap>,
    /// `a=fmtp` RFC 4867 parameters (payload type → `mode-set`, `octet-align` and the rest), for
    /// each payload type whose fmtp carried at least one. Only read for a payload type that
    /// resolves to AMR or AMR-WB; one that declared nothing reads the RFC defaults.
    pub amr_fmtp: Vec<(u8, AmrFmtp)>,
    /// `a=fmtp` Opus parameters (payload type → RFC 7587 §6.1 parameter set), for each payload type
    /// whose fmtp carried at least one recognised Opus parameter. Only read for a payload type that
    /// resolves to Opus; an Opus stream that declared no fmtp is absent here and reads the RFC
    /// defaults ([`OpusParams::default`]).
    pub opus_params: Vec<(u8, OpusParams)>,
    /// `a=fmtp` `audio/EVS` parameters per payload type (3GPP TS 26.445 A.3), read by the private `evs` submodule.
    pub evs_params: Vec<(u8, EvsParams)>,
    /// `a=fmtp` `annexb=` declarations (payload type → whether G.729 Annex B is wanted), RFC 3555
    /// §4.1.13. A payload type that declared nothing is **absent here and defaults to `true`**,
    /// which is the RFC's default and not a convenient one: a peer that sends no `annexb=` is asking
    /// for Annex B and will send two-octet silence descriptors.
    pub annex_b: Vec<(u8, bool)>,
    /// The stream's `a=ptime` in milliseconds, if present (else the 20 ms telephony default).
    pub ptime_ms: u8,
    /// The stream's `a=maxptime` in milliseconds, if present (RFC 4566 §6): the longest packet the
    /// peer will accept. Caps every codec's egress `ptime_ms` on this stream.
    pub maxptime_ms: Option<u8>,
    /// The first RFC 4103 Real-Time Text stream (`m=text ... RTP/AVP` carrying T.140/RED), if the
    /// offer/answer carried one alongside the audio. `None` for an audio-only SDP. Parsed but relayed
    /// transparently (PR 1 does not decode RED/T.140 — RFC 2198 / RFC 4103 payload parsing lands later).
    pub text: Option<TextMediaInfo>,
    /// The first T.38 fax stream (`m=image ... udptl t38`), if the offer/answer carried one alongside
    /// the audio. `None` when it carried none. A T.30 switchover usually replaces the audio instead of
    /// sitting beside it, and that SDP has no `m=audio` at all, so it never produces a [`MediaInfo`] —
    /// see [`parse_session`] and [`ParsedSdp::ImageOnly`].
    pub image: Option<ImageMediaInfo>,
}

/// The transport of an `m=image` section — the `<proto>` field of the media line (RFC 4566 §5.14),
/// as ITU-T T.38 Annex D spells it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ImageTransport {
    /// `udptl` — T.38 over UDPTL (T.38 Annex D), the transport deployed fax actually uses and the
    /// only one the engine relays.
    Udptl,
    /// A legal T.38 transport the engine does not relay: `TCP` (T.38 Annex E) or `UDP/TLS/UDPTL`.
    /// Also covers an unrecognised token — the engine declines what it cannot anchor rather than
    /// guessing at it.
    Unsupported(String),
}

impl ImageTransport {
    /// Classify a media line's `<proto>` token. Matched case-insensitively: T.38 Annex D writes
    /// `udptl` in lower case while RFC 4566 leaves the token's case unconstrained, and endpoints
    /// differ in practice.
    fn classify(token: &str) -> Self {
        if token.eq_ignore_ascii_case("udptl") {
            Self::Udptl
        } else {
            Self::Unsupported(token.to_string())
        }
    }

    /// Whether the engine can anchor and relay this transport.
    #[must_use]
    pub fn is_relayable(&self) -> bool {
        matches!(self, Self::Udptl)
    }
}

/// The remote T.38 fax transport advertised by an SDP `m=image` section (ITU-T T.38 Annex D,
/// RFC 3362).
///
/// UDPTL is **not** RTP: there is no RTP header, no payload type, no SSRC, and no RTCP — so this
/// carries a single address and nothing else the audio path would recognise. The engine relays the
/// datagrams opaquely and never parses them, which is why the T.38 attributes that configure the
/// far ends' fax behaviour (`a=T38FaxVersion`, `a=T38MaxBitRate`, `a=T38FaxRateManagement`,
/// `a=T38FaxUdpEC`, …) are passed through untouched rather than captured here — they are a contract
/// between the two fax endpoints, not with the relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageMediaInfo {
    /// Where the peer receives the fax stream: its media-level `c=` (else the session `c=`) with the
    /// `m=image` port.
    pub remote: SocketAddr,
    /// The section's transport. Only [`ImageTransport::Udptl`] is relayed.
    pub transport: ImageTransport,
    /// The `m=image` format list (the fields after the transport), in offered order — `t38` on a
    /// T.38 offer. Kept so a declined section can be re-emitted with its formats intact, which
    /// RFC 3264 §6 requires of a rejected stream.
    pub formats: Vec<String>,
}

/// The remote RFC 4103 text (T.140-over-RTP) transport advertised by an SDP `m=text` section, parsed
/// alongside the audio [`MediaInfo`]. The engine anchors and transparently relays this stream; the
/// T.140/RED payload (RFC 4103 / RFC 2198) is not decoded here — only its transport, security posture,
/// and the negotiated T.140/RED payload types are captured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TextMediaInfo {
    /// Remote RTP address of the text stream (its media-level `c=` else the session `c=`, with the
    /// `m=text` port).
    pub remote_rtp: SocketAddr,
    /// Remote RTCP address: the text `a=rtcp:` port if present, else RTP port + 1 (RFC 3550); equal to
    /// `remote_rtp` when the text stream offered `a=rtcp-mux` (RFC 5761).
    pub remote_rtcp: SocketAddr,
    /// Whether the text stream offered `a=rtcp-mux` (RTP and RTCP share one port, RFC 5761).
    pub rtcp_mux: bool,
    /// Whether the `m=text` transport is a secure profile (`RTP/SAVP[F]`) — SRTP-keyed text. When set,
    /// the engine anchors the text stream as an SDES-SRTP leg (`crypto` carries the peer's key), keying a
    /// per-leg `SecureLeg` that decrypts ingress / encrypts egress, exactly as the audio SDES bridge does.
    pub secure: bool,
    /// The `a=crypto` lines offered in the text section (RFC 4568 SDES), in order — the peer's SRTP key
    /// candidates for the text stream, filtered as the audio `crypto` is. Empty for a plaintext text
    /// section. The first one keys the text leg's inbound context and names the answer's tag.
    pub crypto: Vec<CryptoAttribute>,
    /// The negotiated T.140 payload type (`a=rtpmap:<pt> t140/1000`, RFC 4103 §5), if the section
    /// carried one. Case-insensitive on the encoding name; the 1000 Hz clock is the RFC 4103 T.140 rate.
    pub t140_payload_type: Option<u8>,
    /// The negotiated RFC 2198 redundancy payload type (`a=rtpmap:<pt> red/1000`) wrapping the T.140
    /// blocks, if the section offered redundancy. Case-insensitive; PR 1 relays the RED packets
    /// verbatim (the redundant-block decode is a follow-up).
    pub red_payload_type: Option<u8>,
}

/// A DTLS certificate fingerprint (RFC 8122), carried in `a=fingerprint`. In DTLS-SRTP the SDP does
/// not carry keys (as SDES does); it carries the hash of the peer's self-signed certificate, and the
/// handshake is only trusted if the presented certificate hashes to this value (RFC 5763 §5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Fingerprint {
    /// The hash-function token, lowercased (RFC 8122 §5 registers `sha-256`, `sha-1`, …). Kept as a
    /// string so an unknown-but-well-formed algorithm still round-trips through the rewriter.
    pub hash_function: String,
    /// The certificate-hash octets (the `:`-separated hex pairs, decoded).
    pub bytes: Vec<u8>,
}

impl Fingerprint {
    /// Parse an `a=fingerprint:<hash-func> <hex:hex:…>` attribute body (RFC 8122 §5). Returns `None`
    /// for a missing prefix, a missing hash/value, or a non-hex octet.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        let body = value.strip_prefix("fingerprint:")?;
        let (hash_function, hex) = body.trim().split_once(char::is_whitespace)?;
        let bytes = hex
            .trim()
            .split(':')
            .map(|octet| u8::from_str_radix(octet.trim(), 16).ok())
            .collect::<Option<Vec<u8>>>()?;
        if hash_function.is_empty() || bytes.is_empty() {
            return None;
        }
        Some(Fingerprint {
            hash_function: hash_function.to_ascii_lowercase(),
            bytes,
        })
    }

    /// The `fingerprint:<hash-func> <HEX:HEX:…>` attribute value (without the leading `a=`), uppercase
    /// hex per RFC 8122 §5.
    #[must_use]
    pub fn to_attribute_value(&self) -> String {
        let hex: Vec<String> = self
            .bytes
            .iter()
            .map(|byte| format!("{byte:02X}"))
            .collect();
        format!("fingerprint:{} {}", self.hash_function, hex.join(":"))
    }
}

/// The DTLS role from `a=setup` (RFC 4145 §4, applied to DTLS-SRTP by RFC 5763 §5): which endpoint
/// initiates the DTLS handshake.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Setup {
    /// `active` — this endpoint starts the handshake (the DTLS client).
    Active,
    /// `passive` — this endpoint waits for the handshake (the DTLS server).
    Passive,
    /// `actpass` — offer-only: willing to be either; the answerer chooses (RFC 5763 §5).
    Actpass,
    /// `holdconn` — the connection is on hold; do not establish it yet (RFC 4145 §4).
    Holdconn,
}

impl Setup {
    /// Parse an `a=setup:<role>` attribute body (RFC 4145 §4). Returns `None` for an unknown role.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.strip_prefix("setup:")?.trim() {
            "active" => Some(Setup::Active),
            "passive" => Some(Setup::Passive),
            "actpass" => Some(Setup::Actpass),
            "holdconn" => Some(Setup::Holdconn),
            _ => None,
        }
    }

    /// The `a=setup` role token.
    #[must_use]
    pub fn token(self) -> &'static str {
        match self {
            Setup::Active => "active",
            Setup::Passive => "passive",
            Setup::Actpass => "actpass",
            Setup::Holdconn => "holdconn",
        }
    }
}

/// The stream direction a party declares **for itself** (RFC 4566 §6 / RFC 8866 §6.7): `a=sendrecv`,
/// `a=sendonly`, `a=recvonly`, `a=inactive`.
///
/// Read from the perspective of whoever wrote the SDP, which is what makes it usable for hold
/// detection: a party that signals `recvonly` or `inactive` has told us it will send nothing, so its
/// silence is the session state the signalling asked for, not a dead media path. Absent means
/// `sendrecv` (RFC 4566 §6 — "if none of the attributes are present, `sendrecv` is assumed").
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MediaDirection {
    /// `sendrecv`, or no direction attribute at all — the party sends and receives.
    #[default]
    SendRecv,
    /// `sendonly` — the party sends but does not receive.
    SendOnly,
    /// `recvonly` — the party receives but does not send. The classic hold-the-far-end direction
    /// answered to a `sendonly` offer (RFC 3264 §8.4).
    RecvOnly,
    /// `inactive` — the party neither sends nor receives (RFC 3264 §8.4, the both-ends-on-hold case).
    Inactive,
}

impl MediaDirection {
    /// Parse a bare direction attribute body. Returns `None` for any other attribute.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value.trim() {
            "sendrecv" => Some(MediaDirection::SendRecv),
            "sendonly" => Some(MediaDirection::SendOnly),
            "recvonly" => Some(MediaDirection::RecvOnly),
            "inactive" => Some(MediaDirection::Inactive),
            _ => None,
        }
    }

    /// Whether the party that wrote this attribute said it will **send** media.
    ///
    /// This is the whole question the idle reaper needs to ask: a leg whose peer is not expected to
    /// send cannot be judged dead by its silence (RFC 3264 §8.4 permits a held party to send nothing
    /// at all).
    #[must_use]
    pub fn peer_sends(self) -> bool {
        matches!(self, MediaDirection::SendRecv | MediaDirection::SendOnly)
    }

    /// The direction attribute token, as it appears after `a=`.
    #[must_use]
    pub fn token(self) -> &'static str {
        match self {
            MediaDirection::SendRecv => "sendrecv",
            MediaDirection::SendOnly => "sendonly",
            MediaDirection::RecvOnly => "recvonly",
            MediaDirection::Inactive => "inactive",
        }
    }
}

/// One `a=rtpmap:<pt> <encoding>/<clock>[/<channels>]` entry (RFC 4566 §6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RtpMap {
    /// The dynamic or static payload type this maps.
    pub payload_type: u8,
    /// The encoding name (e.g. `PCMU`, `AMR-WB`, `telephone-event`).
    pub encoding_name: String,
    /// The RTP clock rate in Hz.
    pub clock_rate_hz: u32,
    /// Channel count (defaults to 1 when the optional `/channels` suffix is absent).
    pub channels: u8,
}

/// The media type of an SDP `m=` section, so [`rewrite`] can tell which section any line belongs to
/// and scope the audio-only ICE/crypto/fingerprint/rtcp-mux strips to the session + audio regions —
/// never corrupting a text or video (`Other`) section (RFC 4566 §5.14 multi-`m=` SDP).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MediaKind {
    /// `m=audio` — the (single) audio stream this engine anchors/transcodes.
    Audio,
    /// `m=text` — an RFC 4103 Real-Time Text stream.
    Text,
    /// `m=image` — a T.38 fax stream (ITU-T T.38 Annex D / RFC 3362). Not RTP: the media type is
    /// `image` and the transport is UDPTL, so nothing about the audio path applies to it.
    Image,
    /// Any other media (`m=video`, `m=application`, …) — passed through verbatim.
    Other,
}

impl MediaInfo {
    /// Whether the peer offered ICE (carries an `a=ice-ufrag`).
    #[must_use]
    pub fn is_ice(&self) -> bool {
        self.ice_ufrag.is_some()
    }

    /// The negotiated audio codecs, in offered order, excluding telephone-event. Each payload type is
    /// resolved via its `a=rtpmap` or, failing that, the RFC 3551 static table; types that resolve to
    /// neither are skipped (the engine can only build codecs it knows).
    #[must_use]
    pub fn audio_codecs(&self) -> Vec<CodecSpec> {
        self.payload_types
            .iter()
            .filter_map(|&payload_type| self.codec_spec(payload_type))
            .filter(|spec| !spec.is_telephone_event())
            .collect()
    }

    /// The primary codec for the stream: the first audio codec, passing over an AMR payload type in
    /// a configuration the engine does not implement (RFC 4867 §8.3.1) when another codec follows.
    #[must_use]
    pub fn primary_codec(&self) -> Option<CodecSpec> {
        let codecs = self.audio_codecs();
        let supported = codecs.iter().find(|spec| spec.amr_unsupported().is_none());
        supported.or(codecs.first()).cloned()
    }

    /// The RFC 3389 comfort-noise (`CN`) payload type offered on this stream at `clock_rate_hz`, if
    /// any — so a single-leg local answer can send comfort noise the caller renders during idle gaps.
    /// A CN payload is clock-rate-specific (RFC 3389 §2), so only a match at the media's own RTP clock
    /// is usable: a `CN` `a=rtpmap` at that rate, else static payload type 13 (`CN/8000`, RFC 3551 §6)
    /// offered without an rtpmap when `clock_rate_hz == 8000`.
    #[must_use]
    pub fn comfort_noise_payload_type(&self, clock_rate_hz: u32) -> Option<u8> {
        if let Some(map) = self.rtpmaps.iter().find(|map| {
            map.encoding_name.eq_ignore_ascii_case("CN") && map.clock_rate_hz == clock_rate_hz
        }) {
            return Some(map.payload_type);
        }
        // Static PT 13 = CN/8000 (RFC 3551 §6), commonly offered bare (no rtpmap). Only honour it when
        // no rtpmap re-purposed 13 to something else at another rate.
        if clock_rate_hz == 8000
            && self.payload_types.contains(&13)
            && !self.rtpmaps.iter().any(|map| map.payload_type == 13)
        {
            return Some(13);
        }
        None
    }

    /// Every RFC 3389 comfort-noise payload type this stream offers, with the RTP clock rate it runs
    /// at (see [`Self::comfort_noise_payload_type`]), for the clock rates the engine's codecs use.
    #[must_use]
    pub fn comfort_noise_payload_types(&self) -> Vec<(u32, u8)> {
        [8_000, 16_000, 32_000, 48_000]
            .into_iter()
            .filter_map(|clock_rate_hz| {
                self.comfort_noise_payload_type(clock_rate_hz)
                    .map(|payload_type| (clock_rate_hz, payload_type))
            })
            .collect()
    }

    /// The egress packetization for this stream: the negotiated `a=ptime`, capped by `a=maxptime`
    /// when the peer set one (RFC 4566 §6 — `maxptime` is "the maximum amount of media that can be
    /// encapsulated in each packet", so sending a longer packet is sending one the peer said it
    /// would not take). Applies to every codec; RFC 7587 §7 is what makes it matter for Opus, whose
    /// frame durations range up to 120 ms.
    fn effective_ptime_ms(&self) -> u8 {
        match self.maxptime_ms {
            Some(maxptime) if maxptime >= 1 => self.ptime_ms.min(maxptime),
            _ => self.ptime_ms,
        }
    }

    /// Resolve a payload type to a [`CodecSpec`] via its rtpmap, else the static table.
    fn codec_spec(&self, payload_type: u8) -> Option<CodecSpec> {
        let ptime_ms = self.effective_ptime_ms();
        if let Some(map) = self
            .rtpmaps
            .iter()
            .find(|map| map.payload_type == payload_type)
        {
            let spec = CodecSpec::new(
                payload_type,
                &map.encoding_name,
                map.clock_rate_hz,
                map.channels,
                ptime_ms,
            );
            // The RFC 4867 parameters: payload format, mode set and mode change restrictions.
            if spec.is_amr() {
                let fmtp = self.amr_fmtp.iter().find(|(pt, _)| *pt == payload_type);
                return Some(amr::negotiated(spec, fmtp.map(|(_, fmtp)| fmtp)));
            }
            // Honour the peer's G.729 `annexb=` (RFC 3555 §4.1.13). Absent means yes, which is what
            // `CodecSpec::new` already sets, so only an explicit declaration moves it.
            if spec.encoding_name == "G729" {
                if let Some((_, wanted)) = self.annex_b.iter().find(|(pt, _)| *pt == payload_type) {
                    return Some(spec.with_annex_b(*wanted));
                }
                return Some(spec);
            }
            if spec.is_evs() {
                return Some(evs::negotiated(spec, &self.evs_params, payload_type));
            }
            // Carry the peer's RFC 7587 §6.1 Opus parameters onto the spec: `sprop-stereo` decides
            // the ingress channel layout the decoder is built for, `maxptime` caps the egress ptime,
            // and the rest are the rate-control/FEC/DTX limits the Opus encoder honours. An `a=maxptime`
            // attribute (RFC 7587 §7 maps `maxptime` to it, not to fmtp) overrides an fmtp copy.
            if spec.is_opus() {
                let mut params = self
                    .opus_params
                    .iter()
                    .find(|(pt, _)| *pt == payload_type)
                    .map(|(_, params)| *params);
                if let Some(maxptime) = self.maxptime_ms {
                    let mut resolved = params.unwrap_or_default();
                    resolved.max_ptime_ms = OpusParams::clamp_ptime_ms(maxptime);
                    params = Some(resolved);
                }
                return Some(spec.with_opus_params(params));
            }
            return Some(spec);
        }
        CodecSpec::from_static_payload_type(payload_type, ptime_ms)
    }
}

/// The engine endpoints to advertise in a rewritten SDP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EngineMedia {
    /// The engine's RTP endpoint (its bound `local_addr`). The **port** is advertised in `m=audio`;
    /// the IP is *not* — [`Self::advertised_ip`] is (they differ behind 1:1 NAT / a named interface).
    pub rtp: SocketAddr,
    /// The engine's RTCP endpoint, when not multiplexed (advertised as `a=rtcp:`). `None` ⇒
    /// rtcp-mux (any `a=rtcp:` line is dropped; RTCP rides the RTP port). Only its port is advertised.
    pub rtcp: Option<SocketAddr>,
    /// The IP advertised in `c=`/`o=`/ICE-candidate lines — the named interface's advertised (public)
    /// address, which equals `rtp.ip()` when no interface overrides it. Decoupling the advertised IP
    /// from the bound IP is what lets the engine bind a private/wildcard address yet hand peers a
    /// routable one; it is presentation-only and never feeds the source gate or latch.
    pub advertised_ip: IpAddr,
}

impl EngineMedia {
    /// Advertise the engine's *bound* address — `advertised_ip` = the RTP endpoint's own IP. The
    /// common case with no named-interface / advertised-IP override; the engine sets `advertised_ip`
    /// explicitly (via the struct literal) when an interface decouples the advertised IP from the bound
    /// one. Its family always matches `rtp`, so `c=`/`a=candidate` stay well-formed.
    #[must_use]
    pub fn new(rtp: SocketAddr, rtcp: Option<SocketAddr>) -> Self {
        Self {
            rtp,
            rtcp,
            advertised_ip: rtp.ip(),
        }
    }
}

/// A rewritten SDP plus the remote media info parsed from the input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rewritten {
    /// The rewritten SDP advertising the engine endpoints.
    pub sdp: String,
    /// The remote audio info parsed from the input SDP.
    pub media: MediaInfo,
}

/// The result of re-originating a fax-only SDP ([`rewrite_image_only`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RewrittenImage {
    /// The rewritten SDP advertising the engine's image endpoint.
    pub sdp: String,
    /// The remote fax transport parsed from the input SDP.
    pub image: ImageMediaInfo,
}

/// Indices and values located in one scan of an SDP's audio stream.
struct AudioScan {
    session_conn: Option<(usize, IpAddr)>,
    audio_media: Option<(usize, u16)>,
    audio_conn: Option<(usize, IpAddr)>,
    rtcp_mux: bool,
    /// The audio stream's direction attribute (RFC 4566 §6), session- or media-level with media-level
    /// winning. `None` until one is seen; absence resolves to [`MediaDirection::SendRecv`].
    direction: Option<MediaDirection>,
    /// `a=rtcp:` line within the audio section: (line index, port).
    audio_rtcp: Option<(usize, u16)>,
    /// The `m=audio` transport profile (the third field, e.g. `RTP/AVP` or `RTP/SAVP`).
    transport: Option<String>,
    /// The `m=audio` payload-type list (fields after the transport), in offered order.
    payload_types: Vec<u8>,
    /// `a=rtpmap` entries in the audio section.
    rtpmaps: Vec<RtpMap>,
    /// `a=fmtp` RFC 4867 parameters in the audio section (payload type → parameter set).
    fmtp_amr: Vec<(u8, AmrFmtp)>,
    /// `a=fmtp` RFC 7587 Opus parameters in the audio section (payload type → parameter set).
    fmtp_opus: Vec<(u8, OpusParams)>,
    /// `a=fmtp` `audio/EVS` parameters in the audio section (payload type → parameter set).
    fmtp_evs: Vec<(u8, EvsParams)>,
    /// `a=fmtp` `annexb=` declarations in the audio section (payload type → wanted).
    fmtp_annex_b: Vec<(u8, bool)>,
    /// The audio stream's `a=ptime`, if present.
    ptime_ms: Option<u8>,
    /// The audio stream's `a=maxptime`, if present (RFC 4566 §6).
    maxptime_ms: Option<u8>,
    /// Parsed `a=crypto` lines in the audio section, in order (RFC 4568).
    crypto: Vec<CryptoAttribute>,
    /// The peer's DTLS fingerprint / setup role (`a=fingerprint` / `a=setup`), session- or media-level.
    fingerprint: Option<Fingerprint>,
    setup: Option<Setup>,
    /// The peer's `a=tls-id` (RFC 8842 §4), session- or media-level.
    tls_id: Option<String>,
    /// Peer ICE credentials (`a=ice-ufrag` / `a=ice-pwd`), session- or media-level.
    ice_ufrag: Option<String>,
    ice_pwd: Option<String>,
    /// The peer's `a=candidate` lines for the audio stream (RFC 8839 §5.1), in offered order.
    candidates: Vec<Candidate>,
    /// The peer's `a=ice-options` tokens (RFC 8839 §5.6) — `trickle` above all.
    ice_options: IceOptions,
    /// Whether the peer sent `a=end-of-candidates` (RFC 8838 §14).
    end_of_candidates: bool,
    /// Whether the peer advertised `a=ice-lite` (RFC 8839 §5.2).
    ice_lite: bool,
    /// Whether the peer sent `a=ice-mismatch` (RFC 8839 §5.3).
    ice_mismatch: bool,
    /// Every `m=` section in order: (line index of the `m=` line, its media kind). Lets [`rewrite`]
    /// map any line to the section it belongs to, so the audio-only attribute strips never touch a
    /// text/other section (fixes the multi-`m=` strip-scoping bug).
    sections: Vec<(usize, MediaKind)>,
    /// The FIRST `m=text` (RFC 4103) section: (line index, port). `None` for an audio-only SDP.
    text_media: Option<(usize, u16)>,
    /// The `m=text` transport profile (3rd field, e.g. `RTP/AVP` or `RTP/SAVP`).
    text_transport: Option<String>,
    /// The text section's media-level `c=` connection: (line index, address). Falls back to the
    /// session `c=` when absent.
    text_conn: Option<(usize, IpAddr)>,
    /// The text section's `a=rtcp:` line: (line index, port).
    text_rtcp: Option<(usize, u16)>,
    /// Whether the text section offered `a=rtcp-mux` (RFC 5761).
    text_rtcp_mux: bool,
    /// `a=rtpmap` entries in the text section — resolves the `t140`/`red` payload types (RFC 4103).
    text_rtpmaps: Vec<RtpMap>,
    /// Parsed `a=crypto` lines in the text section, in order (RFC 4568) — the SDES key candidates for a
    /// secure (`RTP/SAVP`) text stream. Empty for a plaintext text section. Scoped to the text section
    /// exactly as `crypto` is to the audio section (the same section scoping that fixes the multi-`m=` bug).
    text_crypto: Vec<CryptoAttribute>,
    /// The FIRST `m=image` (T.38) section: (line index, port). `None` when the SDP carries no fax
    /// stream.
    image_media: Option<(usize, u16)>,
    /// The `m=image` transport (3rd field) and format list — `udptl t38` on a deployed T.38 offer.
    image_transport: Option<String>,
    /// The `m=image` format list (the fields after the transport), in offered order.
    image_formats: Vec<String>,
    /// The image section's media-level `c=` connection: (line index, address). Falls back to the
    /// session `c=` when absent.
    image_conn: Option<(usize, IpAddr)>,
}

/// Parse an `a=rtpmap` attribute body (`rtpmap:<pt> <encoding>/<clock>[/<channels>]`).
fn parse_rtpmap(value: &str) -> Option<RtpMap> {
    let body = value.strip_prefix("rtpmap:")?;
    let (payload_type, rest) = body.split_once(char::is_whitespace)?;
    let payload_type = payload_type.parse::<u8>().ok()?;
    let mut fields = rest.trim().split('/');
    let encoding_name = fields.next()?.trim().to_string();
    let clock_rate_hz = fields.next()?.trim().parse::<u32>().ok()?;
    let channels = fields
        .next()
        .and_then(|count| count.trim().parse::<u8>().ok())
        .unwrap_or(1);
    Some(RtpMap {
        payload_type,
        encoding_name,
        clock_rate_hz,
        channels,
    })
}

/// Split an `a=fmtp:<pt> <params>` attribute body into its payload type and its parameter list.
/// `None` when the prefix, the payload type, or the parameter list is missing. Shared by every fmtp
/// parser so the payload-type split lives in one place (RFC 4566 §6).
fn split_fmtp(value: &str) -> Option<(u8, &str)> {
    let body = value.strip_prefix("fmtp:")?;
    let (payload_type, params) = body.split_once(char::is_whitespace)?;
    Some((payload_type.trim().parse::<u8>().ok()?, params))
}

/// Look up one `key=value` fmtp parameter (case-insensitive key, `;`-separated list in any order —
/// RFC 4566 §6). Returns the trimmed value, or `None` when the key is absent.
fn fmtp_param<'a>(params: &'a str, key: &str) -> Option<&'a str> {
    params.split(';').map(str::trim).find_map(|param| {
        let (name, value) = param.split_once('=')?;
        name.trim().eq_ignore_ascii_case(key).then(|| value.trim())
    })
}

/// Parse an RFC 7587 §6.1 `0`/`1` fmtp flag. Any other token (including an empty value or a
/// non-numeric one) leaves the RFC default in place rather than guessing — a garbled flag must not
/// silently turn a feature on.
fn fmtp_flag(params: &str, key: &str, default: bool) -> bool {
    match fmtp_param(params, key) {
        Some("1") => true,
        Some("0") => false,
        _ => default,
    }
}

/// Parse an `a=fmtp:<pt> …annexb=<yes|no>…` body into `(payload_type, wanted)` (RFC 3555 §4.1.13).
///
/// Returns `None` when the line has no parseable payload type or carries no `annexb=` parameter, so
/// that a payload type which declared nothing keeps the RFC's default of *yes* rather than being
/// recorded as an explicit no.
fn parse_fmtp_annex_b(value: &str) -> Option<(u8, bool)> {
    let (payload_type, params) = split_fmtp(value)?;
    let field = fmtp_param(params, "annexb")?;
    match field.trim().to_ascii_lowercase().as_str() {
        "yes" => Some((payload_type, true)),
        "no" => Some((payload_type, false)),
        // Anything else is malformed. RFC 3555 defines two values; guessing at a third would pick a
        // posture the peer did not ask for, so the default stands.
        _ => None,
    }
}

/// Parse an `a=fmtp:<pt> …` body into `(payload_type, OpusParams)` (RFC 7587 §6.1).
///
/// Returns `None` when the line has no parseable payload type, or when it carries **no** recognised
/// Opus parameter — an fmtp for some other codec (an AMR `mode-set`, say) must not be recorded as an
/// all-defaults Opus parameter set. Every parameter is independently optional: an absent, empty, or
/// malformed value leaves the RFC 7587 §6.1 default in place, and an out-of-range numeric value is
/// clamped into the range the RFC permits. Nothing here can panic — the whole body is untrusted.
fn parse_fmtp_opus(value: &str) -> Option<(u8, OpusParams)> {
    const KEYS: [&str; 8] = [
        "maxaveragebitrate",
        "maxplaybackrate",
        "maxptime",
        "stereo",
        "sprop-stereo",
        "cbr",
        "useinbandfec",
        "usedtx",
    ];
    let (payload_type, params) = split_fmtp(value)?;
    if !KEYS.iter().any(|key| fmtp_param(params, key).is_some()) {
        return None;
    }
    let default = OpusParams::default();
    let parsed = OpusParams {
        max_average_bitrate: fmtp_param(params, "maxaveragebitrate")
            .and_then(|value| value.parse::<u32>().ok())
            .map(OpusParams::clamp_average_bitrate),
        max_playback_rate_hz: fmtp_param(params, "maxplaybackrate")
            .and_then(|value| value.parse::<u32>().ok())
            .map_or(default.max_playback_rate_hz, |rate| {
                OpusParams::clamp_playback_rate_hz(rate)
            }),
        // RFC 7587 §7 maps `maxptime` to the SDP `a=maxptime` attribute; some UAs also put it in the
        // fmtp (§6.1 registers it as a media-type parameter, so it is legal there for non-SDP
        // transports). Accept both — `MediaInfo::codec_spec` lets the attribute win.
        max_ptime_ms: fmtp_param(params, "maxptime")
            .and_then(|value| value.parse::<u16>().ok())
            .map_or(default.max_ptime_ms, |ptime| {
                OpusParams::clamp_ptime_ms(u8::try_from(ptime).unwrap_or(u8::MAX))
            }),
        stereo: fmtp_flag(params, "stereo", default.stereo),
        sprop_stereo: fmtp_flag(params, "sprop-stereo", default.sprop_stereo),
        cbr: fmtp_flag(params, "cbr", default.cbr),
        use_inband_fec: fmtp_flag(params, "useinbandfec", default.use_inband_fec),
        use_dtx: fmtp_flag(params, "usedtx", default.use_dtx),
    };
    Some((payload_type, parsed))
}

/// Parse a `c=` connection line body (`IN IP4 <addr>` or `IN IP6 <addr>`, RFC 4566 §5.7). The
/// addrtype declares the family, so the parsed address must match it — an `IP6` line carrying an
/// IPv4 literal (or vice versa) is rejected rather than silently mis-typed. Multicast TTL/count
/// suffixes (`<addr>/<ttl>`) are not split here; unicast media (the relay's only case) carries a
/// bare address.
fn parse_connection_addr(value: &str) -> Option<IpAddr> {
    let mut parts = value.split_whitespace();
    match (parts.next(), parts.next(), parts.next()) {
        (Some("IN"), Some("IP4"), Some(addr)) => {
            addr.parse::<IpAddr>().ok().filter(IpAddr::is_ipv4)
        }
        (Some("IN"), Some("IP6"), Some(addr)) => {
            addr.parse::<IpAddr>().ok().filter(IpAddr::is_ipv6)
        }
        _ => None,
    }
}

/// Parse an `m=<media> <port> …` line body into its media kind and port (RFC 4566 §5.14). Returns the
/// [`MediaKind`] for every section (so the scan can record it) and the port when it parses — `None`
/// port for a malformed/`0`-less field. Generalises the old audio-only `parse_media_port`.
fn parse_media_line(value: &str) -> (MediaKind, Option<u16>) {
    let mut parts = value.split_whitespace();
    let kind = match parts.next() {
        Some("audio") => MediaKind::Audio,
        Some("text") => MediaKind::Text,
        Some("image") => MediaKind::Image,
        _ => MediaKind::Other,
    };
    let port = parts.next().and_then(|port| port.parse::<u16>().ok());
    (kind, port)
}

/// Parse the port from an `a=rtcp:<port> [...]` attribute body (`rtcp:<port> ...`).
fn parse_rtcp_attr(value: &str) -> Option<u16> {
    value
        .strip_prefix("rtcp:")?
        .split_whitespace()
        .next()
        .and_then(|port| port.parse::<u16>().ok())
}

/// Scan the SDP once, recording the audio stream's connection, port, and RTCP attributes.
fn scan(sdp: &str) -> AudioScan {
    let mut scan = AudioScan {
        session_conn: None,
        audio_media: None,
        audio_conn: None,
        rtcp_mux: false,
        direction: None,
        audio_rtcp: None,
        transport: None,
        candidates: Vec::new(),
        ice_options: IceOptions::default(),
        end_of_candidates: false,
        ice_lite: false,
        ice_mismatch: false,
        payload_types: Vec::new(),
        rtpmaps: Vec::new(),
        fmtp_amr: Vec::new(),
        fmtp_annex_b: Vec::new(),
        fmtp_opus: Vec::new(),
        fmtp_evs: Vec::new(),
        ptime_ms: None,
        maxptime_ms: None,
        crypto: Vec::new(),
        fingerprint: None,
        setup: None,
        tls_id: None,
        ice_ufrag: None,
        ice_pwd: None,
        sections: Vec::new(),
        text_media: None,
        text_transport: None,
        text_conn: None,
        text_rtcp: None,
        text_rtcp_mux: false,
        text_rtpmaps: Vec::new(),
        text_crypto: Vec::new(),
        image_media: None,
        image_transport: None,
        image_formats: Vec::new(),
        image_conn: None,
    };
    let mut seen_media = false;
    let mut in_audio = false;
    let mut in_text = false;
    let mut in_image = false;

    for (index, raw_line) in sdp.split('\n').enumerate() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        match key {
            "m" => {
                seen_media = true;
                let (kind, port) = parse_media_line(value);
                // Record every section (index + kind) so `rewrite` can scope its edits per section.
                scan.sections.push((index, kind));
                // Leaving one section always resets every "in-section" flag; the arms below re-set
                // the one that applies when this m-line opens a section we capture.
                in_audio = false;
                in_text = false;
                in_image = false;
                match kind {
                    MediaKind::Audio if scan.audio_media.is_none() => {
                        if let Some(port) = port {
                            scan.audio_media = Some((index, port));
                            // `audio <port> <proto> <pt> <pt> …`: the transport is field 2, payload
                            // types follow it (the codec priority order).
                            let mut fields = value.split_whitespace();
                            scan.transport = fields.nth(2).map(str::to_string);
                            scan.payload_types = fields
                                .filter_map(|field| field.parse::<u8>().ok())
                                .collect();
                            in_audio = true;
                        }
                    }
                    MediaKind::Text if scan.text_media.is_none() => {
                        if let Some(port) = port {
                            scan.text_media = Some((index, port));
                            // `text <port> <proto> <pt> …`: transport is field 2 (secure = a SAVP
                            // profile), the T.140/RED payload types follow.
                            scan.text_transport =
                                value.split_whitespace().nth(2).map(str::to_string);
                            in_text = true;
                        }
                    }
                    MediaKind::Image if scan.image_media.is_none() => {
                        if let Some(port) = port {
                            scan.image_media = Some((index, port));
                            // `image <port> <proto> <format> …` (T.38 Annex D): the transport is
                            // field 2 (`udptl`) and the format list is `t38`. There are no payload
                            // types — UDPTL is not RTP — so nothing here parses as a number.
                            let mut fields = value.split_whitespace();
                            scan.image_transport = fields.nth(2).map(str::to_string);
                            scan.image_formats = fields.map(str::to_string).collect();
                            in_image = true;
                        }
                    }
                    _ => {}
                }
            }
            "c" => {
                if let Some(addr) = parse_connection_addr(value) {
                    if !seen_media {
                        scan.session_conn = Some((index, addr));
                    } else if in_audio && scan.audio_conn.is_none() {
                        scan.audio_conn = Some((index, addr));
                    } else if in_text && scan.text_conn.is_none() {
                        scan.text_conn = Some((index, addr));
                    } else if in_image && scan.image_conn.is_none() {
                        scan.image_conn = Some((index, addr));
                    }
                }
            }
            "a" => {
                // ICE / DTLS credentials apply to the audio stream only here: capture them in the
                // session region (before any `m=`) or inside the audio section, media-level winning.
                // Scoping to session-or-audio keeps a text/video section's own `a=ice-*`/`a=fingerprint`
                // /`a=setup` from bleeding into the audio [`MediaInfo`] (the parse side of the multi-`m=`
                // bug the rewrite scoping fixes).
                let session_or_audio = !seen_media || in_audio;
                if let Some(ufrag) = value.strip_prefix("ice-ufrag:") {
                    if session_or_audio && (in_audio || scan.ice_ufrag.is_none()) {
                        scan.ice_ufrag = Some(ufrag.trim().to_string());
                    }
                } else if let Some(pwd) = value.strip_prefix("ice-pwd:") {
                    if session_or_audio && (in_audio || scan.ice_pwd.is_none()) {
                        scan.ice_pwd = Some(pwd.trim().to_string());
                    }
                } else if value == "ice-lite" {
                    // RFC 8839 §5.2: the peer is an ICE-lite agent. A full agent facing a lite peer
                    // is always the controlling one (RFC 8445 §6.1.1), so this drives role selection.
                    scan.ice_lite = true;
                } else if value.starts_with("ice-options:") {
                    // RFC 8839 §5.6, session- or media-level; media-level wins (like the credentials).
                    if in_audio || scan.ice_options.is_empty() {
                        scan.ice_options = IceOptions::parse(value);
                    }
                } else if value.starts_with("ice-mismatch") {
                    // RFC 8839 §5.3: the peer could not use our ICE because the SDP was rewritten
                    // in transit (a SIP ALG). Session- or media-level.
                    scan.ice_mismatch = true;
                } else if value.starts_with("end-of-candidates") {
                    // RFC 8838 §14: the peer's candidate list is complete — no more will trickle in.
                    scan.end_of_candidates = true;
                } else if let Some(candidate) = value.strip_prefix("candidate:") {
                    // RFC 8839 §5.1. Only the audio stream's candidates matter to us (one m= section
                    // is anchored per leg), and a candidate is skipped — never fatal — when it names
                    // something we cannot use: an mDNS `.local` name (we do not resolve those;
                    // connectivity still succeeds via peer-reflexive discovery from the peer's own
                    // checks, RFC 8445 §7.3.1.3) or a malformed line from a broken UA.
                    if in_audio {
                        match Candidate::parse(value) {
                            Ok(candidate) => scan.candidates.push(candidate),
                            Err(error) if error.is_unresolved_hostname() => {
                                tracing::debug!(
                                    target: "siphon_rtp::control",
                                    candidate = %candidate.trim(),
                                    "skipping mDNS ICE candidate (not resolved)"
                                );
                            }
                            Err(error) => {
                                tracing::debug!(
                                    target: "siphon_rtp::control",
                                    candidate = %candidate.trim(),
                                    %error,
                                    "skipping malformed ICE candidate"
                                );
                            }
                        }
                    }
                } else if value.starts_with("fingerprint:") {
                    // RFC 8122 `a=fingerprint` — session- or media-level; media-level wins (like ICE).
                    if session_or_audio && (in_audio || scan.fingerprint.is_none()) {
                        if let Some(fingerprint) = Fingerprint::parse(value) {
                            scan.fingerprint = Some(fingerprint);
                        }
                    }
                } else if value.starts_with("setup:") {
                    // RFC 4145 `a=setup` — session- or media-level; media-level wins.
                    if session_or_audio && (in_audio || scan.setup.is_none()) {
                        if let Some(setup) = Setup::parse(value) {
                            scan.setup = Some(setup);
                        }
                    }
                } else if let Some(tls_id) = value.strip_prefix("tls-id:") {
                    // RFC 8842 §4 `a=tls-id` — session- or media-level; media-level wins.
                    let tls_id = tls_id.trim();
                    if session_or_audio && !tls_id.is_empty() && (in_audio || scan.tls_id.is_none())
                    {
                        scan.tls_id = Some(tls_id.to_string());
                    }
                } else if let Some(direction) = MediaDirection::parse(value) {
                    // RFC 4566 §6 / RFC 8866 §6.7 direction attribute — session- or media-level, with
                    // media-level winning, exactly like the ICE credentials and `a=setup` above. It is
                    // the only thing in the SDP that distinguishes a held call from a dead media path:
                    // at the packet layer both are silence (RFC 3264 §8.4 lets a held party send
                    // nothing at all), so the idle reaper reads this rather than guessing.
                    //
                    // Matched last in the `session_or_audio` chain because a bare token cannot collide
                    // with the prefixed attributes above, and matched *before* the `in_text`/`in_audio`
                    // arms because a session-level direction line is in neither section.
                    if session_or_audio && (in_audio || scan.direction.is_none()) {
                        scan.direction = Some(direction);
                    }
                } else if in_text {
                    // Text section attributes needed to anchor + relay the RFC 4103 stream: its RTCP
                    // multiplexing intent, explicit RTCP port, and the `t140`/`red` rtpmaps.
                    if value == "rtcp-mux" {
                        scan.text_rtcp_mux = true;
                    } else if let Some(port) = parse_rtcp_attr(value) {
                        scan.text_rtcp = Some((index, port));
                    } else if value.starts_with("rtpmap:") {
                        if let Some(rtpmap) = parse_rtpmap(value) {
                            scan.text_rtpmaps.push(rtpmap);
                        }
                    } else if value.starts_with("crypto:") {
                        // RFC 4568 SDES key for a secure (`RTP/SAVP`) text stream — parsed here (scoped to
                        // the text section) so the engine can key the text `SecureLeg`. Ignore lines we
                        // cannot parse or key (unknown suite, bad key), exactly as the audio section does.
                        if let Some(crypto) = CryptoAttribute::parse_keyable(value) {
                            scan.text_crypto.push(crypto);
                        }
                    }
                } else if in_audio {
                    if value == "rtcp-mux" {
                        scan.rtcp_mux = true;
                    } else if let Some(port) = parse_rtcp_attr(value) {
                        scan.audio_rtcp = Some((index, port));
                    } else if value.starts_with("crypto:") {
                        // RFC 4568 SDES key; ignore lines we cannot parse or key (unknown suite, bad key).
                        if let Some(crypto) = CryptoAttribute::parse_keyable(value) {
                            scan.crypto.push(crypto);
                        }
                    } else if value.starts_with("rtpmap:") {
                        if let Some(rtpmap) = parse_rtpmap(value) {
                            scan.rtpmaps.push(rtpmap);
                        }
                    } else if value.starts_with("fmtp:") {
                        // One fmtp line can only belong to one codec, but the codec it belongs to is
                        // not known until the rtpmaps are resolved (SDP attribute order is free —
                        // RFC 4566 §5), so parse it for every parameter set the engine understands
                        // and let `MediaInfo::codec_spec` pick the one its codec cares about.
                        if let Some(amr) = amr::parse_fmtp(value) {
                            scan.fmtp_amr.push(amr);
                        }
                        if let Some(opus) = parse_fmtp_opus(value) {
                            scan.fmtp_opus.push(opus);
                        }
                        if let Some(declared) = evs::parse_fmtp(value) {
                            scan.fmtp_evs.push(declared);
                        }
                        if let Some(annex_b) = parse_fmtp_annex_b(value) {
                            scan.fmtp_annex_b.push(annex_b);
                        }
                    } else if let Some(maxptime) = value.strip_prefix("maxptime:") {
                        // RFC 4566 §6 / RFC 7587 §7: the longest packet the peer will accept.
                        scan.maxptime_ms = maxptime.trim().parse::<u8>().ok();
                    } else if let Some(ptime) = value.strip_prefix("ptime:") {
                        scan.ptime_ms = ptime.trim().parse::<u8>().ok();
                    }
                }
            }
            _ => {}
        }
    }
    scan
}

/// Resolve the parsed [`MediaInfo`] from a scan.
fn media_info(scan: &AudioScan) -> Result<MediaInfo, SdpError> {
    let (_, rtp_port) = scan.audio_media.ok_or(SdpError::NoAudioMedia)?;
    let (_, ip) = scan
        .audio_conn
        .or(scan.session_conn)
        .ok_or(SdpError::ConnectionAddress)?;
    let remote_rtp = SocketAddr::new(ip, rtp_port);
    let remote_rtcp = if scan.rtcp_mux {
        remote_rtp
    } else {
        let rtcp_port = scan
            .audio_rtcp
            .map(|(_, port)| port)
            .unwrap_or(rtp_port.wrapping_add(1));
        SocketAddr::new(ip, rtcp_port)
    };
    Ok(MediaInfo {
        remote_rtp,
        remote_rtcp,
        rtcp_mux: scan.rtcp_mux,
        // A secure profile is any `RTP/SAVP` variant: SDES (`RTP/SAVP[F]`) or DTLS (`UDP/TLS/RTP/SAVP[F]`).
        secure: scan
            .transport
            .as_deref()
            .is_some_and(|transport| transport.contains("SAVP")),
        // RFC 4566 §6: no direction attribute means `sendrecv`.
        direction: scan.direction.unwrap_or_default(),
        crypto: scan.crypto.clone(),
        // DTLS-SRTP: the transport is `UDP/TLS/RTP/SAVP[F]` (RFC 5764), keyed by the handshake, not SDES.
        dtls: scan
            .transport
            .as_deref()
            .is_some_and(|transport| transport.contains("UDP/TLS")),
        fingerprint: scan.fingerprint.clone(),
        setup: scan.setup,
        tls_id: scan.tls_id.clone(),
        ice_ufrag: scan.ice_ufrag.clone(),
        ice_pwd: scan.ice_pwd.clone(),
        candidates: scan.candidates.clone(),
        ice_options: scan.ice_options.clone(),
        end_of_candidates: scan.end_of_candidates,
        ice_lite: scan.ice_lite,
        ice_mismatch: scan.ice_mismatch,
        payload_types: scan.payload_types.clone(),
        rtpmaps: scan.rtpmaps.clone(),
        amr_fmtp: scan.fmtp_amr.clone(),
        annex_b: scan.fmtp_annex_b.clone(),
        opus_params: scan.fmtp_opus.clone(),
        evs_params: scan.fmtp_evs.clone(),
        ptime_ms: scan.ptime_ms.unwrap_or(DEFAULT_PTIME_MS),
        maxptime_ms: scan.maxptime_ms,
        text: text_media_info(scan),
        image: image_media_info(scan),
    })
}

/// Resolve the [`ImageMediaInfo`] for the first `m=image` section, if the SDP carried one with a
/// usable connection address (its own media-level `c=`, else the session `c=`).
///
/// An image section without any connection address is treated as absent, exactly as
/// [`text_media_info`] treats a text one: a stream we cannot address is not relayable, and failing
/// the whole parse over it would take the audio down with it.
///
/// A **port-0** section is still reported. RFC 3264 §6 makes `m=image 0 …` the answer's way of
/// saying "I do not want this stream", and the caller needs to see the refusal to tear the fax
/// stream down; treating it as absent would leave the engine's endpoint anchored to nothing.
fn image_media_info(scan: &AudioScan) -> Option<ImageMediaInfo> {
    let (_, image_port) = scan.image_media?;
    let ip = scan
        .image_conn
        .map(|(_, addr)| addr)
        .or_else(|| scan.session_conn.map(|(_, addr)| addr))?;
    Some(ImageMediaInfo {
        remote: SocketAddr::new(ip, image_port),
        transport: scan.image_transport.as_deref().map_or_else(
            || ImageTransport::Unsupported(String::new()),
            ImageTransport::classify,
        ),
        formats: scan.image_formats.clone(),
    })
}

/// Resolve the [`TextMediaInfo`] for the first `m=text` section, if the SDP carried one with a usable
/// connection address (its own media-level `c=`, else the session `c=`). A text section without any
/// connection address is treated as absent — audio is what the parse must yield, and a text stream we
/// cannot address is not relayable.
fn text_media_info(scan: &AudioScan) -> Option<TextMediaInfo> {
    let (_, text_port) = scan.text_media?;
    let ip = scan
        .text_conn
        .map(|(_, addr)| addr)
        .or_else(|| scan.session_conn.map(|(_, addr)| addr))?;
    let remote_rtp = SocketAddr::new(ip, text_port);
    let rtcp_mux = scan.text_rtcp_mux;
    let remote_rtcp = if rtcp_mux {
        remote_rtp
    } else {
        let rtcp_port = scan
            .text_rtcp
            .map(|(_, port)| port)
            .unwrap_or(text_port.wrapping_add(1));
        SocketAddr::new(ip, rtcp_port)
    };
    Some(TextMediaInfo {
        remote_rtp,
        remote_rtcp,
        rtcp_mux,
        // RFC 4103 text over a secure profile (`RTP/SAVP[F]`) is SRTP-keyed; the engine anchors it as an
        // SDES-SRTP text leg (per-leg `SecureLeg`), keyed from `crypto` below.
        secure: scan
            .text_transport
            .as_deref()
            .is_some_and(|transport| transport.contains("SAVP")),
        crypto: scan.text_crypto.clone(),
        // RFC 4103 §5: T.140 is `t140/1000`; RFC 2198 redundancy is `red/1000`. Match the encoding
        // name case-insensitively at the 1000 Hz text clock (RFC 4566 §6 names are case-insensitive).
        t140_payload_type: text_payload_type(&scan.text_rtpmaps, "t140"),
        red_payload_type: text_payload_type(&scan.text_rtpmaps, "red"),
    })
}

/// Find the payload type of a text-stream rtpmap by encoding name (case-insensitive) at the RFC 4103
/// 1000 Hz text clock. The clock check rejects a same-named map at another rate.
fn text_payload_type(rtpmaps: &[RtpMap], encoding_name: &str) -> Option<u8> {
    rtpmaps
        .iter()
        .find(|map| {
            map.encoding_name.eq_ignore_ascii_case(encoding_name) && map.clock_rate_hz == 1000
        })
        .map(|map| map.payload_type)
}

/// Parse the remote audio transport info from an SDP without rewriting it.
///
/// Fails with [`SdpError::NoAudioMedia`] on an SDP that carries no `m=audio` — which a T.30 fax
/// switchover legitimately does. A caller that must handle one uses [`parse_session`] instead.
pub fn parse(sdp: &str) -> Result<MediaInfo, SdpError> {
    media_info(&scan(sdp))
}

/// What an SDP offered, when it may legitimately have offered no audio at all.
///
/// Almost every SDP the engine sees is an audio session, possibly with a second stream beside it,
/// and [`parse`] is the right entry point for those. The exception is a **T.30 fax switchover**: a
/// gateway that moves a call to T.38 usually re-INVITEs with `m=image <port> udptl t38` and no
/// `m=audio` line at all, replacing the audio stream rather than sitting beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedSdp {
    /// An audio session. Its `image` field carries a fax stream offered *alongside* the audio (the
    /// `m=audio 0` + `m=image <port>` shape some gateways send).
    Audio(Box<MediaInfo>),
    /// A fax-only session: an `m=image` stream and no usable `m=audio`. There is no audio transport
    /// to report, which is exactly why it cannot be a [`MediaInfo`].
    ImageOnly(ImageMediaInfo),
}

/// Parse an SDP that may be an audio session or a fax-only one.
///
/// The audio-bearing case is [`parse`] verbatim, so nothing that already calls `parse` changes
/// behaviour or shape. Only the fax-only case is new, and it is kept as a separate variant rather
/// than by making [`MediaInfo::remote_rtp`] optional: that field is read unconditionally in ~25
/// places that are all genuinely about audio, and making every one of them handle an absence that
/// only a fax switchover can produce would trade one narrow case for twenty-five wide ones.
///
/// # Errors
/// [`SdpError::NoAudioMedia`] when the SDP has neither a usable `m=audio` nor an addressable
/// `m=image`, and whatever [`parse`] would have returned otherwise.
pub fn parse_session(sdp: &str) -> Result<ParsedSdp, SdpError> {
    let scan = scan(sdp);
    match media_info(&scan) {
        Ok(media) => Ok(ParsedSdp::Audio(Box::new(media))),
        // Only the missing-audio error falls through to the fax reading. A malformed port or an
        // unusable connection address is a broken SDP, not a fax one, and must still fail.
        Err(SdpError::NoAudioMedia) => image_media_info(&scan)
            .map(ParsedSdp::ImageOnly)
            .ok_or(SdpError::NoAudioMedia),
        Err(error) => Err(error),
    }
}

/// Re-originate a **fax-only** SDP — one whose only media is `m=image` (a T.30 switchover
/// re-INVITE). Anchors the image section's port and connection address to `engine`, or declines the
/// stream, and leaves every other line alone.
///
/// Deliberately narrow, and it can be: a UDPTL section has no ICE, no crypto, no payload types, no
/// codec policy, no direction handling and no RTCP. Everything [`rewrite`] does beyond moving a port
/// and a connection address is about a stream this SDP does not have, so sharing that function would
/// mean threading "there is no audio" through all of it for no benefit.
///
/// # Errors
/// [`SdpError::NoImageMedia`] when the SDP has no addressable `m=image` section — the caller reached
/// here with something that is not a fax SDP. [`SdpError::ConnectionAddress`] when the image stream
/// has no usable `c=`.
pub fn rewrite_image_only(
    sdp: &str,
    engine: EngineMedia,
    image: ImageRewrite,
) -> Result<RewrittenImage, SdpError> {
    let scan = scan(sdp);
    let media = image_media_info(&scan).ok_or(SdpError::NoImageMedia)?;
    let (image_media_index, _) = scan.image_media.ok_or(SdpError::NoImageMedia)?;
    let (conn_index, _) = scan
        .image_conn
        .or(scan.session_conn)
        .ok_or(SdpError::ConnectionAddress)?;

    let mut writer = SdpWriter::default();
    for (index, raw_line) in sdp.split('\n').enumerate() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        if index == image_media_index {
            // The section is re-originated, so hold it in RFC 4566 §5 order.
            if !matches!(image, ImageRewrite::None) {
                writer.open_section();
            }
            match image {
                ImageRewrite::Anchor(engine) => {
                    writer.push(rewrite_media_line(line, engine.rtp.port(), Option::None));
                }
                ImageRewrite::Decline => writer.push(rewrite_media_line(line, 0, Option::None)),
                ImageRewrite::None => writer.push(line.to_string()),
            }
        } else if index == conn_index && matches!(image, ImageRewrite::Anchor(_)) {
            let ip = engine.advertised_ip;
            writer.push(format!("c=IN {} {ip}", addrtype(ip)));
        } else {
            writer.emit(line.to_string());
        }
    }
    Ok(RewrittenImage {
        sdp: writer.finish().join(CRLF),
        image: media,
    })
}

/// How [`rewrite`] treats the audio stream's ICE attributes (RFC 8445 / RFC 8839 §5). Decouples the
/// two ICE actions that used to be one `Option`: dropping the peer's ICE and re-originating our own.
#[derive(Debug, Clone, Copy, Default)]
pub enum IceRewrite<'a> {
    /// Leave the peer's ICE attributes untouched — a plain relay passes them through (the default).
    #[default]
    Keep,
    /// Strip the peer's ICE attributes (`a=ice-ufrag`/`a=ice-pwd`/`a=candidate`/…) without advertising
    /// our own — the rewritten SDP carries no ICE at all (rtpengine `ICE=remove`, RFC 8839 §5). The
    /// leg then falls back to the signalled media address rather than ICE connectivity checks.
    Strip,
    /// Strip the peer's ICE and re-originate ICE-lite with the engine's own credentials plus a host
    /// `a=candidate` (rtpengine `ICE=force`, or mirroring a peer's ICE offer; RFC 8445 §2.7 ICE-lite).
    Reoriginate(IceAdvertisement<'a>),
    /// Strip the peer's ICE and advertise `a=ice-mismatch` (RFC 8839 §5.3): its offer carried
    /// candidates but its default destination matched none of them, so the SDP was altered in transit
    /// and ICE cannot be used on this stream. The leg falls back to the signalled address.
    Mismatch,
}

/// How to advertise the audio stream's security on rewrite (RFC 3264 transport + RFC 4568 SDES /
/// RFC 5764 DTLS-SRTP). Not `Copy` — the DTLS variant carries a variable-length fingerprint.
#[derive(Debug, Clone)]
pub enum SecurityAdvertisement {
    /// Plaintext `RTP/AVP`: force the transport profile and strip any `a=crypto`/`a=fingerprint`.
    Plain,
    /// SDES-secure `RTP/SAVP`: force the transport, strip the peer's keying, and advertise this
    /// `a=crypto` (the engine's own offered SDES key for the leg, RFC 4568).
    Secure(CryptoAttribute),
    /// DTLS-secure `UDP/TLS/RTP/SAVPF`: force the transport, strip the peer's keying, and advertise the
    /// engine's certificate fingerprint and DTLS role (RFC 5764 / RFC 5763). The key is derived by the
    /// DTLS handshake, not carried in SDP.
    Dtls {
        /// The engine certificate's fingerprint to advertise (`a=fingerprint`, RFC 8122).
        fingerprint: Fingerprint,
        /// The engine's DTLS role (`a=setup`): `Actpass` in an offer, `Passive`/`Active` in an answer.
        setup: Setup,
        /// The `a=tls-id` the engine assigned to the association (RFC 8842 §4), rendered only when set:
        /// an answerer MUST NOT insert one the offer did not carry (RFC 8842 §5.3).
        tls_id: Option<String>,
    },
}

impl SecurityAdvertisement {
    /// The `m=audio` transport profile to advertise.
    fn transport(&self) -> &'static str {
        match self {
            SecurityAdvertisement::Plain => "RTP/AVP",
            SecurityAdvertisement::Secure(_) => "RTP/SAVP",
            SecurityAdvertisement::Dtls { .. } => "UDP/TLS/RTP/SAVPF",
        }
    }
}

/// How [`rewrite`] treats the SDP's first `m=text` (RFC 4103) section. The audio directives above are
/// unchanged; this adds the text stream as a second, independently-anchored stream (RFC 3264 §5/§6).
#[derive(Debug, Clone, Copy)]
pub enum TextRewrite {
    /// No text section to act on — leave any `m=text` section's lines untouched. Used when the SDP
    /// carried no text stream, or for every caller that does not (yet) anchor text.
    None,
    /// Anchor a plaintext text stream to the engine: rewrite its `m=text` port and connection to the
    /// engine's text endpoint (`EngineMedia.rtp` / `advertised_ip`) so the relay owns the media path,
    /// never leaking the UE's (often private) address (RFC 3264 §5). Text RTCP is not separately
    /// anchored — any text `a=rtcp:` is dropped (single text port; text RTCP rides the muxed port).
    Anchor(EngineMedia),
    /// Anchor a **secure** (SDES-SRTP) text stream: like [`TextRewrite::Anchor`], but also force the
    /// text section's transport to `RTP/SAVP`, strip the peer's own text `a=crypto`, and advertise the
    /// engine's own SDES key (`crypto`) for the text leg (RFC 4568). The engine terminates SRTP on the
    /// text leg with a per-leg `SecureLeg`, exactly as the audio SDES bridge re-originates keying.
    /// Carries the engine's `CryptoAttribute` directly (not the whole [`SecurityAdvertisement`]) so the
    /// directive stays `Copy` — text SDES is the only secure text profile this engine anchors (DTLS-SRTP
    /// text, like DTLS conference legs, is a follow-up).
    AnchorSecure {
        /// The engine text endpoint the `m=text` port/connection is anchored to.
        engine: EngineMedia,
        /// The engine's own SDES `a=crypto` advertised for the text leg (the peer decrypts our egress
        /// with it; we encrypt outbound with the matching local key).
        crypto: CryptoAttribute,
    },
    /// Reject the text stream: set its `m=text` port to `0` (RFC 3264 §6 — a rejected media stream).
    /// Used for a text section this build will not relay (e.g. a mixed secure/plaintext bridge, or a
    /// secure text offer with no usable `a=crypto`) — declined, never silently bridged or downgraded.
    Decline,
}

impl TextRewrite {
    /// The engine text endpoint a text section is anchored to, for either anchor variant
    /// ([`TextRewrite::Anchor`] / [`TextRewrite::AnchorSecure`]); `None` for `None`/`Decline`. Lets the
    /// connection-line rewrite treat both anchors alike.
    fn anchor_engine(&self) -> Option<EngineMedia> {
        match self {
            TextRewrite::Anchor(engine) | TextRewrite::AnchorSecure { engine, .. } => Some(*engine),
            TextRewrite::None | TextRewrite::Decline => Option::None,
        }
    }
}

/// How [`rewrite`] treats the SDP's first `m=image` (T.38) section — the fax stream, anchored
/// independently of the audio exactly as the text stream is (RFC 3264 §5/§6).
///
/// There is no secure variant. UDPTL carries no SRTP: T.38 over DTLS (`UDP/TLS/UDPTL`) exists on
/// paper and is declined, not bridged.
#[derive(Debug, Clone, Copy)]
pub enum ImageRewrite {
    /// No image section to act on — leave any `m=image` section's lines untouched. Used when the SDP
    /// carried no fax stream.
    None,
    /// Anchor the fax stream to the engine: rewrite its `m=image` port and connection to the engine's
    /// image endpoint so the relay owns the media path and never leaks the UE's (often private)
    /// address (RFC 3264 §5). The T.38 attributes are passed through untouched — they configure the
    /// two fax endpoints, not the relay between them.
    Anchor(EngineMedia),
    /// Reject the fax stream: set its `m=image` port to `0` (RFC 3264 §6). Used for a section the
    /// engine will not relay — a transport it cannot anchor (`TCP`, `UDP/TLS/UDPTL`), or a peer that
    /// declined the stream.
    ///
    /// Declining is deliberately not the same as leaving the section alone. An untouched section
    /// advertises the UE's own address, so the fax would bypass the engine entirely: correct on a
    /// flat network, broken behind NAT, and in both cases not what an SBC was asked to do. Saying
    /// "no" is honest; saying nothing is a silent topology change.
    Decline,
}

/// Host-candidate priority (RFC 8445 §5.1.2): type-pref 126, local-pref 65535, component 1 (RTP).
/// Shared with the consent driver, whose checks must advertise the same PRIORITY they would carry in
/// a connectivity check for this candidate (RFC 8445 §7.1.1) — one definition, not two.
pub(crate) const HOST_CANDIDATE_PRIORITY: u32 = (126 << 24) | (65535 << 8) | 255;

/// The SDP `addrtype` token for an IP address family (RFC 4566 §5.7): `IP4` for IPv4, `IP6` for
/// IPv6. Used to emit the `c=` connection line (and the ICE `a=candidate`) in the family of the
/// engine endpoint we advertise — so a v6 engine endpoint is signalled as `c=IN IP6`.
fn addrtype(ip: IpAddr) -> &'static str {
    if ip.is_ipv6() {
        "IP6"
    } else {
        "IP4"
    }
}

/// Whether `line` is an ICE attribute the engine drops on rewrite when stripping or re-originating
/// (RFC 8839 §5) — the peer's copy is removed so it is not forwarded verbatim.
fn is_ice_attribute(line: &str) -> bool {
    line == "a=ice-lite"
        || line.starts_with("a=ice-ufrag:")
        || line.starts_with("a=ice-pwd:")
        || line.starts_with("a=ice-options:")
        || line.starts_with("a=candidate:")
        || line.starts_with("a=remote-candidates:")
        || line.starts_with("a=end-of-candidates")
}

/// RFC 4566 §5 rank of a line inside a media description: `m=`, `i=`, `c=`, `b=`, `k=`, then `a=`.
///
/// Anything unrecognised ranks with the attribute region rather than the prelude — a line from a
/// broken UA, and in particular the empty trailing element `split('\n')` yields for a body ending in
/// CRLF, which has to stay at the end of the section instead of being hoisted ahead of its
/// attributes, where it would become a blank line in the middle of the body.
fn section_line_rank(line: &str) -> usize {
    const ORDER: [&str; 5] = ["m=", "i=", "c=", "b=", "k="];
    ORDER
        .iter()
        .position(|prefix| line.starts_with(prefix))
        .unwrap_or(ORDER.len())
}

/// Collects the rewritten SDP line by line, holding each section the engine re-originates in RFC
/// 4566 §5 order.
///
/// §5 fixes the order inside a media description — `m=`, `i=`, `c=`, `b=`, `k=`, then `a=` — and the
/// engine contributes attributes of its own (`a=rtcp-mux`, `a=rtcp:`, the SDES `a=crypto` or the DTLS
/// `a=fingerprint`/`a=setup`, `a=ice-mismatch`, the whole re-originated ICE block, and the
/// secure-text `a=crypto`). Emitting those at the `m=` line is correct only when the section carries
/// nothing between `m=` and its attributes — which is every SDP whose `c=` is at *session* level, and
/// so was every fixture. For the media-level `c=` that §5.7 permits equally (and that an offer with
/// no session-level connection line must use), each of them landed ahead of the connection line, and
/// a parser that stops accepting `c=` once the attribute region has begun then reads the stream as
/// having no connection address at all.
///
/// Lines are still emitted in arrival order; the section is put back into §5 order at its end, and
/// only when something actually arrived out of rank. That keeps the session-level layout — the common
/// one, and the one that was already correct — byte-identical, allocates nothing either way, and
/// pays only where the order has to change. The reordering is scoped to the sections the engine
/// re-originates (the audio section always, a text section whenever it is anchored or declined), so a
/// `m=video` section, or a text section under [`TextRewrite::None`], is copied out line for line
/// however it arrived.
#[derive(Default)]
struct SdpWriter {
    lines: Vec<String>,
    /// Index in `lines` at which the open re-originated section starts, if one is open.
    section_start: Option<usize>,
    /// Highest §5 rank emitted so far in the open section, and whether anything has since come back
    /// below it — the test for "this section is not in §5 order".
    highest_rank: usize,
    misordered: bool,
}

impl SdpWriter {
    /// Emit one of the input's own lines.
    fn push(&mut self, line: String) {
        self.emit(line);
    }

    /// Emit one of the engine's own attributes. Identical to [`Self::push`] today — both land in
    /// arrival order and the sort below is stable, so the engine's block stays at the head of the
    /// attribute region, ahead of the section's own attributes, exactly where it was emitted.
    fn add(&mut self, line: String) {
        self.emit(line);
    }

    fn emit(&mut self, line: String) {
        if self.section_start.is_some() {
            let rank = section_line_rank(&line);
            if rank < self.highest_rank {
                self.misordered = true;
            } else {
                self.highest_rank = rank;
            }
        }
        self.lines.push(line);
    }

    /// Begin a section the engine re-originates, closing whatever was open before it.
    fn open_section(&mut self) {
        self.close_section();
        self.section_start = Some(self.lines.len());
        self.highest_rank = 0;
        self.misordered = false;
    }

    /// End the open section, if any — at the next `m=` line, or at the end of the body — putting it
    /// into §5 order if anything arrived out of rank. The sort is stable, so lines that share a rank
    /// (the whole attribute region) keep the relative order they were emitted in.
    fn close_section(&mut self) {
        if let Some(start) = self.section_start.take() {
            if self.misordered {
                self.lines[start..].sort_by_key(|line| section_line_rank(line));
            }
        }
    }

    fn finish(mut self) -> Vec<String> {
        self.close_section();
        self.lines
    }
}

/// Rewrite the audio stream's RTP/RTCP transport to `engine`, returning the new SDP and the remote
/// media info parsed from the input.
///
/// The connection line applying to the audio stream (media-level `c=` else session-level) and the
/// `m=audio` port are rewritten to `engine.rtp`. For non-mux (`engine.rtcp = Some`), an `a=rtcp:`
/// line is rewritten or inserted for the engine RTCP port; for mux (`engine.rtcp = None`), any
/// `a=rtcp:` line is dropped (RTCP rides the RTP port).
///
/// `mux_override` controls the generated `a=rtcp-mux` attribute (RFC 5761): `Some(true)` forces the
/// stream to advertise mux (an `a=rtcp-mux` line is emitted, any duplicate dropped); `Some(false)`
/// strips `a=rtcp-mux` so the far side demuxes RTCP onto its own port; `None` mirrors the input
/// (the default — the offered mux intent is passed through). This lets the controller's rtpengine
/// `rtcp-mux` directive drive the far/near presentation independently of what the peer offered.
///
/// `ice` selects the ICE handling (RFC 8445 / RFC 8839 §5): [`IceRewrite::Keep`] passes the peer's
/// ICE through; [`IceRewrite::Strip`] drops it without re-originating (rtpengine `ICE=remove`);
/// [`IceRewrite::Reoriginate`] drops the peer's ICE and re-originates ICE-lite with `a=ice-lite`
/// plus the engine's own `a=ice-ufrag`/`a=ice-pwd` and a host `a=candidate` for the engine RTP
/// address (rtpengine `ICE=force` / mirroring a peer's ICE offer).
///
/// `text` handles a second `m=text` (RFC 4103) stream: [`TextRewrite::None`] leaves it untouched,
/// [`TextRewrite::Anchor`] rewrites its port/connection to a separate engine text endpoint (plaintext
/// relay), [`TextRewrite::AnchorSecure`] does the same but forces `RTP/SAVP` and re-originates the
/// text section's SDES `a=crypto` (SRTP text leg), and [`TextRewrite::Decline`] rejects it
/// (`m=text 0`, RFC 3264 §6). The rewrite is
/// **section-scoped**: the audio ICE/crypto/fingerprint/rtcp-mux strips above run only over the
/// session region and the audio section, never a text or other (`m=video`, …) section — so a
/// secure-audio rewrite no longer corrupts a text section's own keying/ICE, and a non-audio section is
/// passed through verbatim (fixes the two latent multi-`m=` bugs).
pub fn rewrite(
    sdp: &str,
    engine: EngineMedia,
    ice: IceRewrite<'_>,
    security: Option<SecurityAdvertisement>,
    mux_override: Option<bool>,
    text: TextRewrite,
    image: ImageRewrite,
) -> Result<Rewritten, SdpError> {
    let scan = scan(sdp);
    let media = media_info(&scan)?;
    let (media_index, _) = scan.audio_media.ok_or(SdpError::NoAudioMedia)?;
    let (conn_index, _) = scan
        .audio_conn
        .or(scan.session_conn)
        .ok_or(SdpError::ConnectionAddress)?;
    let rtcp_index = scan.audio_rtcp.map(|(index, _)| index);

    // `Strip`, `Reoriginate` and `Mismatch` all drop the peer's ICE attributes; only `Reoriginate`
    // re-adds ours, and only `Mismatch` says why they are gone (RFC 8839 §5.3).
    let strip_peer_ice = matches!(
        ice,
        IceRewrite::Strip | IceRewrite::Reoriginate(_) | IceRewrite::Mismatch
    );
    // Text section line indices (all `None` for an audio-only SDP or `TextRewrite::None`).
    let text_media_index = scan.text_media.map(|(index, _)| index);
    let text_rtcp_index = scan.text_rtcp.map(|(index, _)| index);
    // Image (T.38) section line index (`None` for an SDP with no fax stream).
    let image_media_index = scan.image_media.map(|(index, _)| index);
    // Connection lines to rewrite to an engine advertised IP, and to which IP. The audio stream's `c=`
    // (its media-level, else the session `c=`) always maps to the audio engine IP. When anchoring text,
    // its own media-level `c=` (else the session `c=` it falls back to) maps to the text engine IP —
    // this is what stops a text section from leaking the UE address when audio carries its own `c=`
    // (bug 2). Audio + text share the interface's advertised IP in this PR, so a shared session `c=`
    // rewritten to it is correct for both.
    let mut conn_rewrites: std::collections::HashMap<usize, IpAddr> =
        std::collections::HashMap::new();
    conn_rewrites.insert(conn_index, engine.advertised_ip);
    if let Some(text_engine) = text.anchor_engine() {
        let text_conn_index = scan
            .text_conn
            .map(|(index, _)| index)
            .or_else(|| scan.session_conn.map(|(index, _)| index));
        if let Some(index) = text_conn_index {
            conn_rewrites.insert(index, text_engine.advertised_ip);
        }
    }
    if let ImageRewrite::Anchor(image_engine) = image {
        let image_conn_index = scan
            .image_conn
            .map(|(index, _)| index)
            .or_else(|| scan.session_conn.map(|(index, _)| index));
        if let Some(index) = image_conn_index {
            conn_rewrites.insert(index, image_engine.advertised_ip);
        }
    }

    // Track which section each line belongs to so the audio-only strips below never touch a text/other
    // section. `current_kind = None` is the session region (before the first `m=`).
    let mut section_iter = scan.sections.iter().peekable();
    let mut current_kind: Option<MediaKind> = None;

    let mut writer = SdpWriter::default();
    for (index, raw_line) in sdp.split('\n').enumerate() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        // Advance the section as we reach each `m=` line (the m-line belongs to the section it opens).
        if let Some((m_index, kind)) = section_iter.peek() {
            if *m_index == index {
                current_kind = Some(*kind);
                section_iter.next();
                // The previous section ends here, so close it (and put it into RFC 4566 §5 order if
                // it needs it). The new one is opened by the arms below — and only for a section the
                // engine re-originates, so one it passes through keeps its lines in arrival order.
                writer.close_section();
            }
        }
        // The audio-plane attribute strips apply only to the session region + the audio section — never
        // a text/other section (RFC 4566 §5.14). This is the scoping that keeps a secure-audio rewrite
        // from stripping a text/video section's own crypto/ICE (bug 1).
        let session_or_audio = current_kind.is_none() || current_kind == Some(MediaKind::Audio);
        if session_or_audio {
            // Drop the peer's ICE attributes when stripping or re-originating (RFC 8839 §5); we
            // advertise our own below only when re-originating.
            if strip_peer_ice && is_ice_attribute(line) {
                continue;
            }
            // Re-originating secure keying: drop the peer's `a=crypto` (SDES) and
            // `a=fingerprint`/`a=setup`/`a=tls-id` (DTLS, RFC 8842 §4); we advertise our own below (or
            // none, for a downgrade). A `tls-id` names the peer's own association, never the engine's.
            if security.is_some()
                && (line.starts_with("a=crypto:")
                    || line.starts_with("a=fingerprint:")
                    || line.starts_with("a=setup:")
                    || line.starts_with("a=tls-id:"))
            {
                continue;
            }
            // RFC 5761 rtcp-mux override: strip the peer's `a=rtcp-mux` when forcing demux
            // (`Some(false)`) or when forcing mux (`Some(true)` — we re-emit exactly one after the media
            // line, so drop any input copy to avoid a duplicate). `None` leaves the line untouched.
            if line == "a=rtcp-mux" && matches!(mux_override, Some(false) | Some(true)) {
                continue;
            }
        }
        // Secure-text anchor: drop the peer's own text `a=crypto` (we advertise the engine's below on
        // the `m=text` line), scoped to the text section so it never touches the audio/other sections —
        // exactly the section scoping that keeps a secure-audio rewrite from stripping a text section's
        // keying (RFC 4568 SDES; docs/security-and-nat.md Layer 5f).
        if matches!(text, TextRewrite::AnchorSecure { .. })
            && current_kind == Some(MediaKind::Text)
            && line.starts_with("a=crypto:")
        {
            continue;
        }
        if Some(index) == text_media_index {
            // The `m=text` line: anchor its port to the engine text endpoint, or decline it (port 0).
            // Every arm but `None` re-originates the section, so it is held in RFC 4566 §5 order.
            if !matches!(text, TextRewrite::None) {
                writer.open_section();
            }
            match text {
                TextRewrite::Anchor(text_engine) => {
                    // Keep the text transport + format list; only the port is anchored.
                    writer.push(rewrite_media_line(
                        line,
                        text_engine.rtp.port(),
                        Option::None,
                    ));
                }
                TextRewrite::AnchorSecure {
                    engine: text_engine,
                    crypto,
                } => {
                    // Anchor the port AND force `RTP/SAVP` (the engine terminates SRTP on the text leg),
                    // then advertise the engine's own SDES key for the text stream (RFC 4568) — in the
                    // attribute region, behind the section's own `c=` when it carries one.
                    writer.push(rewrite_media_line(
                        line,
                        text_engine.rtp.port(),
                        Some("RTP/SAVP"),
                    ));
                    writer.add(format!("a={}", crypto.to_attribute_value()));
                }
                TextRewrite::Decline => {
                    // RFC 3264 §6: a rejected stream keeps its formats but advertises port 0.
                    writer.push(rewrite_media_line(line, 0, Option::None));
                }
                TextRewrite::None => writer.push(line.to_string()),
            }
        } else if Some(index) == image_media_index {
            // The `m=image` line: anchor its port to the engine's image endpoint, or decline the
            // stream (port 0). Only the port moves — the transport (`udptl`) and format list (`t38`)
            // are the two fax endpoints' business, and so are the `a=T38*` attributes that follow,
            // which the loop copies through untouched because nothing below claims them.
            if !matches!(image, ImageRewrite::None) {
                writer.open_section();
            }
            match image {
                ImageRewrite::Anchor(image_engine) => {
                    writer.push(rewrite_media_line(
                        line,
                        image_engine.rtp.port(),
                        Option::None,
                    ));
                }
                ImageRewrite::Decline => {
                    // RFC 3264 §6: a rejected stream keeps its formats but advertises port 0.
                    writer.push(rewrite_media_line(line, 0, Option::None));
                }
                ImageRewrite::None => writer.push(line.to_string()),
            }
        } else if Some(index) == text_rtcp_index {
            // Text RTCP is not separately anchored: drop an anchored text section's `a=rtcp:` (single
            // text port; text RTCP/SRTCP rides the muxed port). Leave it in place otherwise.
            match text {
                TextRewrite::Anchor(_) | TextRewrite::AnchorSecure { .. } => {
                    /* drop the text a=rtcp line */
                }
                TextRewrite::None | TextRewrite::Decline => writer.push(line.to_string()),
            }
        } else if index == media_index {
            // `a=ice-lite` is session-level — emit it just before the media line (end of session),
            // so it goes out *before* the audio section is opened. Only for a leg the lite
            // responder serves (RFC 8445 §5.1.1): a full agent does not claim to be lite.
            if matches!(
                ice,
                IceRewrite::Reoriginate(IceAdvertisement { lite: true, .. })
            ) {
                writer.push("a=ice-lite".to_string());
            }
            // The engine re-originates this section wholesale, so everything below belongs in its
            // attribute region, behind a media-level `c=`/`i=`/`b=`/`k=` (RFC 4566 §5).
            writer.open_section();
            writer.push(rewrite_media_line(
                line,
                engine.rtp.port(),
                security.as_ref().map(SecurityAdvertisement::transport),
            ));
            // RFC 5761: force `a=rtcp-mux` when the controller directs it (`Some(true)`), regardless
            // of whether the input offered it.
            if mux_override == Some(true) {
                writer.add("a=rtcp-mux".to_string());
            }
            // Insert a fresh a=rtcp line only if there is no existing one to rewrite in place, and
            // only when the port is not the one the peer derives anyway: RFC 3550 §11 puts RTCP on
            // the RTP port + 1 absent any signalling, and RFC 3605 §2.1 defines `a=rtcp` to carry a
            // port that is *not* that. Restating the default is a line of pure noise on every
            // non-mux anchor, and the ports come from an allocator that has no obligation to hand
            // out an adjacent pair, so the attribute is still emitted whenever they are not adjacent.
            if let Some(rtcp) = engine.rtcp {
                if rtcp_index.is_none() && engine.rtp.port().checked_add(1) != Some(rtcp.port()) {
                    writer.add(format!("a=rtcp:{}", rtcp.port()));
                }
            }
            // Advertise the engine's own keying on a secure leg: the SDES `a=crypto` (RFC 4568) or the
            // DTLS `a=fingerprint` + `a=setup` (RFC 5764 / RFC 5763), with the `a=tls-id` the engine
            // assigned when it has one (RFC 8842 §5.3).
            match &security {
                Some(SecurityAdvertisement::Secure(crypto)) => {
                    writer.add(format!("a={}", crypto.to_attribute_value()));
                }
                Some(SecurityAdvertisement::Dtls {
                    fingerprint,
                    setup,
                    tls_id,
                }) => {
                    writer.add(format!("a={}", fingerprint.to_attribute_value()));
                    writer.add(format!("a=setup:{}", setup.token()));
                    if let Some(tls_id) = tls_id {
                        writer.add(format!("a=tls-id:{tls_id}"));
                    }
                }
                Some(SecurityAdvertisement::Plain) | None => {}
            }
            if matches!(ice, IceRewrite::Mismatch) {
                // RFC 8839 §5.3: say why ICE is absent rather than silently dropping it, so the
                // offerer knows its SDP was rewritten and does not keep waiting for checks.
                writer.add(ICE_MISMATCH_ATTRIBUTE.to_string());
            }
            if let IceRewrite::Reoriginate(ice) = ice {
                writer.add(format!("a=ice-ufrag:{}", ice.ufrag));
                writer.add(format!("a=ice-pwd:{}", ice.pwd));
                // RFC 8839 §5.1: the candidate's connection-address is a bare IP literal in either
                // family — `IpAddr`'s Display emits a v6 literal without brackets, exactly as the
                // `a=candidate` grammar requires (brackets are an `m=`/`c=`-line concern only).
                for candidate in ice.candidates {
                    writer.add(candidate.to_attribute_line());
                }
                // RFC 8838 §4.1: we accept trickled candidates but never trickle our own, since
                // gathering finishes first (so end-of-candidates below is true). RFC 8839 §4.2.1.5:
                // an RFC 8445 agent MUST also carry `ice2`, in every offer (§4.3.1) and answer
                // (§4.3.2), or a peer may treat it as RFC 5245.
                writer.add("a=ice-options:trickle ice2".to_string());
                // RFC 8838 §14: our list is complete before the SDP is built (gathering runs to
                // completion, or to its deadline, on the control path), so say so — a trickle-capable
                // peer can stop waiting for more instead of holding its checklist open.
                writer.add(END_OF_CANDIDATES_ATTRIBUTE.to_string());
            }
        } else if let Some(&ip) = conn_rewrites.get(&index) {
            // RFC 4566 §5.7: emit the addrtype of the engine endpoint's own family (`IP4`/`IP6`),
            // so a v6 engine endpoint is advertised as `c=IN IP6` and a v4 one as `c=IN IP4`. The IP
            // is the interface's advertised (public) address, not the bound one — same family. Both the
            // audio and an anchored text stream's connection lines resolve here (they share the
            // advertised IP in this PR).
            writer.push(format!("c=IN {} {}", addrtype(ip), ip));
        } else if Some(index) == rtcp_index {
            match engine.rtcp {
                // A line the offer carried is rewritten in place rather than dropped, even when the
                // engine's port is the RFC 3550 §11 default the peer would derive: stating the
                // default explicitly is legal (RFC 3605 §2.1 constrains the value, not its presence),
                // and removing a line the peer asked for is a bigger edit than the redundancy costs.
                Some(rtcp) => writer.push(format!("a=rtcp:{}", rtcp.port())),
                None => { /* mux: drop the explicit a=rtcp line */ }
            }
        } else {
            writer.push(line.to_string());
        }
    }

    Ok(Rewritten {
        sdp: writer.finish().join(CRLF),
        media,
    })
}

/// Resolved rtpengine codec-manipulation policy for the SDP offered to the far side
/// (`docs/ng_control_protocol.md`, the `codec` dictionary). Built from the `codec-<op>-<NAME>`
/// profile flags by [`crate::engine`] and applied by [`apply_codec_policy`].
///
/// `strip`, `mask` and `consume` are one far-offer edit and differ on the offering (near) leg: a
/// masked or consumed first codec holds that leg on it and engages the transcoder, a stripped one
/// lets it follow the far side's answer. Encoding names are stored uppercased for case-insensitive
/// matching (SDP names are case-insensitive — RFC 4566 §6).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CodecPolicy {
    /// Encoding names removed from the far offer — the union of `strip`, `mask` and `consume`.
    pub remove: Vec<String>,
    /// Remove every far-offer audio codec except the keep-list — `strip`/`mask` with the special
    /// value `all` / `full`.
    pub remove_all: bool,
    /// The names `strip` gave, `ALL` / `FULL` included: removed, and not held on the near leg.
    pub stripped: Vec<String>,
    /// Names never removed — the union of `except` and `accept` (the keep-list exception to
    /// `remove` / `remove_all`).
    pub keep: Vec<String>,
    /// Explicit far-offer codec order (`offer`): a whitelist that also sets priority — only these
    /// codecs (of those already offered) are kept, in this order. Empty ⇒ the offered order is kept.
    pub order: Vec<String>,
    /// Codecs appended to the far offer (`transcode` targets), so the far side may select one and
    /// engage the transcoder.
    pub add: Vec<CodecSpec>,
}

impl CodecPolicy {
    /// Whether the policy edits the SDP at all (else the far offer is passed through untouched).
    #[must_use]
    pub fn is_noop(&self) -> bool {
        self.remove.is_empty() && !self.remove_all && self.order.is_empty() && self.add.is_empty()
    }
}

/// Rewrite the audio `m=` codec list to honour rtpengine `codec-strip-X` / `codec-transcode-X`
/// flags: drop every payload type whose encoding name is in `strip` (case-insensitive, matched via
/// `a=rtpmap` or the RFC 3551 static table) and append each codec in `add`. Thin wrapper over
/// [`apply_codec_policy`] retained for the simple strip/add call sites and their tests.
#[must_use]
pub fn rewrite_codec_list(sdp: &str, strip: &[String], add: &[CodecSpec]) -> String {
    apply_codec_policy(
        sdp,
        &CodecPolicy {
            remove: strip.iter().map(|s| s.to_ascii_uppercase()).collect(),
            add: add.to_vec(),
            ..CodecPolicy::default()
        },
    )
}

/// Apply a resolved [`CodecPolicy`] to the SDP offered to the far side (rtpengine
/// `docs/ng_control_protocol.md` codec manipulation): remove/mask/whitelist/reorder the audio `m=`
/// codec list — dropping each removed payload type's `a=rtpmap`/`a=fmtp` lines — and append the
/// `add` (transcode) codecs (payload type on the `m=` line plus a fresh `a=rtpmap`).
///
/// Best-effort and conservative: returns the SDP unchanged when it has no `m=audio` line; keeps the
/// first audio codec when every one would go and no `add` codec replaces them (an empty `m=` list is
/// invalid, RFC 4566 §5.14); and skips an `add` codec whose payload type is already present.
/// Telephone-event (RFC 4733) is preserved unless named in `remove`, and never leads the list.
#[must_use]
pub fn apply_codec_policy(sdp: &str, policy: &CodecPolicy) -> String {
    if policy.is_noop() {
        return sdp.to_string();
    }
    let lines: Vec<&str> = sdp.split('\n').map(|l| l.trim_end_matches('\r')).collect();

    // Locate the audio `m=` line and parse its payload-type list.
    let Some(media_index) = lines
        .iter()
        .position(|l| l.starts_with("m=audio ") || *l == "m=audio")
    else {
        return sdp.to_string();
    };
    let media_fields: Vec<&str> = lines[media_index]
        .strip_prefix("m=")
        .unwrap_or(lines[media_index])
        .split(' ')
        .collect();
    // m=audio <port> <proto> <pt...>
    if media_fields.len() < 3 {
        return sdp.to_string();
    }
    let payload_types: Vec<u8> = media_fields[3..]
        .iter()
        .filter_map(|f| f.parse::<u8>().ok())
        .collect();
    let audio_section = audio_section(&lines, media_index);

    // Resolve each payload type to its encoding name (uppercased), via `a=rtpmap` then the static table.
    let name_of = |payload_type: u8| -> Option<String> {
        for line in &lines[audio_section.clone()] {
            if let Some(map) = line
                .strip_prefix("a=rtpmap:")
                .and_then(|body| body.split_once(char::is_whitespace))
            {
                if map.0.trim().parse::<u8>().ok() == Some(payload_type) {
                    return map
                        .1
                        .split('/')
                        .next()
                        .map(|n| n.trim().to_ascii_uppercase());
                }
            }
        }
        CodecSpec::from_static_payload_type(payload_type, DEFAULT_PTIME_MS)
            .map(|spec| spec.encoding_name)
    };
    let is_telephone_event = |name: &Option<String>| name.as_deref() == Some("TELEPHONE-EVENT");

    // Decide which payload types to remove from the far offer.
    let mut removed: Vec<u8> = payload_types
        .iter()
        .copied()
        .filter(|&pt| {
            let name = name_of(pt);
            let explicitly_removed = name.as_ref().is_some_and(|n| policy.remove.contains(n));
            // Telephone-event survives every sweep (remove_all / whitelist) unless named outright.
            if is_telephone_event(&name) {
                return explicitly_removed;
            }
            // The keep-list (`except` / `accept`) exempts a codec from any removal.
            if name.as_ref().is_some_and(|n| policy.keep.contains(n)) {
                return false;
            }
            if !policy.order.is_empty() {
                // `offer` is a whitelist: remove anything not named in the explicit offer order.
                return !name.as_ref().is_some_and(|n| policy.order.contains(n));
            }
            if policy.remove_all {
                return true;
            }
            explicitly_removed
        })
        .collect();

    // Never leave the list without an audio codec: with none left and none added, keep the first.
    let audio_types: Vec<u8> = payload_types
        .iter()
        .copied()
        .filter(|&pt| !is_telephone_event(&name_of(pt)))
        .collect();
    let left = |pt: &u8| payload_types.contains(pt) && !removed.contains(pt);
    let replaced = policy.add.iter().any(|spec| !left(&spec.payload_type));
    if !replaced && !audio_types.is_empty() && audio_types.iter().all(|pt| removed.contains(pt)) {
        if let Some(&first) = audio_types.first() {
            removed.retain(|pt| *pt != first);
        }
    }

    // Survivors, in the requested order (`offer`) or the original order otherwise.
    let mut present: Vec<u8> = payload_types
        .iter()
        .copied()
        .filter(|pt| !removed.contains(pt))
        .collect();
    if !policy.order.is_empty() {
        // Stable sort by the offer order; telephone-event / unlisted survivors sort last, in place.
        present.sort_by_key(|&pt| {
            name_of(pt)
                .and_then(|n| policy.order.iter().position(|o| *o == n))
                .unwrap_or(usize::MAX)
        });
    }
    let reordered = present
        != payload_types
            .iter()
            .copied()
            .filter(|pt| !removed.contains(pt))
            .collect::<Vec<_>>();

    // Codecs to append (skip any already present after removal), each on a free payload type.
    let offered: Vec<(u8, Option<String>)> = present.iter().map(|&pt| (pt, name_of(pt))).collect();
    let added = amr::place_added(&policy.add, &offered);
    if removed.is_empty() && added.is_empty() && !reordered {
        return sdp.to_string();
    }

    // Where an added codec's `a=rtpmap` goes: the last line of the audio section's RFC 4566 §5
    // prelude (`i=` / `c=` / `b=` / `k=`), else the `m=` line itself. §5 fixes the order inside a
    // media description — `m=`, `i=`, `c=`, `b=`, `k=`, then `a=` — and order is free only *among*
    // the attributes, not across that boundary. This runs on the output of [`rewrite`] (the `Offer`
    // path in `crate::engine`), so inserting at the media line would put an attribute straight back
    // ahead of the connection line `rewrite` had just placed correctly, on any offer whose `c=` is
    // media-level (RFC 4566 §5.7 permits it, and an offer with no session-level `c=` requires it).
    let rtpmap_after = lines
        .iter()
        .enumerate()
        .skip(media_index + 1)
        .take_while(|(_, line)| !line.starts_with("m="))
        .filter(|(_, line)| {
            ["i=", "c=", "b=", "k="]
                .iter()
                .any(|prefix| line.starts_with(prefix))
        })
        .map(|(index, _)| index)
        .last()
        .unwrap_or(media_index);

    let mut out: Vec<String> = Vec::with_capacity(lines.len() + added.len());
    for (index, line) in lines.iter().enumerate() {
        if index == media_index {
            let mut formats: Vec<String> = present
                .iter()
                .map(std::string::ToString::to_string)
                .collect();
            // Added codecs follow the offer's own. With none of those left they lead instead, ahead
            // of telephone-event: the first format is the preferred one (RFC 3264 §5.1).
            let own_audio = present.iter().any(|pt| audio_types.contains(pt));
            let at = if own_audio { formats.len() } else { 0 };
            let added_formats = added.iter().map(|spec| spec.payload_type.to_string());
            formats.splice(at..at, added_formats);
            out.push(format!(
                "m={} {} {} {}",
                media_fields[0],
                media_fields[1],
                media_fields[2],
                formats.join(" ")
            ));
        } else {
            // Drop `a=rtpmap`/`a=fmtp` for removed payload types.
            let attr_pt = line
                .strip_prefix("a=rtpmap:")
                .or_else(|| line.strip_prefix("a=fmtp:"))
                .and_then(|body| body.split(|c: char| c.is_whitespace() || c == '/').next())
                .and_then(|pt| pt.trim().parse::<u8>().ok());
            if attr_pt.is_some_and(|pt| removed.contains(&pt)) && audio_section.contains(&index) {
                continue;
            }
            // Preserve the trailing empty line if the input ended with CRLF.
            if !(index == lines.len() - 1 && line.is_empty()) {
                out.push((*line).to_string());
            }
        }
        // Insert `a=rtpmap` for each added codec at the head of the section's attribute region.
        // Emitted through the shared `rtpmap_line`, so an added Opus codec gets the mandatory
        // `/2` channel suffix (RFC 7587 §7) rather than the illegal bare `opus/48000`.
        if index == rtpmap_after {
            for spec in &added {
                out.push(rtpmap_line(spec));
                out.extend(amr::fmtp_line(spec).or_else(|| evs::fmtp_line(spec)));
            }
        }
    }
    let mut rewritten = out.join(CRLF);
    if sdp.ends_with('\n') {
        rewritten.push_str(CRLF);
    }
    rewritten
}

/// The lines of the audio media description opened by the `m=` line at `media_index`: that line up
/// to the next `m=` line or the end of the body. Payload types are scoped to their own media
/// description (RFC 4566 §5.14), so an audio codec edit reads and drops per-payload-type attributes
/// inside this range only. A video section may reuse the same dynamic numbers for other codecs.
fn audio_section(lines: &[&str], media_index: usize) -> std::ops::Range<usize> {
    let end = lines
        .iter()
        .enumerate()
        .skip(media_index + 1)
        .find(|(_, line)| line.starts_with("m="))
        .map_or(lines.len(), |(index, _)| index);
    media_index..end
}

/// The optional `/<channels>` suffix of an `a=rtpmap` line (RFC 4566 §6), or an empty string when it
/// is omitted. **The** source of truth for the suffix — every rtpmap the engine emits goes through
/// it, so the Opus rule below cannot be honoured in one emitter and forgotten in another.
///
/// RFC 4566 §6 makes the suffix optional and defaults it to 1, so mono telephony omits it. Opus is
/// the exception: RFC 7587 §7 requires `opus/48000/2` **unconditionally**, mono included, because the
/// count names the *RTP* channel count rather than the audio channel count (mono is signalled by the
/// fmtp `stereo` / `sprop-stereo` parameters instead). `opus/48000` is therefore not a legal line.
/// `CodecSpec::new` pins an Opus spec's `channels` at 2 (`OPUS_RTPMAP_CHANNELS`), so the single
/// `> 1` test covers Opus as well as genuine multi-channel audio.
pub(crate) fn rtpmap_channel_suffix(codec: &CodecSpec) -> String {
    if codec.channels > 1 {
        format!("/{}", codec.channels)
    } else {
        String::new()
    }
}

/// The `a=rtpmap` line for a codec (`a=rtpmap:<pt> <name>/<clock>[/<channels>]`, RFC 4566 §6), with
/// the channel suffix decided by [`rtpmap_channel_suffix`].
fn rtpmap_line(codec: &CodecSpec) -> String {
    format!(
        "a=rtpmap:{} {}/{}{}",
        codec.payload_type,
        codec.encoding_name,
        codec.clock_rate_hz,
        rtpmap_channel_suffix(codec)
    )
}

/// The `a=fmtp` line describing the engine's egress framing for a codec that needs one, or `None`.
///
/// **AMR and AMR-WB:** the payload format parameters and the `mode-set` exactly as the peer
/// offered them (RFC 4867 §8.3.1), which is also what the engine then sends; see [`amr::fmtp_line`].
///
/// **Opus:** every RFC 7587 §6.1 parameter is *declarative and unidirectional* (§7.1) — there is no
/// negotiation, each side states its own posture — so this line is the **engine's** statement, not an
/// echo of the peer's. The engine's media path is mono end to end, so it declares exactly that, in
/// both directions the RFC gives it a parameter for:
///
/// - `stereo=0` — receive-only (§6.1): "do not send me stereo". True, and it saves the peer the
///   bitrate: a stereo ingress would be folded to mono at the codec trait boundary anyway.
/// - `sprop-stereo=0` — sender-only (§6.1): "what I send you is mono". Emitted explicitly even
///   though 0 is the default, because `a=rtpmap:… opus/48000/2` invites the opposite assumption.
///
/// The remaining receive-only parameters (`maxaveragebitrate`, `maxplaybackrate`, `cbr`,
/// `useinbandfec`, `usedtx`) are deliberately **omitted**, which per §6.1 declares their defaults —
/// no bitrate cap, full-band, VBR, no FEC, no DTX. That is the engine's true posture today: it places
/// no constraint on the peer's encoder and its own decoder is not yet in the factory. When the Opus
/// decoder lands with in-band FEC (LBRR), `useinbandfec=1` belongs here.
///
/// `maxptime` is not an fmtp parameter in SDP — RFC 7587 §7 maps it to the `a=maxptime` attribute,
/// which [`force_answer_codec`] emits alongside `a=ptime`.
fn egress_fmtp_line(codec: &CodecSpec) -> Option<String> {
    if codec.is_opus() {
        // RFC 7587 §6.1 / §7.1 — the engine's own declaration; see the doc comment above.
        return Some(format!(
            "a=fmtp:{} stereo=0;sprop-stereo=0",
            codec.payload_type
        ));
    }
    if codec.encoding_name == "G729" {
        // RFC 3555 §4.1.13. The engine states its posture rather than leaving it implied: the
        // parameter's default is *yes*, so silence is itself a declaration, and a leg the peer asked
        // to run without discontinuous transmission has to say so or the peer is entitled to assume
        // two-octet descriptors are coming back. The value is what this leg negotiated — `annexb=no`
        // from the peer is carried into the answer, which is how RFC 3264 §6.1 settles a parameter
        // both sides have to agree on.
        let value = if codec.annex_b { "yes" } else { "no" };
        return Some(format!("a=fmtp:{} annexb={value}", codec.payload_type));
    }
    // 3GPP TS 26.445 A.3 / the IANA `audio/EVS` registration: the answer is the offer's parameters
    // read from the answerer's end; see [`evs::fmtp_line`].
    amr::fmtp_line(codec).or_else(|| evs::fmtp_line(codec))
}

/// The `a=maxptime` line the engine advertises for a codec, or `None` when it advertises none.
///
/// Only Opus needs one: it is the only codec here whose frame duration is variable and can exceed the
/// engine's scratch ceiling, and RFC 7587 §7 maps its `maxptime` parameter to this attribute (RFC
/// 4566 §6). The advertised value is the engine's real ceiling — [`OPUS_MAX_PTIME_MS`], which is both
/// the RFC 7587 §6.1 maximum and the duration the media path's frame buffers are sized for — so it is
/// a statement the engine can keep. AMR and AMR-WB advertise the twelve frames a receiver has to
/// accept ([`amr::MAXPTIME_MS`]). Fixed-frame codecs (G.711 at any ptime) advertise nothing.
fn egress_maxptime_line(codec: &CodecSpec) -> Option<String> {
    if codec.is_amr() {
        return Some(format!("a=maxptime:{}", amr::MAXPTIME_MS));
    }
    codec
        .is_opus()
        .then(|| format!("a=maxptime:{OPUS_MAX_PTIME_MS}"))
}

/// Force an answer SDP's audio codec presentation to `primary` (plus the negotiated telephone-event
/// payload type `event`, if any) — used on a **transcoding** call so the answer relayed back to a leg
/// advertises *that leg's own* codec, never the far side's.
///
/// On a transcoded call the engine decodes the peer's codec and re-encodes into this leg's negotiated
/// codec, so the codec this leg will actually receive is `primary` (its offer's primary codec), not
/// whatever the peer answered. Relaying the peer's codec list would offer the recipient a codec it
/// never offered (RFC 3264 §6 — an answer must contain only formats from the recipient's own offer).
///
/// Rewrites the audio `m=` format list to `[primary.payload_type]` (+ the telephone-event PT), drops
/// every other codec's `a=rtpmap`/`a=fmtp`, and re-emits a fresh `a=rtpmap` for `primary` (plus, for
/// AMR-WB, the egress `a=fmtp`) and the `event` rtpmap at the clock rate it was offered with (RFC
/// 3264 §6.1). Best-effort and conservative: returns the SDP unchanged when it has no `m=audio` line.
#[must_use]
pub fn force_answer_codec(sdp: &str, primary: &CodecSpec, event: Option<TelephoneEvent>) -> String {
    let lines: Vec<&str> = sdp.split('\n').map(|l| l.trim_end_matches('\r')).collect();
    let Some(media_index) = lines
        .iter()
        .position(|l| l.starts_with("m=audio ") || *l == "m=audio")
    else {
        return sdp.to_string();
    };
    let media_fields: Vec<&str> = lines[media_index]
        .strip_prefix("m=")
        .unwrap_or(lines[media_index])
        .split(' ')
        .collect();
    // m=audio <port> <proto> <pt...>
    if media_fields.len() < 3 {
        return sdp.to_string();
    }

    // The payload types the answer keeps, in order: the leg's own audio codec, then telephone-event.
    let mut kept: Vec<u8> = vec![primary.payload_type];
    if let Some(te) = event {
        if te.payload_type != primary.payload_type {
            kept.push(te.payload_type);
        }
    }

    // Where the engine's own attributes go: after the audio section's RFC 4566 §5 prelude
    // (`i=` / `c=` / `b=` / `k=`), else the `m=` line itself. §5 fixes the order inside a media
    // description — `m=`, `i=`, `c=`, `b=`, `k=`, then `a=` — and this runs on the output of
    // [`rewrite`], so emitting at the media line would put an attribute straight back ahead of a
    // connection line the rewriter had just placed correctly, on any SDP whose `c=` is media-level
    // (RFC 4566 §5.7 permits it, and one with no session-level `c=` requires it). Same anchor
    // [`apply_codec_policy`] uses, for the same reason.
    let attributes_after = lines
        .iter()
        .enumerate()
        .skip(media_index + 1)
        .take_while(|(_, line)| !line.starts_with("m="))
        .filter(|(_, line)| {
            ["i=", "c=", "b=", "k="]
                .iter()
                .any(|prefix| line.starts_with(prefix))
        })
        .map(|(index, _)| index)
        .last()
        .unwrap_or(media_index);

    let audio_section = audio_section(&lines, media_index);
    let mut out: Vec<String> = Vec::with_capacity(lines.len() + 2);
    for (index, line) in lines.iter().enumerate() {
        let in_audio = audio_section.contains(&index);
        if index == media_index {
            let formats: Vec<String> = kept.iter().map(u8::to_string).collect();
            out.push(format!(
                "m={} {} {} {}",
                media_fields[0],
                media_fields[1],
                media_fields[2],
                formats.join(" ")
            ));
        } else if in_audio && (line.starts_with("a=ptime:") || line.starts_with("a=maxptime:")) {
            // Drop the far side's `a=ptime` / `a=maxptime` — we re-emit our own effective ptime and
            // our own frame-duration ceiling below. Leaking the far side's would advertise a
            // packetization this leg never receives.
        } else if in_audio
            && line
                .strip_prefix("a=rtpmap:")
                .or_else(|| line.strip_prefix("a=fmtp:"))
                .and_then(|body| body.split(|c: char| c.is_whitespace() || c == '/').next())
                .and_then(|pt| pt.trim().parse::<u8>().ok())
                .is_some()
        {
            // Drop the far side's per-payload-type codec attributes; we re-emit our own below.
        } else if !(index == lines.len() - 1 && line.is_empty()) {
            // Preserve the trailing empty line if the input ended with CRLF.
            out.push((*line).to_string());
        }
        if index == attributes_after {
            // Our own codec attributes, at the head of the section's attribute region.
            out.push(rtpmap_line(primary));
            if let Some(fmtp) = egress_fmtp_line(primary) {
                out.push(fmtp);
            }
            if let Some(te) = event {
                out.push(te.rtpmap_line());
            }
            // Advertise the packetization the engine will actually send to this side (RFC 4566 §6):
            // the leg's negotiated ptime or a `ptime=<N>` control override. The transcode datapath
            // re-frames the egress to exactly this (the repacketizer), so the SDP must present our own
            // ptime, never leak the far side's.
            out.push(format!("a=ptime:{}", primary.ptime_ms));
            // …and, for a codec with a variable frame duration (Opus), the longest packet the engine
            // will accept back (RFC 7587 §7 maps `maxptime` here, not into fmtp).
            if let Some(maxptime) = egress_maxptime_line(primary) {
                out.push(maxptime);
            }
        }
    }
    let mut rewritten = out.join(CRLF);
    if sdp.ends_with('\n') {
        rewritten.push_str(CRLF);
    }
    rewritten
}

/// Add an RFC 3389 comfort-noise payload type to an answer's `m=audio` format list and emit its
/// `a=rtpmap:<pt> CN/<clock>` — so a single-leg local answer advertises the CN the engine will send
/// during idle gaps (the caller's own generator renders it), instead of looping the caller's audio
/// back. Applied *after* [`force_answer_codec`] on the offer-only `answer_local` path only; the 2-leg
/// answer path never carries it. Best-effort and idempotent: returns the SDP unchanged when it has no
/// `m=audio` line or already lists `payload_type`.
#[must_use]
pub fn add_comfort_noise(sdp: &str, payload_type: u8, clock_rate_hz: u32) -> String {
    let lines: Vec<&str> = sdp.split('\n').map(|l| l.trim_end_matches('\r')).collect();
    let Some(media_index) = lines
        .iter()
        .position(|l| l.starts_with("m=audio ") || *l == "m=audio")
    else {
        return sdp.to_string();
    };
    // Already listed in the format list (fields after `m=audio <port> <proto>`)? Idempotent no-op.
    let already_listed = lines[media_index]
        .split(' ')
        .skip(3)
        .any(|field| field.parse::<u8>().ok() == Some(payload_type));
    if already_listed {
        return sdp.to_string();
    }

    let mut out: Vec<String> = Vec::with_capacity(lines.len() + 1);
    for (index, line) in lines.iter().enumerate() {
        if index == media_index {
            // Append the CN payload type to the format list, then its rtpmap (RFC 4566 is order-free).
            out.push(format!("{line} {payload_type}"));
            out.push(format!("a=rtpmap:{payload_type} CN/{clock_rate_hz}"));
            continue;
        }
        // Preserve the trailing empty line if the input ended with CRLF.
        if !(index == lines.len() - 1 && line.is_empty()) {
            out.push((*line).to_string());
        }
    }
    let mut rewritten = out.join(CRLF);
    if sdp.ends_with('\n') {
        rewritten.push_str(CRLF);
    }
    rewritten
}

/// Replace the port (2nd field) of an `m=audio <port> <proto> <fmt...>` line and, when `transport`
/// is `Some`, the transport profile (3rd field), preserving the media type and format list.
fn rewrite_media_line(line: &str, port: u16, transport: Option<&str>) -> String {
    let body = line.strip_prefix("m=").unwrap_or(line);
    let mut fields = body.split(' ');
    let media = fields.next().unwrap_or("audio");
    let _old_port = fields.next();
    let proto = fields.next();
    let formats: Vec<&str> = fields.collect();
    let proto = transport.or(proto).unwrap_or("RTP/AVP");
    if formats.is_empty() {
        format!("m={media} {port} {proto}")
    } else {
        format!("m={media} {port} {proto} {}", formats.join(" "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer(addr: &str, port: u16) -> String {
        format!(
            "v=0\r\n\
             o=alice 2890844526 2890844526 IN IP4 host.invalid\r\n\
             s=-\r\n\
             c=IN IP4 {addr}\r\n\
             t=0 0\r\n\
             m=audio {port} RTP/AVP 0 8 96\r\n\
             a=rtpmap:0 PCMU/8000\r\n\
             a=rtpmap:8 PCMA/8000\r\n\
             a=rtpmap:96 telephone-event/8000\r\n"
        )
    }

    #[test]
    fn an_absent_direction_attribute_reads_as_sendrecv() {
        // RFC 4566 §6: "If none of the attributes are present, `sendrecv` is assumed." Every SDP the
        // engine has ever parsed took this path, so it is the branch that must not move.
        let info = parse(&offer("203.0.113.7", 30000)).expect("parse");
        assert_eq!(info.direction, MediaDirection::SendRecv);
        assert!(info.direction.peer_sends());
    }

    #[test]
    fn parses_each_direction_attribute_at_media_level() {
        for (token, expected, sends) in [
            ("sendrecv", MediaDirection::SendRecv, true),
            ("sendonly", MediaDirection::SendOnly, true),
            ("recvonly", MediaDirection::RecvOnly, false),
            ("inactive", MediaDirection::Inactive, false),
        ] {
            let sdp = format!("{}a={token}\r\n", offer("203.0.113.7", 30000));
            let info = parse(&sdp).expect("parse");
            assert_eq!(info.direction, expected, "a={token}");
            assert_eq!(
                info.direction.peer_sends(),
                sends,
                "a={token}: whether the peer said it will send"
            );
            assert_eq!(info.direction.token(), token, "round-trips its own token");
        }
    }

    #[test]
    fn a_media_level_direction_wins_over_the_session_level_one() {
        // RFC 4566 §6 / RFC 8866 §6.7: a media-level attribute overrides the session-level default,
        // in both directions — the same precedence the ICE credentials and `a=setup` already apply.
        let held_session = concat!(
            "v=0\r\no=- 1 1 IN IP4 203.0.113.7\r\ns=-\r\nc=IN IP4 203.0.113.7\r\nt=0 0\r\n",
            "a=inactive\r\n",
            "m=audio 30000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n",
            "a=sendrecv\r\n",
        );
        assert_eq!(
            parse(held_session).expect("parse").direction,
            MediaDirection::SendRecv,
            "the audio section's own sendrecv overrides a session-level inactive"
        );

        let active_session = concat!(
            "v=0\r\no=- 1 1 IN IP4 203.0.113.7\r\ns=-\r\nc=IN IP4 203.0.113.7\r\nt=0 0\r\n",
            "a=sendrecv\r\n",
            "m=audio 30000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n",
            "a=recvonly\r\n",
        );
        assert_eq!(
            parse(active_session).expect("parse").direction,
            MediaDirection::RecvOnly,
            "and a media-level recvonly overrides a session-level sendrecv"
        );
    }

    #[test]
    fn a_session_level_direction_applies_when_the_audio_section_has_none() {
        let sdp = concat!(
            "v=0\r\no=- 1 1 IN IP4 203.0.113.7\r\ns=-\r\nc=IN IP4 203.0.113.7\r\nt=0 0\r\n",
            "a=sendonly\r\n",
            "m=audio 30000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n",
        );
        assert_eq!(
            parse(sdp).expect("parse").direction,
            MediaDirection::SendOnly
        );
    }

    #[test]
    fn another_sections_direction_never_reaches_the_audio_stream() {
        // The parse-side twin of the multi-`m=` scoping the ICE/crypto strips already respect: a text
        // or video section holding the call's *text* on hold must not read as the audio being held.
        let sdp = concat!(
            "v=0\r\no=- 1 1 IN IP4 203.0.113.7\r\ns=-\r\nc=IN IP4 203.0.113.7\r\nt=0 0\r\n",
            "m=audio 30000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n",
            "m=text 30002 RTP/AVP 98\r\na=rtpmap:98 t140/1000\r\n",
            "a=inactive\r\n",
        );
        let info = parse(sdp).expect("parse");
        assert_eq!(
            info.direction,
            MediaDirection::SendRecv,
            "the text section's inactive belongs to the text stream, not the audio one"
        );
        assert!(info.text.is_some(), "and the text stream still parses");
    }

    #[test]
    fn a_direction_attribute_survives_a_rewrite_untouched() {
        // The engine contributes no direction attribute of its own and must not disturb the peer's:
        // it anchors transport, not session state (RFC 3264 §8.4 is the endpoints' business).
        let sdp = format!("{}a=inactive\r\n", offer("203.0.113.7", 30000));
        let engine = EngineMedia {
            rtp: "198.51.100.1:40000".parse::<SocketAddr>().expect("addr"),
            rtcp: None,
            advertised_ip: "198.51.100.1".parse().expect("ip"),
        };
        let result = rewrite(
            &sdp,
            engine,
            IceRewrite::Keep,
            None,
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        assert!(
            result.sdp.contains("a=inactive\r\n"),
            "the peer's own direction is passed through verbatim: {}",
            result.sdp
        );
        assert_eq!(
            parse(&result.sdp).expect("reparse").direction,
            MediaDirection::Inactive
        );
    }

    #[test]
    fn parses_the_peers_ice_candidates_and_options() {
        // Until now the engine recognised `a=candidate` only in order to strip it. Pairing needs the
        // parsed list, so an offer's candidates, options, lite posture, and end-of-candidates marker
        // all have to survive the scan (RFC 8839 §5.1/§5.2/§5.6, RFC 8838 §14).
        let sdp = concat!(
            "v=0\r\no=- 1 1 IN IP4 203.0.113.7\r\ns=-\r\nc=IN IP4 203.0.113.7\r\nt=0 0\r\n",
            "a=ice-lite\r\n",
            "a=ice-ufrag:PEERUF\r\na=ice-pwd:peerpassword01234567\r\n",
            "a=ice-options:trickle ice2\r\n",
            "m=audio 30000 RTP/AVP 0\r\n",
            "a=rtpmap:0 PCMU/8000\r\n",
            "a=candidate:1 1 UDP 2130706431 203.0.113.7 30000 typ host\r\n",
            "a=candidate:2 1 UDP 1694498815 198.51.100.7 45000 typ srflx raddr 10.0.0.5 rport 45000\r\n",
            "a=end-of-candidates\r\n",
        );
        let info = parse(sdp).expect("parse");
        assert!(info.is_ice());
        assert!(info.ice_lite, "the peer advertised a=ice-lite");
        assert!(info.ice_options.supports_trickle());
        assert!(info.ice_options.has("ice2"));
        assert!(info.end_of_candidates);
        assert_eq!(info.candidates.len(), 2);
        assert_eq!(info.candidates[0].kind, siphon_rtp_ice::CandidateKind::Host);
        assert_eq!(info.candidates[0].priority, 2_130_706_431);
        assert_eq!(
            info.candidates[1].kind,
            siphon_rtp_ice::CandidateKind::ServerReflexive
        );
        assert_eq!(
            info.candidates[1].related,
            Some("10.0.0.5:45000".parse::<SocketAddr>().expect("addr")),
            "the srflx base survives"
        );
    }

    #[test]
    fn an_unusable_candidate_never_costs_the_peers_whole_list() {
        // A browser mixes mDNS candidates in with routable ones, and a broken UA can emit a garbage
        // line. Either must be skipped individually — dropping the rest would leave us unable to pair
        // with a peer we *can* reach.
        let sdp = concat!(
            "v=0\r\no=- 1 1 IN IP4 203.0.113.7\r\ns=-\r\nc=IN IP4 203.0.113.7\r\nt=0 0\r\n",
            "a=ice-ufrag:PEERUF\r\na=ice-pwd:peerpassword01234567\r\n",
            "m=audio 30000 RTP/AVP 0\r\n",
            "a=rtpmap:0 PCMU/8000\r\n",
            "a=candidate:1 1 UDP 2130706431 f3b1e2c4-0000-4000-8000-abcdefabcdef.local 30000 typ host\r\n",
            "a=candidate:2 1 UDP not-a-number 203.0.113.7 30001 typ host\r\n",
            "a=candidate:3 1 UDP 2130706430 203.0.113.7 30002 typ host\r\n",
        );
        let info = parse(sdp).expect("parse");
        assert_eq!(
            info.candidates.len(),
            1,
            "only the usable candidate is kept"
        );
        assert_eq!(info.candidates[0].address.port(), 30002);
        assert!(!info.end_of_candidates, "none was signalled");
        assert!(!info.ice_lite);
        assert!(info.ice_options.is_empty());
    }

    #[test]
    fn session_level_ice_options_are_overridden_by_the_media_level() {
        // RFC 8839 §5.4: media-level ICE attributes take precedence over session-level ones — the
        // same rule the credentials already follow.
        let sdp = concat!(
            "v=0\r\no=- 1 1 IN IP4 203.0.113.7\r\ns=-\r\nc=IN IP4 203.0.113.7\r\nt=0 0\r\n",
            "a=ice-options:ice2\r\n",
            "a=ice-ufrag:SESSUF\r\na=ice-pwd:sessionpassword012345\r\n",
            "m=audio 30000 RTP/AVP 0\r\n",
            "a=rtpmap:0 PCMU/8000\r\n",
            "a=ice-ufrag:MEDIAUF\r\na=ice-pwd:mediapassword01234567\r\n",
            "a=ice-options:trickle\r\n",
        );
        let info = parse(sdp).expect("parse");
        assert_eq!(info.ice_ufrag.as_deref(), Some("MEDIAUF"));
        assert!(info.ice_options.supports_trickle());
        assert!(
            !info.ice_options.has("ice2"),
            "the media-level list replaces the session-level one"
        );
    }

    fn evs_offer(fmtp: Option<&str>) -> String {
        let fmtp = fmtp.map_or_else(String::new, |body| format!("a=fmtp:110 {body}\r\n"));
        format!(
            "v=0\r\no=- 1 1 IN IP4 198.51.100.7\r\ns=-\r\nc=IN IP4 198.51.100.7\r\nt=0 0\r\n\
             m=audio 40000 RTP/AVP 110 8\r\na=rtpmap:110 EVS/16000\r\n{fmtp}a=rtpmap:8 PCMA/8000\r\n"
        )
    }

    #[test]
    fn the_evs_fmtp_parameters_reach_the_codec_spec() {
        let info = parse(&evs_offer(Some(
            "hf-only=1;br=5.9-24.4;bw=nb-swb;max-red=220",
        )))
        .expect("parse");
        let spec = info
            .audio_codecs()
            .into_iter()
            .find(|spec| spec.is_evs())
            .expect("EVS");
        let params = spec.evs.expect("the peer's parameters");
        assert!(params.header_full_only());
        assert_eq!(
            params.send_bandwidth_ceiling(),
            siphon_rtp_codec::evs_fmtp::EvsBandwidth::SuperWideband
        );
        assert!(!params.malformed);
        assert_eq!(spec.evs_unsupported(), None);
        // only EVS carries them: the PCMA entry of the same offer has none
        let pcma = info
            .audio_codecs()
            .into_iter()
            .find(|spec| spec.encoding_name == "PCMA")
            .expect("PCMA");
        assert_eq!(pcma.evs, None);
    }

    #[test]
    fn an_evs_payload_type_that_declared_nothing_reads_the_registration_defaults() {
        let info = parse(&evs_offer(None)).expect("parse");
        assert!(info.evs_params.is_empty());
        let spec = info
            .audio_codecs()
            .into_iter()
            .find(|spec| spec.is_evs())
            .expect("EVS");
        assert_eq!(spec.evs, None);
        // an fmtp of parameters this engine does not read is not a declaration either
        let info = parse(&evs_offer(Some("some-future-parameter=1"))).expect("parse");
        assert!(info.evs_params.is_empty());
    }

    #[test]
    fn a_parameter_the_registration_does_not_permit_marks_the_payload_type_malformed_not_defaulted()
    {
        for body in ["hf-only=2", "bw=ultra", "br=6.6", "cmr=7", "bw=wb;bw=fb"] {
            let info = parse(&evs_offer(Some(body))).expect("the SDP itself parses");
            let spec = info
                .audio_codecs()
                .into_iter()
                .find(|spec| spec.is_evs())
                .expect("EVS");
            assert!(spec.evs.expect("recorded").malformed, "{body}");
            assert!(spec.evs_unsupported().is_some(), "{body}");
        }
    }

    /// A G.729 offer (static payload type 18), with an optional `a=fmtp:18` body appended.
    fn g729_offer(fmtp: Option<&str>) -> String {
        let fmtp = fmtp.map_or_else(String::new, |body| format!("a=fmtp:18 {body}\r\n"));
        format!(
            "v=0\r\no=- 1 1 IN IP4 198.51.100.7\r\ns=-\r\nc=IN IP4 198.51.100.7\r\nt=0 0\r\n\
             m=audio 40000 RTP/AVP 18\r\na=rtpmap:18 G729/8000\r\n{fmtp}"
        )
    }

    fn g729_annex_b(fmtp: Option<&str>) -> bool {
        let info = parse(&g729_offer(fmtp)).expect("parse");
        info.codec_spec(18).expect("spec").annex_b
    }

    #[test]
    fn the_g729_annexb_parameter_decides_discontinuous_transmission_and_defaults_to_yes() {
        // RFC 3555 §4.1.13: absent means *yes*. Reading the absent attribute as "no" is the mistake
        // that leaves an engine unable to decode the two-octet descriptors such a peer then sends,
        // so the default has to be the RFC's and not the convenient one.
        assert!(g729_annex_b(None), "absent annexb means yes");
        assert!(g729_annex_b(Some("annexb=yes")));
        assert!(!g729_annex_b(Some("annexb=no")));
        // Case-insensitive, and tolerant of the other parameters a peer may send alongside.
        assert!(!g729_annex_b(Some("annexb=NO")));
        assert!(!g729_annex_b(Some("maxptime=40;annexb=no")));
        // RFC 3555 defines two values; anything else is malformed and leaves the default standing
        // rather than guessing at a posture the peer did not ask for.
        assert!(g729_annex_b(Some("annexb=maybe")));
        assert!(g729_annex_b(Some("annexb=")));
        // An fmtp for a different payload type says nothing about this one.
        let info = parse(&g729_offer(Some("annexb=no"))).expect("parse");
        assert_eq!(info.annex_b, vec![(18u8, false)]);
    }

    /// An Opus offer (PT 111, RFC 7587 `opus/48000/2`) at 203.0.113.9, with optional `a=fmtp` /
    /// `a=ptime` / `a=maxptime` attribute lines appended verbatim.
    fn opus_offer(attributes: &str) -> String {
        format!(
            "v=0\r\no=- 1 1 IN IP4 203.0.113.9\r\ns=-\r\nc=IN IP4 203.0.113.9\r\nt=0 0\r\n\
             m=audio 5004 RTP/AVP 111\r\na=rtpmap:111 opus/48000/2\r\n{attributes}"
        )
    }

    fn opus_codec(attributes: &str) -> CodecSpec {
        parse(&opus_offer(attributes))
            .expect("parse")
            .primary_codec()
            .expect("opus codec")
    }

    #[test]
    fn opus_fmtp_parses_every_rfc_7587_parameter() {
        // RFC 7587 §6.1, in the order of the §7 example, plus `cbr` (which that example omits).
        let spec = opus_codec(
            "a=fmtp:111 maxplaybackrate=16000;maxaveragebitrate=20000;stereo=1;\
             sprop-stereo=1;cbr=1;useinbandfec=1;usedtx=1\r\n",
        );
        let params = spec.opus_params();
        assert_eq!(params.max_playback_rate_hz, 16_000);
        assert_eq!(params.max_average_bitrate, Some(20_000));
        assert!(params.stereo);
        assert!(params.sprop_stereo);
        assert!(params.cbr);
        assert!(params.use_inband_fec);
        assert!(params.use_dtx);
        // `sprop-stereo=1` is the one that reaches a codec constructor: the peer sends stereo, so
        // the decoder is built 2-channel; the engine's own egress stays mono.
        assert_eq!(spec.decode_channels(), 2);
        assert_eq!(spec.encode_channels(), 1);
    }

    #[test]
    fn opus_fmtp_tolerates_whitespace_case_and_reordering() {
        // RFC 4566 §6: the parameter list is `;`-separated in any order; RFC 7587's own §7 example
        // puts a space after each `;`. Parameter names are matched case-insensitively.
        let params = opus_codec(
            "a=fmtp:111 UseInbandFEC=1; STEREO=0; maxaveragebitrate = 32000 ;usedtx=1\r\n",
        )
        .opus_params();
        assert!(params.use_inband_fec);
        assert!(!params.stereo);
        assert_eq!(params.max_average_bitrate, Some(32_000));
        assert!(params.use_dtx);
    }

    #[test]
    fn opus_fmtp_absent_leaves_the_rfc_7587_defaults() {
        // No fmtp at all: every parameter reads its RFC 7587 §6.1 default, and nothing panics.
        let spec = opus_codec("");
        assert_eq!(spec.opus, None, "nothing was declared");
        assert_eq!(
            spec.opus_params(),
            siphon_rtp_codec::factory::OpusParams::default()
        );
        assert_eq!(spec.decode_channels(), 1, "sprop-stereo defaults to mono");
    }

    #[test]
    fn opus_fmtp_garbage_never_panics_and_keeps_the_defaults() {
        let default = siphon_rtp_codec::factory::OpusParams::default();
        // Non-numeric, empty, negative, overflowing, and value-less parameters are all ignored
        // (an unparseable flag must not be read as "on").
        let params = opus_codec(
            "a=fmtp:111 stereo=yes;usedtx=;maxaveragebitrate=-1;maxplaybackrate=99999999999;\
             useinbandfec;cbr=2\r\n",
        )
        .opus_params();
        assert!(!params.stereo);
        assert!(!params.use_dtx);
        assert!(!params.use_inband_fec);
        assert!(!params.cbr);
        assert_eq!(params.max_average_bitrate, None);
        assert_eq!(params.max_playback_rate_hz, default.max_playback_rate_hz);
        // Out-of-range but parseable values are clamped into the RFC 7587 §6.1 ranges.
        let clamped = opus_codec("a=fmtp:111 maxplaybackrate=4000;maxaveragebitrate=999999\r\n")
            .opus_params();
        assert_eq!(clamped.max_playback_rate_hz, 8000);
        assert_eq!(clamped.max_average_bitrate, Some(510_000));
        // A body with no recognised Opus parameter is not recorded as an all-defaults Opus set.
        let info = parse(&opus_offer("a=fmtp:111 octet-align=1\r\n")).expect("parse");
        assert!(info.opus_params.is_empty());
    }

    #[test]
    fn opus_fmtp_on_another_payload_type_is_not_applied() {
        // The fmtp names PT 96, the Opus stream is PT 111 — the parameters must not leak across.
        let spec = opus_codec("a=fmtp:96 stereo=1;sprop-stereo=1\r\n");
        assert_eq!(spec.opus, None);
        assert_eq!(spec.decode_channels(), 1);
    }

    #[test]
    fn opus_rtpmap_out_of_spec_clock_and_channels_are_corrected() {
        // RFC 7587 §4.1/§7.1 pin the clock at 48000 and §7 pins the rtpmap channel count at 2. A
        // peer signalling otherwise is out of spec — the spec wins (a believed 16 kHz clock would
        // mis-scale every RTP timestamp and the RFC 3550 §6.4.1 jitter estimate).
        let sdp = "v=0\r\no=- 1 1 IN IP4 203.0.113.9\r\ns=-\r\nc=IN IP4 203.0.113.9\r\nt=0 0\r\n\
                   m=audio 5004 RTP/AVP 111\r\na=rtpmap:111 opus/16000\r\n";
        let spec = parse(sdp)
            .expect("parse")
            .primary_codec()
            .expect("opus codec");
        assert_eq!(spec.clock_rate_hz, 48_000);
        assert_eq!(spec.channels, 2);
    }

    #[test]
    fn maxptime_caps_the_negotiated_ptime() {
        // RFC 4566 §6 / RFC 7587 §7: `a=maxptime` is the longest packet the peer will accept, so an
        // advertised 60 ms ptime against `maxptime:40` must produce a 40 ms egress frame.
        let capped = opus_codec("a=ptime:60\r\na=maxptime:40\r\n");
        assert_eq!(capped.ptime_ms, 40);
        assert_eq!(capped.opus_params().max_ptime_ms, 40);
        // A maxptime above the ptime is a ceiling, not a target — the ptime stands.
        let uncapped = opus_codec("a=ptime:60\r\na=maxptime:120\r\n");
        assert_eq!(uncapped.ptime_ms, 60);
        assert_eq!(uncapped.opus_params().max_ptime_ms, 120);
        // The `a=maxptime` attribute wins over an fmtp copy (RFC 7587 §7 maps it to the attribute).
        let attribute_wins = opus_codec("a=fmtp:111 maxptime=120;stereo=0\r\na=maxptime:40\r\n");
        assert_eq!(attribute_wins.opus_params().max_ptime_ms, 40);
        assert_eq!(
            attribute_wins.ptime_ms, 20,
            "no a=ptime ⇒ the 20 ms default"
        );
        // It applies to every codec, not just Opus (RFC 4566 §6 is codec-independent).
        let g711 = "v=0\r\no=- 1 1 IN IP4 203.0.113.9\r\ns=-\r\nc=IN IP4 203.0.113.9\r\nt=0 0\r\n\
                    m=audio 5004 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=ptime:40\r\n\
                    a=maxptime:20\r\n";
        assert_eq!(
            parse(g711)
                .expect("parse")
                .primary_codec()
                .expect("pcmu")
                .ptime_ms,
            20
        );
    }

    #[test]
    fn opus_ptime_60_survives_negotiation() {
        // The 60 ms case the media path's frame ceiling used to truncate: 48 kHz × 60 ms = 2880
        // samples. It must reach the spec intact, since the egress frame size is derived from it.
        let spec = opus_codec("a=ptime:60\r\n");
        assert_eq!(spec.ptime_ms, 60);
        assert_eq!(spec.clock_rate_hz, 48_000);
    }

    #[test]
    fn opus_rtpmap_always_carries_the_channel_count() {
        // RFC 7587 §7: `a=rtpmap:<pt> opus/48000/2` is mandatory, mono included — `opus/48000` is
        // not a legal line. Assert the exact bytes emitted, from both emitters.
        let opus = CodecSpec::new(111, "opus", 48_000, 2, 20);
        assert_eq!(rtpmap_line(&opus), "a=rtpmap:111 OPUS/48000/2");
        // …even when the spec was built from a peer's non-conformant mono rtpmap.
        let from_mono = CodecSpec::new(111, "opus", 48_000, 1, 20);
        assert_eq!(rtpmap_line(&from_mono), "a=rtpmap:111 OPUS/48000/2");
        // Mono telephony still omits the suffix (RFC 4566 §6 defaults it to 1).
        assert_eq!(
            rtpmap_line(&CodecSpec::new(0, "PCMU", 8000, 1, 20)),
            "a=rtpmap:0 PCMU/8000"
        );

        // `apply_codec_policy`'s added-codec rtpmap goes through the same emitter.
        let sdp = "v=0\r\no=- 1 1 IN IP4 203.0.113.9\r\ns=-\r\nc=IN IP4 203.0.113.9\r\nt=0 0\r\n\
                   m=audio 5004 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n";
        let rewritten = rewrite_codec_list(sdp, &[], std::slice::from_ref(&opus));
        assert!(
            rewritten.contains("a=rtpmap:111 OPUS/48000/2"),
            "added Opus codec must carry /2: {rewritten}"
        );
        assert!(
            !rewritten.contains("a=rtpmap:111 OPUS/48000\r"),
            "the illegal bare form must not be emitted: {rewritten}"
        );
    }

    #[test]
    fn opus_answer_declares_the_engine_mono_posture() {
        // RFC 7587 §6.1/§7.1: the fmtp is declarative and unidirectional, so the answer states the
        // engine's own posture — mono in, mono out — rather than echoing the peer's.
        let opus = CodecSpec::new(111, "opus", 48_000, 2, 20);
        assert_eq!(
            egress_fmtp_line(&opus).as_deref(),
            Some("a=fmtp:111 stereo=0;sprop-stereo=0")
        );
        assert_eq!(
            egress_maxptime_line(&opus).as_deref(),
            Some("a=maxptime:120")
        );
        // The peer's own parameters do not change what the engine declares about itself.
        let with_peer_params = opus.clone().with_opus_params(Some(OpusParams {
            stereo: true,
            sprop_stereo: true,
            use_dtx: true,
            ..OpusParams::default()
        }));
        assert_eq!(
            egress_fmtp_line(&with_peer_params).as_deref(),
            Some("a=fmtp:111 stereo=0;sprop-stereo=0")
        );
        // Non-Opus codecs are untouched: G.711 has no line and no maxptime (its frame duration is
        // fixed), and AMR-WB keeps its own (`sdp::amr`).
        let g711 = CodecSpec::new(0, "PCMU", 8000, 1, 20);
        assert_eq!(egress_fmtp_line(&g711), None);
        assert_eq!(egress_maxptime_line(&g711), None);
        let amr = CodecSpec::new(96, "AMR-WB", 16_000, 1, 20);
        assert_eq!(
            egress_fmtp_line(&amr).as_deref(),
            Some("a=fmtp:96 mode-change-capability=2")
        );
        assert_eq!(
            egress_maxptime_line(&amr).as_deref(),
            Some("a=maxptime:240")
        );
    }

    #[test]
    fn the_g729_answer_states_the_annex_b_posture_rather_than_leaving_it_implied() {
        // RFC 3555 §4.1.13 gives `annexb` the default *yes*, so saying nothing is itself a
        // declaration — and the wrong one for a leg the peer asked to run without discontinuous
        // transmission. The engine states what this leg negotiated, either way.
        let g729 = CodecSpec::new(18, "G729", 8000, 1, 20);
        assert!(g729.annex_b, "absent means yes");
        assert_eq!(
            egress_fmtp_line(&g729).as_deref(),
            Some("a=fmtp:18 annexb=yes")
        );
        assert_eq!(
            egress_fmtp_line(&g729.with_annex_b(false)).as_deref(),
            Some("a=fmtp:18 annexb=no")
        );
        // Its frame duration is fixed, so it advertises no maxptime.
        assert_eq!(
            egress_maxptime_line(&CodecSpec::new(18, "G729", 8000, 1, 20)),
            None
        );
    }

    #[test]
    fn force_answer_codec_emits_the_full_opus_attribute_set() {
        // The whole answer presentation for an Opus leg, byte for byte: the mandatory `/2` rtpmap
        // (RFC 7587 §7), the engine's declarative fmtp, our own ptime, and our maxptime ceiling.
        let answer =
            "v=0\r\no=- 1 1 IN IP4 203.0.113.9\r\ns=-\r\nc=IN IP4 203.0.113.9\r\nt=0 0\r\n\
             m=audio 5004 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=ptime:20\r\na=maxptime:40\r\n";
        let opus = CodecSpec::new(111, "opus", 48_000, 2, 60);
        let forced = force_answer_codec(answer, &opus, None);
        assert!(forced.contains("m=audio 5004 RTP/AVP 111\r\n"), "{forced}");
        assert!(forced.contains("a=rtpmap:111 OPUS/48000/2\r\n"), "{forced}");
        assert!(
            forced.contains("a=fmtp:111 stereo=0;sprop-stereo=0\r\n"),
            "{forced}"
        );
        assert!(forced.contains("a=ptime:60\r\n"), "{forced}");
        assert!(forced.contains("a=maxptime:120\r\n"), "{forced}");
        // The far side's own ptime/maxptime are dropped, not leaked.
        assert!(!forced.contains("a=ptime:20\r\n"), "{forced}");
        assert!(!forced.contains("a=maxptime:40\r\n"), "{forced}");
        assert!(!forced.contains("PCMA"), "{forced}");
    }

    #[test]
    fn parse_defaults_rtcp_to_rtp_plus_one() {
        let info = parse(&offer("203.0.113.7", 49170)).expect("parse");
        assert_eq!(
            info.remote_rtp,
            "203.0.113.7:49170".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            info.remote_rtcp,
            "203.0.113.7:49171".parse::<SocketAddr>().unwrap()
        );
        assert!(!info.rtcp_mux);
    }

    #[test]
    fn parse_honors_explicit_rtcp_attribute() {
        let mut sdp = offer("203.0.113.7", 49170);
        sdp.push_str("a=rtcp:53000\r\n");
        let info = parse(&sdp).expect("parse");
        assert_eq!(
            info.remote_rtcp,
            "203.0.113.7:53000".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn parse_detects_rtcp_mux() {
        let mut sdp = offer("203.0.113.7", 49170);
        sdp.push_str("a=rtcp-mux\r\n");
        let info = parse(&sdp).expect("parse");
        assert!(info.rtcp_mux);
        assert_eq!(info.remote_rtcp, info.remote_rtp, "mux shares the RTP port");
    }

    #[test]
    fn rewrites_rtp_and_inserts_rtcp_for_non_mux() {
        // A non-adjacent RTCP port, so the peer cannot derive it and the `a=rtcp` has to be inserted
        // (RFC 3605 §2.1). The adjacent pair the allocator usually hands out is covered by
        // `a_default_rtcp_port_is_not_advertised`.
        let sdp = offer("203.0.113.7", 49170);
        let engine = EngineMedia::new(
            "127.0.0.1:40000".parse::<SocketAddr>().unwrap(),
            Some("127.0.0.1:41001".parse::<SocketAddr>().unwrap()),
        );
        let result = rewrite(
            &sdp,
            engine,
            IceRewrite::Keep,
            None,
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        assert_eq!(
            result.media.remote_rtp,
            "203.0.113.7:49170".parse::<SocketAddr>().unwrap()
        );
        assert!(result.sdp.contains("c=IN IP4 127.0.0.1"));
        assert!(result.sdp.contains("m=audio 40000 RTP/AVP 0 8 96"));
        assert!(
            result.sdp.contains("a=rtcp:41001"),
            "engine RTCP port advertised"
        );
        assert!(!result.sdp.contains("203.0.113.7"));
        let reparsed = parse(&result.sdp).expect("reparse");
        assert_eq!(reparsed.remote_rtp, engine.rtp);
        assert_eq!(
            reparsed.remote_rtcp,
            "127.0.0.1:41001".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn rewrites_existing_rtcp_attribute_in_place() {
        let mut sdp = offer("203.0.113.7", 49170);
        sdp.push_str("a=rtcp:53000\r\n");
        let engine = EngineMedia::new(
            "127.0.0.1:40000".parse::<SocketAddr>().unwrap(),
            Some("127.0.0.1:40001".parse::<SocketAddr>().unwrap()),
        );
        let result = rewrite(
            &sdp,
            engine,
            IceRewrite::Keep,
            None,
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        assert!(result.sdp.contains("a=rtcp:40001"));
        assert!(!result.sdp.contains("53000"));
        assert_eq!(
            result.sdp.matches("a=rtcp:").count(),
            1,
            "no duplicate a=rtcp"
        );
    }

    #[test]
    fn mux_drops_rtcp_attribute_and_keeps_mux_flag() {
        let mut sdp = offer("203.0.113.7", 49170);
        sdp.push_str("a=rtcp:53000\r\n");
        sdp.push_str("a=rtcp-mux\r\n");
        let engine = EngineMedia::new("127.0.0.1:40000".parse::<SocketAddr>().unwrap(), None);
        let result = rewrite(
            &sdp,
            engine,
            IceRewrite::Keep,
            None,
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        assert!(
            !result.sdp.contains("a=rtcp:"),
            "explicit a=rtcp dropped under mux"
        );
        assert!(result.sdp.contains("a=rtcp-mux"), "mux flag preserved");
    }

    #[test]
    fn mux_override_true_forces_rtcp_mux_when_the_offer_had_none() {
        // RFC 5761: `mux_override = Some(true)` emits `a=rtcp-mux` even though the offer carried none.
        let sdp = offer("203.0.113.7", 49170); // no a=rtcp-mux
        let engine = EngineMedia::new("127.0.0.1:40000".parse::<SocketAddr>().unwrap(), None);
        let result = rewrite(
            &sdp,
            engine,
            IceRewrite::Keep,
            None,
            Some(true),
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        assert_eq!(
            result.sdp.matches("a=rtcp-mux").count(),
            1,
            "exactly one a=rtcp-mux emitted: {}",
            result.sdp
        );
        assert!(parse(&result.sdp).expect("reparse").rtcp_mux);
    }

    #[test]
    fn mux_override_true_does_not_duplicate_an_existing_mux_line() {
        // The offer already advertised mux; forcing mux must not produce a duplicate `a=rtcp-mux`.
        let mut sdp = offer("203.0.113.7", 49170);
        sdp.push_str("a=rtcp-mux\r\n");
        let engine = EngineMedia::new("127.0.0.1:40000".parse::<SocketAddr>().unwrap(), None);
        let result = rewrite(
            &sdp,
            engine,
            IceRewrite::Keep,
            None,
            Some(true),
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        assert_eq!(
            result.sdp.matches("a=rtcp-mux").count(),
            1,
            "no duplicate a=rtcp-mux: {}",
            result.sdp
        );
    }

    #[test]
    fn mux_override_false_strips_rtcp_mux_and_advertises_the_rtcp_port() {
        // RFC 5761: `mux_override = Some(false)` demuxes — the offered `a=rtcp-mux` is dropped and the
        // engine's separate RTCP port is advertised.
        let mut sdp = offer("203.0.113.7", 49170);
        sdp.push_str("a=rtcp-mux\r\n");
        let engine = EngineMedia::new(
            "127.0.0.1:40000".parse::<SocketAddr>().unwrap(),
            Some("127.0.0.1:41001".parse::<SocketAddr>().unwrap()),
        );
        let result = rewrite(
            &sdp,
            engine,
            IceRewrite::Keep,
            None,
            Some(false),
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        assert!(
            !result.sdp.contains("a=rtcp-mux"),
            "a=rtcp-mux stripped under demux: {}",
            result.sdp
        );
        assert!(result.sdp.contains("a=rtcp:41001"), "{}", result.sdp);
        let reparsed = parse(&result.sdp).expect("reparse");
        assert!(!reparsed.rtcp_mux);
    }

    #[test]
    fn mux_override_none_mirrors_the_offer() {
        // `None` is the default: the offer's `a=rtcp-mux` intent passes through untouched.
        let mut muxed = offer("203.0.113.7", 49170);
        muxed.push_str("a=rtcp-mux\r\n");
        let engine = EngineMedia::new("127.0.0.1:40000".parse::<SocketAddr>().unwrap(), None);
        assert!(rewrite(
            &muxed,
            engine,
            IceRewrite::Keep,
            None,
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite")
        .sdp
        .contains("a=rtcp-mux"));
        // A non-muxed offer stays non-muxed under `None`.
        let plain = offer("203.0.113.7", 49170);
        let engine = EngineMedia::new(
            "127.0.0.1:40000".parse::<SocketAddr>().unwrap(),
            Some("127.0.0.1:40001".parse::<SocketAddr>().unwrap()),
        );
        assert!(!rewrite(
            &plain,
            engine,
            IceRewrite::Keep,
            None,
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite")
        .sdp
        .contains("a=rtcp-mux"));
    }

    #[test]
    fn media_level_connection_overrides_session_level() {
        let sdp = "v=0\r\nc=IN IP4 10.0.0.1\r\nt=0 0\r\nm=audio 5000 RTP/AVP 0\r\nc=IN IP4 198.51.100.9\r\n";
        let engine = EngineMedia::new("127.0.0.1:41000".parse::<SocketAddr>().unwrap(), None);
        let result = rewrite(
            sdp,
            engine,
            IceRewrite::Keep,
            None,
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        assert_eq!(
            result.media.remote_rtp,
            "198.51.100.9:5000".parse::<SocketAddr>().unwrap()
        );
        assert!(result.sdp.contains("c=IN IP4 10.0.0.1"));
        assert!(result.sdp.contains("c=IN IP4 127.0.0.1"));
        assert!(!result.sdp.contains("198.51.100.9"));
    }

    /// An IPv6 offer (RFC 4566 §5.7 `c=IN IP6`) at both session and media level.
    fn offer_v6(addr: &str, port: u16) -> String {
        format!(
            "v=0\r\n\
             o=alice 2890844526 2890844526 IN IP6 host.invalid\r\n\
             s=-\r\n\
             c=IN IP6 {addr}\r\n\
             t=0 0\r\n\
             m=audio {port} RTP/AVP 0 8 96\r\n\
             a=rtpmap:0 PCMU/8000\r\n\
             a=rtpmap:8 PCMA/8000\r\n\
             a=rtpmap:96 telephone-event/8000\r\n"
        )
    }

    #[test]
    fn parse_recognizes_ipv6_session_connection() {
        // RFC 4566 §5.7: `c=IN IP6 <addr>` carries the remote v6 transport; remote_rtp/rtcp become v6.
        let info = parse(&offer_v6("2001:db8::1", 49170)).expect("parse v6");
        assert_eq!(
            info.remote_rtp,
            "[2001:db8::1]:49170".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            info.remote_rtcp,
            "[2001:db8::1]:49171".parse::<SocketAddr>().unwrap()
        );
        assert!(info.remote_rtp.is_ipv6());
        assert!(!info.rtcp_mux);
    }

    #[test]
    fn parse_recognizes_ipv6_media_level_connection() {
        // A media-level `c=IN IP6` overrides a session-level one, exactly as for IPv4.
        let sdp = "v=0\r\nc=IN IP6 2001:db8::a\r\nt=0 0\r\nm=audio 5000 RTP/AVP 0\r\nc=IN IP6 2001:db8::b\r\n";
        let info = parse(sdp).expect("parse v6 media-level");
        assert_eq!(
            info.remote_rtp,
            "[2001:db8::b]:5000".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn parse_rejects_addrtype_family_mismatch() {
        // RFC 4566 §5.7: the addrtype declares the family. An `IP6` line carrying an IPv4 literal
        // (or `IP4` carrying a v6 literal) is not a usable connection address.
        let sdp = "v=0\r\nc=IN IP6 192.0.2.1\r\nt=0 0\r\nm=audio 5000 RTP/AVP 0\r\n";
        assert_eq!(parse(sdp), Err(SdpError::ConnectionAddress));
        let sdp = "v=0\r\nc=IN IP4 2001:db8::1\r\nt=0 0\r\nm=audio 5000 RTP/AVP 0\r\n";
        assert_eq!(parse(sdp), Err(SdpError::ConnectionAddress));
    }

    #[test]
    fn rewrite_to_v6_engine_emits_ip6_connection_and_media() {
        // RFC 4566 §5.7: rewriting to a v6 engine endpoint must emit `c=IN IP6` (addrtype follows the
        // engine endpoint's family), the engine's v6 address, and the engine ports.
        let sdp = offer_v6("2001:db8::1", 49170);
        let engine = EngineMedia::new(
            "[::1]:40000".parse::<SocketAddr>().unwrap(),
            Some("[::1]:41001".parse::<SocketAddr>().unwrap()),
        );
        let result = rewrite(
            &sdp,
            engine,
            IceRewrite::Keep,
            None,
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite v6");
        assert_eq!(
            result.media.remote_rtp,
            "[2001:db8::1]:49170".parse::<SocketAddr>().unwrap()
        );
        assert!(result.sdp.contains("c=IN IP6 ::1"), "{}", result.sdp);
        assert!(
            result.sdp.contains("m=audio 40000 RTP/AVP 0 8 96"),
            "{}",
            result.sdp
        );
        assert!(
            result.sdp.contains("a=rtcp:41001"),
            "engine v6 RTCP port advertised"
        );
        assert!(!result.sdp.contains("2001:db8::1"), "peer address removed");
        assert!(
            !result.sdp.contains("IP4"),
            "no IPv4 addrtype on a v6 rewrite"
        );
        // The rewritten SDP reparses to the v6 engine transport.
        let reparsed = parse(&result.sdp).expect("reparse v6");
        assert_eq!(reparsed.remote_rtp, engine.rtp);
        assert_eq!(
            reparsed.remote_rtcp,
            "[::1]:41001".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn rewrite_v6_re_originates_ice_with_v6_candidate() {
        // RFC 8839 §5.1: the host candidate's connection-address is a bare v6 literal (no brackets).
        let sdp = "v=0\r\no=- 1 1 IN IP6 host.invalid\r\ns=-\r\nc=IN IP6 2001:db8::7\r\nt=0 0\r\n\
             a=ice-ufrag:PEERUF\r\na=ice-pwd:peerpassword01234567\r\n\
             m=audio 49170 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n";
        let engine = EngineMedia::new("[::1]:40000".parse::<SocketAddr>().unwrap(), None);
        let candidates = gathered_host_candidates("[::1]:40000");
        let advert = IceAdvertisement {
            lite: true,
            ufrag: "ENGUF",
            pwd: "engpassword01234567",
            candidates: &candidates,
        };
        let result = rewrite(
            sdp,
            engine,
            IceRewrite::Reoriginate(advert),
            None,
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite v6 ice");
        assert!(result.sdp.contains("c=IN IP6 ::1"));
        let emitted = result
            .sdp
            .lines()
            .find(|line| line.starts_with("a=candidate:"))
            .expect("a candidate line");
        assert!(
            emitted.contains(" ::1 40000 typ host"),
            "v6 host candidate as a bare literal: {emitted}"
        );
        assert_eq!(
            Candidate::parse(emitted).expect("parses").address,
            "[::1]:40000".parse::<SocketAddr>().expect("addr")
        );
        assert!(
            !result.sdp.contains("2001:db8::7"),
            "peer v6 address removed"
        );
    }

    #[test]
    fn ipv4_rewrite_is_unchanged_after_v6_support() {
        // Regression: a v4 engine endpoint must still emit `c=IN IP4` (addrtype follows the family),
        // proving the addrtype is picked from the endpoint, not hardcoded either way.
        let sdp = offer("203.0.113.7", 49170);
        let engine = EngineMedia::new("127.0.0.1:40000".parse::<SocketAddr>().unwrap(), None);
        let result = rewrite(
            &sdp,
            engine,
            IceRewrite::Keep,
            None,
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite v4");
        assert!(result.sdp.contains("c=IN IP4 127.0.0.1"));
        assert!(
            !result.sdp.contains("IP6"),
            "no IPv6 addrtype on a v4 rewrite"
        );
    }

    #[test]
    fn rejects_missing_audio_and_connection() {
        assert_eq!(
            parse("v=0\r\nc=IN IP4 192.0.2.1\r\nm=video 5000 RTP/AVP 96\r\n"),
            Err(SdpError::NoAudioMedia)
        );
        assert_eq!(
            parse("v=0\r\nt=0 0\r\nm=audio 5000 RTP/AVP 0\r\n"),
            Err(SdpError::ConnectionAddress)
        );
    }

    use proptest::prelude::*;

    proptest! {
        /// Arbitrary text (the SDP comes off the signalling path) must decode-or-error, never panic.
        /// `(?s)` lets `.` match newlines so line-structured garbage is exercised too.
        #[test]
        fn parsers_never_panic(text in "(?s).{0,400}") {
            let _ = parse(&text);
            let engine = EngineMedia::new("192.0.2.1:10000".parse::<SocketAddr>().expect("addr"), None);
            let _ = rewrite(&text, engine, IceRewrite::Keep, None, None, TextRewrite::None, ImageRewrite::None);
            let _ = force_answer_codec(&text, &CodecSpec::new(0, "PCMU", 8000, 1, 20), narrowband_event(96));
        }
    }

    fn ice_offer(addr: &str, port: u16) -> String {
        format!(
            "v=0\r\no=- 1 1 IN IP4 host.invalid\r\ns=-\r\nc=IN IP4 {addr}\r\nt=0 0\r\n\
             a=ice-ufrag:PEERUF\r\na=ice-pwd:peerpassword01234567\r\n\
             m=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n\
             a=candidate:1 1 UDP 2130706431 {addr} {port} typ host\r\n"
        )
    }

    #[test]
    fn parse_extracts_ice_credentials() {
        let info = parse(&ice_offer("203.0.113.7", 49170)).expect("parse");
        assert!(info.is_ice());
        assert_eq!(info.ice_ufrag.as_deref(), Some("PEERUF"));
        assert_eq!(info.ice_pwd.as_deref(), Some("peerpassword01234567"));
    }

    #[test]
    fn non_ice_offer_has_no_credentials() {
        let info = parse(&offer("203.0.113.7", 49170)).expect("parse");
        assert!(!info.is_ice());
        assert!(info.ice_ufrag.is_none());
    }

    /// The candidate set a host-only gather produces for `address` — what the engine now hands the
    /// rewriter instead of a hardcoded line.
    fn gathered_host_candidates(address: &str) -> Vec<Candidate> {
        let address: SocketAddr = address.parse().expect("addr");
        let mut gatherer =
            siphon_rtp_ice::Gatherer::new(siphon_rtp_ice::GatherConfig::host_only(address), 0);
        let _ = gatherer.poll(0);
        gatherer.candidates().to_vec()
    }

    #[test]
    fn rewrite_re_originates_ice_as_a_full_agent_without_ice_lite() {
        // RFC 8445 §5.1.1: `a=ice-lite` belongs to the lite responder only.
        let sdp = ice_offer("203.0.113.7", 49170);
        let engine = EngineMedia::new("127.0.0.1:40000".parse::<SocketAddr>().unwrap(), None);
        let candidates = gathered_host_candidates("127.0.0.1:40000");
        let advert = IceAdvertisement {
            lite: false,
            ufrag: "ENGUF",
            pwd: "engpassword01234567",
            candidates: &candidates,
        };
        let result = rewrite(
            &sdp,
            engine,
            IceRewrite::Reoriginate(advert),
            None,
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        assert!(!result.sdp.contains("a=ice-lite"), "{}", result.sdp);
        assert!(result.sdp.contains("a=ice-ufrag:ENGUF"));
        assert!(result.sdp.contains("a=ice-pwd:engpassword01234567"));
        assert!(result.sdp.contains("a=candidate:"));
        assert!(result.sdp.contains("a=end-of-candidates"));
    }

    #[test]
    fn rewrite_re_originates_ice_as_ice_lite() {
        let sdp = ice_offer("203.0.113.7", 49170);
        let engine = EngineMedia::new("127.0.0.1:40000".parse::<SocketAddr>().unwrap(), None);
        let candidates = gathered_host_candidates("127.0.0.1:40000");
        let advert = IceAdvertisement {
            lite: true,
            ufrag: "ENGUF",
            pwd: "engpassword01234567",
            candidates: &candidates,
        };
        let result = rewrite(
            &sdp,
            engine,
            IceRewrite::Reoriginate(advert),
            None,
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");

        // Our credentials and posture are advertised.
        assert!(result.sdp.contains("a=ice-lite"));
        assert!(result.sdp.contains("a=ice-ufrag:ENGUF"));
        assert!(result.sdp.contains("a=ice-pwd:engpassword01234567"));
        // The host candidate is emitted from the gathered set. Its foundation is now derived per
        // RFC 8445 §5.1.1.3 (an arbitrary string that tracks type/base/protocol/server) rather than
        // the literal `1` every candidate used to carry, so assert the fields the spec constrains.
        let emitted = result
            .sdp
            .lines()
            .find(|line| line.starts_with("a=candidate:"))
            .expect("a candidate line");
        let candidate = Candidate::parse(emitted).expect("our own candidate parses");
        assert_eq!(candidate.component, 1);
        assert_eq!(candidate.kind, siphon_rtp_ice::CandidateKind::Host);
        assert_eq!(candidate.priority, 2_130_706_431);
        assert_eq!(
            candidate.address,
            "127.0.0.1:40000".parse::<SocketAddr>().expect("addr")
        );
        // Gathering is complete before the SDP is written, so we say so (RFC 8838 §14).
        assert!(result.sdp.contains("a=end-of-candidates"));
        // The peer's ICE attributes are gone.
        assert!(!result.sdp.contains("PEERUF"));
        assert!(!result.sdp.contains("peerpassword01234567"));
        assert!(!result.sdp.contains("203.0.113.7"));
        // The parsed media still reflects the peer's transport + ICE creds.
        assert_eq!(result.media.ice_ufrag.as_deref(), Some("PEERUF"));
    }

    #[test]
    fn rewrite_without_ice_leaves_no_ice_lines() {
        let sdp = offer("203.0.113.7", 49170);
        let engine = EngineMedia::new("127.0.0.1:40000".parse::<SocketAddr>().unwrap(), None);
        let result = rewrite(
            &sdp,
            engine,
            IceRewrite::Keep,
            None,
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        assert!(!result.sdp.contains("a=ice-lite"));
        assert!(!result.sdp.contains("a=ice-ufrag"));
    }

    #[test]
    fn rewrite_keep_passes_peer_ice_through() {
        // `IceRewrite::Keep` (a plain relay) forwards the peer's ICE attributes untouched — it is the
        // decoupled counterpart of `Strip`, which removes them.
        let sdp = ice_offer("203.0.113.7", 49170);
        let engine = EngineMedia::new("127.0.0.1:40000".parse::<SocketAddr>().unwrap(), None);
        let result = rewrite(
            &sdp,
            engine,
            IceRewrite::Keep,
            None,
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        assert!(result.sdp.contains("a=ice-ufrag:PEERUF"));
        assert!(result.sdp.contains("a=ice-pwd:peerpassword01234567"));
        assert!(result.sdp.contains("typ host"), "peer candidate preserved");
        assert!(
            !result.sdp.contains("a=ice-lite"),
            "we add nothing of our own"
        );
    }

    #[test]
    fn rewrite_strip_removes_peer_ice_without_re_originating() {
        // rtpengine `ICE=remove` (RFC 8839 §5): strip the offerer's ICE lines and advertise none of
        // our own — the leg falls back to the signalled media address.
        let sdp = ice_offer("203.0.113.7", 49170);
        let engine = EngineMedia::new("127.0.0.1:40000".parse::<SocketAddr>().unwrap(), None);
        let result = rewrite(
            &sdp,
            engine,
            IceRewrite::Strip,
            None,
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        // The peer's ICE attributes are gone.
        assert!(!result.sdp.contains("a=ice-ufrag"), "{}", result.sdp);
        assert!(!result.sdp.contains("a=ice-pwd"), "{}", result.sdp);
        assert!(!result.sdp.contains("a=candidate"), "{}", result.sdp);
        assert!(!result.sdp.contains("PEERUF"));
        // And, unlike `Reoriginate`, we add nothing of our own.
        assert!(!result.sdp.contains("a=ice-lite"), "no ICE re-originated");
        // The parsed media still records what the peer offered.
        assert_eq!(result.media.ice_ufrag.as_deref(), Some("PEERUF"));
    }

    /// An `RTP/SAVP` (SDES) offer carrying one RFC 4568 `a=crypto` line.
    fn savp_offer(addr: &str, port: u16) -> String {
        format!(
            "v=0\r\no=- 1 1 IN IP4 host.invalid\r\ns=-\r\nc=IN IP4 {addr}\r\nt=0 0\r\n\
             m=audio {port} RTP/SAVP 0 8\r\na=rtpmap:0 PCMU/8000\r\n\
             a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR\r\n"
        )
    }

    #[test]
    fn parse_detects_savp_and_crypto() {
        let info = parse(&savp_offer("203.0.113.7", 49170)).expect("parse");
        assert!(info.secure, "RTP/SAVP is a secure profile");
        assert_eq!(info.crypto.len(), 1);
        assert_eq!(info.crypto[0].tag, 1);
        // A plaintext offer is not secure and carries no crypto.
        let plain = parse(&offer("203.0.113.7", 49170)).expect("parse");
        assert!(!plain.secure);
        assert!(plain.crypto.is_empty());
    }

    #[test]
    fn parse_keeps_only_crypto_lines_the_engine_can_key_with_their_offered_tags() {
        // A desk phone listing GCM first and a `_32` line ahead of the 80-bit one: only the line the
        // SRTP context runs survives, under the tag the offer gave it (RFC 4568 §5.1.2), in both the
        // audio and the text section. `crypto.first()` is therefore the line an answer accepts.
        let sdp = concat!(
            "v=0\r\no=- 1 1 IN IP4 host.invalid\r\ns=-\r\nc=IN IP4 203.0.113.7\r\nt=0 0\r\n",
            "m=audio 49170 RTP/SAVP 0\r\na=rtpmap:0 PCMU/8000\r\n",
            "a=crypto:1 AEAD_AES_128_GCM inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR\r\n",
            "a=crypto:2 AES_CM_128_HMAC_SHA1_32 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR\r\n",
            "a=crypto:3 AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR\r\n",
            "a=crypto:4 AES_256_CM_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR\r\n",
            "m=text 49172 RTP/SAVP 98\r\na=rtpmap:98 t140/1000\r\n",
            "a=crypto:5 AES_CM_128_HMAC_SHA1_32 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR\r\n",
            "a=crypto:6 AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR\r\n",
        );
        let info = parse(sdp).expect("parse");
        let audio: Vec<_> = info.crypto.iter().map(|crypto| crypto.tag).collect();
        assert_eq!(audio, vec![3]);
        let text = info.text.expect("text section");
        let text: Vec<_> = text.crypto.iter().map(|crypto| crypto.tag).collect();
        assert_eq!(text, vec![6]);
    }

    /// A WebRTC-style DTLS-SRTP (`UDP/TLS/RTP/SAVPF`) offer: fingerprint + setup + ICE, no `a=crypto`.
    fn dtls_offer(addr: &str, port: u16) -> String {
        format!(
            "v=0\r\no=- 1 1 IN IP4 host.invalid\r\ns=-\r\nc=IN IP4 {addr}\r\nt=0 0\r\n\
             m=audio {port} UDP/TLS/RTP/SAVPF 0 8\r\na=rtpmap:0 PCMU/8000\r\n\
             a=setup:actpass\r\n\
             a=fingerprint:sha-256 \
             AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89\r\n\
             a=ice-ufrag:PEERUF\r\na=ice-pwd:peerpassword01234567\r\n"
        )
    }

    #[test]
    fn parse_detects_dtls_srtp_offer() {
        let info = parse(&dtls_offer("203.0.113.7", 49170)).expect("parse");
        assert!(info.dtls, "UDP/TLS/RTP/SAVPF is a DTLS-keyed profile");
        assert!(info.secure, "and still a secure (SAVP) profile");
        assert!(info.crypto.is_empty(), "DTLS-SRTP carries no SDES a=crypto");
        assert_eq!(info.setup, Some(Setup::Actpass));
        let fingerprint = info.fingerprint.expect("fingerprint present");
        assert_eq!(fingerprint.hash_function, "sha-256");
        assert_eq!(fingerprint.bytes.len(), 32, "SHA-256 is 32 bytes");
        assert_eq!(fingerprint.bytes[0], 0xAB);
    }

    #[test]
    fn sdes_and_plain_offers_carry_no_dtls_state() {
        let sdes = parse(&savp_offer("203.0.113.7", 49170)).expect("parse");
        assert!(!sdes.dtls, "RTP/SAVP is SDES-keyed, not DTLS");
        assert!(sdes.fingerprint.is_none());
        assert!(sdes.setup.is_none());
        let plain = parse(&offer("203.0.113.7", 49170)).expect("parse");
        assert!(!plain.dtls);
        assert!(plain.fingerprint.is_none());
    }

    #[test]
    fn fingerprint_round_trips_through_parse_and_format() {
        let value = "fingerprint:sha-256 AB:CD:EF:01:23:45:67:89";
        let parsed = Fingerprint::parse(value).expect("parse");
        assert_eq!(parsed.hash_function, "sha-256");
        assert_eq!(
            parsed.bytes,
            vec![0xAB, 0xCD, 0xEF, 0x01, 0x23, 0x45, 0x67, 0x89]
        );
        assert_eq!(parsed.to_attribute_value(), value);
    }

    #[test]
    fn fingerprint_normalises_case() {
        // A peer may send an uppercase algorithm token and lowercase hex; normalise for comparison.
        let parsed = Fingerprint::parse("fingerprint:SHA-256 ab:cd:ef").expect("parse");
        assert_eq!(parsed.hash_function, "sha-256");
        assert_eq!(parsed.bytes, vec![0xAB, 0xCD, 0xEF]);
        assert_eq!(parsed.to_attribute_value(), "fingerprint:sha-256 AB:CD:EF");
    }

    #[test]
    fn fingerprint_rejects_malformed() {
        assert!(
            Fingerprint::parse("fingerprint:sha-256 ").is_none(),
            "no value"
        );
        assert!(
            Fingerprint::parse("fingerprint:sha-256 GG:HH").is_none(),
            "non-hex octet"
        );
        assert!(
            Fingerprint::parse("fingerprint:sha-256").is_none(),
            "no value field"
        );
        assert!(
            Fingerprint::parse("crypto:1 whatever").is_none(),
            "wrong attribute"
        );
    }

    #[test]
    fn setup_parses_all_roles_and_rejects_unknown() {
        assert_eq!(Setup::parse("setup:active"), Some(Setup::Active));
        assert_eq!(Setup::parse("setup:passive"), Some(Setup::Passive));
        assert_eq!(Setup::parse("setup:actpass"), Some(Setup::Actpass));
        assert_eq!(Setup::parse("setup:holdconn"), Some(Setup::Holdconn));
        assert_eq!(Setup::parse("setup:bogus"), None);
        assert_eq!(Setup::parse("nonsense"), None);
        assert_eq!(Setup::Active.token(), "active");
        assert_eq!(Setup::Actpass.token(), "actpass");
    }

    #[test]
    fn dtls_fingerprint_and_setup_may_be_session_level() {
        // RFC 8122 / RFC 4145 permit session-level a=fingerprint / a=setup; the parser must catch them.
        let sdp = "v=0\r\no=- 1 1 IN IP4 host.invalid\r\ns=-\r\nc=IN IP4 203.0.113.7\r\nt=0 0\r\n\
             a=setup:passive\r\na=fingerprint:sha-1 01:02:03:04\r\n\
             m=audio 49170 UDP/TLS/RTP/SAVPF 0\r\na=rtpmap:0 PCMU/8000\r\n";
        let info = parse(sdp).expect("parse");
        assert_eq!(info.setup, Some(Setup::Passive));
        assert_eq!(
            info.fingerprint.expect("session fingerprint").hash_function,
            "sha-1"
        );
    }

    #[test]
    fn rewrite_dtls_advertises_fingerprint_setup_and_savpf() {
        // Answer a DTLS-SRTP leg: force `UDP/TLS/RTP/SAVPF`, advertise the engine's fingerprint + role,
        // and re-originate (strip) the peer's `a=fingerprint`/`a=setup`.
        let sdp = dtls_offer("203.0.113.7", 49170);
        let engine = EngineMedia::new("127.0.0.1:40000".parse::<SocketAddr>().unwrap(), None);
        let fingerprint = Fingerprint {
            hash_function: "sha-256".to_string(),
            bytes: vec![0xDE, 0xAD, 0xBE, 0xEF],
        };
        let result = rewrite(
            &sdp,
            engine,
            IceRewrite::Keep,
            Some(SecurityAdvertisement::Dtls {
                fingerprint,
                setup: Setup::Passive,
                tls_id: None,
            }),
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        assert!(
            result.sdp.contains("m=audio 40000 UDP/TLS/RTP/SAVPF"),
            "{}",
            result.sdp
        );
        assert!(
            result.sdp.contains("a=fingerprint:sha-256 DE:AD:BE:EF"),
            "{}",
            result.sdp
        );
        assert!(result.sdp.contains("a=setup:passive"));
        // The peer's own keying is re-originated, not forwarded.
        assert!(
            !result.sdp.contains("AB:CD:EF:01"),
            "peer fingerprint must be stripped"
        );
        assert!(
            !result.sdp.contains("a=setup:actpass"),
            "peer setup must be stripped"
        );
    }

    #[test]
    fn a_tls_id_is_read_media_level_first_and_only_the_engines_own_is_presented() {
        // RFC 8842 §4: `a=tls-id` may sit at session or media level, and the media-level value wins,
        // as for `a=setup`. A rewrite that re-originates DTLS keying drops the peer's value, which names
        // the peer's association, and renders the engine's own only when one was assigned (RFC 8842
        // §5.3: an answerer MUST NOT insert one the offer did not carry).
        let session_only =
            "v=0\r\no=- 1 1 IN IP4 host.invalid\r\ns=-\r\nc=IN IP4 203.0.113.7\r\nt=0 0\r\n\
             a=tls-id:sessionlevelvalue0000000\r\n\
             m=audio 49170 UDP/TLS/RTP/SAVPF 0\r\na=rtpmap:0 PCMU/8000\r\n\
             a=setup:actpass\r\na=fingerprint:sha-256 AB:CD:EF:01\r\n";
        assert_eq!(
            parse(session_only).expect("parse").tls_id.as_deref(),
            Some("sessionlevelvalue0000000")
        );
        let both_levels =
            "v=0\r\no=- 1 1 IN IP4 host.invalid\r\ns=-\r\nc=IN IP4 203.0.113.7\r\nt=0 0\r\n\
             a=tls-id:sessionlevelvalue0000000\r\n\
             m=audio 49170 UDP/TLS/RTP/SAVPF 0\r\na=rtpmap:0 PCMU/8000\r\n\
             a=setup:actpass\r\na=tls-id:medialevelvalue00000000\r\n\
             a=fingerprint:sha-256 AB:CD:EF:01\r\n";
        assert_eq!(
            parse(both_levels).expect("parse").tls_id.as_deref(),
            Some("medialevelvalue00000000")
        );
        assert_eq!(
            parse(&dtls_offer("203.0.113.7", 49170))
                .expect("parse")
                .tls_id,
            None
        );

        let fingerprint = Fingerprint {
            hash_function: "sha-256".to_string(),
            bytes: vec![0xDE, 0xAD, 0xBE, 0xEF],
        };
        for (assigned, expected) in [
            (None, vec![]),
            (
                Some("enginevalue0000000000"),
                vec!["a=tls-id:enginevalue0000000000"],
            ),
        ] {
            let engine = EngineMedia::new("127.0.0.1:40000".parse::<SocketAddr>().unwrap(), None);
            let result = rewrite(
                both_levels,
                engine,
                IceRewrite::Keep,
                Some(SecurityAdvertisement::Dtls {
                    fingerprint: fingerprint.clone(),
                    setup: Setup::Active,
                    tls_id: assigned.map(str::to_string),
                }),
                None,
                TextRewrite::None,
                ImageRewrite::None,
            )
            .expect("rewrite");
            let presented: Vec<&str> = result
                .sdp
                .lines()
                .filter(|line| line.starts_with("a=tls-id:"))
                .collect();
            assert_eq!(presented, expected, "{}", result.sdp);
        }
    }

    #[test]
    fn rewrite_secure_advertises_savp_and_our_crypto() {
        use siphon_rtp_srtp::sdes::CryptoSuite;
        // Bridge an AVP offer up to SAVP: force the transport and advertise the engine's key.
        let sdp = offer("203.0.113.7", 49170);
        let engine = EngineMedia::new("127.0.0.1:40000".parse::<SocketAddr>().unwrap(), None);
        let ours = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("gen");
        let result = rewrite(
            &sdp,
            engine,
            IceRewrite::Keep,
            Some(SecurityAdvertisement::Secure(ours)),
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        assert!(
            result.sdp.contains("m=audio 40000 RTP/SAVP 0 8 96"),
            "{}",
            result.sdp
        );
        assert!(result
            .sdp
            .contains("a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:"));
    }

    #[test]
    fn rewrite_plain_forces_avp_and_strips_crypto() {
        // Bridge a SAVP answer down to AVP: force the transport and drop the peer's a=crypto.
        let sdp = savp_offer("203.0.113.7", 49170);
        let engine = EngineMedia::new("127.0.0.1:40000".parse::<SocketAddr>().unwrap(), None);
        let result = rewrite(
            &sdp,
            engine,
            IceRewrite::Keep,
            Some(SecurityAdvertisement::Plain),
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        assert!(
            result.sdp.contains("m=audio 40000 RTP/AVP 0 8"),
            "{}",
            result.sdp
        );
        assert!(
            !result.sdp.contains("a=crypto:"),
            "peer crypto stripped: {}",
            result.sdp
        );
        // The parsed input still reports the peer's secure profile + key.
        assert!(result.media.secure);
        assert_eq!(result.media.crypto.len(), 1);
    }

    #[test]
    fn parse_extracts_payload_types_in_offered_order() {
        let info = parse(&offer("203.0.113.7", 49170)).expect("parse");
        assert_eq!(info.payload_types, vec![0, 8, 96]);
    }

    #[test]
    fn parse_resolves_audio_codecs_excluding_telephone_event() {
        let info = parse(&offer("203.0.113.7", 49170)).expect("parse");
        let codecs = info.audio_codecs();
        assert_eq!(codecs.len(), 2, "PCMU + PCMA, telephone-event excluded");
        assert_eq!(codecs[0].encoding_name, "PCMU");
        assert_eq!(codecs[0].payload_type, 0);
        assert_eq!(codecs[1].encoding_name, "PCMA");
        let primary = info.primary_codec().expect("primary");
        assert_eq!(
            primary.encoding_name, "PCMU",
            "first offered codec is primary"
        );
    }

    #[test]
    fn parse_finds_telephone_event_payload_type() {
        let info = parse(&offer("203.0.113.7", 49170)).expect("parse");
        assert_eq!(info.telephone_event_payload_type(), Some(96));
    }

    #[test]
    fn parse_uses_ptime_when_present_else_default() {
        let info = parse(&offer("203.0.113.7", 49170)).expect("parse");
        assert_eq!(info.ptime_ms, DEFAULT_PTIME_MS, "no a=ptime → 20 ms");
        let mut sdp = offer("203.0.113.7", 49170);
        sdp.push_str("a=ptime:30\r\n");
        let info = parse(&sdp).expect("parse");
        assert_eq!(info.ptime_ms, 30);
        assert_eq!(info.primary_codec().expect("primary").ptime_ms, 30);
    }

    #[test]
    fn parse_resolves_static_payload_type_without_rtpmap() {
        // A bare static offer (PCMA, PT 8) with no a=rtpmap still resolves via RFC 3551.
        let sdp = "v=0\r\n\
             o=- 0 0 IN IP4 host.invalid\r\n\
             s=-\r\n\
             c=IN IP4 203.0.113.9\r\n\
             t=0 0\r\n\
             m=audio 5000 RTP/AVP 8\r\n";
        let info = parse(sdp).expect("parse");
        let primary = info.primary_codec().expect("static PCMA resolves");
        assert_eq!(primary.encoding_name, "PCMA");
        assert_eq!(primary.clock_rate_hz, 8000);
    }

    #[test]
    fn a_bare_g729_offer_resolves_without_an_rtpmap() {
        // G.729 is static payload type 18 (RFC 3551 §6 / §4.5.6), so the rtpmap is optional and
        // plenty of gateways omit it. Before this resolved, such an offer picked the peer's *second*
        // codec — or none at all — which reads downstream as "unknown or unsupported codec" on a
        // call the engine could have carried.
        let sdp = "v=0\r\n\
             o=- 0 0 IN IP4 host.invalid\r\n\
             s=-\r\n\
             c=IN IP4 203.0.113.9\r\n\
             t=0 0\r\n\
             m=audio 5000 RTP/AVP 18 8\r\n";
        let info = parse(sdp).expect("parse");
        let primary = info.primary_codec().expect("static G.729 resolves");
        assert_eq!(
            primary.encoding_name, "G729",
            "the offerer's first choice wins (RFC 3264 §6.1), not its second"
        );
        assert_eq!(primary.clock_rate_hz, 8000);
    }

    #[test]
    fn parse_handles_l16_rtpmap_with_clock_rate() {
        let sdp = "v=0\r\n\
             o=- 0 0 IN IP4 host.invalid\r\n\
             s=-\r\n\
             c=IN IP4 203.0.113.9\r\n\
             t=0 0\r\n\
             m=audio 5000 RTP/AVP 96\r\n\
             a=rtpmap:96 L16/16000\r\n";
        let info = parse(sdp).expect("parse");
        let primary = info.primary_codec().expect("L16 resolves");
        assert_eq!(primary.encoding_name, "L16");
        assert_eq!(primary.clock_rate_hz, 16000);
        assert_eq!(primary.channels, 1, "no /channels suffix → mono");
    }

    #[test]
    fn codec_list_strips_a_named_codec_and_its_rtpmap() {
        // m=audio 5004 RTP/AVP 0 8 96 (PCMU/PCMA/telephone-event); codec-strip-PCMA drops PT 8.
        let out = rewrite_codec_list(&offer("203.0.113.9", 5004), &["PCMA".to_string()], &[]);
        assert!(
            out.contains("m=audio 5004 RTP/AVP 0 96"),
            "PT 8 removed from m= line: {out}"
        );
        assert!(!out.contains("a=rtpmap:8 PCMA/8000"), "PCMA rtpmap removed");
        assert!(out.contains("a=rtpmap:0 PCMU/8000"), "PCMU kept");
        assert!(
            out.contains("a=rtpmap:96 telephone-event/8000"),
            "telephone-event kept"
        );
    }

    #[test]
    fn codec_list_adds_a_transcode_codec_with_rtpmap() {
        let sdp = "v=0\r\no=- 1 1 IN IP4 203.0.113.9\r\ns=-\r\nc=IN IP4 203.0.113.9\r\n\
                   t=0 0\r\nm=audio 5004 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n";
        let g722 = CodecSpec::new(9, "G722", 8000, 1, 20);
        let out = rewrite_codec_list(sdp, &[], std::slice::from_ref(&g722));
        assert!(
            out.contains("m=audio 5004 RTP/AVP 0 9"),
            "G722 PT appended: {out}"
        );
        assert!(out.contains("a=rtpmap:9 G722/8000"), "G722 rtpmap added");
    }

    #[test]
    fn codec_list_strips_a_static_codec_without_rtpmap() {
        let sdp = "v=0\r\no=- 1 1 IN IP4 203.0.113.9\r\ns=-\r\nc=IN IP4 203.0.113.9\r\n\
                   t=0 0\r\nm=audio 5004 RTP/AVP 0 8\r\n";
        let out = rewrite_codec_list(sdp, &["PCMA".to_string()], &[]);
        assert!(
            out.contains("m=audio 5004 RTP/AVP 0"),
            "PT 8 stripped via the static table (no rtpmap): {out}"
        );
        assert!(
            !out.contains(" 8\r\n") && !out.ends_with(" 8"),
            "no dangling PT 8"
        );
    }

    #[test]
    fn codec_list_never_empties_the_codec_list() {
        let sdp = "v=0\r\no=- 1 1 IN IP4 203.0.113.9\r\ns=-\r\nc=IN IP4 203.0.113.9\r\n\
                   t=0 0\r\nm=audio 5004 RTP/AVP 0 8\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:8 PCMA/8000\r\n";
        let out = rewrite_codec_list(sdp, &["PCMU".to_string(), "PCMA".to_string()], &[]);
        assert!(
            out.contains("m=audio 5004 RTP/AVP 0"),
            "the first codec is kept rather than emptying the list: {out}"
        );
        assert!(out.contains("a=rtpmap:0 PCMU/8000"));
    }

    #[test]
    fn codec_list_is_a_noop_when_nothing_changes() {
        let sdp = offer("203.0.113.9", 5004);
        assert_eq!(
            rewrite_codec_list(&sdp, &[], &[]),
            sdp,
            "no flags → identity"
        );
        assert_eq!(
            rewrite_codec_list(&sdp, &["OPUS".to_string()], &[]),
            sdp,
            "stripping an absent codec → identity"
        );
    }

    #[test]
    fn codec_policy_mask_removes_from_the_far_offer_like_strip() {
        // m=audio 5004 RTP/AVP 0 8 96; masking PCMA drops PT 8 from the offer to B — the same SDP
        // edit as strip (the two differ only in near-side transcodability, which this engine keeps).
        let policy = CodecPolicy {
            remove: vec!["PCMA".to_string()],
            ..CodecPolicy::default()
        };
        let out = apply_codec_policy(&offer("203.0.113.9", 5004), &policy);
        assert!(out.contains("m=audio 5004 RTP/AVP 0 96"), "{out}");
        assert!(!out.contains("a=rtpmap:8 PCMA/8000"), "PCMA rtpmap removed");
        assert_eq!(
            out,
            rewrite_codec_list(&offer("203.0.113.9", 5004), &["PCMA".to_string()], &[]),
            "mask == strip at the SDP layer"
        );
    }

    #[test]
    fn codec_policy_except_keeps_a_codec_from_remove_all() {
        // strip-all with an `except` keep-list: only PCMU (+ telephone-event) survive.
        let policy = CodecPolicy {
            remove_all: true,
            keep: vec!["PCMU".to_string()],
            ..CodecPolicy::default()
        };
        let out = apply_codec_policy(&offer("203.0.113.9", 5004), &policy);
        assert!(
            out.contains("m=audio 5004 RTP/AVP 0 96"),
            "PCMU + telephone-event kept: {out}"
        );
        assert!(!out.contains("PCMA"), "PCMA swept by remove_all: {out}");
        assert!(
            out.contains("a=rtpmap:96 telephone-event/8000"),
            "telephone-event survives remove_all"
        );
    }

    #[test]
    fn codec_policy_remove_all_keeps_the_first_audio_codec_without_a_keep_list() {
        // strip-all and nothing excepted: the never-empty guard keeps the first audio codec.
        let policy = CodecPolicy {
            remove_all: true,
            ..CodecPolicy::default()
        };
        let out = apply_codec_policy(&offer("203.0.113.9", 5004), &policy);
        assert!(
            out.contains("m=audio 5004 RTP/AVP 0 96"),
            "first audio codec (PCMU) kept: {out}"
        );
    }

    #[test]
    fn codec_policy_offer_whitelists_and_reorders() {
        // `offer` PCMA then PCMU: only those (PCMA preferred), telephone-event kept and last.
        let policy = CodecPolicy {
            order: vec!["PCMA".to_string(), "PCMU".to_string()],
            ..CodecPolicy::default()
        };
        let out = apply_codec_policy(&offer("203.0.113.9", 5004), &policy);
        let media = out
            .lines()
            .find(|line| line.starts_with("m=audio"))
            .expect("m=audio");
        assert_eq!(
            media, "m=audio 5004 RTP/AVP 8 0 96",
            "reordered to PCMA, PCMU with telephone-event last: {media}"
        );
    }

    #[test]
    fn codec_policy_offer_drops_a_codec_absent_from_the_whitelist() {
        // `offer` PCMU only: PCMA is not whitelisted, so it is dropped from the far offer.
        let policy = CodecPolicy {
            order: vec!["PCMU".to_string()],
            ..CodecPolicy::default()
        };
        let out = apply_codec_policy(&offer("203.0.113.9", 5004), &policy);
        assert!(out.contains("m=audio 5004 RTP/AVP 0 96"), "{out}");
        assert!(!out.contains("PCMA"), "non-whitelisted PCMA dropped: {out}");
    }

    /// A telephone-event payload type offered at the 8 kHz clock.
    fn narrowband_event(payload_type: u8) -> Option<TelephoneEvent> {
        Some(TelephoneEvent {
            payload_type,
            clock_rate_hz: TelephoneEvent::DEFAULT_CLOCK_RATE_HZ,
        })
    }

    /// A far-side answer SDP the engine has already transport-rewritten toward A, carrying B's
    /// codec (PCMA) plus telephone-event — what A would wrongly see relayed on a transcoded call.
    fn far_answer(codecs: &str) -> String {
        format!(
            "v=0\r\no=- 2 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
             m=audio 40000 RTP/AVP {codecs}\r\na=rtpmap:8 PCMA/8000\r\n\
             a=rtpmap:96 telephone-event/8000\r\na=fmtp:96 0-15\r\n"
        )
    }

    #[test]
    fn force_answer_codec_presents_the_legs_own_codec_not_the_far_sides() {
        // A offered PCMU (PT 0); the engine transcodes PCMA↔PCMU. The answer to A must advertise
        // PCMU + telephone-event, never B's PCMA.
        let pcmu = CodecSpec::new(0, "PCMU", 8000, 1, 20);
        let out = force_answer_codec(&far_answer("8 96"), &pcmu, narrowband_event(96));
        assert!(
            out.contains("m=audio 40000 RTP/AVP 0 96"),
            "m= collapses to PCMU + telephone-event: {out}"
        );
        assert!(out.contains("a=rtpmap:0 PCMU/8000"), "PCMU rtpmap emitted");
        assert!(
            out.contains("a=rtpmap:96 telephone-event/8000"),
            "telephone-event preserved"
        );
        assert!(!out.contains("PCMA"), "B's PCMA no longer leaked: {out}");
        // The result reparses to the leg's own primary codec.
        assert_eq!(
            parse(&out)
                .expect("reparse")
                .primary_codec()
                .expect("codec")
                .encoding_name,
            "PCMU"
        );
    }

    #[test]
    fn force_answer_codec_emits_its_attributes_after_a_media_level_connection_line() {
        // RFC 4566 §5 fixes the order inside a media description — `m=`, `i=`, `c=`, `b=`, `k=`, then
        // `a=` — and this runs on `rewrite`'s output, so emitting at the `m=` line puts an attribute
        // straight back ahead of a connection line `rewrite` had just placed correctly. Same defect as
        // the one `apply_codec_policy` and the rewriter itself were fixed for; a strict parser reads
        // such a section as having no connection address at all.
        let far = concat!(
            "v=0\r\n",
            "o=- 2 2 IN IP4 127.0.0.1\r\n",
            "s=-\r\n",
            "t=0 0\r\n",
            "m=audio 40000 RTP/AVP 8 96\r\n",
            "c=IN IP4 127.0.0.1\r\n",
            "b=AS:64\r\n",
            "a=rtpmap:8 PCMA/8000\r\n",
            "a=rtpmap:96 telephone-event/8000\r\n",
        );
        let pcmu = CodecSpec::new(0, "PCMU", 8000, 1, 20);
        let out = force_answer_codec(far, &pcmu, narrowband_event(96));
        let lines: Vec<&str> = out.lines().collect();
        let index_of = |prefix: &str| {
            lines
                .iter()
                .position(|line| line.starts_with(prefix))
                .unwrap_or_else(|| panic!("{prefix} missing from {out}"))
        };
        let media = index_of("m=audio");
        let connection = index_of("c=");
        let bandwidth = index_of("b=");
        let first_attribute = lines
            .iter()
            .position(|line| line.starts_with("a="))
            .expect("attributes");
        assert!(
            media < connection && connection < bandwidth && bandwidth < first_attribute,
            "§5 order kept — m=, c=, b=, then attributes: {out}"
        );
        // And the codec presentation still did its job.
        assert!(out.contains("m=audio 40000 RTP/AVP 0 96"), "{out}");
        assert!(out.contains("a=rtpmap:0 PCMU/8000"), "{out}");
        assert!(!out.contains("PCMA"), "{out}");
        assert_eq!(
            parse(&out).expect("reparse").remote_rtp,
            "127.0.0.1:40000"
                .parse::<std::net::SocketAddr>()
                .expect("addr"),
            "the media-level connection line still resolves"
        );
    }

    #[test]
    fn force_answer_codec_amr_wb_returns_octet_align_and_mode_set_as_negotiated() {
        // RFC 4867 §8.3.1: `octet-align` and the `mode-set` go back unmodified, whichever mode the
        // engine then sends from the set.
        let amr = CodecSpec::new(96, "AMR-WB", 16000, 1, 20)
            .with_allowed_modes(vec![0, 1])
            .with_amr_params(Some(siphon_rtp_codec::factory::AmrParams {
                octet_align: Some(true),
                ..Default::default()
            }));
        let far = "v=0\r\no=- 2 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
                   m=audio 40000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n";
        let out = force_answer_codec(far, &amr, None);
        assert!(out.contains("m=audio 40000 RTP/AVP 96"), "{out}");
        assert!(out.contains("a=rtpmap:96 AMR-WB/16000"));
        assert!(
            out.contains("a=fmtp:96 octet-align=1;mode-set=0,1;mode-change-capability=2\r\n"),
            "octet-align and the whole mode-set returned: {out}"
        );
        assert!(!out.contains("PCMU"), "B's PCMU dropped: {out}");
    }

    #[test]
    fn force_answer_codec_advertises_the_legs_effective_ptime_not_the_far_sides() {
        // B's answer carries a=ptime:20; the engine transcodes to A at a 40 ms override, so the answer
        // to A must advertise a=ptime:40 (what A will receive), and B's a=ptime:20 must be dropped.
        let far = "v=0\r\no=- 2 2 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
                   m=audio 40000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=ptime:20\r\n";
        let pcmu_40ms = CodecSpec::new(0, "PCMU", 8000, 1, 40);
        let out = force_answer_codec(far, &pcmu_40ms, None);
        assert!(
            out.contains("a=ptime:40"),
            "engine's effective 40 ms ptime advertised: {out}"
        );
        assert!(
            !out.contains("a=ptime:20"),
            "far side's 20 ms ptime dropped: {out}"
        );
        assert_eq!(
            parse(&out).expect("reparse").ptime_ms,
            40,
            "the answer reparses to the overridden ptime"
        );
    }

    #[test]
    fn force_answer_codec_without_telephone_event_keeps_only_the_audio_codec() {
        let pcmu = CodecSpec::new(0, "PCMU", 8000, 1, 20);
        let out = force_answer_codec(&far_answer("8 96"), &pcmu, None);
        assert!(out.contains("m=audio 40000 RTP/AVP 0"), "{out}");
        assert!(
            !out.contains("telephone-event"),
            "no telephone-event when the leg negotiated none: {out}"
        );
    }

    #[test]
    fn force_answer_codec_is_identity_without_audio_media() {
        let sdp = "v=0\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=video 5000 RTP/AVP 96\r\n";
        let pcmu = CodecSpec::new(0, "PCMU", 8000, 1, 20);
        assert_eq!(force_answer_codec(sdp, &pcmu, narrowband_event(96)), sdp);
    }

    #[test]
    fn comfort_noise_payload_type_finds_static_pt13() {
        // A bare offer of static PT 13 (no rtpmap) is CN/8000 (RFC 3551 §6).
        let sdp = "v=0\r\no=- 1 1 IN IP4 203.0.113.7\r\ns=-\r\nc=IN IP4 203.0.113.7\r\nt=0 0\r\n\
                   m=audio 40000 RTP/AVP 0 13 101\r\na=rtpmap:0 PCMU/8000\r\n\
                   a=rtpmap:101 telephone-event/8000\r\n";
        let info = parse(sdp).expect("parse");
        assert_eq!(info.comfort_noise_payload_type(8000), Some(13));
        // CN is clock-rate specific: no 16 kHz CN was offered.
        assert_eq!(info.comfort_noise_payload_type(16000), None);
    }

    #[test]
    fn comfort_noise_payload_type_finds_dynamic_cn_rtpmap_at_matching_clock() {
        // A dynamic CN payload type at 16 kHz (for a wideband leg) is matched only at 16 kHz.
        let sdp = "v=0\r\no=- 1 1 IN IP4 203.0.113.7\r\ns=-\r\nc=IN IP4 203.0.113.7\r\nt=0 0\r\n\
                   m=audio 40000 RTP/AVP 96 100\r\na=rtpmap:96 AMR-WB/16000\r\n\
                   a=rtpmap:100 CN/16000\r\n";
        let info = parse(sdp).expect("parse");
        assert_eq!(info.comfort_noise_payload_type(16000), Some(100));
        assert_eq!(info.comfort_noise_payload_type(8000), None);
    }

    #[test]
    fn comfort_noise_payload_type_absent_when_not_offered() {
        let info = parse(&offer("203.0.113.7", 49170)).expect("parse");
        assert_eq!(info.comfort_noise_payload_type(8000), None);
    }

    #[test]
    fn add_comfort_noise_lists_pt_and_rtpmap() {
        let answer = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
                      m=audio 40000 RTP/AVP 0 101\r\na=rtpmap:0 PCMU/8000\r\n\
                      a=rtpmap:101 telephone-event/8000\r\na=ptime:20\r\n";
        let out = add_comfort_noise(answer, 13, 8000);
        assert!(
            out.contains("m=audio 40000 RTP/AVP 0 101 13"),
            "CN appended to the format list: {out}"
        );
        assert!(
            out.contains("a=rtpmap:13 CN/8000"),
            "CN rtpmap emitted: {out}"
        );
        // It reparses cleanly and still resolves PCMU as the primary audio codec (CN is not audio).
        let info = parse(&out).expect("reparse");
        assert_eq!(info.primary_codec().expect("codec").encoding_name, "PCMU");
        assert_eq!(info.comfort_noise_payload_type(8000), Some(13));
    }

    #[test]
    fn add_comfort_noise_is_idempotent_and_identity_without_audio() {
        let answer = "v=0\r\no=- 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
                      m=audio 40000 RTP/AVP 0 13\r\na=rtpmap:0 PCMU/8000\r\na=rtpmap:13 CN/8000\r\n";
        // Already listed ⇒ unchanged.
        assert_eq!(add_comfort_noise(answer, 13, 8000), answer);
        // No m=audio ⇒ unchanged.
        let video = "v=0\r\nc=IN IP4 192.0.2.1\r\nt=0 0\r\nm=video 5000 RTP/AVP 96\r\n";
        assert_eq!(add_comfort_noise(video, 13, 8000), video);
    }

    #[test]
    fn origin_is_rewritten_to_the_engine_address() {
        let sdp = "v=0\r\no=alice 2890 2890 IN IP4 10.0.0.7\r\ns=-\r\n\
                   c=IN IP4 10.0.0.7\r\nt=0 0\r\nm=audio 5004 RTP/AVP 0\r\n";
        let engine_ip: IpAddr = "203.0.113.5".parse().unwrap();
        let out = rewrite_origin(sdp, engine_ip);
        assert!(
            out.contains("o=alice 2890 2890 IN IP4 203.0.113.5"),
            "o= unicast-address rewritten (session-id/version kept): {out}"
        );
        assert!(
            out.contains("c=IN IP4 10.0.0.7"),
            "c= is left to rewrite() — rewrite_origin only touches o="
        );
    }

    #[test]
    fn origin_rewrite_switches_addrtype_for_an_ipv6_engine() {
        let sdp = "v=0\r\no=- 1 1 IN IP4 10.0.0.7\r\ns=-\r\nt=0 0\r\n";
        let out = rewrite_origin(sdp, "2001:db8::1".parse().unwrap());
        assert!(
            out.contains("o=- 1 1 IN IP6 2001:db8::1"),
            "addrtype switched to IP6 for a v6 engine: {out}"
        );
    }

    #[test]
    fn origin_rewrite_is_a_noop_without_a_wellformed_o_line() {
        let sdp = "v=0\r\ns=-\r\nt=0 0\r\n";
        assert_eq!(rewrite_origin(sdp, "203.0.113.5".parse().unwrap()), sdp);
    }

    // ---- ITU-T T.38 fax (`m=image` / UDPTL) section-aware parse + rewrite ----

    /// An audio + T.38 offer: the shape a gateway sends when it keeps the audio stream alongside the
    /// fax one. `transport` selects the `m=image` `<proto>` field. The `a=T38*` attributes are the
    /// T.38 Annex D set a real offer carries; the engine must pass every one through untouched.
    fn audio_image_offer(transport: &str) -> String {
        format!(
            "v=0\r\n\
             o=- 1 1 IN IP4 198.51.100.1\r\n\
             s=-\r\n\
             c=IN IP4 198.51.100.1\r\n\
             t=0 0\r\n\
             m=audio 5000 RTP/AVP 0\r\n\
             a=rtpmap:0 PCMU/8000\r\n\
             m=image 5004 {transport} t38\r\n\
             a=T38FaxVersion:0\r\n\
             a=T38MaxBitRate:14400\r\n\
             a=T38FaxRateManagement:transferredTCF\r\n\
             a=T38FaxMaxBuffer:2000\r\n\
             a=T38FaxMaxDatagram:200\r\n\
             a=T38FaxUdpEC:t38UDPRedundancy\r\n"
        )
    }

    /// The T.30 switchover shape that actually breaks today: the re-INVITE replaces the audio
    /// stream, so there is no `m=audio` line at all.
    fn image_only_offer() -> String {
        concat!(
            "v=0\r\n",
            "o=- 1 2 IN IP4 198.51.100.1\r\n",
            "s=-\r\n",
            "c=IN IP4 198.51.100.1\r\n",
            "t=0 0\r\n",
            "m=image 5004 udptl t38\r\n",
            "a=T38FaxVersion:0\r\n",
            "a=T38MaxBitRate:14400\r\n",
            "a=T38FaxRateManagement:transferredTCF\r\n",
        )
        .to_string()
    }

    fn image_engine() -> EngineMedia {
        EngineMedia::new("127.0.0.1:40004".parse::<SocketAddr>().unwrap(), None)
    }

    #[test]
    fn parses_a_t38_stream_offered_alongside_audio() {
        let info = parse(&audio_image_offer("udptl")).expect("parse");
        assert_eq!(
            info.remote_rtp,
            "198.51.100.1:5000".parse::<SocketAddr>().unwrap()
        );
        let image = info.image.expect("image stream parsed");
        assert_eq!(
            image.remote,
            "198.51.100.1:5004".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(image.transport, ImageTransport::Udptl);
        assert!(image.transport.is_relayable());
        assert_eq!(image.formats, vec!["t38".to_string()]);
        // An audio-only offer has no fax stream.
        assert!(parse(&offer("203.0.113.7", 49170))
            .expect("parse")
            .image
            .is_none());
    }

    #[test]
    fn a_t38_transport_the_engine_cannot_relay_is_reported_as_unsupported() {
        // T.38 Annex E (TCP) and T.38 over DTLS are legal and not relayable here. They are reported
        // distinctly so the caller declines the section rather than passing it through — an
        // untouched section advertises the UE's own address.
        for transport in ["TCP", "UDP/TLS/UDPTL", "something-else"] {
            let image = parse(&audio_image_offer(transport))
                .expect("parse")
                .image
                .expect("image stream parsed");
            assert_eq!(
                image.transport,
                ImageTransport::Unsupported(transport.to_string()),
                "{transport}"
            );
            assert!(!image.transport.is_relayable(), "{transport}");
        }
        // The token's case is not load-bearing: T.38 Annex D writes `udptl`, RFC 4566 does not
        // constrain the case, and endpoints differ.
        for spelling in ["udptl", "UDPTL", "UdpTl"] {
            let image = parse(&audio_image_offer(spelling))
                .expect("parse")
                .image
                .expect("image stream parsed");
            assert_eq!(image.transport, ImageTransport::Udptl, "{spelling}");
        }
    }

    #[test]
    fn anchoring_a_t38_stream_moves_its_port_and_leaves_the_fax_attributes_alone() {
        let sdp = audio_image_offer("udptl");
        let audio_engine = EngineMedia::new("127.0.0.1:40000".parse::<SocketAddr>().unwrap(), None);
        let result = rewrite(
            &sdp,
            audio_engine,
            IceRewrite::Keep,
            None,
            None,
            TextRewrite::None,
            ImageRewrite::Anchor(image_engine()),
        )
        .expect("rewrite");

        assert!(
            result.sdp.contains("m=image 40004 udptl t38"),
            "the image port is anchored to the engine: {}",
            result.sdp
        );
        assert!(
            result.sdp.contains("m=audio 40000 RTP/AVP 0"),
            "the audio section is anchored independently: {}",
            result.sdp
        );
        // Every T.38 attribute is a contract between the two fax endpoints, not with the relay.
        for attribute in [
            "a=T38FaxVersion:0",
            "a=T38MaxBitRate:14400",
            "a=T38FaxRateManagement:transferredTCF",
            "a=T38FaxMaxBuffer:2000",
            "a=T38FaxMaxDatagram:200",
            "a=T38FaxUdpEC:t38UDPRedundancy",
        ] {
            assert!(result.sdp.contains(attribute), "{attribute} was dropped");
        }
        // Re-parsing what we emit is what a peer will do, so assert on that rather than on strings.
        let reparsed = parse(&result.sdp).expect("reparse");
        assert_eq!(
            reparsed.image.expect("image").remote,
            "127.0.0.1:40004".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn declining_a_t38_stream_zeroes_its_port_and_keeps_its_formats() {
        // RFC 3264 §6: a rejected stream advertises port 0 and keeps its format list.
        let sdp = audio_image_offer("TCP");
        let audio_engine = EngineMedia::new("127.0.0.1:40000".parse::<SocketAddr>().unwrap(), None);
        let result = rewrite(
            &sdp,
            audio_engine,
            IceRewrite::Keep,
            None,
            None,
            TextRewrite::None,
            ImageRewrite::Decline,
        )
        .expect("rewrite");
        assert!(
            result.sdp.contains("m=image 0 TCP t38"),
            "declined with formats intact: {}",
            result.sdp
        );
        assert!(
            result.sdp.contains("m=audio 40000 RTP/AVP 0"),
            "declining the fax stream leaves audio anchored: {}",
            result.sdp
        );
    }

    #[test]
    fn image_rewrite_none_leaves_the_section_byte_identical() {
        let sdp = audio_image_offer("udptl");
        let audio_engine = EngineMedia::new("127.0.0.1:40000".parse::<SocketAddr>().unwrap(), None);
        let result = rewrite(
            &sdp,
            audio_engine,
            IceRewrite::Keep,
            None,
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        assert!(
            result.sdp.contains("m=image 5004 udptl t38"),
            "an untouched section keeps the peer's own port: {}",
            result.sdp
        );
    }

    #[test]
    fn a_fax_switchover_with_no_audio_section_parses_and_re_originates() {
        // The case that fails outright today: `parse` has no audio to report, and every caller turns
        // that into an error, so the re-INVITE fails the call.
        let sdp = image_only_offer();
        assert_eq!(parse(&sdp), Err(SdpError::NoAudioMedia));

        let ParsedSdp::ImageOnly(image) = parse_session(&sdp).expect("parse_session") else {
            panic!("a fax-only SDP has no audio transport to report");
        };
        assert_eq!(
            image.remote,
            "198.51.100.1:5004".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(image.transport, ImageTransport::Udptl);

        let engine = image_engine();
        let result = rewrite_image_only(&sdp, engine, ImageRewrite::Anchor(engine))
            .expect("rewrite_image_only");
        assert!(
            result.sdp.contains("m=image 40004 udptl t38"),
            "the fax stream is anchored: {}",
            result.sdp
        );
        assert!(
            result.sdp.contains("c=IN IP4 127.0.0.1"),
            "the connection address is the engine's, never the UE's: {}",
            result.sdp
        );
        // The **transport** address is what must not leak, and it does not: no `c=`/`m=` line still
        // names the peer. The session origin is left alone on purpose, exactly as the audio path
        // leaves it — `o=` is topology hiding, driven by rtpengine's `replace: [origin]` through
        // `rewrite_origin`, not by anchoring a stream.
        assert!(
            !result
                .sdp
                .lines()
                .any(|line| (line.starts_with("c=") || line.starts_with("m="))
                    && line.contains("198.51.100.1")),
            "the peer's address survives on a transport line: {}",
            result.sdp
        );
        assert!(result.sdp.contains("a=T38FaxVersion:0"));

        // An audio-bearing SDP still parses as audio through the same entry point.
        let audio = parse_session(&audio_image_offer("udptl")).expect("parse_session");
        let ParsedSdp::Audio(media) = audio else {
            panic!("an SDP with an m=audio line is an audio session");
        };
        assert!(media.image.is_some(), "with the fax stream beside it");

        // Neither audio nor an addressable fax stream is still an error, not a fax reading.
        assert_eq!(
            parse_session("v=0\r\no=- 1 1 IN IP4 198.51.100.1\r\ns=-\r\nt=0 0\r\n").err(),
            Some(SdpError::NoAudioMedia)
        );
    }

    #[test]
    fn an_anchored_image_section_is_emitted_in_rfc4566_section_order() {
        // The §5 ordering class of bug: a section carrying its own media-level `c=` must keep that
        // line ahead of the attribute region after the engine re-originates the section.
        let sdp = concat!(
            "v=0\r\n",
            "o=- 1 1 IN IP4 198.51.100.1\r\n",
            "s=-\r\n",
            "t=0 0\r\n",
            "m=audio 5000 RTP/AVP 0\r\n",
            "c=IN IP4 198.51.100.1\r\n",
            "a=rtpmap:0 PCMU/8000\r\n",
            "m=image 5004 udptl t38\r\n",
            "c=IN IP4 198.51.100.2\r\n",
            "a=T38FaxVersion:0\r\n",
        );
        let audio_engine = EngineMedia::new("127.0.0.1:40000".parse::<SocketAddr>().unwrap(), None);
        let result = rewrite(
            sdp,
            audio_engine,
            IceRewrite::Keep,
            None,
            None,
            TextRewrite::None,
            ImageRewrite::Anchor(image_engine()),
        )
        .expect("rewrite");

        let lines: Vec<&str> = result.sdp.split(CRLF).collect();
        let image_line = position_of(&lines, "m=image 40004 udptl t38");
        let connection = lines[image_line..]
            .iter()
            .position(|line| line.starts_with("c="))
            .expect("the image section keeps its own connection line");
        let attribute = lines[image_line..]
            .iter()
            .position(|line| line.starts_with("a=T38"))
            .expect("the fax attributes survive");
        assert!(
            connection < attribute,
            "RFC 4566 §5: c= precedes the attribute region — {:?}",
            &lines[image_line..]
        );
        // The image section's own `c=` is anchored to the engine, not left pointing at the UE.
        assert!(
            !result.sdp.contains("198.51.100.2"),
            "the image section's own c= is rewritten: {}",
            result.sdp
        );
    }

    // ---- RFC 4103 Real-Time Text (`m=text`) section-aware parse + rewrite ----

    /// An audio (`m=audio` PCMU) + RFC 4103 text (`m=text`, RED pt 98 wrapping T.140 pt 99) offer at
    /// RFC-documentation addresses. `text_transport` selects the text profile (`RTP/AVP` plaintext or
    /// `RTP/SAVP` secure). Both streams share the session-level `c=`.
    fn audio_text_offer(text_transport: &str) -> String {
        format!(
            "v=0\r\n\
             o=- 1 1 IN IP4 198.51.100.1\r\n\
             s=-\r\n\
             c=IN IP4 198.51.100.1\r\n\
             t=0 0\r\n\
             m=audio 5000 RTP/AVP 0\r\n\
             a=rtpmap:0 PCMU/8000\r\n\
             m=text 5002 {text_transport} 98 99\r\n\
             a=rtpmap:98 red/1000\r\n\
             a=rtpmap:99 t140/1000\r\n\
             a=fmtp:98 99/99/99\r\n"
        )
    }

    #[test]
    fn parses_audio_and_text_offer() {
        // RFC 4103: the `m=text` stream is parsed alongside audio, with its t140/red payload types.
        let info = parse(&audio_text_offer("RTP/AVP")).expect("parse");
        assert_eq!(
            info.remote_rtp,
            "198.51.100.1:5000".parse::<SocketAddr>().unwrap()
        );
        let text = info.text.expect("text stream parsed");
        assert_eq!(
            text.remote_rtp,
            "198.51.100.1:5002".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(text.t140_payload_type, Some(99));
        assert_eq!(text.red_payload_type, Some(98));
        assert!(!text.secure, "RTP/AVP text is plaintext");
        // RFC 3550: default RTCP is RTP port + 1 when neither `a=rtcp` nor mux is present.
        assert_eq!(
            text.remote_rtcp,
            "198.51.100.1:5003".parse::<SocketAddr>().unwrap()
        );
        // An audio-only offer has no text stream.
        assert!(parse(&offer("203.0.113.7", 49170))
            .expect("parse")
            .text
            .is_none());
    }

    #[test]
    fn parses_secure_text_as_secure() {
        // RFC 4103 text over `RTP/SAVP` is a secure (SRTP-keyed) stream — anchored as an SDES-SRTP leg.
        let info = parse(&audio_text_offer("RTP/SAVP")).expect("parse");
        assert!(info.text.expect("text").secure);
    }

    /// A secure `m=text` (`RTP/SAVP` + `a=crypto`) offer alongside plaintext audio — the SDES-SRTP text
    /// case this PR anchors. The text section carries its own RFC 4568 key.
    fn secure_text_offer() -> String {
        concat!(
            "v=0\r\n",
            "o=- 1 1 IN IP4 198.51.100.1\r\n",
            "s=-\r\n",
            "c=IN IP4 198.51.100.1\r\n",
            "t=0 0\r\n",
            "m=audio 5000 RTP/AVP 0\r\n",
            "a=rtpmap:0 PCMU/8000\r\n",
            "m=text 5002 RTP/SAVP 98 99\r\n",
            "a=rtpmap:98 red/1000\r\n",
            "a=rtpmap:99 t140/1000\r\n",
            // RFC 4568 §6.1 example inline key (40 base64 chars = 30 bytes).
            "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR\r\n"
        )
        .to_string()
    }

    #[test]
    fn parses_secure_text_crypto() {
        // The text section's own `a=crypto` (RFC 4568) is parsed, scoped to the text section, so the
        // engine can key the text `SecureLeg`.
        let info = parse(&secure_text_offer()).expect("parse");
        let text = info.text.expect("text");
        assert!(text.secure, "RTP/SAVP text is secure");
        assert_eq!(text.crypto.len(), 1, "the text a=crypto is parsed");
        assert_eq!(text.crypto[0].tag, 1);
        // The audio section (plaintext) carries no crypto — the text key did not bleed onto it.
        assert!(info.crypto.is_empty(), "audio section has no crypto");
    }

    #[test]
    fn rewrite_anchor_secure_forces_savp_and_readvertises_text_crypto() {
        use siphon_rtp_srtp::sdes::CryptoSuite;
        // TextRewrite::AnchorSecure anchors the text port, forces `RTP/SAVP`, strips the peer's own text
        // key, and advertises the engine's own SDES `a=crypto` for the text leg (RFC 4568). The audio
        // section is untouched (its own security is a separate directive).
        let sdp = secure_text_offer();
        let audio_engine = EngineMedia::new("127.0.0.1:40000".parse::<SocketAddr>().unwrap(), None);
        let text_engine = EngineMedia::new("127.0.0.1:40002".parse::<SocketAddr>().unwrap(), None);
        let our_text_key =
            CryptoAttribute::generate(7, CryptoSuite::AesCm128HmacSha1_80).expect("gen");
        let result = rewrite(
            &sdp,
            audio_engine,
            IceRewrite::Keep,
            None,
            None,
            TextRewrite::AnchorSecure {
                engine: text_engine,
                crypto: our_text_key,
            },
            ImageRewrite::None,
        )
        .expect("rewrite");
        // The text `m=` line is anchored to the engine port AND forced to `RTP/SAVP`.
        assert!(
            result.sdp.contains("m=text 40002 RTP/SAVP 98 99"),
            "secure text anchored: {}",
            result.sdp
        );
        // The peer's own text key is stripped; the engine's own key is advertised instead.
        assert!(
            !result.sdp.contains("TEXTKEY"),
            "peer text key not stripped: {}",
            result.sdp
        );
        assert!(
            result
                .sdp
                .contains(&format!("a={}", our_text_key.to_attribute_value())),
            "engine text crypto advertised: {}",
            result.sdp
        );
        // The audio section is a plain relay here — untouched, no crypto injected onto it.
        assert!(
            result.sdp.contains("m=audio 40000 RTP/AVP 0"),
            "audio unaffected: {}",
            result.sdp
        );
        // Reparse: the text stream now resolves to the engine endpoint and reports secure + our key.
        let reparsed = parse(&result.sdp).expect("reparse");
        let text = reparsed.text.expect("text");
        assert_eq!(
            text.remote_rtp,
            "127.0.0.1:40002".parse::<SocketAddr>().unwrap()
        );
        assert!(text.secure);
        assert_eq!(text.crypto.first().map(|crypto| crypto.tag), Some(7));
    }

    #[test]
    fn rewrite_anchor_rewrites_audio_and_text_to_engine() {
        // TextRewrite::Anchor anchors BOTH the audio and the text stream to their engine endpoints, so
        // neither leaks the UE's address (RFC 3264 §5).
        let sdp = audio_text_offer("RTP/AVP");
        let audio_engine = EngineMedia::new("127.0.0.1:40000".parse::<SocketAddr>().unwrap(), None);
        let text_engine = EngineMedia::new("127.0.0.1:40002".parse::<SocketAddr>().unwrap(), None);
        let result = rewrite(
            &sdp,
            audio_engine,
            IceRewrite::Keep,
            None,
            None,
            TextRewrite::Anchor(text_engine),
            ImageRewrite::None,
        )
        .expect("rewrite");
        assert!(
            result.sdp.contains("m=audio 40000 RTP/AVP 0"),
            "audio anchored: {}",
            result.sdp
        );
        assert!(
            result.sdp.contains("m=text 40002 RTP/AVP 98 99"),
            "text anchored: {}",
            result.sdp
        );
        // The UE address is gone from the connection line (the `o=` origin is `rewrite_origin`'s job,
        // not `rewrite`'s), and the engine's advertised IP is present.
        assert!(
            !result.sdp.contains("c=IN IP4 198.51.100.1"),
            "{}",
            result.sdp
        );
        assert!(result.sdp.contains("c=IN IP4 127.0.0.1"));
        // The t140/red rtpmaps are preserved (the stream is relayed transparently in PR 1).
        assert!(result.sdp.contains("a=rtpmap:99 t140/1000"));
        assert!(result.sdp.contains("a=rtpmap:98 red/1000"));
        // Reparse: both streams now resolve to the engine endpoints.
        let reparsed = parse(&result.sdp).expect("reparse");
        assert_eq!(
            reparsed.remote_rtp,
            "127.0.0.1:40000".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            reparsed.text.expect("text").remote_rtp,
            "127.0.0.1:40002".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn rewrite_decline_zeroes_the_text_port_and_leaves_audio() {
        // TextRewrite::Decline rejects the text stream (`m=text 0`, RFC 3264 §6) while anchoring audio.
        let sdp = audio_text_offer("RTP/SAVP");
        let audio_engine = EngineMedia::new("127.0.0.1:40000".parse::<SocketAddr>().unwrap(), None);
        let result = rewrite(
            &sdp,
            audio_engine,
            IceRewrite::Keep,
            None,
            None,
            TextRewrite::Decline,
            ImageRewrite::None,
        )
        .expect("rewrite");
        assert!(
            result.sdp.contains("m=text 0 RTP/SAVP 98 99"),
            "text declined: {}",
            result.sdp
        );
        assert!(
            result.sdp.contains("m=audio 40000 RTP/AVP 0"),
            "audio still anchored: {}",
            result.sdp
        );
    }

    #[test]
    fn rewrite_none_leaves_the_text_section_untouched() {
        // TextRewrite::None passes the text section through verbatim (the default for callers that do
        // not anchor text) while still anchoring audio.
        let sdp = audio_text_offer("RTP/AVP");
        let audio_engine = EngineMedia::new("127.0.0.1:40000".parse::<SocketAddr>().unwrap(), None);
        let result = rewrite(
            &sdp,
            audio_engine,
            IceRewrite::Keep,
            None,
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        assert!(result.sdp.contains("m=audio 40000 RTP/AVP 0"));
        // The text section keeps the UE's original port (untouched).
        assert!(
            result.sdp.contains("m=text 5002 RTP/AVP 98 99"),
            "text untouched: {}",
            result.sdp
        );
    }

    /// A SECURE audio (`RTP/SAVP` + `a=crypto`) offer that ALSO carries a plaintext `m=text` section
    /// with its OWN media-level `c=`, `a=crypto`, and `a=ice-ufrag` — the multi-`m=` corruption case.
    fn secure_audio_plaintext_text_offer() -> String {
        concat!(
            "v=0\r\n",
            "o=- 1 1 IN IP4 198.51.100.1\r\n",
            "s=-\r\n",
            "c=IN IP4 198.51.100.1\r\n",
            "t=0 0\r\n",
            "m=audio 5000 RTP/SAVP 0\r\n",
            "a=rtpmap:0 PCMU/8000\r\n",
            "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:AUDIOKEYaudiokeyAUDIOKEYaudiokeyAUDIOKEYaud\r\n",
            "m=text 5002 RTP/AVP 98 99\r\n",
            "c=IN IP4 198.51.100.9\r\n",
            "a=rtpmap:98 red/1000\r\n",
            "a=rtpmap:99 t140/1000\r\n",
            "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:TEXTKEYtextkeyTEXTKEYtextkeyTEXTKEYtextkeyTE\r\n",
            "a=ice-ufrag:TEXTUFRAG\r\n"
        )
        .to_string()
    }

    #[test]
    fn secure_audio_rewrite_does_not_strip_or_mangle_the_text_section() {
        use siphon_rtp_srtp::sdes::CryptoSuite;
        // REGRESSION: a secure-audio rewrite (force RTP/SAVP + our crypto, strip peer ICE) must scope
        // its crypto/ICE strips to the audio section — never touching the plaintext text section.
        let sdp = secure_audio_plaintext_text_offer();
        let engine = EngineMedia::new("127.0.0.1:40000".parse::<SocketAddr>().unwrap(), None);
        let ours = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("gen");
        let result = rewrite(
            &sdp,
            engine,
            IceRewrite::Strip,
            Some(SecurityAdvertisement::Secure(ours)),
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        // The text section's OWN crypto + ICE + rtpmaps survive (they belong to a different m= section).
        assert!(
            result.sdp.contains("TEXTKEY"),
            "text crypto stripped: {}",
            result.sdp
        );
        assert!(
            result.sdp.contains("a=ice-ufrag:TEXTUFRAG"),
            "text ICE stripped: {}",
            result.sdp
        );
        assert!(
            result.sdp.contains("a=rtpmap:99 t140/1000"),
            "{}",
            result.sdp
        );
        // The text section keeps its OWN connection address — not reparented onto the engine/audio.
        assert!(
            result.sdp.contains("c=IN IP4 198.51.100.9"),
            "text c= mangled: {}",
            result.sdp
        );
        // The audio section is anchored + re-keyed: engine port, our crypto, the peer's audio key gone.
        assert!(
            result.sdp.contains("m=audio 40000 RTP/SAVP 0"),
            "{}",
            result.sdp
        );
        assert!(
            result
                .sdp
                .contains("a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:"),
            "{}",
            result.sdp
        );
        assert!(
            !result.sdp.contains("AUDIOKEY"),
            "audio peer crypto kept: {}",
            result.sdp
        );
        // Parse side: the text section's ICE must not bleed into the audio MediaInfo.
        assert!(
            result.media.ice_ufrag.is_none(),
            "text ICE bled into audio parse"
        );
        let text = result.media.text.expect("text parsed");
        assert!(!text.secure);
        assert_eq!(
            text.remote_rtp,
            "198.51.100.9:5002".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn video_section_passed_through_on_a_secure_audio_rewrite() {
        use siphon_rtp_srtp::sdes::CryptoSuite;
        // An `m=video` (Other) section is passed through verbatim — the audio-only strips never reach it.
        let sdp = concat!(
            "v=0\r\n",
            "o=- 1 1 IN IP4 198.51.100.1\r\n",
            "s=-\r\n",
            "c=IN IP4 198.51.100.1\r\n",
            "t=0 0\r\n",
            "m=audio 5000 RTP/SAVP 0\r\n",
            "a=rtpmap:0 PCMU/8000\r\n",
            "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:AUDIOKEYaudiokeyAUDIOKEYaudiokeyAUDIOKEYaud\r\n",
            "m=video 6000 RTP/SAVP 96\r\n",
            "a=rtpmap:96 VP8/90000\r\n",
            "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:VIDEOKEYvideokeyVIDEOKEYvideokeyVIDEOKEYvid\r\n"
        );
        let engine = EngineMedia::new("127.0.0.1:40000".parse::<SocketAddr>().unwrap(), None);
        let ours = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("gen");
        let result = rewrite(
            sdp,
            engine,
            IceRewrite::Strip,
            Some(SecurityAdvertisement::Secure(ours)),
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        assert!(
            result.sdp.contains("m=video 6000 RTP/SAVP 96"),
            "video port mangled: {}",
            result.sdp
        );
        assert!(
            result.sdp.contains("VIDEOKEY"),
            "video crypto stripped: {}",
            result.sdp
        );
        assert!(result.sdp.contains("a=rtpmap:96 VP8/90000"));
        assert!(!result.sdp.contains("AUDIOKEY"), "{}", result.sdp);
    }

    // ----------------------------------------------------------------------------------------
    // RFC 4566 §5 line order inside a media description.
    //
    // §5 fixes the order of a media description: `m=`, `i=`, `c=`, `b=`, `k=`, then `a=`. Every
    // other fixture in this module puts the connection line at **session** level, which is why the
    // engine emitting its own attributes directly after the `m=` line went unseen for as long as
    // that arm has existed: with a session-level `c=` there is nothing between `m=` and the
    // attribute block for those attributes to jump ahead of. §5.7 allows either placement, a
    // media-level `c=` is what an offer with no session-level connection line must use, and a
    // parser that stops accepting `c=` once the attribute region has started then reads the stream
    // as having no connection address at all.
    // ----------------------------------------------------------------------------------------

    /// The lines of `sdp`'s `m=<media>` section: its `m=` line and everything up to the next `m=`.
    fn media_section<'a>(sdp: &'a str, media: &str) -> Vec<&'a str> {
        let prefix = format!("m={media} ");
        let mut lines = sdp.lines().skip_while(|line| !line.starts_with(&prefix));
        let media_line = lines.next().expect("the section's m= line");
        std::iter::once(media_line)
            .chain(lines.take_while(|line| !line.starts_with("m=")))
            .collect()
    }

    /// Assert a media description is emitted in RFC 4566 §5 order. This is the property a strict
    /// parser enforces and the one an assertion built out of `contains` cannot see: every expected
    /// line can be present and the section still be malformed. The tests below additionally pin
    /// whole sections line for line, and `tests/sdp_fuzz_corpus_smoke.rs` carries an independent
    /// copy of this oracle, so nothing rests on `section_line_rank` alone being right.
    fn assert_rfc4566_line_order(section: &[&str], what: &str) {
        let mut highest = 0;
        for line in section {
            let rank = section_line_rank(line);
            assert!(
                rank >= highest,
                "{what}: `{line}` breaks RFC 4566 §5 line order in {section:?}"
            );
            highest = rank;
        }
    }

    /// Index of the line starting with `needle`, for asserting one line precedes another.
    fn position_of(section: &[&str], needle: &str) -> usize {
        section
            .iter()
            .position(|line| line.starts_with(needle))
            .unwrap_or_else(|| panic!("no `{needle}` line in {section:?}"))
    }

    /// An offer whose connection line sits at **media** level with no session-level `c=` to fall
    /// back on — RFC 4566 §5.7 permits exactly this, and it is the shape the engine mangled.
    fn media_level_conn_offer(addr: &str, port: u16) -> String {
        format!(
            "v=0\r\n\
             o=alice 2890844526 2890844526 IN IP4 host.invalid\r\n\
             s=-\r\n\
             t=0 0\r\n\
             m=audio {port} RTP/AVP 0 8 96\r\n\
             c=IN IP4 {addr}\r\n\
             a=rtpmap:0 PCMU/8000\r\n\
             a=rtpmap:8 PCMA/8000\r\n\
             a=rtpmap:96 telephone-event/8000\r\n\
             a=sendrecv\r\n"
        )
    }

    /// The same, with ICE credentials and a candidate so the re-origination arm has something to
    /// strip and replace.
    fn media_level_conn_ice_offer(addr: &str, port: u16) -> String {
        format!(
            "v=0\r\n\
             o=alice 2890844526 2890844526 IN IP4 host.invalid\r\n\
             s=-\r\n\
             t=0 0\r\n\
             m=audio {port} RTP/AVP 0\r\n\
             c=IN IP4 {addr}\r\n\
             a=rtpmap:0 PCMU/8000\r\n\
             a=ice-ufrag:PEERUF\r\n\
             a=ice-pwd:peerpassword01234567\r\n\
             a=candidate:1 1 UDP 2130706431 {addr} {port} typ host\r\n\
             a=sendrecv\r\n"
        )
    }

    #[test]
    fn a_fresh_rtcp_attribute_is_emitted_after_a_media_level_connection_line() {
        // The plain non-mux anchor: the engine inserts an `a=rtcp:` for a port the peer cannot
        // derive, and it must land in the attribute region, not between `m=` and `c=`.
        let sdp = media_level_conn_offer("192.0.2.10", 20100);
        let engine = EngineMedia::new(
            "127.0.0.1:30168".parse::<SocketAddr>().unwrap(),
            Some("127.0.0.1:41001".parse::<SocketAddr>().unwrap()),
        );
        let result = rewrite(
            &sdp,
            engine,
            IceRewrite::Keep,
            None,
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        let section = media_section(&result.sdp, "audio");
        assert_rfc4566_line_order(&section, "fresh a=rtcp");
        assert!(
            position_of(&section, "c=") < position_of(&section, "a=rtcp:41001"),
            "the connection line still precedes the engine's a=rtcp: {section:?}"
        );
        // The section's own connection line is the one anchored to the engine — the offer had no
        // session-level `c=` to rewrite instead.
        assert!(result.sdp.contains("c=IN IP4 127.0.0.1"));
        assert!(!result.sdp.contains("192.0.2.10"));
        let reparsed = parse(&result.sdp).expect("reparse");
        assert_eq!(
            reparsed.remote_rtcp,
            "127.0.0.1:41001".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn a_forced_rtcp_mux_attribute_is_emitted_after_a_media_level_connection_line() {
        let sdp = media_level_conn_offer("192.0.2.10", 20100);
        let engine = EngineMedia::new("127.0.0.1:30168".parse::<SocketAddr>().unwrap(), None);
        let result = rewrite(
            &sdp,
            engine,
            IceRewrite::Keep,
            None,
            Some(true),
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        let section = media_section(&result.sdp, "audio");
        assert_rfc4566_line_order(&section, "forced rtcp-mux");
        assert!(position_of(&section, "c=") < position_of(&section, "a=rtcp-mux"));
        assert!(parse(&result.sdp).expect("reparse").rtcp_mux);
    }

    #[test]
    fn an_sdes_crypto_attribute_is_emitted_after_a_media_level_connection_line() {
        use siphon_rtp_srtp::sdes::CryptoSuite;
        let sdp = media_level_conn_offer("192.0.2.10", 20100);
        let engine = EngineMedia::new("127.0.0.1:30168".parse::<SocketAddr>().unwrap(), None);
        let ours = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("gen");
        let result = rewrite(
            &sdp,
            engine,
            IceRewrite::Keep,
            Some(SecurityAdvertisement::Secure(ours)),
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        let section = media_section(&result.sdp, "audio");
        assert_rfc4566_line_order(&section, "SDES a=crypto");
        assert!(position_of(&section, "c=") < position_of(&section, "a=crypto:"));
        assert!(result.sdp.contains("m=audio 30168 RTP/SAVP 0 8 96"));
    }

    #[test]
    fn a_dtls_fingerprint_and_setup_are_emitted_after_a_media_level_connection_line() {
        let sdp = media_level_conn_offer("192.0.2.10", 20100);
        let engine = EngineMedia::new("127.0.0.1:30168".parse::<SocketAddr>().unwrap(), None);
        let fingerprint = Fingerprint::parse(
            "fingerprint:sha-256 \
             AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89:\
             AB:CD:EF:01:23:45:67:89:AB:CD:EF:01:23:45:67:89",
        )
        .expect("fingerprint");
        let result = rewrite(
            &sdp,
            engine,
            IceRewrite::Keep,
            Some(SecurityAdvertisement::Dtls {
                fingerprint,
                setup: Setup::Passive,
                tls_id: None,
            }),
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        let section = media_section(&result.sdp, "audio");
        assert_rfc4566_line_order(&section, "DTLS keying");
        assert!(position_of(&section, "c=") < position_of(&section, "a=fingerprint:"));
        assert!(position_of(&section, "c=") < position_of(&section, "a=setup:"));
    }

    #[test]
    fn a_re_originated_ice_block_is_emitted_after_a_media_level_connection_line() {
        // The largest block the engine contributes: ufrag, pwd, every candidate, the trickle option
        // and the end-of-candidates marker, all of which used to land between `m=` and `c=`.
        let sdp = media_level_conn_ice_offer("192.0.2.10", 20100);
        let engine = EngineMedia::new("127.0.0.1:30168".parse::<SocketAddr>().unwrap(), None);
        let candidates = gathered_host_candidates("127.0.0.1:30168");
        let advert = IceAdvertisement {
            lite: true,
            ufrag: "ENGUF",
            pwd: "engpassword01234567",
            candidates: &candidates,
        };
        let result = rewrite(
            &sdp,
            engine,
            IceRewrite::Reoriginate(advert),
            None,
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        let section = media_section(&result.sdp, "audio");
        assert_rfc4566_line_order(&section, "re-originated ICE");
        let connection = position_of(&section, "c=");
        for attribute in [
            "a=ice-ufrag:ENGUF",
            "a=ice-pwd:",
            "a=candidate:",
            "a=ice-options:trickle",
            "a=end-of-candidates",
        ] {
            assert!(
                connection < position_of(&section, attribute),
                "`{attribute}` precedes the connection line: {section:?}"
            );
        }
        // `a=ice-lite` is session-level (RFC 8839 §5.2), so it belongs *before* the `m=` line —
        // where the session region's own attribute block is.
        assert!(!section.contains(&"a=ice-lite"), "{section:?}");
        assert!(result.sdp.contains("a=ice-lite"));
    }

    #[test]
    fn a_re_originated_ice_block_advertises_ice2_as_rfc_8839_requires() {
        // RFC 8839 §4.2.1.5: an agent compliant with RFC 8445 MUST include `a=ice-options` with the
        // `ice2` value, in an offer (§4.3.1) and in an answer (§4.3.2) alike; without it the peer may
        // treat the engine as an RFC 5245 agent. The re-originated block is what both carry, and the
        // peer's own `a=ice-options` is stripped with the rest of its ICE, so exactly one line remains.
        let sdp = media_level_conn_ice_offer("192.0.2.10", 20100);
        let engine = EngineMedia::new("127.0.0.1:30168".parse::<SocketAddr>().unwrap(), None);
        let candidates = gathered_host_candidates("127.0.0.1:30168");
        let advert = IceAdvertisement {
            lite: true,
            ufrag: "ENGUF",
            pwd: "engpassword01234567",
            candidates: &candidates,
        };
        let result = rewrite(
            &sdp,
            engine,
            IceRewrite::Reoriginate(advert),
            None,
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        let options: Vec<&str> = result
            .sdp
            .lines()
            .filter_map(|line| line.strip_prefix("a=ice-options:"))
            .collect();
        assert_eq!(options.len(), 1, "one ice-options line: {}", result.sdp);
        let tokens: Vec<&str> = options[0].split_whitespace().collect();
        assert!(tokens.contains(&"ice2"), "RFC 8839 §4.3: {tokens:?}");
        assert!(tokens.contains(&"trickle"), "RFC 8838 §4.1: {tokens:?}");
    }

    #[test]
    fn an_ice_mismatch_attribute_is_emitted_after_a_media_level_connection_line() {
        let sdp = media_level_conn_ice_offer("192.0.2.10", 20100);
        let engine = EngineMedia::new("127.0.0.1:30168".parse::<SocketAddr>().unwrap(), None);
        let result = rewrite(
            &sdp,
            engine,
            IceRewrite::Mismatch,
            None,
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        let section = media_section(&result.sdp, "audio");
        assert_rfc4566_line_order(&section, "a=ice-mismatch");
        assert!(position_of(&section, "c=") < position_of(&section, ICE_MISMATCH_ATTRIBUTE));
    }

    #[test]
    fn a_secure_text_anchor_emits_its_crypto_after_a_media_level_connection_line() {
        use siphon_rtp_srtp::sdes::CryptoSuite;
        // The text arm has the same shape as the audio one: `AnchorSecure` pushes the engine's own
        // `a=crypto` straight after the `m=text` line, so a text section with its own `c=` is
        // malformed by the same mechanism.
        let sdp = concat!(
            "v=0\r\n",
            "o=- 1 1 IN IP4 198.51.100.1\r\n",
            "s=-\r\n",
            "t=0 0\r\n",
            "m=audio 5000 RTP/AVP 0\r\n",
            "c=IN IP4 198.51.100.1\r\n",
            "a=rtpmap:0 PCMU/8000\r\n",
            "m=text 5002 RTP/SAVP 98 99\r\n",
            "c=IN IP4 198.51.100.1\r\n",
            "a=rtpmap:98 red/1000\r\n",
            "a=rtpmap:99 t140/1000\r\n",
            "a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:PS1uQCVeeCFCanVmcjkpPywjNWhcYD0mXXtxaVBR\r\n",
        );
        let audio_engine = EngineMedia::new("127.0.0.1:40000".parse::<SocketAddr>().unwrap(), None);
        let text_engine = EngineMedia::new("127.0.0.1:40002".parse::<SocketAddr>().unwrap(), None);
        let our_text_key =
            CryptoAttribute::generate(7, CryptoSuite::AesCm128HmacSha1_80).expect("gen");
        let result = rewrite(
            sdp,
            audio_engine,
            IceRewrite::Keep,
            None,
            None,
            TextRewrite::AnchorSecure {
                engine: text_engine,
                crypto: our_text_key,
            },
            ImageRewrite::None,
        )
        .expect("rewrite");
        let text = media_section(&result.sdp, "text");
        assert_rfc4566_line_order(&text, "secure text anchor");
        assert!(position_of(&text, "c=") < position_of(&text, "a=crypto:"));
        // Both sections' own connection lines are anchored to their engine endpoint (the `o=` origin
        // is `rewrite_origin`'s job, not `rewrite`'s, so the UE address survives there).
        assert!(
            !result.sdp.contains("c=IN IP4 198.51.100.1"),
            "{}",
            result.sdp
        );
        assert_eq!(result.sdp.matches("c=IN IP4 127.0.0.1").count(), 2);
        let reparsed = parse(&result.sdp).expect("reparse");
        let text_info = reparsed.text.expect("text");
        assert_eq!(
            text_info.remote_rtp,
            "127.0.0.1:40002".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(text_info.crypto.first().map(|crypto| crypto.tag), Some(7));
    }

    #[test]
    fn media_level_title_bandwidth_and_key_lines_stay_ahead_of_the_attribute_block() {
        // §5 places `i=`, `c=`, `b=` and `k=` between `m=` and the attribute region, so all four are
        // displaced by the same arm — not just the `c=`, which is only the most common of them.
        let sdp = concat!(
            "v=0\r\n",
            "o=alice 2890844526 2890844526 IN IP4 host.invalid\r\n",
            "s=-\r\n",
            "t=0 0\r\n",
            "m=audio 20100 RTP/AVP 0\r\n",
            "i=voice\r\n",
            "c=IN IP4 192.0.2.10\r\n",
            "b=AS:64\r\n",
            "k=prompt\r\n",
            "a=rtpmap:0 PCMU/8000\r\n",
        );
        let engine = EngineMedia::new(
            "127.0.0.1:30168".parse::<SocketAddr>().unwrap(),
            Some("127.0.0.1:41001".parse::<SocketAddr>().unwrap()),
        );
        let result = rewrite(
            sdp,
            engine,
            IceRewrite::Keep,
            None,
            Some(true),
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        let section = media_section(&result.sdp, "audio");
        assert_rfc4566_line_order(&section, "i=/c=/b=/k=");
        assert_eq!(
            &section[..5],
            &[
                "m=audio 30168 RTP/AVP 0",
                "i=voice",
                "c=IN IP4 127.0.0.1",
                "b=AS:64",
                "k=prompt",
            ],
            "the section's own prelude is preserved in order: {section:?}"
        );
    }

    #[test]
    fn a_connection_line_that_arrived_after_an_attribute_is_emitted_back_in_order() {
        // The engine re-originates the audio section wholesale (its `m=` port, its transport, its
        // connection address), so it must not hand a strict parser a section it knows is malformed —
        // whether the misordering is its own or the offerer's. Sections the engine does not
        // re-originate stay byte-for-byte verbatim; that is the next test.
        let sdp = concat!(
            "v=0\r\n",
            "o=alice 2890844526 2890844526 IN IP4 host.invalid\r\n",
            "s=-\r\n",
            "t=0 0\r\n",
            "m=audio 20100 RTP/AVP 0\r\n",
            "a=rtcp:20101\r\n",
            "c=IN IP4 192.0.2.10\r\n",
            "a=sendrecv\r\n",
        );
        let engine = EngineMedia::new(
            "127.0.0.1:30168".parse::<SocketAddr>().unwrap(),
            Some("127.0.0.1:41001".parse::<SocketAddr>().unwrap()),
        );
        let result = rewrite(
            sdp,
            engine,
            IceRewrite::Keep,
            None,
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        let section = media_section(&result.sdp, "audio");
        assert_rfc4566_line_order(&section, "offerer-misordered c=");
        assert_eq!(
            section,
            vec![
                "m=audio 30168 RTP/AVP 0",
                "c=IN IP4 127.0.0.1",
                "a=rtcp:41001",
                "a=sendrecv",
            ],
            "the peer's own attributes keep their relative order: {section:?}"
        );
    }

    #[test]
    fn a_video_section_is_still_passed_through_verbatim() {
        // The reorder is scoped to the sections the engine re-originates. A `m=video` section is
        // copied out line for line, misordering included — it is not ours to normalise.
        let sdp = concat!(
            "v=0\r\n",
            "o=alice 2890844526 2890844526 IN IP4 host.invalid\r\n",
            "s=-\r\n",
            "t=0 0\r\n",
            "m=audio 20100 RTP/AVP 0\r\n",
            "c=IN IP4 192.0.2.10\r\n",
            "a=rtpmap:0 PCMU/8000\r\n",
            "m=video 6000 RTP/AVP 96\r\n",
            "a=rtpmap:96 VP8/90000\r\n",
            "c=IN IP4 192.0.2.10\r\n",
            "b=AS:512\r\n",
        );
        let engine = EngineMedia::new("127.0.0.1:30168".parse::<SocketAddr>().unwrap(), None);
        let result = rewrite(
            sdp,
            engine,
            IceRewrite::Keep,
            None,
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        assert_eq!(
            media_section(&result.sdp, "video"),
            vec![
                "m=video 6000 RTP/AVP 96",
                "a=rtpmap:96 VP8/90000",
                "c=IN IP4 192.0.2.10",
                "b=AS:512",
            ],
            "a section the engine does not anchor is untouched: {}",
            result.sdp
        );
    }

    #[test]
    fn the_session_level_layout_keeps_the_engine_attributes_at_the_media_line() {
        // The session-level `c=` fixtures are the other half of the coverage, and both layouts are
        // legal (RFC 4566 §5.7). With nothing between `m=` and the attribute region, the engine's
        // own attributes still sit directly after the `m=` line — byte for byte what it emitted
        // before the reorder.
        let sdp = offer("203.0.113.7", 49170);
        let engine = EngineMedia::new(
            "127.0.0.1:40000".parse::<SocketAddr>().unwrap(),
            Some("127.0.0.1:41001".parse::<SocketAddr>().unwrap()),
        );
        let result = rewrite(
            &sdp,
            engine,
            IceRewrite::Keep,
            None,
            Some(true),
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        assert_eq!(
            result.sdp,
            "v=0\r\n\
             o=alice 2890844526 2890844526 IN IP4 host.invalid\r\n\
             s=-\r\n\
             c=IN IP4 127.0.0.1\r\n\
             t=0 0\r\n\
             m=audio 40000 RTP/AVP 0 8 96\r\n\
             a=rtcp-mux\r\n\
             a=rtcp:41001\r\n\
             a=rtpmap:0 PCMU/8000\r\n\
             a=rtpmap:8 PCMA/8000\r\n\
             a=rtpmap:96 telephone-event/8000\r\n"
        );
    }

    #[test]
    fn the_trailing_crlf_survives_the_section_reorder() {
        // `split('\n')` yields a trailing empty element for a body ending in CRLF, and the join puts
        // the terminator back. That empty line must stay at the end of the section rather than being
        // hoisted into the prelude, which would put a blank line in the middle of the body.
        let sdp = media_level_conn_offer("192.0.2.10", 20100);
        let engine = EngineMedia::new("127.0.0.1:30168".parse::<SocketAddr>().unwrap(), None);
        let result = rewrite(
            &sdp,
            engine,
            IceRewrite::Keep,
            None,
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        assert!(result.sdp.ends_with("a=sendrecv\r\n"), "{:?}", result.sdp);
        assert!(
            !result.sdp.trim_end_matches("\r\n").contains("\r\n\r\n"),
            "a blank line landed inside the body: {:?}",
            result.sdp
        );
    }

    #[test]
    fn a_default_rtcp_port_is_not_advertised() {
        // RFC 3550 §11: absent an `a=rtcp`, RTCP is the RTP port + 1. RFC 3605 §2.1 exists to signal
        // a port that is *not* that, so restating the default is a line of pure noise on every
        // non-mux anchor.
        let sdp = offer("203.0.113.7", 49170);
        let engine = EngineMedia::new(
            "127.0.0.1:40000".parse::<SocketAddr>().unwrap(),
            Some("127.0.0.1:40001".parse::<SocketAddr>().unwrap()),
        );
        let result = rewrite(
            &sdp,
            engine,
            IceRewrite::Keep,
            None,
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        assert!(
            !result.sdp.contains("a=rtcp:"),
            "the default RTCP port is restated: {}",
            result.sdp
        );
        // The peer derives it, and so does our own parser — the round trip is unchanged.
        let reparsed = parse(&result.sdp).expect("reparse");
        assert_eq!(
            reparsed.remote_rtcp,
            "127.0.0.1:40001".parse::<SocketAddr>().unwrap()
        );
    }

    #[test]
    fn a_peers_own_rtcp_attribute_is_still_rewritten_at_the_default_port() {
        // Only the *fresh* insert is skipped. A peer that asked for an explicit `a=rtcp` gets one
        // back: dropping a line the offer carried is a bigger edit than the redundancy is worth, and
        // stating the default explicitly is legal (RFC 3605 §2.1 constrains the value, not its
        // presence).
        let mut sdp = offer("203.0.113.7", 49170);
        sdp.push_str("a=rtcp:53000\r\n");
        let engine = EngineMedia::new(
            "127.0.0.1:40000".parse::<SocketAddr>().unwrap(),
            Some("127.0.0.1:40001".parse::<SocketAddr>().unwrap()),
        );
        let result = rewrite(
            &sdp,
            engine,
            IceRewrite::Keep,
            None,
            None,
            TextRewrite::None,
            ImageRewrite::None,
        )
        .expect("rewrite");
        assert!(result.sdp.contains("a=rtcp:40001"), "{}", result.sdp);
        assert_eq!(result.sdp.matches("a=rtcp:").count(), 1);
    }

    #[test]
    fn an_added_codecs_rtpmap_lands_after_a_media_level_connection_line() {
        // `apply_codec_policy` inserts an `a=rtpmap` per added codec, and it runs on the output of
        // `rewrite` (`present_leg`, the `Offer` path), so inserting at the `m=` line would put an
        // attribute back ahead of the connection line `rewrite` had just placed correctly — the same
        // RFC 4566 §5 defect one call later, on every `codec-transcode-X` offer.
        let sdp = concat!(
            "v=0\r\n",
            "o=alice 2890844526 2890844526 IN IP4 host.invalid\r\n",
            "s=-\r\n",
            "t=0 0\r\n",
            "m=audio 20100 RTP/AVP 8\r\n",
            "c=IN IP4 192.0.2.10\r\n",
            "b=AS:64\r\n",
            "a=rtpmap:8 PCMA/8000\r\n",
        );
        let policy = CodecPolicy {
            add: vec![CodecSpec::new(0, "PCMU", 8000, 1, 20)],
            ..CodecPolicy::default()
        };
        let rewritten = apply_codec_policy(sdp, &policy);
        let section = media_section(&rewritten, "audio");
        assert_rfc4566_line_order(&section, "added codec rtpmap");
        assert_eq!(
            section,
            vec![
                "m=audio 20100 RTP/AVP 8 0",
                "c=IN IP4 192.0.2.10",
                "b=AS:64",
                "a=rtpmap:0 PCMU/8000",
                "a=rtpmap:8 PCMA/8000",
            ],
            "{rewritten}"
        );
    }

    #[test]
    fn an_added_codecs_rtpmap_still_follows_the_media_line_at_session_level() {
        // The session-level twin: with nothing between `m=` and the attribute region, the added
        // rtpmap sits directly after the media line exactly as it always has.
        let sdp = offer("203.0.113.7", 49170);
        let policy = CodecPolicy {
            add: vec![CodecSpec::new(9, "G722", 8000, 1, 20)],
            ..CodecPolicy::default()
        };
        let rewritten = apply_codec_policy(&sdp, &policy);
        let section = media_section(&rewritten, "audio");
        assert_rfc4566_line_order(&section, "added codec rtpmap, session-level c=");
        assert_eq!(section[0], "m=audio 49170 RTP/AVP 0 8 96 9");
        assert_eq!(section[1], "a=rtpmap:9 G722/8000");
        assert!(rewritten.ends_with("\r\n"), "{rewritten:?}");
    }

    /// The video section [`audio_video_sdp`] carries. Its payload type 96 is also an audio one:
    /// payload types are scoped to their own media description (RFC 4566 §5.14), so a dynamic number
    /// reused across sections is ordinary.
    const VIDEO_SECTION: &str = concat!(
        "m=video 20200 RTP/AVP 96 97\r\n",
        "a=rtpmap:96 H264/90000\r\n",
        "a=fmtp:96 profile-level-id=42e01f\r\n",
        "a=rtpmap:97 VP8/90000\r\n",
        "a=ptime:40\r\n",
    );

    /// PCMA, Opus on payload type 96 and telephone-event, with [`VIDEO_SECTION`] ahead of the audio
    /// section or behind it.
    fn audio_video_sdp(video_first: bool) -> String {
        let audio = concat!(
            "m=audio 20100 RTP/AVP 8 96 101\r\n",
            "a=rtpmap:8 PCMA/8000\r\n",
            "a=rtpmap:96 opus/48000/2\r\n",
            "a=fmtp:96 useinbandfec=1\r\n",
            "a=rtpmap:101 telephone-event/8000\r\n",
            "a=ptime:20\r\n",
        );
        let session = "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n";
        if video_first {
            format!("{session}{VIDEO_SECTION}{audio}")
        } else {
            format!("{session}{audio}{VIDEO_SECTION}")
        }
    }

    fn video_section_lines() -> Vec<&'static str> {
        VIDEO_SECTION.lines().collect()
    }

    #[test]
    fn forcing_the_answer_codec_leaves_a_video_section_alone() {
        // The codec being forced is the audio stream's. A video section's own `a=rtpmap` / `a=fmtp`
        // / `a=ptime` describe a different stream and were being stripped with the audio ones.
        let pcma = CodecSpec::new(8, "PCMA", 8000, 1, 20);
        for video_first in [false, true] {
            let sdp = audio_video_sdp(video_first);
            let out = force_answer_codec(&sdp, &pcma, narrowband_event(101));
            assert_eq!(
                media_section(&out, "video"),
                video_section_lines(),
                "video_first={video_first}: {out}"
            );
            assert_eq!(
                media_section(&out, "audio"),
                vec![
                    "m=audio 20100 RTP/AVP 8 101",
                    "a=rtpmap:8 PCMA/8000",
                    "a=rtpmap:101 telephone-event/8000",
                    "a=ptime:20",
                ],
                "video_first={video_first}: {out}"
            );
        }
    }

    #[test]
    fn a_codec_policy_leaves_a_video_section_alone() {
        // Removing Opus removes audio payload type 96. The video section's 96 is H.264.
        let policy = CodecPolicy {
            remove: vec!["OPUS".to_string()],
            ..CodecPolicy::default()
        };
        for video_first in [false, true] {
            let sdp = audio_video_sdp(video_first);
            let out = apply_codec_policy(&sdp, &policy);
            assert_eq!(
                media_section(&out, "video"),
                video_section_lines(),
                "video_first={video_first}: {out}"
            );
            assert_eq!(
                media_section(&out, "audio"),
                vec![
                    "m=audio 20100 RTP/AVP 8 101",
                    "a=rtpmap:8 PCMA/8000",
                    "a=rtpmap:101 telephone-event/8000",
                    "a=ptime:20",
                ],
                "video_first={video_first}: {out}"
            );
        }
    }

    #[test]
    fn a_codec_policy_names_an_audio_payload_type_from_the_audio_section() {
        // With the video section first, its `a=rtpmap:96 H264` is the first rtpmap for 96 in the
        // body. Read as the audio codec's name, it made Opus unremovable and H.264 an audio codec.
        let policy = CodecPolicy {
            remove: vec!["H264".to_string()],
            ..CodecPolicy::default()
        };
        let sdp = audio_video_sdp(true);
        assert_eq!(
            apply_codec_policy(&sdp, &policy),
            sdp,
            "no audio codec is called H264, so nothing is removed"
        );
    }
}
