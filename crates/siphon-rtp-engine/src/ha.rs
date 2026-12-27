//! HA (warm-standby) call state: a portable, serializable [`CallSnapshot`] of a live call's
//! negotiated state — enough for a standby node to rebuild the call on failover.
//!
//! # What is (and isn't) here
//!
//! The snapshot captures the state that a standby cannot otherwise reconstruct: the negotiated call
//! identity, each leg's **local media ports** (so a standby behind a floating IP re-binds the exact
//! `ip:port` — no SIP re-INVITE), the peers' remote addresses, the resolved pipeline + codecs, the
//! ICE-lite and SDES keying, and the installed forward rules (source-gate + latch + destination).
//!
//! It deliberately excludes:
//! - **node-local handles** — sockets, task mailboxes, datapath `EndpointId`s (re-allocated on
//!   restore; endpoints are referenced here by *role*, not id);
//! - **ephemeral media state** — jitter buffers, codec/resampler state, the learned latch — which
//!   restart fresh with at most a brief glitch;
//! - a secure (`Srtp`-pipeline) call additionally carries a [`SecureSnapshot`]
//!   ([`CallSnapshot::secure`]) — the peer's SDES key, the leg's SRTP rollover, and the bridge flows —
//!   so a standby can rebuild and re-key the [`SecureLeg`](siphon_rtp_srtp::leg::SecureLeg) bridge.
//!
//! The blob is **opaque to the SIP proxy**: it stores the JSON verbatim (keyed by `call_id`) and
//! hands it back to `restore`. The engine owns the format; [`SNAPSHOT_VERSION`] guards against a
//! standby reading an incompatible blob.

use std::net::{IpAddr, SocketAddr};

use serde::{Deserialize, Serialize};
use siphon_rtp_proto::ControlFormat;

/// Snapshot wire-format version. Bumped on any breaking change to [`CallSnapshot`]; a standby rejects
/// a blob whose version it does not understand.
pub const SNAPSHOT_VERSION: u16 = 2;

/// The version a snapshot of a **scoped** call carries ([`CallSnapshot::scope`]).
///
/// A build from before scopes reads version [`SNAPSHOT_VERSION`] only and ignores a key it does not
/// know, so a scoped call written at that version would restore there as the *unscoped* call of the
/// same `call_id`, beside or in place of a different call. Under its own version such a standby
/// refuses the blob instead. An unscoped call keeps [`SNAPSHOT_VERSION`] and the bytes it always
/// had, so a mixed-version pair still fails over every call that names no scope.
pub const SNAPSHOT_VERSION_SCOPED: u16 = 3;

/// The version a snapshot of an unscoped call that carries an MCPTT floor stream has
/// ([`LegSnapshot::floor`]).
///
/// A build from before floor streams were checkpointed ignores a key it does not know, so a floor
/// call written at version [`SNAPSHOT_VERSION`] would restore there as a call whose floor stream is
/// gone, which is the silent loss `checkpoint` used to refuse. Under its own version such a standby
/// refuses the blob instead. A call without a floor stream keeps the bytes and versions it had.
pub const SNAPSHOT_VERSION_FLOOR: u16 = 4;

/// The version of a snapshot of a **scoped** call that carries a floor stream.
pub const SNAPSHOT_VERSION_SCOPED_FLOOR: u16 = 5;

/// The version a snapshot of an unscoped call that carries an MCVideo transmission control stream
/// has (`udp MCVideo`, 3GPP TS 24.581 §4.3.3.1; [`FloorSnapshot::format`]).
///
/// A build from before MCVideo ignores the `format` key, so an MCVideo call written at
/// [`SNAPSHOT_VERSION_FLOOR`] would restore there as an MCPTT floor stream and re-offer the wrong
/// token. Under its own version such a standby refuses the blob instead. An MCPTT floor call keeps
/// the bytes and versions it had.
pub const SNAPSHOT_VERSION_VIDEO_FLOOR: u16 = 6;

/// The version of a snapshot of a **scoped** call that carries an MCVideo transmission control
/// stream.
pub const SNAPSHOT_VERSION_SCOPED_VIDEO_FLOOR: u16 = 7;

/// The version a snapshot of any call that carries an anchored video stream has
/// ([`LegSnapshot::video`]), scoped or not, with or without a floor stream.
///
/// A build from before anchored video ignores the keys it does not know, so such a call written at
/// an older version would restore there as a call whose video endpoints are never re-bound, and the
/// picture would silently stop. Under its own version such a standby refuses the blob instead. A call
/// without anchored video keeps the bytes and versions it had.
pub const SNAPSHOT_VERSION_VIDEO: u16 = 8;

/// The version a snapshot of a call whose anchored video stream is SDES-SRTP has
/// ([`CallVideoSnapshot::secure`]).
///
/// A standby that carries anchored video but not its keys reads version [`SNAPSHOT_VERSION_VIDEO`]
/// only and would ignore the `secure` key, restoring the stream as plain RTP and putting an
/// unencrypted picture on a secure leg. Under its own version such a standby refuses the blob.
pub const SNAPSHOT_VERSION_VIDEO_SECURE: u16 = 9;

/// The version of a snapshot of a call a split bridge holds ([`CallSnapshot::split_isolated`]), which
/// takes precedence over every other. A standby from before splits would ignore the flag and restore
/// the call as an ordinary one, reconnecting two parties who were kept apart; under its own version
/// such a standby refuses the blob instead.
pub const SNAPSHOT_VERSION_SPLIT: u16 = 10;

/// What a checkpoint remembers of a joined or whispering bot ([`CallSnapshot::ws_join`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinMarker {
    /// `join` or `whisper`.
    pub mode: siphon_rtp_proto::WsBridgeMode,
    /// The party that heard the bot, for a whisper.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub whisper_to: Option<siphon_rtp_proto::TakeoverParty>,
}

/// A portable snapshot of one live call's negotiated state (see the module docs). All fields are
/// plain data (strings / integers / enums / `std::net` addresses), so the whole thing round-trips
/// through JSON and compares exactly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallSnapshot {
    /// Format version — must equal [`SNAPSHOT_VERSION`] for a standby to accept the blob.
    pub version: u16,
    /// The call identity (the node-independent primary key, together with [`Self::scope`]).
    pub call_id: String,
    /// The scope the call was anchored under, when it has one. Omitted for an unscoped call, whose
    /// snapshot is then byte for byte what it was before scopes existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scope: Option<String>,
    /// The offerer's SIP From-tag.
    pub from_tag: String,
    /// The answerer's SIP To-tag, once answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_tag: Option<String>,
    /// How the call's media is carried (relay / SRTP / transcode / …).
    pub pipeline: PipelineSnapshot,
    /// Whether the call is pinned to opaque relay (`ProfileFlags.fax_passthrough`). Carried because
    /// it is a safety assertion about the payload, not a tuning knob: losing it across a failover
    /// would let a later verb pull a restored fax call into the decoding pipeline. Defaulted, so a
    /// snapshot written before this field restores as unpinned — the behaviour it was written with.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub fax_passthrough: bool,
    /// Whether the near (offerer) leg never learns a source (`asymmetric` on its party's profile,
    /// sticky for the call). Carried so a restored call keeps that leg's latch off for the rest of its
    /// life, re-offers included. Defaulted, so a snapshot without it restores as learning.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub asymmetric_near: bool,
    /// The far (answerer) leg's twin of [`Self::asymmetric_near`].
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub asymmetric_far: bool,
    /// Whether a split bridge holds the call: its parties are isolated from each other and must
    /// still be after a restore. The restored call registers its actor isolated and silent, with no
    /// socket, and the restoring engine reports `ws_split_ended` (`restored`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub split_isolated: bool,
    /// The mode (and whisper hearer) of the bot that was joined to the call when it was
    /// checkpointed. A marker only: the checkpoint is the plain two-party call and the bot's
    /// connection is not replicable, so the standby restores the call without it and reports
    /// `ws_bridge_ended` (`restored`) stamped with this, once. Optional and skipped when absent, so
    /// a snapshot of a call with no bot keeps its bytes, an older standby ignores the key and
    /// restores the plain call it always would, and an older snapshot restores as today; the
    /// version is unchanged for that reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_join: Option<JoinMarker>,
    /// Each leg's SIP `Call-ID`, the correlation id of its HEP captures — carried so a restored call
    /// keeps filing its media under the call's signalling. Defaulted: an older snapshot restores
    /// correlated by the engine `call_id`, as it was written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub near_sip_call_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub far_sip_call_id: Option<String>,
    /// The engine's ICE-lite credentials, if the call negotiated ICE.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ice: Option<IceSnapshot>,
    /// The engine's own SDES key offered to the secure far leg, if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub far_local_crypto: Option<CryptoSnapshot>,
    /// The near leg's negotiated primary codec.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub near_codec: Option<CodecSnapshot>,
    /// The far leg's negotiated primary codec, once answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub far_codec: Option<CodecSnapshot>,
    /// The near leg's RFC 4733 telephone-event payload type, if negotiated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub near_telephone_event: Option<u8>,
    /// The clock rate the near party mapped that payload type at, so a re-offer after a restore
    /// presents it unchanged (RFC 3264 §8.3.2). Defaulted: an older snapshot restores it at 8 kHz,
    /// the rate it was presented at when that snapshot was written.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub near_telephone_event_clock_rate_hz: Option<u32>,
    /// How the two parties' payload-type numbers differ (RFC 3264 §8.3.2), empty when they do not.
    /// Defaulted, so a snapshot written before the field restores with every number the same on both
    /// sides, which is how that call relayed.
    #[serde(default, skip_serializing_if = "PayloadTypeMapSnapshot::is_empty")]
    pub payload_type_map: PayloadTypeMapSnapshot,
    /// The near (offerer) leg: local media ports + the peer's remote addresses.
    pub near: LegSnapshot,
    /// The far (answerer) leg.
    pub far: LegSnapshot,
    /// The anchored video stream's mode and directions, when the call carries one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub video: Option<CallVideoSnapshot>,
    /// The installed forward rules (a plain relay's `Forward` rules), by endpoint role — so restore
    /// reinstalls the datapath flows without needing the original profile flags. Empty for pipelines
    /// whose media runs through a userspace actor (their flows are `Redirect`, rebuilt differently).
    #[serde(default)]
    pub flows: Vec<FlowSnapshot>,
    /// The secure (SDES-SRTP bridge) state — the peer's key, the leg's SRTP rollover, and the bridge
    /// flow plans — present only for an `Srtp` pipeline. `None` for a plain relay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secure: Option<SecureSnapshot>,
}

/// The payload-type translation between a call's parties: for each direction, `(number the sender
/// uses, number the receiver expects)` for every format whose number differs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadTypeMapSnapshot {
    /// Packets from the near party.
    #[serde(default)]
    pub from_near: Vec<(u8, u8)>,
    /// Packets from the far party.
    #[serde(default)]
    pub from_far: Vec<(u8, u8)>,
}

impl PayloadTypeMapSnapshot {
    /// Whether the parties use the same number for every format.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.from_near.is_empty() && self.from_far.is_empty()
    }
}

/// One side of the call: the engine's local media sockets (the exact ports to re-bind on a standby)
/// and the peer's negotiated remote addresses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegSnapshot {
    /// Local RTP socket address — the port (and named-interface source IP) a standby must re-bind for
    /// transparent takeover. The standby re-binds this exact `ip:port`, so a call pinned to a named
    /// interface resumes on the same source IP.
    pub rtp_local: SocketAddr,
    /// Local RTCP socket address, absent under rtcp-mux.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtcp_local: Option<SocketAddr>,
    /// The peer's RTP address from its SDP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_rtp: Option<SocketAddr>,
    /// The peer's RTCP address from its SDP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_rtcp: Option<SocketAddr>,
    /// The IP this leg advertised in SDP (the named interface's advertised/public address), so a
    /// post-restore re-offer re-advertises the same public IP. Absent in a pre-interface snapshot ⇒
    /// fall back to the bound `rtp_local.ip()` (the old behaviour). Presentation-only — it never feeds
    /// the source gate or latch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advertised_ip: Option<IpAddr>,
    /// The MCPTT floor stream this party offered or answered (3GPP TS 24.380 §8), terminated on an
    /// engine endpoint of its own. Absent for a call without one, and in a snapshot written before
    /// floor streams were checkpointed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub floor: Option<FloorSnapshot>,
    /// The anchored video stream this party's leg carries ([`VideoSnapshot`]). Absent for a call
    /// without one, and in a snapshot written before video was anchored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub video: Option<VideoSnapshot>,
}

/// One party's anchored video stream: the engine sockets a standby re-binds on their ports, and what
/// the party signalled. The forward rules are not stored: the restore derives them from these
/// addresses and the directions, so the gate is the signalled one again and the latch re-learns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VideoSnapshot {
    /// The engine video RTP socket.
    pub rtp_local: SocketAddr,
    /// The engine video RTCP socket; absent under `a=rtcp-mux`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtcp_local: Option<SocketAddr>,
    /// The party's signalled video RTP address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_rtp: Option<SocketAddr>,
    /// The party's signalled video RTCP address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_rtcp: Option<SocketAddr>,
}

/// The call-level state of an anchored video stream: its mode and each party's own direction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CallVideoSnapshot {
    /// The mode in force (`anchor` for any call that carries a stream).
    pub mode: siphon_rtp_proto::VideoRelay,
    /// The offerer's stated direction token (`sendrecv`, `sendonly`, `recvonly`, `inactive`).
    pub near_direction: String,
    /// The answerer's stated direction token.
    pub far_direction: String,
    /// The forwarding rules installed on the video endpoints, by role. An endpoint with no rule here
    /// was a drop (a direction the parties did not allow) and is restored as one. On an SDES-SRTP
    /// stream each rule is the gate, latch and destination of a bridge flow instead.
    #[serde(default)]
    pub flows: Vec<FlowSnapshot>,
    /// The stream's SDES keys and live SRTP rollover when either party's video is SDES-SRTP.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secure: Option<VideoSecureSnapshot>,
}

/// The SDES-SRTP state of an anchored video stream: each party's two keys (the engine's own toward
/// the party, and the party's own) and the live SRTP rollover of each secure leg (RFC 3711 §3.3.1),
/// which a standby cannot re-derive and without which the first packet past a sequence wrap fails
/// to authenticate.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct VideoSecureSnapshot {
    /// The engine's key toward the near party, present when the near party's video is secure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub near_local: Option<CryptoSnapshot>,
    /// The near party's own key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub near_remote: Option<CryptoSnapshot>,
    /// The engine's key toward the far party, present when the far party's video is secure.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub far_local: Option<CryptoSnapshot>,
    /// The far party's own key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub far_remote: Option<CryptoSnapshot>,
    /// The rollover of the near secure leg.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub near_rollover: Option<SecureLegRolloverSnapshot>,
    /// The rollover of the far secure leg.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub far_rollover: Option<SecureLegRolloverSnapshot>,
}

/// One party's floor stream: everything a standby needs to serve it exactly where the primary left
/// it. The learned reply address and the outgoing SRTCP index are the parts a restore must not
/// guess: the first keeps the learn-once latch closed (RTPbleed), the second keeps a GCM IV from
/// being reused (RFC 7714 §9.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FloorSnapshot {
    /// The engine floor socket the standby re-binds, port included.
    pub local: SocketAddr,
    /// The party's signalled floor address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote: Option<SocketAddr>,
    /// The source gate (layer 2) of the stream.
    pub accepted_source: SourceFilterSnapshot,
    /// Where floor control is sent: the signalled address until a source latched, then that source.
    pub destination: SocketAddr,
    /// The source the learn-once latch had pinned. Restored pinned, never reopened.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub latched: Option<SocketAddr>,
    /// The SSRC the engine's floor packets carry toward this party (RFC 3550 §8.1).
    pub ssrc: u32,
    /// The controller's `a=fmtp:<token>` parameters, verbatim.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fmtp: Option<String>,
    /// The control format the stream was set up with. Omitted for `MCPTT`, so a checkpoint written
    /// before MCVideo existed reads back as MCPTT and an MCPTT stream writes the bytes it always did.
    #[serde(default, skip_serializing_if = "is_mcptt")]
    pub format: ControlFormat,
    /// The SRTCP master keys in force, oldest first; empty for a stream in the clear. Secret
    /// material, hex-encoded like the SDES keys of a [`CryptoSnapshot`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub keys: Vec<FloorKeySnapshot>,
    /// The next outgoing SRTCP index at the checkpoint. A standby resumes past it by a margin.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub send_index: u32,
    /// The highest SRTCP index that authenticated under each key at the checkpoint.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub received: Vec<FloorReceivedSnapshot>,
}

/// One SRTCP master key of a floor stream (3GPP TS 33.180 §9.4): hex-encoded, 16-octet key and
/// 14-octet salt. [`std::fmt::Debug`] redacts both.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FloorKeySnapshot {
    /// The MKI that names the key on the wire.
    pub mki: u32,
    /// 16-byte master key, hex.
    pub master_key_hex: String,
    /// 14-byte master salt, hex (a 96-bit salt is already zero-extended).
    pub master_salt_hex: String,
}

impl zeroize::Zeroize for FloorKeySnapshot {
    /// Wipe both hex strings (they are emptied). The MKI is wire data and stays.
    fn zeroize(&mut self) {
        self.master_key_hex.zeroize();
        self.master_salt_hex.zeroize();
    }
}

/// A snapshot held in memory (restore input, checkpoint output) must not leave the key in freed pages.
impl Drop for FloorKeySnapshot {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(self);
    }
}

impl std::fmt::Debug for FloorKeySnapshot {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("FloorKeySnapshot")
            .field("mki", &self.mki)
            .field("master_key_hex", &"<redacted>")
            .field("master_salt_hex", &"<redacted>")
            .finish()
    }
}

/// The highest SRTCP index received under one key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FloorReceivedSnapshot {
    /// The key's MKI.
    pub mki: u32,
    /// The highest index that authenticated under it.
    pub index: u32,
}

/// `skip_serializing_if` predicate for the default control format.
fn is_mcptt(format: &ControlFormat) -> bool {
    *format == ControlFormat::Mcptt
}

/// `skip_serializing_if` predicate for a zero counter.
fn is_zero(value: &u32) -> bool {
    *value == 0
}

/// Mirror of the engine's pipeline kind (kept in step with `engine::PipelineKind`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PipelineSnapshot {
    /// Plain in-datapath relay.
    Passthrough,
    /// Userspace SRTP bridge.
    Srtp,
    /// Userspace transcode / record / DTMF slow path.
    Media,
    /// Secure and transcoding.
    SrtpMedia,
    /// WebSocket bridge (voice-AI).
    Ws,
    /// Userspace DTLS-SRTP bridge — not HA-restorable (the handshake-derived keys cannot be recovered
    /// from the snapshot), so `restore` rejects it and `checkpoint` refuses to produce one.
    Dtls,
    /// Userspace SRTP **transcrypt** bridge (both parties SDES, under different keys) — not
    /// HA-restorable: [`SecureSnapshot`] carries one peer key, one rollover and a one-sided crypto op
    /// per flow, all of which a two-legged call has two of. `checkpoint` refuses such a call, so this
    /// is never written to a blob; it exists so the mapping from the engine's pipeline kind stays
    /// honest rather than filing a transcrypt under [`PipelineSnapshot::Srtp`], which would restore
    /// it as a half-keyed far-secure bridge.
    SrtpTranscrypt,
    /// A secure↔secure **transcoding** call. Like [`PipelineSnapshot::SrtpTranscrypt`] it has two
    /// legs where the secure record carries one, so `checkpoint` refuses it and this never reaches a
    /// blob; it exists so the mapping cannot quietly file a two-legged call as a one-legged one.
    SrtpTranscryptMedia,
    /// A secure offerer toward a plain callee, transcoded (`PipelineKind::SrtpOffererMedia`). Never
    /// written — `checkpoint` refuses the call — and refused by `restore`.
    SrtpOffererMedia,
}

/// ICE-lite credentials (engine side).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IceSnapshot {
    /// `a=ice-ufrag`.
    pub ufrag: String,
    /// `a=ice-pwd`.
    pub pwd: String,
}

/// An SDES `a=crypto` attribute: the tag, suite name, and master key/salt (hex-encoded, to keep the
/// snapshot a plain string-and-number document).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoSnapshot {
    /// The crypto tag (`a=crypto:<tag>`).
    pub tag: u32,
    /// The IANA suite name (e.g. `AES_CM_128_HMAC_SHA1_80`).
    pub suite: String,
    /// 16-byte master key, hex.
    pub master_key_hex: String,
    /// 14-byte master salt, hex.
    pub master_salt_hex: String,
    /// The key's MKI (RFC 3711 §3.1), when its key-param signalled one. Every packet under the key
    /// carries it, so a standby restored without it could not authenticate the peer's stream.
    /// Absent from checkpoints written before it existed, which is exactly `None`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mki: Option<MkiSnapshot>,
}

/// A master key identifier: the integer and the field length it is carried in, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct MkiSnapshot {
    /// The MKI value.
    pub value: u64,
    /// The MKI field length on the wire, in bytes (1..=128).
    pub length: usize,
}

/// A negotiated codec (mirror of `siphon_rtp_codec::factory::CodecSpec`'s wire-relevant fields).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CodecSnapshot {
    /// RTP payload type.
    pub payload_type: u8,
    /// `a=rtpmap` encoding name.
    pub encoding_name: String,
    /// RTP clock / sample rate (Hz).
    pub clock_rate_hz: u32,
    /// Channel count.
    pub channels: u8,
    /// Packetization time (ms).
    pub ptime_ms: u8,
    /// Egress encode mode for a variable-rate codec (AMR-WB `mode-set`), preserved so a restored
    /// transcode call re-encodes at the same rate. `None` = the codec default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub encode_mode: Option<u8>,
    /// The full negotiated AMR `mode-set` (RFC 4867 §8.1), preserved so a restored call still clamps
    /// per-frame CMR adaptation into the set the peer permitted (without it the restored encoder
    /// would be free to answer a CMR with a mode the peer disallowed). Empty when unconstrained.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_modes: Vec<u8>,
    /// The negotiated RFC 4867 `a=fmtp` parameters of an AMR or AMR-WB leg, preserved so a restored
    /// call keeps its payload format (a bandwidth-efficient stream restored as octet-aligned is
    /// noise to the peer) and its mode change restrictions. `None` for every other codec, and for
    /// an AMR leg whose peer declared nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amr: Option<AmrSnapshot>,
    /// The negotiated RFC 7587 Opus `a=fmtp` parameters, preserved so a restored Opus leg keeps the
    /// channel layout, packetization ceiling, and rate-control/FEC/DTX limits it negotiated. `None`
    /// for a non-Opus codec, and for an Opus leg whose peer declared nothing (the RFC defaults apply).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub opus: Option<OpusSnapshot>,
    /// The negotiated `audio/EVS` `a=fmtp` parameters (3GPP TS 26.445 A.3), preserved so a restored
    /// leg keeps reading its payloads in the format the peer negotiated (`hf-only`) and decoding at
    /// the bandwidth it sends. `None` for a non-EVS codec, and for an EVS leg whose peer declared
    /// nothing (the registration's defaults apply).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evs: Option<EvsSnapshot>,
}

/// The `audio/EVS` `a=fmtp` parameters of a leg (mirror of `siphon_rtp_codec::factory::EvsParams`,
/// which is serde-free): the parameter list in the registration's own syntax, which is the one form
/// every parameter has, plus the mark for a list the registration does not permit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvsSnapshot {
    /// The parameters as an `a=fmtp` body (`hf-only=1;bw=nb-swb`).
    pub fmtp: String,
    /// A parameter had a value the registration does not permit: the leg is relayed and never
    /// decoded, and that is still so after a restore.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub malformed: bool,
}

/// The RFC 7587 §6.1 Opus `a=fmtp` parameters (mirror of `siphon_rtp_codec::factory::OpusParams`,
/// which is serde-free — the codec crate carries no serialization dependency).
///
/// Every field is `#[serde(default)]` and skipped when it holds its RFC 7587 default, so a snapshot
/// of a plain Opus leg stays compact and a snapshot written by an older node still restores.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpusSnapshot {
    /// `maxaveragebitrate` in bit/s (RFC 7587 §6.1); `None` = unstated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_average_bitrate: Option<u32>,
    /// `maxplaybackrate` in Hz; RFC default 48000.
    #[serde(default = "default_opus_playback_rate_hz")]
    pub max_playback_rate_hz: u32,
    /// `maxptime` in ms; RFC default 120.
    #[serde(default = "default_opus_max_ptime_ms")]
    pub max_ptime_ms: u8,
    /// `stereo` — the peer can render stereo (RFC default 0).
    #[serde(default, skip_serializing_if = "is_false")]
    pub stereo: bool,
    /// `sprop-stereo` — the peer sends stereo (RFC default 0).
    #[serde(default, skip_serializing_if = "is_false")]
    pub sprop_stereo: bool,
    /// `cbr` — constant bitrate requested (RFC default 0).
    #[serde(default, skip_serializing_if = "is_false")]
    pub cbr: bool,
    /// `useinbandfec` — the peer's decoder uses in-band FEC (RFC default 0).
    #[serde(default, skip_serializing_if = "is_false")]
    pub use_inband_fec: bool,
    /// `usedtx` — the peer accepts DTX (RFC default 0).
    #[serde(default, skip_serializing_if = "is_false")]
    pub use_dtx: bool,
}

/// RFC 7587 §6.1 `maxplaybackrate` default, for the serde `default` of a missing field.
fn default_opus_playback_rate_hz() -> u32 {
    siphon_rtp_codec::factory::OpusParams::default().max_playback_rate_hz
}

/// RFC 7587 §6.1 `maxptime` default, for the serde `default` of a missing field.
fn default_opus_max_ptime_ms() -> u8 {
    siphon_rtp_codec::factory::OpusParams::default().max_ptime_ms
}

/// `skip_serializing_if` predicate for a flag at its RFC 7587 default (off).
fn is_false(flag: &bool) -> bool {
    !*flag
}

/// Which of a call's four possible endpoints a rule refers to — the node-independent stand-in for a
/// datapath `EndpointId`, since the ids are re-allocated on restore.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointRole {
    /// Near leg's RTP endpoint.
    NearRtp,
    /// Near leg's RTCP endpoint.
    NearRtcp,
    /// Far leg's RTP endpoint.
    FarRtp,
    /// Far leg's RTCP endpoint.
    FarRtcp,
    /// Near leg's MCPTT floor endpoint.
    NearFloor,
    /// Far leg's MCPTT floor endpoint.
    FarFloor,
    /// Near leg's anchored video RTP endpoint.
    NearVideo,
    /// Far leg's anchored video RTP endpoint.
    FarVideo,
    /// Near leg's anchored video RTCP endpoint.
    NearVideoRtcp,
    /// Far leg's anchored video RTCP endpoint.
    FarVideoRtcp,
}

/// A portable forward rule: which endpoint it is installed on, which it forwards to, and the
/// destination / source-gate / latch policy (mirror of `siphon_rtp_datapath::ForwardRule`, with the
/// two endpoint ids replaced by roles).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FlowSnapshot {
    /// The endpoint the rule is installed on (its ingress is gated + forwarded).
    pub installed_on: EndpointRole,
    /// The endpoint datagrams are transmitted from (facing the forwarded-to party).
    pub out: EndpointRole,
    /// The configured destination address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out_dst: Option<SocketAddr>,
    /// The source-address gate (RTPBleed defence).
    pub accepted_source: SourceFilterSnapshot,
    /// The latch lifecycle.
    pub latch: LatchSnapshot,
    /// RTCP admitted by the backend is handed up to userspace (a call with a floor stream reads
    /// the APP packets of its audio RTCP). Absent means off.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub rtcp_to_userspace: bool,
}

/// Mirror of `siphon_rtp_datapath::SourceFilter`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SourceFilterSnapshot {
    /// Only this exact IP may send.
    Exact(IpAddr),
    /// Any IP inside this CIDR block.
    Subnet(IpAddr, u8),
    /// Accept any source (opt-in symmetric-NAT posture).
    Any,
    /// Accept no source (an `asymmetric` leg whose peer address is not known yet).
    Closed,
}

/// Mirror of `siphon_rtp_datapath::LatchPolicy`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LatchSnapshot {
    /// Never latch.
    Off,
    /// Latch only signalled-source packets, SSRC-gated re-latch (the default).
    SignalledOnly,
    /// Latch the first source (symmetric NAT).
    Symmetric,
}

/// The secure (SDES-SRTP bridge) state a standby needs to rebuild an `Srtp` call: the peer's SDES key
/// (the engine's own is [`CallSnapshot::far_local_crypto`]), the leg's SRTP rollover, and the bridge
/// flow plans. Present only for a secure call.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecureSnapshot {
    /// The peer's answered SDES key (keys the inbound/decrypt contexts on rebuild).
    pub far_remote_crypto: CryptoSnapshot,
    /// The secure leg's non-recoverable SRTP rollover (RFC 3711 §3.3.1 / §3.4).
    pub rollover: SecureLegRolloverSnapshot,
    /// The bridge flows (one per redirected endpoint) to reinstall on the standby.
    pub bridge_flows: Vec<BridgeFlowSnapshot>,
}

/// Portable mirror of `siphon_rtp_srtp::leg::SecureLegRollover`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecureLegRolloverSnapshot {
    /// Per-SSRC rollover of the inbound (from-peer) SRTP context.
    #[serde(default)]
    pub inbound_rtp: Vec<StreamRolloverSnapshot>,
    /// Per-SSRC rollover of the outbound (to-peer) SRTP context.
    #[serde(default)]
    pub outbound_rtp: Vec<StreamRolloverSnapshot>,
    /// The outbound SRTCP index to continue from.
    pub outbound_rtcp_index: u32,
}

/// Portable mirror of `siphon_rtp_codec::factory::AmrParams` (RFC 4867 §8.1), each parameter as
/// the peer wrote it and absent when it wrote none.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct AmrSnapshot {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub octet_align: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crc: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub robust_sorting: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub interleaving: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode_change_period: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode_change_capability: Option<u8>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode_change_neighbor: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub max_red: Option<u16>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub malformed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub mode_request: Option<u8>,
}

/// Portable mirror of `siphon_rtp_srtp::StreamRollover` (per-SSRC ROC + rollover anchor).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamRolloverSnapshot {
    /// The stream SSRC.
    pub ssrc: u32,
    /// The 32-bit SRTP rollover counter.
    pub roc: u32,
    /// The highest RTP sequence seen (rollover anchor), if any.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub highest_seq: Option<u16>,
}

/// A secure bridge flow: which endpoint role handles ingress, the crypto op, the source-gate, and
/// the peer-facing endpoint + destination. Mirror of the engine's `BridgeFlowPlan` with roles for ids.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeFlowSnapshot {
    /// The redirected endpoint this flow crypts ingress for.
    pub endpoint: EndpointRole,
    /// Encrypt (plain→secure) or decrypt (secure→plain).
    pub op: BridgeOpSnapshot,
    /// The signalled-source gate (RTPBleed defence).
    pub accepted_source: SourceFilterSnapshot,
    /// The peer-facing endpoint the transformed datagram is transmitted from.
    pub out: EndpointRole,
    /// The peer's negotiated destination address.
    pub out_dst: SocketAddr,
}

/// Mirror of the engine's `srtp_bridge::BridgeOp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BridgeOpSnapshot {
    /// Plain ingress → encrypt for the secure peer.
    Encrypt,
    /// Secure ingress → decrypt for the plain peer.
    Decrypt,
}

impl CallSnapshot {
    /// Serialize to the opaque JSON blob carried by the `checkpoint` control result.
    pub fn to_json(&self) -> Result<String, serde_json::Error> {
        serde_json::to_string(self)
    }

    /// Parse a blob produced by [`Self::to_json`], rejecting an unknown [`version`](Self::version).
    ///
    /// The version has to be the one its scope calls for: [`SNAPSHOT_VERSION_SCOPED`] with a scope,
    /// [`SNAPSHOT_VERSION`] without.
    pub fn from_json(blob: &str) -> Result<Self, SnapshotError> {
        let snapshot: Self = serde_json::from_str(blob)?;
        let expected = snapshot.expected_version();
        if snapshot.version != expected {
            return Err(SnapshotError::Version {
                found: snapshot.version,
                expected,
            });
        }
        Ok(snapshot)
    }

    /// Whether either party of the call has an anchored video stream in this record.
    #[must_use]
    pub fn has_video(&self) -> bool {
        self.near.video.is_some() || self.far.video.is_some()
    }

    /// The version this record must carry: [`SNAPSHOT_VERSION_VIDEO`] with an anchored video stream,
    /// else the one its scope and floor stream call for ([`Self::version_for`]).
    #[must_use]
    pub fn expected_version(&self) -> u16 {
        if self.split_isolated {
            SNAPSHOT_VERSION_SPLIT
        } else if self
            .video
            .as_ref()
            .is_some_and(|video| video.secure.is_some())
        {
            SNAPSHOT_VERSION_VIDEO_SECURE
        } else if self.has_video() {
            SNAPSHOT_VERSION_VIDEO
        } else {
            Self::version_for(self.scope.as_deref(), self.floor_format())
        }
    }

    /// Whether either party of the call has a floor stream in this record.
    #[must_use]
    pub fn has_floor(&self) -> bool {
        self.near.floor.is_some() || self.far.floor.is_some()
    }

    /// The control format of the call's floor stream in this record: MCVideo when either party's
    /// stream is MCVideo, MCPTT when there is a floor stream that is not, `None` without one.
    #[must_use]
    pub fn floor_format(&self) -> Option<ControlFormat> {
        let formats = [&self.near.floor, &self.far.floor]
            .into_iter()
            .flatten()
            .map(|floor| floor.format);
        formats.reduce(|kept, format| {
            if format == ControlFormat::Mcvideo {
                format
            } else {
                kept
            }
        })
    }

    /// The format version a snapshot of a call in `scope` carries, by the control format of its
    /// floor stream (`None` without one).
    #[must_use]
    pub fn version_for(scope: Option<&str>, floor: Option<ControlFormat>) -> u16 {
        match (scope, floor) {
            (Some(_), Some(ControlFormat::Mcvideo)) => SNAPSHOT_VERSION_SCOPED_VIDEO_FLOOR,
            (Some(_), Some(ControlFormat::Mcptt)) => SNAPSHOT_VERSION_SCOPED_FLOOR,
            (Some(_), None) => SNAPSHOT_VERSION_SCOPED,
            (None, Some(ControlFormat::Mcvideo)) => SNAPSHOT_VERSION_VIDEO_FLOOR,
            (None, Some(ControlFormat::Mcptt)) => SNAPSHOT_VERSION_FLOOR,
            (None, None) => SNAPSHOT_VERSION,
        }
    }
}

/// Failure parsing a [`CallSnapshot`] blob.
#[derive(Debug, thiserror::Error)]
pub enum SnapshotError {
    /// The blob is not valid JSON / does not match the schema.
    #[error("invalid snapshot: {0}")]
    Json(#[from] serde_json::Error),
    /// The blob's format version is not the one this build understands.
    #[error("snapshot version {found} is not supported (this build expects {expected})")]
    Version {
        /// The version found in the blob.
        found: u16,
        /// The version this build produces/consumes.
        expected: u16,
    },
}

/// Hex-encode bytes (lowercase), for the SDES key material in a [`CryptoSnapshot`].
#[must_use]
pub fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Decode a lowercase/uppercase hex string, or `None` on an odd length or any byte that is not an
/// ASCII hex digit. It reads bytes and never slices the `str`: input is hostile (a restore blob), and
/// slicing at a byte offset panics inside a multi-byte character. `u8::from_str_radix` is not used
/// either, since it accepts a leading `+`.
#[must_use]
pub fn from_hex(text: &str) -> Option<Vec<u8>> {
    let bytes = text.as_bytes();
    if !bytes.len().is_multiple_of(2) {
        return None;
    }
    let digit = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    };
    // The length is even, so the remainder of the split into pairs is empty.
    bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|[high, low]| Some(digit(*high)? << 4 | digit(*low)?))
        .collect()
}

#[cfg(test)]
mod tests {
    #[test]
    fn from_hex_decodes_ascii_hex_and_rejects_everything_else_without_panicking() {
        assert_eq!(from_hex(""), Some(Vec::new()));
        assert_eq!(from_hex("00ff7F"), Some(vec![0x00, 0xFF, 0x7F]));
        assert_eq!(from_hex("aBcD"), Some(vec![0xAB, 0xCD]), "mixed case");
        assert_eq!(from_hex("abc"), None, "odd length");
        assert_eq!(from_hex("zz"), None);
        assert_eq!(
            from_hex("+f"),
            None,
            "from_str_radix would take a plus sign"
        );
        assert_eq!(from_hex("-f"), None);
        assert_eq!(from_hex(" f"), None);
        // Multi-byte characters: even byte length, boundaries inside a character.
        for hostile in [
            "\u{1F4A3}",
            "a\u{e9}b",
            "\u{e9}\u{e9}",
            "00\u{1F4A3}00",
            "\u{0}\u{0}",
        ] {
            assert_eq!(from_hex(hostile), None, "{hostile:?}");
        }
        // Every two-byte pair, including all non-ASCII leading bytes, never panics.
        for first in 0u8..=255 {
            for second in 0u8..=255 {
                if let Ok(text) = std::str::from_utf8(&[first, second]) {
                    let expected = text
                        .chars()
                        .all(|character| character.is_ascii_hexdigit())
                        .then(|| u8::from_str_radix(text, 16).ok())
                        .flatten();
                    assert_eq!(from_hex(text), expected.map(|byte| vec![byte]));
                }
            }
        }
    }

    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn a_join_marker_is_optional_and_keeps_the_version() {
        use siphon_rtp_proto::{TakeoverParty, WsBridgeMode};
        let mut snapshot = sample();
        let plain = snapshot.to_json().expect("json");
        assert!(!plain.contains("ws_join"), "no marker, no key: {plain}");
        snapshot.ws_join = Some(JoinMarker {
            mode: WsBridgeMode::Whisper,
            whisper_to: Some(TakeoverParty::Answerer),
        });
        let blob = snapshot.to_json().expect("json");
        assert!(
            blob.contains(r#""ws_join":{"mode":"whisper","whisper_to":"answerer"}"#),
            "{blob}"
        );
        assert_eq!(snapshot.expected_version(), SNAPSHOT_VERSION);
        assert_eq!(CallSnapshot::from_json(&blob).expect("parses"), snapshot);
        // A snapshot written before the marker existed restores with none.
        assert_eq!(
            CallSnapshot::from_json(&plain).expect("parses").ws_join,
            None
        );
        snapshot.ws_join = Some(JoinMarker {
            mode: WsBridgeMode::Join,
            whisper_to: None,
        });
        assert!(snapshot
            .to_json()
            .expect("json")
            .contains(r#""ws_join":{"mode":"join"}"#));
    }

    #[test]
    fn a_snapshot_of_a_split_call_has_its_own_version_and_round_trips() {
        let mut snapshot = sample();
        assert!(!snapshot.to_json().expect("json").contains("split_isolated"));
        snapshot.split_isolated = true;
        assert_eq!(snapshot.expected_version(), SNAPSHOT_VERSION_SPLIT);
        snapshot.version = SNAPSHOT_VERSION_SPLIT;
        let blob = snapshot.to_json().expect("serialises");
        assert!(blob.contains("\"split_isolated\":true"));
        assert_eq!(CallSnapshot::from_json(&blob).expect("parses"), snapshot);
        // A standby that does not know splits reads another version and refuses it; this one
        // refuses the flag under any other.
        snapshot.version = SNAPSHOT_VERSION;
        assert!(CallSnapshot::from_json(&snapshot.to_json().expect("json")).is_err());
    }

    #[test]
    fn a_payload_type_map_is_carried_and_an_empty_one_is_not_written() {
        let mut snapshot = sample();
        let blob = snapshot.to_json().expect("serialises");
        assert!(
            !blob.contains("payload_type_map"),
            "a call that translates nothing keeps the blob it always had: {blob}"
        );
        snapshot.payload_type_map = PayloadTypeMapSnapshot {
            from_near: vec![(101, 96)],
            from_far: vec![(96, 101)],
        };
        let blob = snapshot.to_json().expect("serialises");
        assert!(
            blob.contains(r#""payload_type_map":{"from_near":[[101,96]],"from_far":[[96,101]]}"#)
        );
        assert_eq!(CallSnapshot::from_json(&blob).expect("parses"), snapshot);
    }

    #[test]
    fn a_snapshot_written_before_the_payload_type_map_restores_with_none() {
        let blob = sample().to_json().expect("serialises");
        let parsed = CallSnapshot::from_json(&blob).expect("parses");
        assert!(parsed.payload_type_map.is_empty());
    }

    fn sample() -> CallSnapshot {
        CallSnapshot {
            version: SNAPSHOT_VERSION,
            call_id: "call-abc@host".into(),
            video: None,
            scope: None,
            from_tag: "alice-tag".into(),
            to_tag: Some("bob-tag".into()),
            pipeline: PipelineSnapshot::Passthrough,
            fax_passthrough: false,
            asymmetric_near: false,
            asymmetric_far: false,
            split_isolated: false,
            ws_join: None,
            near_sip_call_id: Some("a84b4c76e66710@pc33.example.com".into()),
            far_sip_call_id: None,
            ice: Some(IceSnapshot {
                ufrag: "ufrag".into(),
                pwd: "password".into(),
            }),
            far_local_crypto: Some(CryptoSnapshot {
                tag: 1,
                suite: "AES_CM_128_HMAC_SHA1_80".into(),
                master_key_hex: to_hex(&[0x11; 16]),
                master_salt_hex: to_hex(&[0x22; 14]),
                mki: None,
            }),
            near_codec: Some(CodecSnapshot {
                payload_type: 0,
                encoding_name: "PCMU".into(),
                clock_rate_hz: 8000,
                channels: 1,
                ptime_ms: 20,
                encode_mode: None,
                allowed_modes: Vec::new(),
                amr: None,
                opus: None,
                evs: None,
            }),
            far_codec: None,
            near_telephone_event: Some(101),
            near_telephone_event_clock_rate_hz: Some(8000),
            payload_type_map: PayloadTypeMapSnapshot::default(),
            near: LegSnapshot {
                rtp_local: "203.0.113.10:30000".parse().unwrap(),
                rtcp_local: Some("203.0.113.10:30001".parse().unwrap()),
                remote_rtp: Some("198.51.100.1:5000".parse().unwrap()),
                remote_rtcp: Some("198.51.100.1:5001".parse().unwrap()),
                advertised_ip: None,
                floor: None,
                video: None,
            },
            far: LegSnapshot {
                rtp_local: "203.0.113.10:30002".parse().unwrap(),
                rtcp_local: None,
                remote_rtp: Some("192.0.2.1:7000".parse().unwrap()),
                remote_rtcp: None,
                advertised_ip: None,
                floor: None,
                video: None,
            },
            flows: vec![FlowSnapshot {
                installed_on: EndpointRole::NearRtp,
                out: EndpointRole::FarRtp,
                out_dst: Some("192.0.2.1:7000".parse().unwrap()),
                accepted_source: SourceFilterSnapshot::Exact(IpAddr::V4(Ipv4Addr::new(
                    198, 51, 100, 1,
                ))),
                latch: LatchSnapshot::SignalledOnly,
                rtcp_to_userspace: false,
            }],
            secure: Some(SecureSnapshot {
                far_remote_crypto: CryptoSnapshot {
                    tag: 1,
                    suite: "AES_CM_128_HMAC_SHA1_80".into(),
                    master_key_hex: to_hex(&[0x33; 16]),
                    master_salt_hex: to_hex(&[0x44; 14]),
                    mki: Some(MkiSnapshot {
                        value: 1,
                        length: 1,
                    }),
                },
                rollover: SecureLegRolloverSnapshot {
                    inbound_rtp: vec![StreamRolloverSnapshot {
                        ssrc: 0xDEAD_BEEF,
                        roc: 3,
                        highest_seq: Some(42),
                    }],
                    outbound_rtp: vec![StreamRolloverSnapshot {
                        ssrc: 0x0A0A_0A0A,
                        roc: 1,
                        highest_seq: Some(7),
                    }],
                    outbound_rtcp_index: 9,
                },
                bridge_flows: vec![BridgeFlowSnapshot {
                    endpoint: EndpointRole::NearRtp,
                    op: BridgeOpSnapshot::Encrypt,
                    accepted_source: SourceFilterSnapshot::Exact(IpAddr::V4(Ipv4Addr::new(
                        198, 51, 100, 1,
                    ))),
                    out: EndpointRole::FarRtp,
                    out_dst: "192.0.2.1:7000".parse().unwrap(),
                }],
            }),
        }
    }

    #[test]
    fn snapshot_round_trips_through_json() {
        let snapshot = sample();
        let blob = snapshot.to_json().expect("serialize");
        let back = CallSnapshot::from_json(&blob).expect("deserialize");
        assert_eq!(snapshot, back);
    }

    #[test]
    fn a_snapshot_without_a_telephone_event_clock_rate_still_restores() {
        // Written by a node that predates the field: absent, and the restore reads it as 8 kHz.
        let mut value = serde_json::to_value(sample()).expect("serialize");
        let fields = value.as_object_mut().expect("an object");
        assert_eq!(
            fields.remove("near_telephone_event_clock_rate_hz"),
            Some(serde_json::json!(8000))
        );
        let older: CallSnapshot = serde_json::from_value(value).expect("deserialize");
        assert_eq!(older.near_telephone_event, Some(101));
        assert_eq!(older.near_telephone_event_clock_rate_hz, None);
    }

    #[test]
    fn leg_snapshot_advertised_ip_round_trips_and_defaults_to_none() {
        // A named-interface call records its advertised IP; the field round-trips through JSON.
        let mut snapshot = sample();
        snapshot.near.advertised_ip = Some("203.0.113.99".parse().unwrap());
        let back =
            CallSnapshot::from_json(&snapshot.to_json().expect("serialize")).expect("deserialize");
        assert_eq!(
            back.near.advertised_ip,
            Some("203.0.113.99".parse().unwrap())
        );
        assert_eq!(
            back.far.advertised_ip, None,
            "unset far advertised stays None"
        );

        // A pre-interface blob (no `advertised_ip` key on the leg) deserializes to `None` (serde
        // default), so an older primary's checkpoint restores on a new standby.
        let blob = snapshot.to_json().expect("serialize");
        let stripped = blob.replace(",\"advertised_ip\":\"203.0.113.99\"", "");
        let back = CallSnapshot::from_json(&stripped).expect("legacy blob deserializes");
        assert_eq!(back.near.advertised_ip, None);
    }

    #[test]
    fn an_unscoped_snapshot_has_no_scope_key_and_keeps_its_version() {
        let blob = sample().to_json().expect("serialize");
        assert!(
            blob.starts_with(r#"{"version":2,"call_id":"call-abc@host","from_tag":"alice-tag","#),
            "{blob}"
        );
        assert!(!blob.contains("scope"));
    }

    #[test]
    fn a_scoped_snapshot_carries_its_scope_under_its_own_version() {
        let mut snapshot = sample();
        snapshot.scope = Some("bgcf".into());
        snapshot.version = CallSnapshot::version_for(snapshot.scope.as_deref(), None);
        let blob = snapshot.to_json().expect("serialize");
        assert!(
            blob.starts_with(r#"{"version":3,"call_id":"call-abc@host","scope":"bgcf","#),
            "{blob}"
        );
        assert_eq!(CallSnapshot::from_json(&blob).expect("parse"), snapshot);
    }

    /// What a standby from before scopes does with a scoped blob: its only accepted version is
    /// [`SNAPSHOT_VERSION`], so it refuses rather than restoring the call unscoped.
    fn floor_leg() -> FloorSnapshot {
        FloorSnapshot {
            local: "203.0.113.10:30010".parse().unwrap(),
            remote: Some("198.51.100.1:5010".parse().unwrap()),
            accepted_source: SourceFilterSnapshot::Any,
            destination: "198.51.100.1:5010".parse().unwrap(),
            latched: Some("198.51.100.1:5010".parse().unwrap()),
            ssrc: 0x1234_5678,
            fmtp: Some("mc_granted".into()),
            format: siphon_rtp_proto::ControlFormat::Mcptt,
            keys: vec![FloorKeySnapshot {
                mki: 9,
                master_key_hex: to_hex(&[0x55; 16]),
                master_salt_hex: to_hex(&[0x66; 14]),
            }],
            send_index: 12,
            received: vec![FloorReceivedSnapshot { mki: 9, index: 4 }],
        }
    }

    #[test]
    fn a_snapshot_without_a_floor_stream_has_no_floor_field_and_its_old_version() {
        let blob = sample().to_json().expect("serialize");
        assert!(!blob.contains("floor"), "{blob}");
        assert!(!blob.contains("rtcp_to_userspace"), "{blob}");
        // An old blob, written before the field existed, parses with no floor.
        let parsed = CallSnapshot::from_json(&blob).expect("parse");
        assert!(!parsed.has_floor());
    }

    #[test]
    fn the_control_format_is_omitted_for_mcptt_and_read_back_as_mcptt_from_an_old_blob() {
        use siphon_rtp_proto::ControlFormat;
        let mut leg = floor_leg();
        let plain = serde_json::to_string(&leg).expect("serialize");
        assert!(!plain.contains("format"), "{plain}");
        // A checkpoint written before MCVideo existed has no `format`: it is MCPTT.
        let old: FloorSnapshot = serde_json::from_str(&plain).expect("old blob");
        assert_eq!(old.format, ControlFormat::Mcptt);
        leg.format = ControlFormat::Mcvideo;
        let video = serde_json::to_string(&leg).expect("serialize");
        assert!(video.contains(r#""format":"MCVideo""#), "{video}");
        let back: FloorSnapshot = serde_json::from_str(&video).expect("parse");
        assert_eq!(back, leg);
    }

    #[test]
    fn a_floor_snapshot_round_trips_under_its_own_version() {
        let mut snapshot = sample();
        snapshot.near.floor = Some(floor_leg());
        snapshot.version = CallSnapshot::version_for(None, snapshot.floor_format());
        assert_eq!(snapshot.version, SNAPSHOT_VERSION_FLOOR);
        let blob = snapshot.to_json().expect("serialize");
        assert_eq!(CallSnapshot::from_json(&blob).expect("parse"), snapshot);
        snapshot.scope = Some("bgcf".into());
        snapshot.version =
            CallSnapshot::version_for(snapshot.scope.as_deref(), snapshot.floor_format());
        assert_eq!(snapshot.version, SNAPSHOT_VERSION_SCOPED_FLOOR);
        let blob = snapshot.to_json().expect("serialize");
        assert_eq!(CallSnapshot::from_json(&blob).expect("parse"), snapshot);
    }

    /// A standby from before floor streams were checkpointed reads [`SNAPSHOT_VERSION`] only, so it
    /// refuses a floor blob instead of restoring the call without its floor stream; and this build
    /// refuses a floor blob that claims the old version.
    #[test]
    fn a_floor_snapshot_is_not_readable_at_the_version_without_floor() {
        let mut snapshot = sample();
        snapshot.near.floor = Some(floor_leg());
        let blob = snapshot.to_json().expect("serialize");
        assert!(matches!(
            CallSnapshot::from_json(&blob).expect_err("a floor stream needs its version"),
            SnapshotError::Version {
                found: SNAPSHOT_VERSION,
                expected: SNAPSHOT_VERSION_FLOOR
            }
        ));
    }

    #[test]
    fn an_mcvideo_floor_snapshot_round_trips_under_its_own_version() {
        let mut snapshot = sample();
        let mut leg = floor_leg();
        leg.format = siphon_rtp_proto::ControlFormat::Mcvideo;
        snapshot.far.floor = Some(leg);
        snapshot.version = CallSnapshot::version_for(None, snapshot.floor_format());
        assert_eq!(snapshot.version, SNAPSHOT_VERSION_VIDEO_FLOOR);
        let blob = snapshot.to_json().expect("serialize");
        assert_eq!(CallSnapshot::from_json(&blob).expect("parse"), snapshot);
        snapshot.scope = Some("bgcf".into());
        snapshot.version =
            CallSnapshot::version_for(snapshot.scope.as_deref(), snapshot.floor_format());
        assert_eq!(snapshot.version, SNAPSHOT_VERSION_SCOPED_VIDEO_FLOOR);
        let blob = snapshot.to_json().expect("serialize");
        assert_eq!(CallSnapshot::from_json(&blob).expect("parse"), snapshot);
    }

    /// A standby from before MCVideo reads [`SNAPSHOT_VERSION_FLOOR`] for every floor call and would
    /// restore an MCVideo stream as MCPTT, re-offering the wrong token. Under its own version such a
    /// standby refuses the blob; and this build refuses an MCVideo blob that claims the MCPTT version.
    #[test]
    fn an_mcvideo_floor_snapshot_is_not_readable_at_the_mcptt_floor_version() {
        let mut snapshot = sample();
        let mut leg = floor_leg();
        leg.format = siphon_rtp_proto::ControlFormat::Mcvideo;
        snapshot.near.floor = Some(leg);
        snapshot.version = SNAPSHOT_VERSION_FLOOR;
        let blob = snapshot.to_json().expect("serialize");
        assert!(matches!(
            CallSnapshot::from_json(&blob).expect_err("an MCVideo stream needs its version"),
            SnapshotError::Version {
                found: SNAPSHOT_VERSION_FLOOR,
                expected: SNAPSHOT_VERSION_VIDEO_FLOOR
            }
        ));
    }

    #[test]
    fn a_floor_key_never_prints_its_material() {
        let text = format!("{:?}", floor_leg());
        assert!(!text.contains("5555"), "{text}");
        assert!(!text.contains("6666"), "{text}");
    }

    #[test]
    fn a_scoped_snapshot_is_not_readable_at_the_unscoped_version() {
        let mut snapshot = sample();
        snapshot.scope = Some("bgcf".into());
        let blob = snapshot.to_json().expect("serialize");
        assert!(matches!(
            CallSnapshot::from_json(&blob).expect_err("a scope needs its version"),
            SnapshotError::Version {
                found: SNAPSHOT_VERSION,
                expected: SNAPSHOT_VERSION_SCOPED
            }
        ));
        let mut unscoped = sample();
        unscoped.version = SNAPSHOT_VERSION_SCOPED;
        let blob = unscoped.to_json().expect("serialize");
        assert!(CallSnapshot::from_json(&blob).is_err());
    }

    #[test]
    fn from_json_rejects_an_unknown_version() {
        let mut snapshot = sample();
        snapshot.version = SNAPSHOT_VERSION_SCOPED + 1;
        let blob = snapshot.to_json().expect("serialize");
        let error = CallSnapshot::from_json(&blob).expect_err("version mismatch must error");
        assert!(matches!(error, SnapshotError::Version { .. }));
    }

    #[test]
    fn from_json_rejects_malformed_blob() {
        assert!(matches!(
            CallSnapshot::from_json("{not json"),
            Err(SnapshotError::Json(_))
        ));
    }

    #[test]
    fn hex_round_trips_and_rejects_bad_input() {
        let bytes = [0x00, 0x11, 0xAB, 0xFF];
        assert_eq!(from_hex(&to_hex(&bytes)), Some(bytes.to_vec()));
        assert_eq!(from_hex("abc"), None, "odd length");
        assert_eq!(from_hex("zz"), None, "non-hex digit");
    }

    #[test]
    fn a_crypto_snapshot_written_before_the_mki_existed_restores_without_one() {
        let older = r#"{"tag":2,"suite":"AES_CM_128_HMAC_SHA1_80","master_key_hex":"00","master_salt_hex":"00"}"#;
        let crypto: CryptoSnapshot = serde_json::from_str(older).expect("an older checkpoint");
        assert_eq!(crypto.mki, None);
        let rendered = serde_json::to_string(&crypto).expect("serialise");
        assert!(
            !rendered.contains("mki"),
            "and a key without one writes nothing new: {rendered}"
        );
    }

    /// A call with an anchored video stream is written under its own version: a standby from before
    /// anchored video ignores the keys it does not know and would drop the picture silently.
    #[test]
    fn a_call_with_anchored_video_carries_its_own_version_and_an_older_standby_refuses_it() {
        let mut snapshot = sample();
        snapshot.near.video = Some(VideoSnapshot {
            rtp_local: SocketAddr::from((Ipv4Addr::LOCALHOST, 40_010)),
            rtcp_local: None,
            remote_rtp: None,
            remote_rtcp: None,
        });
        assert_eq!(snapshot.expected_version(), SNAPSHOT_VERSION_VIDEO);
        snapshot.version = SNAPSHOT_VERSION;
        let blob = snapshot.to_json().expect("serializes");
        assert!(matches!(
            CallSnapshot::from_json(&blob),
            Err(SnapshotError::Version {
                found: SNAPSHOT_VERSION,
                expected: SNAPSHOT_VERSION_VIDEO
            })
        ));
        snapshot.version = SNAPSHOT_VERSION_VIDEO;
        let blob = snapshot.to_json().expect("serializes");
        assert_eq!(CallSnapshot::from_json(&blob).expect("parses"), snapshot);
        // A call without video keeps the bytes it always had.
        assert!(!sample().to_json().expect("serializes").contains("video"));
    }
}
