//! siphon-rtp control protocol — the wire contract between SIPhon and `siphon-rtp-engine`.
//!
//! This crate is shared by both ends (SIPhon depends on it directly), so the types here
//! *are* the contract. The native transport is length-prefixed JSON over a persistent TCP
//! connection: each frame is a big-endian `u32` byte length followed by a JSON body.
//!
//! Request/response are correlated by [`Request::id`]; asynchronous [`Event`]s are
//! server-initiated and carry no id. The verb set and session keying
//! (`call_id` / `from_tag` / `to_tag`) mirror the rtpengine NG semantics SIPhon already
//! speaks — only the encoding (JSON, not bencode) differs.
//!
//! # Forward compatibility
//!
//! The **JSON wire** is additive by construction: every optional field is
//! `Option` + `skip_serializing_if`, so a field a peer does not know is simply absent, and an
//! [`Event`] tag a consumer does not know decodes to [`Event::Unknown`] rather than failing the
//! frame. A newer engine and an older controller interoperate on the wire.
//!
//! The **Rust API** needs its own answer, because a `match` in a downstream crate stops compiling
//! the moment an enum here grows a variant. The rule this crate applies:
//!
//! * Types the engine **emits** and a controller merely *observes* carry `#[non_exhaustive]` —
//!   [`Event`], [`CmdResult`], [`PlayEndReason`], [`WsTeeEndReason`], [`WsBridgeEndReason`],
//!   [`ProtoError`]. A variant a
//!   consumer has never heard of is genuinely ignorable ("some event happened", "the playback
//!   ended some other way"), so forcing every downstream `match` to be rewritten on every release
//!   buys nothing.
//! * The two types a controller **sends** that will keep growing — [`Command`] and
//!   [`PlayMediaSource`] — also carry it, so a controller library that inspects a verb still
//!   compiles against a newer engine. The engine's own dispatch answers an unhandled verb or
//!   source with a `CmdResult::Error` naming it; it never accepts one silently.
//! * The small **closed selector** sets a controller sends to *choose* engine behaviour are
//!   deliberately left exhaustive — [`WsTeeDirection`], [`WsVadEngine`], [`ConferenceRole`],
//!   [`BridgeDirection`]. Nothing sensible happens when a consumer ignores one of those: falling
//!   back to a default is exactly the silent downgrade the engine refuses elsewhere. Losing
//!   compilation on a new variant is the feature, and each attribute site says so again.
//!
//! What `#[non_exhaustive]` at the **enum** level does *not* buy: it does not make **adding a
//! field to an existing struct variant** additive. `Command::PlayMedia { .. }` gaining a field
//! still breaks external construction. Making *that* additive needs `#[non_exhaustive]` on each
//! variant, which would also stop other crates constructing them at all — including this
//! workspace's own tests — so it is deliberately not done.
//!
//! A doctest compiles as its own crate, so the two below are the property under test rather than a
//! description of it. Matching an emitted enum exhaustively from outside no longer builds:
//!
//! ```compile_fail,E0004
//! use siphon_rtp_proto::{Event, PlayEndReason};
//! fn played(event: &Event) -> bool {
//!     match event {
//!         Event::PlayFinished { reason, .. } => *reason == PlayEndReason::Completed,
//!         Event::Dtmf { .. } => false,
//!         Event::Text { .. } => false,
//!         Event::MediaTimeout { .. } => false,
//!         Event::ActiveSpeaker { .. } => false,
//!         Event::CallQuality { .. } => false,
//!         Event::CallSummary { .. } => false,
//!         Event::WsTeeStarted { .. } => false,
//!         Event::BeepDetected { .. } => false,
//!         Event::WsTeeEnded { .. } => false,
//!         Event::Unknown => false,
//!     }
//! }
//! ```
//!
//! Adding the wildcard arm is the whole migration, and it keeps building when the next variant
//! lands:
//!
//! ```
//! use siphon_rtp_proto::{Event, PlayEndReason};
//! fn played(event: &Event) -> bool {
//!     match event {
//!         Event::PlayFinished { reason, .. } => *reason == PlayEndReason::Completed,
//!         // Any other event — including one this build has never heard of — is not a completed
//!         // playback. Make the wildcard *do* something, or say why it correctly does nothing: a
//!         // silent catch-all is how a new variant becomes an invisible dropped notification.
//!         _ => false,
//!     }
//! }
//! assert!(!played(&Event::Unknown));
//! ```
#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};

/// Wire protocol version. Bumped on any breaking change to the message schema.
pub const PROTOCOL_VERSION: u32 = 1;

/// Hard ceiling on a single control frame (1 MiB). Guards against a corrupt length prefix.
/// A `play_media` blob is the only payload that approaches it — see [`MAX_PLAY_BLOB_LEN`].
pub const MAX_FRAME_LEN: usize = 1024 * 1024;

/// The largest [`PlayMediaSource::Blob`] that fits one control frame, in bytes of audio.
///
/// The blob travels as base64 (four characters per three bytes), and the rest of the frame — the
/// request id, the command, the call id and tags — is budgeted at 4 KiB, which a real request never
/// approaches. Audio longer than this should be played by `file` path or `http` URL.
pub const MAX_PLAY_BLOB_LEN: usize = (MAX_FRAME_LEN - 4096) / 4 * 3;

/// Longest [`Command::Authenticate::controller_id`] the engine accepts, in bytes.
///
/// A stable controller identity is a hostname or a pod name, so the bound is generous for every
/// real one. It exists because the engine retains a row per identity it is shown for as long as
/// that identity owns calls, and a control plane reachable without a secret would otherwise let a
/// peer choose how much the engine remembers.
pub const MAX_CONTROLLER_ID_LEN: usize = 128;

/// Longest [`ProfileFlags::sip_call_id`] the engine accepts, in bytes. RFC 3261 §8.1.1.4 sets no
/// bound; this one is far beyond any a UA generates, and exists because the engine keeps the value
/// for the life of the call.
pub const MAX_SIP_CALL_ID_LEN: usize = 256;

/// serde `default` for a `bool` field that should default to `true`.
fn default_true() -> bool {
    true
}

/// A control request from SIPhon to the engine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Request {
    /// Correlation id, echoed back in the matching [`Response`].
    pub id: u64,
    #[serde(flatten)]
    pub command: Command,
}

/// The control verbs. Internally tagged on `"command"`; a near-mechanical translation of
/// the rtpengine NG verb set SIPhon emits today.
///
/// `#[non_exhaustive]`: the verb set grows every release, and a controller library that inspects a
/// verb should keep compiling against a newer engine rather than break on a verb it will never
/// send. The engine's own dispatch keeps a wildcard arm that answers an unhandled verb with
/// `CmdResult::Error` naming it — refused visibly, never accepted silently.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "command", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Command {
    /// SDP offer (A→B). Allocates media ports, rewrites SDP, returns the rewritten SDP.
    ///
    /// With an `association` the named side of the call is a WebRTC app whose data-only call
    /// already runs and whose half rides its ICE session and DTLS association (see [`Association`]).
    /// Profile flags are read per half: on side `near` they describe the far party (a DTLS far party
    /// is not supported yet), on side `far` the offer faces the app and `rtcp-mux` is refused.
    Offer {
        call_id: String,
        from_tag: String,
        sdp: String,
        #[serde(default)]
        profile: ProfileFlags,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        association: Option<Association>,
    },
    /// SDP **re-offer** on a live call (a SIP re-INVITE, RFC 3264 §8): renegotiate *on the existing
    /// media ports* rather than replacing the call.
    ///
    /// The distinction from a repeated [`Command::Offer`] matters. An `Offer` on a live call-id
    /// *replaces* it — the old call is torn down and the replacement binds fresh ports, so the peer
    /// must be told a new address. A `Reoffer` keeps the ports, so the dialog continues uninterrupted.
    /// That is what a re-INVITE needs, and it is what an RFC 8445 §9 **ICE restart** is detected from:
    /// a re-offer whose `a=ice-ufrag`/`a=ice-pwd` differ from the current ones restarts ICE while
    /// media keeps flowing on the previously selected pair.
    ///
    /// Either party may re-offer: `from_tag` is the re-offering party's tag — the call's `from_tag` for
    /// the offerer (A), its `to_tag` for the answerer (B, once it has answered). Any other tag is an
    /// unknown call.
    ///
    /// Owner-only, like every verb that touches a live call. Returns the rewritten SDP for the
    /// **other** party, so it presents the ports facing that party, exactly as it last received them:
    /// for a re-offer from A, the far-leg endpoints (and keying, candidates and codec policy) the
    /// original offer gave B; for a re-offer from B, the near-leg endpoints the answer gave A. Fresh ICE
    /// credentials are presented when a restart was detected. A's answer to a re-offer from B is an
    /// [`Command::Answer`] with the tags reversed.
    Reoffer {
        call_id: String,
        from_tag: String,
        sdp: String,
        #[serde(default)]
        profile: ProfileFlags,
    },
    /// A **trickled** ICE candidate from a peer, arriving after its offer or answer (RFC 8838).
    ///
    /// Browsers trickle: they send an offer immediately and stream candidates as they are gathered,
    /// rather than holding the offer until gathering finishes. Each one is paired against our local
    /// candidates and checked promptly (as a triggered check), so a path that only becomes known
    /// late is still used — including one that arrives after every earlier pair has failed.
    ///
    /// `to_tag` selects the side: absent for the offerer's (near) leg, present for the answerer's
    /// (far) leg — the same keying [`Command::Answer`] uses. Owner-only.
    ///
    /// The engine does not trickle candidates of its own: it gathers to completion before it answers
    /// (see `a=end-of-candidates` in its SDP), so there are none to send afterwards. It advertises
    /// `a=ice-options:trickle ice2` because it *accepts* them, the half of RFC 8838 that
    /// matters against a browser.
    IceCandidate {
        call_id: String,
        from_tag: String,
        #[serde(default)]
        to_tag: Option<String>,
        /// The peer's `a=candidate:` lines, as they appeared in its signalling.
        #[serde(default)]
        candidates: Vec<String>,
        /// The peer signalled `a=end-of-candidates` — no more are coming.
        #[serde(default)]
        end_of_candidates: bool,
    },
    /// SDP answer (B→A). Completes negotiation; returns the rewritten SDP.
    ///
    /// A's answer to a [`Command::Reoffer`] from B is sent with the tags reversed — `from_tag` is B's,
    /// `to_tag` is A's — and is accepted only while that re-offer is outstanding. Its SDP is A's and is
    /// returned rewritten for B.
    ///
    /// On a call grown by [`Command::OfferFar`] it answers the far leg: the local pipeline stops, the
    /// caller and the far party are relayed (transcoded when they use different codecs), and the SDP
    /// returned is the caller's original `answer_local` answer, unchanged.
    ///
    /// On a call made by [`Command::OfferLocal`] it carries the caller's answer: the SDP returned is
    /// the engine's own offer, unchanged, and the call then runs as an `answer_local` one.
    ///
    /// The `association` of the offer it answers is stated again here, so a controller that
    /// restarts between the two still says which side is the app.
    Answer {
        call_id: String,
        from_tag: String,
        to_tag: String,
        sdp: String,
        #[serde(default)]
        profile: ProfileFlags,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        association: Option<Association>,
    },
    /// Single-leg UAS answer — the engine *is* the far side (IVR / echo / announcement). Given the
    /// offerer's SDP (`sdp`) and no peer to answer for it, the engine allocates media, picks **one**
    /// negotiated audio codec from the offer (honouring `profile`'s codec policy and constrained to a
    /// codec this build can *encode* — RFC 3264 §6.1: the answer selects from the offered formats),
    /// synthesises the RFC 3264 answer advertising that single codec plus the telephone-event PT, and
    /// engages the transcoder now (PCM prompt → the chosen codec) rather than waiting for an answer
    /// that never comes. Returns the answer SDP on [`CmdResult::Ok`]. When no offered codec is
    /// encodable in this build it returns [`CmdResult::Error`] (the controller renders 488) — never a
    /// codec it cannot produce. Unlike [`Command::Answer`] there is no `to_tag`: there is no far leg.
    AnswerLocal {
        call_id: String,
        from_tag: String,
        sdp: String,
        #[serde(default)]
        profile: ProfileFlags,
    },
    /// Grow a single-leg [`Command::AnswerLocal`] call into a relay toward a far party: allocate the
    /// far leg and return an SDP **offer** for it, to put in the INVITE to the callee. The caller's
    /// leg is untouched (its socket, the answer it already holds, and the local pipeline, which keeps
    /// playing until the far party answers), so a controller can play an announcement in early media
    /// and then dial without the caller's negotiated session ever changing (RFC 3261 §13.2.1,
    /// RFC 3264 §8: an answer once given stands until a new offer).
    ///
    /// The offer leads with the codec the caller was answered with, then the caller's other offered
    /// codecs the engine can transcode it to, then the profile's `codec-transcode-X` additions, then
    /// telephone-event. The caller stays on its codec whatever the far party picks, as `codec-mask`
    /// holds a near codec. [`Command::Answer`] with the far party's `to_tag` completes it and returns
    /// the caller's original `answer_local` SDP unchanged; [`Command::Delete`] with a `to_tag` drops
    /// the far leg again and returns the call to single-leg. Refused on a call that is not a plain
    /// RTP `answer_local` call (a WebSocket takeover, or a caller on SRTP or ICE), and on one that
    /// already has a far leg.
    OfferFar {
        call_id: String,
        from_tag: String,
        #[serde(default)]
        profile: ProfileFlags,
    },
    /// Single-leg UAS **offer**: the engine makes its own SDP offer for a call whose INVITE carried no
    /// SDP (a delayed offer, RFC 3261 §13.2.1), to be answered by the controller itself (a voice bot,
    /// a prompt, a menu, voicemail, a recording). Allocates the one leg toward the caller and returns
    /// the engine's **offer** on [`CmdResult::Ok`], to go in the 2xx. The caller's answer comes back
    /// in the ACK and is completed with [`Command::Answer`] (`from_tag` is the caller's tag, `to_tag`
    /// the one the controller put in its 2xx), after which the call behaves exactly like an
    /// [`Command::AnswerLocal`] call. One audio stream (no video); security, ICE and the codec policy
    /// come from `profile`. Until the answer arrives nothing is sent and nothing received is
    /// forwarded.
    OfferLocal {
        call_id: String,
        from_tag: String,
        #[serde(default)]
        profile: ProfileFlags,
    },
    /// Tear down a session. With a `to_tag` on a call grown by [`Command::OfferFar`], only the far leg
    /// goes and the caller returns to the single-leg local pipeline (another prompt, or another
    /// `offer_far`); on any other call a `to_tag` changes nothing and the whole call is torn down.
    Delete {
        call_id: String,
        from_tag: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to_tag: Option<String>,
    },
    /// Retrieve session statistics.
    Query {
        call_id: String,
        from_tag: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to_tag: Option<String>,
    },
    /// Liveness check — answered with [`CmdResult::Pong`].
    Ping,
    /// Enumerate the live call-ids this engine is handling — answered with [`CmdResult::List`].
    /// A read-only census of the session registry (rtpengine NG `list`). Scoped to the calling
    /// control client: only the caller's own calls are returned (A3 — the same ownership gate that
    /// hides a call from `query`/`delete` by a non-owner; docs/security-and-nat.md §5).
    List,
    /// Read the engine's global process counters (calls offered/answered/deleted, current live
    /// sessions, control errors) — answered with [`CmdResult::Statistics`]. A read-only snapshot of
    /// the operational metrics surface (rtpengine NG `statistics`); process-wide, not per-client.
    Statistics,
    /// Report this engine's live load for cluster placement — answered with [`CmdResult::Load`]. The
    /// read-only snapshot a SIP media dispatcher polls to rank a pool of engines: live vs. maximum
    /// sessions, a normalized load score, the transcoding-call subset, allocator live bytes, host CPU
    /// (best effort), and whether the node is draining. Process-wide, not per-client.
    Load,
    /// Describe this engine's static identity and capabilities — answered with
    /// [`CmdResult::NodeInfo`]. Lets a dispatcher route a call only to a *capable* node: node id,
    /// advertised media addresses, supported codecs and features, session capacity, and version. It
    /// changes rarely, so a dispatcher reads it once and caches it (unlike [`Command::Load`]).
    NodeInfo,
    /// Enter drain mode: stop admitting **new** sessions ([`Command::Offer`] /
    /// [`Command::ConferenceJoin`] / [`Command::ConferenceOffer`] are rejected) while every live call
    /// runs to completion untouched — the primitive behind a zero-downtime rolling upgrade.
    /// Idempotent; answered with [`CmdResult::Ok`]. Reversed by [`Command::Undrain`].
    Drain,
    /// Leave drain mode: resume admitting new sessions. Idempotent; answered with [`CmdResult::Ok`].
    Undrain,
    /// Snapshot a live call's state for HA warm-standby failover — answered with
    /// [`CmdResult::Checkpoint`]. The reply carries an **opaque** blob (the engine owns its format);
    /// the SIP proxy stores it keyed by `call_id` and hands it back to [`Command::Restore`] on a
    /// standby if this node dies. Ownership-gated like [`Command::Query`]: only the owning client may
    /// checkpoint its call.
    Checkpoint { call_id: String, from_tag: String },
    /// Rebuild a call on this (standby) node from a blob produced by [`Command::Checkpoint`] —
    /// answered with [`CmdResult::Ok`]. (Handler lands in the restore slice; the verb is defined here
    /// so the contract is stable.)
    Restore { snapshot: String },
    /// Export the engine's SRTCP send-index ledger for HA failover: one counter per key (a keyed
    /// fingerprint of the key material, never the key) holding the next index that key sends, answered
    /// with [`CmdResult::SrtcpIndices`]. Every key a forwarding room or floor leg sends SRTCP under has
    /// such a counter, so an index is never repeated under a key whatever seat, room or call uses it
    /// (RFC 7714 §8). The blob is **opaque**: the controller stores it and hands it to
    /// [`Command::RestoreSrtcpIndices`] on a standby. Refresh it on the controller's schedule.
    CheckpointSrtcpIndices,
    /// Seed this (standby) engine's SRTCP send-index ledger from a blob produced by
    /// [`Command::CheckpointSrtcpIndices`], before any key is seated. Each counter starts a safety
    /// margin past its checkpointed index, because the primary kept sending after the checkpoint, and an
    /// import never lowers a counter. Answered with [`CmdResult::Ok`]. A standby that restores no ledger
    /// knows nothing of what the primary sent: the controller must then issue fresh keys (RFC 7714 §8).
    RestoreSrtcpIndices { snapshot: String },
    /// The controller has durably stored the [`Command::CheckpointSrtcpIndices`] blob of `generation`
    /// (the opaque `generation` token the blob carries, which only this engine process can have issued): only now does the engine move its send leases to that
    /// checkpoint's indices plus the margin. The first checkpoint's lease takes effect at export; every
    /// later one only on this confirmation, so a reply that never reached the controller cannot let the
    /// primary send past what the standby holds. Send it only after the blob is stored; a generation
    /// older than the last confirmed one is ignored. Answered with [`CmdResult::Ok`].
    ConfirmSrtcpIndices { generation: String },
    /// Inject an audio prompt into a leg. Answers immediately (accept-on-start) with a
    /// [`CmdResult::Ok`] carrying a `play_id`; the eventual [`Event::PlayFinished`] carries the same
    /// `play_id` when the prompt ends (drained / stopped / superseded / aborted). A controller that
    /// wants to sequence a following action (e.g. echo) after the prompt awaits that event's
    /// `Completed` reason — the accept alone means "started", not "finished". The rtpengine NG
    /// front-end never consumes the event (fire-and-forget). Whether to await the completion is a
    /// controller-side concern; there is no on-the-wire "wait" flag.
    ///
    /// By default a prompt **supersedes** the party's egress: it replaces what that party hears, and
    /// starting a second one reports the first as [`PlayEndReason::Superseded`]. Set `overlay` to mix
    /// it *under* the live stream instead — ringback beneath a ringing leg, hold music beneath
    /// silence, a background bed beneath a conversation. Several overlays can run at once on one leg
    /// (see `overlay`); a superseding prompt is still one at a time.
    PlayMedia {
        call_id: String,
        from_tag: String,
        source: PlayMediaSource,
        /// How many times to play the source: a **total play count** (`0` and `1` both mean once), or
        /// `"inf"` to play until stopped. Absent means once.
        ///
        /// `"inf"` is what music on hold, queue music and park music need — they play for an
        /// unbounded time, and a large finite count leaves an audible gap at every re-issue. It
        /// mirrors the `*inf` suffix a [`PlayMediaSource::Tone`] cadence has always had.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repeat_times: Option<PlayRepeat>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        start_pos_ms: Option<u64>,
        /// Hard playout cap in milliseconds. The playback ends with [`PlayEndReason::Completed`]
        /// when the cap is reached, whichever comes first with the source running out. The only
        /// bound, short of a stop, on an endless source — a [`PlayMediaSource::Tone`] `*inf` cadence
        /// or a `"repeat_times": "inf"` prompt.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        duration_ms: Option<u64>,
        /// Mix this playback **under** the party's live egress instead of replacing it.
        ///
        /// Up to four overlays run concurrently per direction, each addressed by its own `play_id`
        /// for [`Command::StopMedia`] and [`Command::SetPlayGain`], and each ending with its own
        /// [`Event::PlayFinished`]. Starting a fifth is rejected with [`CmdResult::Error`] rather
        /// than displacing one — a controller that loses a playback it believes is running has no
        /// way to notice. An overlay never supersedes anything, including another overlay.
        #[serde(default, skip_serializing_if = "is_false")]
        overlay: bool,
        /// Playout gain in whole decibels, relative to the source's own level. Clamped to
        /// −60..=+12 dB; omitted means 0 dB (the source plays at its own level). Applies to
        /// superseding and overlay playback alike, and is adjustable in flight with
        /// [`Command::SetPlayGain`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gain_decibels: Option<i32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to_tag: Option<String>,
    },
    /// Stop prompt playback on a leg.
    ///
    /// With no `play_id`, stops **everything** playing on the call — the superseding prompt, any
    /// DTMF burst, and every overlay — which is the original behaviour. With a `play_id`, stops only
    /// that one playback and leaves the others running, which is how one overlay is taken down
    /// without disturbing the bed underneath it. Each stopped playback reports
    /// [`PlayEndReason::Stopped`] on its own [`Event::PlayFinished`].
    StopMedia {
        call_id: String,
        from_tag: String,
        /// Stop only this playback (from a [`Command::PlayMedia`] accept). Absent ⇒ stop all.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        play_id: Option<u64>,
    },
    /// Retune the playout gain of a playback that is already running, addressed by the `play_id` its
    /// [`Command::PlayMedia`] accept returned — how a controller ducks a music bed under a prompt
    /// and lifts it again afterwards.
    ///
    /// A separate verb rather than a field on `play_media` because `play_media` is a *start*: reusing
    /// it would mean "start another playback", not "change this one". `play_id` is already the
    /// contract's handle on a running playback (it is what [`Event::PlayFinished`] correlates and
    /// what [`Command::StopMedia`] targets), so gain is addressed the same way. Answered with
    /// [`CmdResult::Ok`], or [`CmdResult::Error`] when no playback on the call holds that id.
    SetPlayGain {
        call_id: String,
        from_tag: String,
        /// The running playback to retune.
        play_id: u64,
        /// New gain in whole decibels, clamped to −60..=+12 the same way the start value is.
        gain_decibels: i32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to_tag: Option<String>,
    },
    /// Inject DTMF (RFC 4733 telephone-events) toward a leg. `code` is played in full as a sequence,
    /// one telephone-event per digit (`0`-`9`, `*`, `#`, `A`-`D`), each `duration_ms` long at
    /// `volume_dbm0`, separated by `pause_ms` of inter-digit silence (each digit is a distinct event
    /// with its own start timestamp, RFC 4733 §2.5.1.2). The target leg is the one named by `from_tag`
    /// or `to_tag` (the call's to-tag ⇒ leg B). A non-DTMF character in `code` is rejected.
    PlayDtmf {
        call_id: String,
        from_tag: String,
        /// The digit string to play, e.g. `"1234#"` — every character is played, not just the first.
        code: String,
        /// Per-digit event length in milliseconds (default 250).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        duration_ms: Option<u64>,
        /// Playout level as a (negative) dBm0 power; the generator uses its magnitude (0..=63).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        volume_dbm0: Option<i64>,
        /// Inter-digit silence in milliseconds between consecutive events (default 40).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pause_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to_tag: Option<String>,
    },
    /// Replace outgoing audio with comfort silence.
    SilenceMedia { call_id: String, from_tag: String },
    /// Resume forwarding original audio after [`Command::SilenceMedia`].
    UnsilenceMedia { call_id: String, from_tag: String },
    /// Drop outgoing packets entirely (no audio, not even silence).
    BlockMedia { call_id: String, from_tag: String },
    /// Resume forwarding after [`Command::BlockMedia`].
    UnblockMedia { call_id: String, from_tag: String },
    /// Stop relaying one leg's RFC 4733 telephone-event (DTMF) packets to the peer while still
    /// detecting them (rtpengine `block DTMF`). `from_tag` names the blocked source leg; `to_tag`,
    /// when present, disambiguates which dialog side is meant (it matches the call's to-tag ⇒ leg B).
    /// The digit is still surfaced to the controller as an `Event::Dtmf` (observability) — only the
    /// egress relay toward the peer is suppressed. v1 = drop mode (rtpengine's replace-with-tone/PCM
    /// modes are a follow-up). Rejected on a secure (SRTP) or WebSocket-bridged call, whose DTMF is
    /// not carried as clear telephone-events.
    BlockDtmf {
        call_id: String,
        from_tag: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to_tag: Option<String>,
    },
    /// Resume relaying a leg's telephone-events after [`Command::BlockDtmf`] (rtpengine `unblock DTMF`).
    UnblockDtmf {
        call_id: String,
        from_tag: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to_tag: Option<String>,
    },
    /// Loop a leg's inbound audio straight back to itself (the classic echo test).
    /// `enabled` defaults to `true`; send `false` to stop echoing and resume normal
    /// forwarding. A single-leg IVR/echo call is a plain relay; enabling echo promotes it
    /// into the userspace media pipeline (decode → re-encode) so its audio can be looped —
    /// the same way [`Command::StartRecording`] promotes a relay so it can be tapped — then
    /// demotes it back to the fast path when disabled. DTMF detection and media-timeout
    /// still fire while echoing.
    Echo {
        call_id: String,
        from_tag: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to_tag: Option<String>,
        #[serde(default = "default_true")]
        enabled: bool,
    },
    /// Begin recording an established call at runtime (rtpengine `start recording`). Unlike the
    /// offer/answer `record_call` flag, this toggles recording on a **live** call, at a point in it
    /// the controller chooses.
    ///
    /// Three formats, and they record different things:
    ///
    /// * [`RecordingFormat::Pcap`] (the default, and what this verb has always done) captures each
    ///   accepted RTP/RTCP datagram verbatim — raw wire bytes, any codec — to
    ///   `{recording_dir}/{call_id}.pcap`. An audit artefact. Rejected on a secure (SRTP) or
    ///   WebSocket-bridged call, whose on-the-wire bytes are not the clear media.
    /// * [`RecordingFormat::Wav`] writes **decoded** audio, streamed to disk as it arrives, and
    ///   completes with an [`Event::RecordingFinished`] naming the finished file. A product artefact:
    ///   a voicemail message to be emailed, transcribed and played back. It works on a single-leg
    ///   (`answer_local`) call — which is what a voicemail box is — as well as a two-party one.
    /// * [`RecordingFormat::OggOpus`] records exactly what `wav` does — same taps, same limits,
    ///   same event — and compresses it into an Ogg Opus file (RFC 7845). About an eighth of the
    ///   size of an 8 kHz WAV at the default bitrate, for a recording that has to leave the node.
    ///
    /// The accept carries a `recording_id`; [`Command::StopRecording`] takes it, and the
    /// [`Event::RecordingFinished`] echoes it.
    StartRecording {
        call_id: String,
        from_tag: String,
        /// Output directory for a pcap recording. Ignored when `path` is given.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recording_dir: Option<String>,
        /// What to write. Absent ⇒ [`RecordingFormat::Pcap`], so an existing caller is unmoved.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        format: Option<RecordingFormat>,
        /// Which audio a decoded (`wav` or `ogg_opus`) recording captures. Absent ⇒
        /// [`RecordingDirection::Ingress`] — the audio the parties *sent*, which is what a
        /// voicemail message is.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        direction: Option<RecordingDirection>,
        /// Whether a decoded recording is one mixed track or two separated ones. Absent ⇒ mono.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        channels: Option<RecordingChannels>,
        /// Stop after this many milliseconds of audio and report
        /// [`RecordingEndReason::MaxDuration`]. The time limit a voicemail greeting announces.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_duration_ms: Option<u64>,
        /// Stop after this many milliseconds with no speech and report
        /// [`RecordingEndReason::Silence`] — the caller stopped talking and hung up, or never spoke.
        /// Evaluated in the engine, where the decoded audio already is.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        silence_ms: Option<u64>,
        /// Explicit output file path, overriding `recording_dir` and the engine's own naming. The
        /// directory must already exist.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        /// Target Opus bitrate for an `ogg_opus` recording, in bit/s, between
        /// [`RECORDING_OPUS_BITRATE_BPS_MIN`] and [`RECORDING_OPUS_BITRATE_BPS_MAX`]. Absent ⇒
        /// [`RECORDING_OPUS_BITRATE_BPS_PER_CHANNEL_DEFAULT`] per recorded channel.
        ///
        /// Given with any other format, the verb fails rather than ignoring it: a controller that
        /// asked for a bitrate has not got the artefact it thinks it has.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bitrate_bps: Option<u32>,
        /// More calls feeding this one recording (SIPREC, RFC 7866: one recorded stream per
        /// `answer_local` call). `call_id` / `from_tag` above are source 0 (channel 0, and the call
        /// the verb, the `recording_id`'s owner and every event are addressed to); each entry adds
        /// the next channel in order. Empty (the default, and omitted from the wire) is an ordinary
        /// one-call recording.
        ///
        /// With sources the total (`1 + additional_sources.len()`) is 2 to
        /// [`MAX_RECORDING_SOURCES`]; `channels = stereo` needs exactly 2 (left is source 0, right
        /// is source 1) and mono sums them all, saturating. Each source contributes the audio its
        /// call *received*, so `direction` must be `ingress` (or absent); `egress`, `both` and
        /// `format = pcap` are refused. Every source call must be owned by the requesting client.
        /// The recording ends, once and with [`RecordingEndReason::CallEnded`], when any source call
        /// ends.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        additional_sources: Vec<RecordingSource>,
    },
    /// Stop a runtime recording started with [`Command::StartRecording`] (rtpengine
    /// `stop recording`): finalize the file and demote the relay back to the fast path if nothing
    /// else holds it.
    ///
    /// `recording_id` names one recording; absent stops **every** recording on the call, which is
    /// what rtpengine's `stop recording` means and what the NG front-end (which has no id) sends.
    StopRecording {
        call_id: String,
        from_tag: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recording_id: Option<String>,
    },
    /// Arm the engine as the fax receiver on an answered single-leg call (`answer_local`). The
    /// session runs once the call is on T.38: the controller forwards the remote's image-only
    /// re-INVITE as another `answer_local`, which then switches the call to T.38 instead of
    /// replacing it. Arming stops any `play_media` or decoded recording on the call
    /// ([`PlayEndReason::Fax`], [`RecordingEndReason::Fax`]), and neither is accepted again while the
    /// fax is armed or running.
    ///
    /// Accepted with a `fax_id`; every `Fax*` event carries it. The document lands in `path` only
    /// when complete ([`Event::FaxCompleted`]): pages are written to a temporary file beside it,
    /// synced, then renamed into place. On failure ([`Event::FaxFailed`]) the pages kept so far are
    /// renamed into place as `partial_path`, or nothing is left when there were none.
    ///
    /// Refusals: `fax_receive: fax-<token>: detail` with `bad-path` (`path` not absolute, its
    /// directory missing, or the file not creatable), `not-single-leg`, `not-answered`,
    /// `already-armed`, `call-joined`, `bad-rate` (`max_rate_bps` below [`FAX_MIN_RATE_BPS`]), or
    /// `bad-sip-call-id`.
    FaxReceive {
        call_id: String,
        from_tag: String,
        /// Absolute path of the TIFF Class F file to write. Its directory must exist.
        path: String,
        /// Our CSI number sent to the sender (T.30 Table 3 characters: digits, `+` and space, at
        /// most 20). Absent sends none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        local_station_id: Option<String>,
        /// Offer error correction mode (T.30 Annex A). Absent ⇒ offered.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ecm: Option<bool>,
        /// The fastest rate to receive at, in bit/s; absent for no cap. A cap between two T.30 rates
        /// allows the slower; below [`FAX_MIN_RATE_BPS`] the verb is refused.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_rate_bps: Option<u32>,
        /// The SIP `Call-ID` of the dialog carrying the fax, echoed on every `Fax*` event so the
        /// controller can file them under its dialog. Absent ⇒ the call's own
        /// [`ProfileFlags::sip_call_id`], if it has one. Visible ASCII, at most
        /// [`MAX_SIP_CALL_ID_LEN`] bytes, else refused `fax-bad-sip-call-id`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sip_call_id: Option<String>,
    },
    /// Arm the engine as the fax sender on an answered single-leg call (`answer_local`, or an
    /// `offer_local` call once answered). The file is read and checked when the verb arrives, so a
    /// file the engine cannot send fails the verb, not the call. The session runs once the call is
    /// on T.38, switched exactly as for [`Command::FaxReceive`]; each page is coded the way the
    /// receiver's DIS allows (MMR, MR or MH; fine reduced to standard when it lacks fine).
    ///
    /// Accepted with a `fax_id`. [`Event::FaxPage`] follows the receiver's answer to each page,
    /// [`Event::FaxCompleted`] its confirmation of the last one and DCN; [`Event::FaxFailed`]
    /// counts the pages it confirmed.
    ///
    /// Refusals as for [`Command::FaxReceive`], with `bad-path` for a file that cannot be read and
    /// `bad-tiff` for one outside the TIFF Class F profile the engine sends (one strip per page,
    /// bilevel, 1728 pels wide, 204 by 98 or 196 dpi, MH, MR or MMR).
    FaxSend {
        call_id: String,
        from_tag: String,
        /// Absolute path of the TIFF Class F file to send.
        path: String,
        /// Our TSI number sent to the receiver (T.30 Table 3 characters: digits, `+` and space, at
        /// most 20). Absent sends none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        local_station_id: Option<String>,
        /// Send with error correction mode (T.30 Annex A) when the receiver has it. Absent ⇒ yes.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ecm: Option<bool>,
        /// The fastest rate to send at, in bit/s; absent for no cap. As for `fax_receive`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_rate_bps: Option<u32>,
        /// As for `fax_receive`: echoed on every `Fax*` event.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sip_call_id: Option<String>,
    },
    /// Stop an armed or running fax: the session ends with DCN, and [`Event::FaxFailed`] follows
    /// with [`FaxFailReason::Stopped`] and whatever pages were kept. Refused `fax_stop:
    /// fax-unknown-id` when `fax_id` is not the call's armed fax.
    FaxStop {
        call_id: String,
        from_tag: String,
        fax_id: String,
    },
    /// Offer the peer a switch to T.38 from the engine's side, on a call armed with
    /// [`Command::FaxReceive`] or [`Command::FaxSend`] that is still on audio. The reply's `sdp` is
    /// the re-INVITE's offer: the audio removed (port 0) and an `m=image … udptl t38` stream with
    /// the engine's T.38 parameters. Nothing changes on the call until [`Command::FaxT38Answer`]
    /// brings the peer's answer; the audio, and an armed sender's CNG, go on meanwhile.
    ///
    /// Refusals: `fax_t38_offer: fax-<token>: detail` with `not-armed`, `t38-offer-pending` (an
    /// offer is out: answer or cancel it first), `t38-switched` (the call is on T.38 already) or
    /// `t38-busy` (a switch is being made: retry). [`Command::FaxStop`] withdraws the offer.
    FaxT38Offer { call_id: String, from_tag: String },
    /// The peer's answer to [`Command::FaxT38Offer`]: the call switches to T.38 exactly as on the
    /// peer's own switch, and [`Event::FaxTransportChanged`] follows. `profile` carries
    /// `received_from` and the source flags, as on `answer_local`.
    ///
    /// Refusals: `fax_t38_answer: fax-<token>: detail` with `t38-no-offer` (no offer is out),
    /// `t38-no-image` (the answer has no usable `m=image … udptl t38` stream: the offer stays out
    /// for [`Command::FaxT38Cancel`]), `t38-unsupported` (parameters that do not fit the offer) or
    /// `t38-busy`.
    FaxT38Answer {
        call_id: String,
        from_tag: String,
        sdp: String,
        #[serde(default)]
        profile: ProfileFlags,
    },
    /// Withdraw the engine's T.38 offer, after the peer refused it (488, 606) or the re-INVITE
    /// failed: its image endpoint is freed. The reply's `sdp` always states the call's current
    /// audio as an offer, for a controller that has to re-offer it; with no offer out, the verb does
    /// nothing else, so it can be repeated, and [`Command::FaxT38Offer`] may follow again.
    ///
    /// Refusals: `fax_t38_cancel: fax-<token>: detail` with `t38-switched` (the call is on T.38),
    /// `not-answered` (the call has no audio description yet) or `t38-busy`.
    FaxT38Cancel { call_id: String, from_tag: String },
    /// Sum another call's audio into a running decoded recording of this call (see
    /// [`RecordingInput`]); [`Event::RecordingSourceRemoved`] when it comes off again.
    AddRecordingSource {
        call_id: String,
        from_tag: String,
        recording_id: String,
        source: RecordingSource,
        #[serde(default, skip_serializing_if = "RecordingInput::is_none")]
        ingress: RecordingInput,
        #[serde(default, skip_serializing_if = "RecordingInput::is_none")]
        egress: RecordingInput,
        #[serde(default, skip_serializing_if = "RecordingOwnerEgress::is_record")]
        owner_egress: RecordingOwnerEgress,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
    },
    /// Stop summing a source [`Command::AddRecordingSource`] added; the recording goes on.
    RemoveRecordingSource {
        call_id: String,
        from_tag: String,
        recording_id: String,
        source: RecordingSource,
    },
    /// Create a media subscription (SIPREC / MPTY). `from_tags` may list multiple legs.
    SubscribeRequest {
        call_id: String,
        from_tags: Vec<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sdp: Option<String>,
        #[serde(default)]
        profile: ProfileFlags,
    },
    /// Complete a subscription's SDP negotiation.
    SubscribeAnswer {
        call_id: String,
        from_tag: String,
        to_tag: String,
        sdp: String,
        #[serde(default)]
        profile: ProfileFlags,
    },
    /// Tear down a subscription.
    Unsubscribe {
        call_id: String,
        from_tag: String,
        to_tag: String,
    },
    /// Join (or lazily create) an audio conference (MCU). The participant offers SDP and, on the
    /// answer, hears the room's mixed-minus-self audio; `role` places it in the audio routing matrix.
    ConferenceJoin {
        conference_id: String,
        from_tag: String,
        sdp: String,
        #[serde(default)]
        role: ConferenceRole,
        #[serde(default)]
        profile: ProfileFlags,
        /// Whether the seat's RFC 4733 telephone-events are regenerated toward every other seat
        /// ([`ConferenceDtmf::Forward`]) or only raised as `dtmf` events (the default).
        #[serde(default)]
        dtmf: ConferenceDtmf,
    },
    /// Offer a **new seat** for a participant the room calls out to (RFC 4579 §5.5 dial-out): the
    /// engine allocates the seat's endpoint and answers with an SDP offer (RFC 3264 §5) listing the
    /// codecs the room can mix. The seat stays pending, outside the room, until
    /// [`Command::ConferenceAnswer`] hands the engine the participant's answer.
    ConferenceOffer {
        conference_id: String,
        from_tag: String,
        #[serde(default)]
        role: ConferenceRole,
        #[serde(default)]
        profile: ProfileFlags,
        /// Whether the seat's RFC 4733 telephone-events are regenerated toward every other seat
        /// ([`ConferenceDtmf::Forward`]) or only raised as `dtmf` events (the default).
        #[serde(default)]
        dtmf: ConferenceDtmf,
    },
    /// The participant's answer to a [`Command::ConferenceOffer`]: seats it in the room exactly as
    /// [`Command::ConferenceJoin`] would have.
    ConferenceAnswer {
        conference_id: String,
        from_tag: String,
        sdp: String,
        /// The real post-NAT source IP the SIP proxy saw the participant's answer arrive from
        /// (rtpengine's `received-from`), as [`ProfileFlags::received_from`] carries it on a
        /// [`Command::ConferenceJoin`] or an `answer`. A NATed participant advertises a private
        /// `c=`; its media comes from this address. The seat gates its ingress on it and sends the
        /// mix there until the participant's own stream latches. Only the IP is carried: the
        /// answer's port is kept. Absent, the answer's `c=` is used unchanged.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        received_from: Option<std::net::IpAddr>,
    },
    /// Move one leg of a **live call** into a conference room, in place: the leg named by `from_tag`
    /// (the call's `from_tag` or `to_tag`) keeps its engine endpoint, its latched peer, its codec and
    /// payload types, its SRTP context or DTLS association and its ICE pair, so the far party is
    /// told nothing and no SDP is exchanged (the reply carries none). The seat's tag in the room is
    /// `from_tag`.
    ///
    /// The leg's former peer in the call is released by the same command, and only once the seat is
    /// in: a refusal (no encoder for the codec, a frame the room cannot hold, a full room, a tag
    /// already seated, a draining node) leaves the call relaying exactly as it was.
    ///
    /// The call stays in the registry with the seated leg as its one leg. `delete` on it removes the
    /// seat and returns the usual [`Event::CallSummary`], counters continuous across the move. Events
    /// the seat raises carry the call's `call_id` and `from_tag` with `conference_id` beside them, and
    /// a seat that goes silent raises [`Event::MediaTimeout`] for the call without being freed.
    /// [`Command::ConferenceLeave`] returns the leg to the registry as a one-legged call on the same
    /// endpoint. Honours the frame's `scope` as every verb naming a `call_id` does.
    ConferenceSeat {
        call_id: String,
        from_tag: String,
        conference_id: String,
        #[serde(default)]
        role: ConferenceRole,
        /// Whether the seat's RFC 4733 telephone-events are regenerated toward every other seat
        /// ([`ConferenceDtmf::Forward`]) or only raised as `dtmf` events (the default).
        #[serde(default)]
        dtmf: ConferenceDtmf,
    },
    /// Join the single leg of another call to this call's leg, in one relay, without moving either
    /// call: the engine call `call_id` (the **host**; `from_tag` names the host leg that stays) carries
    /// the media of `leg` (the **lender**, a single-leg call such as a browser's `answer_local` call).
    ///
    /// Neither call is signalled and neither changes its dialog state (SDP origin, ICE credentials,
    /// DTLS identity, owner). Only the media owner of the lender's endpoint changes: its DTLS
    /// association, its selected ICE pair, its source gate and its reply latch all stay, so the
    /// browser sees no new handshake and no new path (RFC 5764 §4.2, RFC 8842 §5.5, RFC 8445 §12).
    /// The host is a plain RTP, SDES or DTLS-SRTP call (a DTLS host keeps its association too), single-
    /// or two-leg; on a two-leg host the leg `from_tag` names stays and the other is released once the
    /// join is in, so a refusal leaves the host relaying as it was. The engine's transcoder bridges codecs.
    ///
    /// Reply: `ok`, with no SDP. Every refusal is a named token, `join_leg: join-leg-<token>: ...`,
    /// and is answered before anything changes. A call that is joined answers most verbs with
    /// `<verb>: call-joined: ... (joined with <peer call id>)`. [`Command::UnjoinLeg`], or the end of
    /// either call, ends the join and raises [`Event::JoinEnded`] for each call's owner. Both calls
    /// are keyed under the frame's `scope`.
    JoinLeg {
        call_id: String,
        from_tag: String,
        leg: JoinedLeg,
    },
    /// End a join made by [`Command::JoinLeg`], on the host call. Each call goes back to its own local
    /// pipeline with its association, gate and latch intact, and [`Event::JoinEnded`] with reason
    /// `unjoined` is raised for each call's owner. Refused with `join-leg-not-joined` on a call that is
    /// not the host of a join.
    UnjoinLeg { call_id: String, from_tag: String },
    /// Leave a conference (by participant `from_tag`). The room is torn down when its last participant
    /// leaves. A leg seated by [`Command::ConferenceSeat`] is not freed: it returns to its call as a
    /// one-legged call on the same endpoint, which the controller deletes (or seats again).
    ConferenceLeave {
        conference_id: String,
        from_tag: String,
    },
    /// Live-update a participant's conference role / routing (mute, whisper, supervisor monitor, …).
    ConferenceRoute {
        conference_id: String,
        from_tag: String,
        role: ConferenceRole,
        /// Switch the seat's telephone-event forwarding. Absent leaves it as it is, so a role-only
        /// route keeps working.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        dtmf: Option<ConferenceDtmf>,
    },
    /// Bridge two conferences (plan §7 room bridging) so each room hears the other's participants,
    /// in the given direction(s).
    ConferenceBridge {
        conference_id_a: String,
        conference_id_b: String,
        #[serde(default)]
        direction: BridgeDirection,
    },
    /// Undo a [`Command::ConferenceBridge`] between two rooms, in both directions whichever way it
    /// was created.
    ConferenceUnbridge {
        conference_id_a: String,
        conference_id_b: String,
    },
    /// Play audio **into a conference room** — an entry tone, a "this conference is being recorded"
    /// announcement, hold music for a lone participant.
    ///
    /// Mixed as a non-participant source: everyone in the room hears it, and nobody is
    /// mixed-minus-self against it (so it is not treated as anyone's own audio). Up to four run at
    /// once, each with its own `play_id`, exactly as a leg's overlay playbacks do — and ending with
    /// its own [`Event::PlayFinished`] carrying `conference_id` rather than `call_id`.
    ///
    /// A room is not a call: the leg-addressed [`Command::PlayMedia`] resolves through the call
    /// registry, which a conference never enters, so it answers `unknown call` for a room id. Hence a
    /// verb of its own rather than a field.
    ConferencePlay {
        conference_id: String,
        source: PlayMediaSource,
        /// How many times to play it: a total play count (`0`/absent plays once), or `"inf"` until
        /// stopped — which is what hold music for a lone participant needs. Same
        /// [`PlayRepeat`] as [`Command::PlayMedia`]'s.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        repeat_times: Option<PlayRepeat>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        start_pos_ms: Option<u64>,
        /// Hard playout cap in milliseconds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        duration_ms: Option<u64>,
        /// Playout gain in whole decibels relative to the source's own level, clamped -60..=+12 — how
        /// an announcement sits over a live conversation rather than burying it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        gain_decibels: Option<i32>,
    },
    /// Stop audio playing into a room. With a `play_id`, stops that one; without, stops all of them.
    ConferenceStopPlay {
        conference_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        play_id: Option<u64>,
    },
    /// Retune a running room playback's gain, addressed by the `play_id` its accept returned.
    ConferenceSetPlayGain {
        conference_id: String,
        play_id: u64,
        gain_decibels: i32,
    },
    /// Record a conference room's mix to a decoded WAV, streamed to disk.
    ///
    /// Records what a **listener** hears — the full room including any bridged room — which is the
    /// useful definition of "record the conference". Accepts with a `recording_id` and completes with
    /// an [`Event::RecordingFinished`], the same contract [`Command::StartRecording`] has on a call.
    ConferenceStartRecording {
        conference_id: String,
        /// Explicit output file path. The directory must already exist.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        /// Output directory, when no explicit `path` is given.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recording_dir: Option<String>,
        /// Stop after this many milliseconds and report [`RecordingEndReason::MaxDuration`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_duration_ms: Option<u64>,
        /// Stop after this long with no speech in the room.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        silence_ms: Option<u64>,
    },
    /// Stop a room recording. Without a `recording_id`, stops every recording on the room.
    ConferenceStopRecording {
        conference_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recording_id: Option<String>,
    },
    /// Seat a member in a **forwarding room** (or create the room on first join), answering its SDP.
    ///
    /// A forwarding room is for push-to-talk (3GPP TS 24.379 group calls): instead of mixing, it
    /// forwards the one source chosen by [`Command::ForwardSetSource`] to every other seat, its
    /// payload copied unchanged, each seat on its own SSRC with sequence numbers and timestamps kept
    /// continuous across source changes (an RTP translator, RFC 3550 §7). The first seat fixes the
    /// room's codec; a seat that offers neither it nor a codec the engine can transcode it to is
    /// refused with the reason. An offered `m=application <port> udp MCPTT` floor-control stream
    /// (TS 24.380) is anchored and its RTCP APP packets go to the controller as
    /// [`Event::RtcpApp`]; see [`ProfileFlags::floor_fmtp`] for its answer attributes.
    ///
    /// A seat is never freed for silence: a listener sends nothing for as long as others talk.
    /// [`Event::ForwardSeatInactive`] reports one that has gone quiet; the controller decides.
    /// Like every room verb it takes no `scope`: put the function in the `conference_id`.
    ForwardJoin {
        conference_id: String,
        from_tag: String,
        sdp: String,
        #[serde(default)]
        profile: ProfileFlags,
        /// How the room carries media; see [`ForwardMedia`]. The first seat fixes the room's mode.
        #[serde(default, skip_serializing_if = "ForwardMedia::is_translate")]
        media: ForwardMedia,
    },
    /// Offer a **new seat** in a forwarding room for a member the room calls out to (a group call's
    /// fan-out), as [`Command::ConferenceOffer`] does for a mixing room. The engine answers with an
    /// SDP offer in the room's codec (or, for the first seat, every codec it can forward), plus a
    /// floor-control stream when [`ProfileFlags::floor_fmtp`] is set. The seat stays pending until
    /// [`Command::ForwardAnswer`].
    ForwardOffer {
        conference_id: String,
        from_tag: String,
        #[serde(default)]
        profile: ProfileFlags,
        /// How the room carries media; see [`ForwardMedia`]. The first seat fixes the room's mode.
        #[serde(default, skip_serializing_if = "ForwardMedia::is_translate")]
        media: ForwardMedia,
    },
    /// The member's answer to a [`Command::ForwardOffer`]: seats it as [`Command::ForwardJoin`]
    /// would have. `received_from` is the post-NAT source IP, as on [`Command::ConferenceAnswer`].
    ForwardAnswer {
        conference_id: String,
        from_tag: String,
        sdp: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        received_from: Option<std::net::IpAddr>,
    },
    /// Unseat a member of a forwarding room. The room ends with its last member. If the member was
    /// the source, the room forwards nothing until the next [`Command::ForwardSetSource`].
    ForwardLeave {
        conference_id: String,
        from_tag: String,
    },
    /// Enumerate the forwarding-room seats the calling control client seated, answered with
    /// [`CmdResult::ForwardList`]. Scoped to the calling controller identity exactly like
    /// [`Command::List`]: a seat a peer controller seated in the same room is not listed, so a
    /// controller that reconciles this listing against its own state never leaves another's seats.
    /// Covers answered seats (`forward_join`, `forward_answer`) and offered seats still awaiting
    /// their answer (`forward_offer`). Advertised as the `forward_list` feature in `node_info`.
    ForwardList,
    /// Choose whose audio a forwarding room forwards: the seat `from_tag`, or nobody when `None`.
    /// Takes effect on the next packet received; [`Event::ForwardSourceStarted`] reports the first
    /// packet the new source sends. Packets from any other seat are counted and dropped.
    ForwardSetSource {
        conference_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from_tag: Option<String>,
    },
    /// Switch what one seat of a forwarding room is sent, per stream: its `audio` and its `video`
    /// (3GPP TS 24.581 §6.3.7, the receiver's Active SSRC List). A seat joins receiving both. Takes
    /// effect on the next packet; idempotent. The seat's own media and its control stream (floor,
    /// RTCP APP) are not touched. Switching video back on starts the seat on a keyframe of the source.
    ForwardSetReception {
        conference_id: String,
        from_tag: String,
        audio: bool,
        video: bool,
    },
    /// Send one RTCP APP packet (RFC 3550 §6.7), such as a TS 24.380 floor control message, to one
    /// party, or to every seat of a forwarding room.
    ///
    /// Address a two-party call with `call_id` + `from_tag` (the leg the packet goes to; `scope`
    /// applies), or a forwarding room with `conference_id` (no `scope`) and either `from_tag` for one
    /// seat or no `from_tag` for every seat but those in `except_from_tags`. Naming both or neither
    /// of `call_id` and `conference_id` is refused. The engine builds the packet from `name`,
    /// `subtype` and `payload` and replies `ok` once it is on the wire, or once every addressed seat's
    /// copy is.
    SendRtcpApp {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        call_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conference_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from_tag: Option<String>,
        /// Seats a room-wide send skips (the talker, for a Floor Taken). Only with `conference_id`
        /// and no `from_tag`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        except_from_tags: Vec<String>,
        stream: RtcpAppStream,
        /// SSRC written into the packet. `None`: the engine's own SSRC toward that party, which
        /// differs per seat. TS 24.380 §8.1.2 wants the SSRC the receiving party learnt at session
        /// establishment, which is the engine's unless the controller signalled another.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ssrc: Option<u32>,
        /// Four ASCII characters, e.g. `MCPT` (TS 24.380 §8.1.2).
        name: String,
        /// The 5-bit subtype, the TS 24.380 acknowledgement bit included.
        subtype: u8,
        /// The application-dependent data after the name, base64 (RFC 4648 §4) on the wire. A
        /// multiple of four bytes (RFC 3550 §6.7); the engine does not pad it.
        #[serde(with = "base64::strict")]
        payload: Vec<u8>,
    },
    /// Send one message on a WebRTC data channel (RFC 8831) of a two-party call's DTLS leg
    /// (`call_id` + `from_tag`; `scope` applies). Owner-only, like [`Command::SendRtcpApp`].
    ///
    /// Name the channel by `label` or by `stream_id`, exactly one of them. `binary` picks the SCTP
    /// payload protocol identifier (RFC 8831 §8): `false` sends `payload` as a UTF-8 string
    /// message, `true` reads `payload` as base64 (RFC 4648 §4) and sends the bytes as a binary
    /// message. The engine replies `ok` once the message is on the wire, or an error whose `reason`
    /// is one of the tokens `not_open` (no such open channel, or the association is down),
    /// `too_large` (over the leg's message size limit) or `congested` (the engine's send queue
    /// toward that leg is full: retry later). The channel that carries the floor
    /// (`mcptt-floor`, or the profile's `floor_channel_label`) is not reachable here; it keeps
    /// [`Command::SendRtcpApp`].
    SendDataChannel {
        call_id: String,
        from_tag: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stream_id: Option<u16>,
        #[serde(default)]
        binary: bool,
        /// UTF-8 text when `binary` is false, base64 when it is true.
        payload: String,
    },
    /// Open a WebRTC data channel (RFC 8832 §5) on a two-party call's DTLS leg and reply with its
    /// SCTP stream identifier (`stream_id` in the result), chosen by the RFC 8832 §6 parity rule
    /// for the engine's DTLS role. The channel is reliable and ordered. It is usable once the peer
    /// acknowledges it, which raises [`Event::DataChannelOpen`]; a send before that is `not_open`.
    /// Owner-only. The floor channel's label is refused.
    OpenDataChannel {
        call_id: String,
        from_tag: String,
        label: String,
        /// The channel's sub-protocol (RFC 8832 §5.1); none when absent.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        protocol: Option<String>,
    },
    /// Replace the SRTCP floor-control keys of one seat (3GPP TS 33.180 §9.4.6, §9.4.8).
    ///
    /// Addresses a seat of a forwarding room with `conference_id` (no `scope`) or one leg of a
    /// two-party call with `call_id` + `from_tag` (`scope` applies); naming both or neither is
    /// refused. `keys` REPLACES the seat's whole key set: nothing from an earlier call survives. When
    /// more than two are given the oldest (first) are dropped and the newest two are kept, so a
    /// controller can send its rolling key list unchanged; outbound floor control uses the last.
    /// An empty `keys` removes every key from the seat.
    ///
    /// `stream` picks which keys: `floor` (the default, left off the wire) the floor-control
    /// stream's, `audio` the media SRTCP keys of a seat of a `media: preserve` forwarding room
    /// ([`ProfileFlags::media_srtcp_keys`], TS 33.180 §9.4.1). `audio` is refused for any other seat.
    SetFloorKeys {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        call_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conference_id: Option<String>,
        from_tag: String,
        keys: Vec<FloorKey>,
        #[serde(default, skip_serializing_if = "RtcpAppStream::is_floor")]
        stream: RtcpAppStream,
    },
    /// Attach a **WebSocket tee** to a live call: stream its decoded audio to `ws_uri` while the call
    /// keeps relaying. Unlike `ProfileFlags::ws_uri` (takeover — the WS server *becomes* leg A's far
    /// side and A↔B is not wired), a tee is send-only and additive: the relay/transcode path, any
    /// SIPREC subscription, and the recording all continue untouched. A plain in-kernel relay is
    /// promoted to the userspace media pipeline for the tee's lifetime and demoted again on detach.
    /// A native siphon-rtp extension — the NG/bencode front-end does not carry it.
    AttachWsTee {
        call_id: String,
        from_tag: String,
        /// `ws://` or `wss://` URI of the media server the engine dials as a client.
        ws_uri: String,
        /// Which leg(s) to stream (default: both).
        #[serde(default)]
        direction: WsTeeDirection,
        /// Wire channel count: `2` interleaves caller/callee as stereo, `1` mixes them to mono. Only
        /// meaningful with `direction = both`; a single-leg tee is always mono. `None` ⇒ 2 for both
        /// legs, 1 for one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        channels: Option<u8>,
        /// L16 wire sample rate in Hz, **independent of the leg's codec rate**: the engine resamples
        /// each tapped leg's decoded PCM into it, so an 8 kHz G.711 call can be streamed at 16 kHz.
        /// Must be a multiple of 1000 within 8000–48000; anything else is rejected at attach time
        /// rather than clamped, and the call keeps relaying untouched. `None` ⇒ today's behaviour:
        /// follow the tapped leg's own codec PCM rate (no conversion, no cost). Whatever is
        /// negotiated is what the WS `start` frame's `media.sampleRate` and the `ws_tee_started`
        /// event's `sample_rate` report.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sample_rate: Option<u32>,
        /// More calls feeding this one tee (SIPREC: one stream per `answer_local` call), with the
        /// same shape as `StartRecording`'s `additional_sources`: `call_id` / `from_tag` are
        /// source 0 (the call the tee is keyed on and `detach_ws_tee` is addressed to), each entry adds
        /// the next channel. Total 2 to [`MAX_RECORDING_SOURCES`]; `channels = 2` needs exactly 2
        /// sources (left source 0, right source 1) and `1` (or absent with more than 2 sources)
        /// mixes them. Each source contributes what its call received, so `direction` must be
        /// `caller` or `both` (a source call has no callee leg to stream; `callee` is refused). No
        /// source may already carry a tee. The tee ends, once and with `call_ended`, when any
        /// source call ends.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        additional_sources: Vec<RecordingSource>,
        /// Names this tee, so a call can carry **several** at once (for example one transcribed and
        /// one streamed to a second listener), each with its own direction, channels, rate,
        /// WebSocket and task. Caller-chosen and unique per call: 1 to
        /// [`MAX_WS_TEE_STREAM_ID_LEN`] bytes of `[A-Za-z0-9._:-]`, refused with the
        /// `ws-tee-stream-id` token otherwise. It is the `streamId` of the WebSocket `start` frame and
        /// the `stream_id` of `ws_tee_started` / `ws_tee_ended`.
        ///
        /// Attaching an id the call already has **replaces only that tee** (the old one ends with
        /// `detached`). `None` is the call's own *default tee*, a slot of its own: exactly today's
        /// behaviour, with the stream id `tee-<call_id>`, and it never replaces or is replaced by a
        /// named one. A call carries at most [`MAX_WS_TEES_PER_CALL`] tees; attaching a new id past
        /// that is refused with `ws-tee-limit` (a replacement never counts against it).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stream_id: Option<String>,
    },
    /// Detach one WebSocket tee from a call, closing its stream. With `stream_id` it detaches the tee
    /// attached under that id; without one it detaches the call's default tee (the one attached
    /// without an id) and leaves the named ones running. Idempotent: detaching a tee the call does
    /// not have (an unknown id, or a call with no tee at all) is not an error.
    DetachWsTee {
        call_id: String,
        from_tag: String,
        /// The tee to detach, as named on [`Command::AttachWsTee`]. `None` ⇒ the default tee.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stream_id: Option<String>,
    },
    /// Attach — or **re-point** — the WebSocket **takeover** bridge on a live call: leg A's audio is
    /// pumped to `ws_uri` in both directions, and the WS server becomes A's far side.
    ///
    /// This is the runtime twin of `ProfileFlags::ws_uri`, which can only ever stand a bridge up at
    /// negotiation. Two distinct things, one verb, following [`Command::AttachWsTee`]'s
    /// replace-on-existing shape:
    ///
    /// * On a call that **already has** a takeover bridge this is a **re-point**: the existing
    ///   connection is closed and a new one is dialled to `ws_uri`, keeping the leg's negotiated
    ///   codec, wire rate, source gate, SRTP keying and ICE-selected egress. This is how a live
    ///   call's audio is moved to a different consumer without a re-INVITE.
    /// * On a call that has **no** bridge this is a **takeover** of the offerer of an answered
    ///   two-party call. On a plain relay the A-to-B relay is unwired and A's media is redirected
    ///   into the bridge. On a call whose media runs in the engine's decoding actor (SDES or DTLS
    ///   crypto bridge, ICE, transcoding) the legs never move: the actor feeds the bot what the
    ///   offerer says, plays the offerer what the bot says, and **parks** the other party, which
    ///   hears digital silence on its own stream (keys and latch untouched) for as long as the
    ///   takeover lasts. A call something else holds (recording, SIPREC, WS tee, pcap capture,
    ///   DTMF block, interception) is taken over and its taps keep running (what each carries
    ///   while the party is taken is in the control docs); a call in echo-test mode is refused
    ///   `ws-takeover-echo`, so are seated, already-bridged, unanswered,
    ///   video, text, fax and DTLS-pending calls, each with its own token. **The other party hears
    ///   nothing real for as long as the takeover lasts**; that is what a takeover *is*, and
    ///   [`Command::DetachWsBridge`] puts the call back.
    ///
    /// The bridge's uplink processing and wire rate come from `profile`, read exactly as
    /// `answer_local` / `answer` read the profile that carried `ws_uri`: `ws_sample_rate`,
    /// `noise_suppression`, the `echo_*` settings and the `ws_vad*` / `ws_barge_in` turn-taking.
    /// Nothing else in it is read — the source gate, codec and keying stay the leg's own, so an
    /// attach can never widen the gate the negotiation installed. **Absent**, a takeover runs at the
    /// leg's own codec rate with every uplink stage off, and a re-point keeps what the bridge it
    /// replaces had; present on a re-point, it replaces that.
    ///
    /// `mode` is `takeover` (the default, all of the above), `join` (the bot is a third participant,
    /// hearing a mono mix of both parties and heard by both) or `whisper` (the same, heard only by
    /// `whisper_to`, which `whisper` requires and the other modes refuse). An engine older than the
    /// one that advertises `ws_bridge_join` in `node_info` ignores `mode` and **takes over the
    /// offerer**, so send `join` or `whisper` only to an engine that advertises it.
    ///
    /// A native siphon-rtp extension — the NG/bencode front-end does not carry it.
    AttachWsBridge(WsBridgeAttach),
    /// Detach a call's WebSocket **takeover** bridge and put its media path back the way it was.
    ///
    /// Only a bridge [`Command::AttachWsBridge`] created by taking over a live relay can be
    /// detached, because only then is there a relay to return the call to. A bridge negotiated with
    /// `ProfileFlags::ws_uri` **is** the call's media path — nothing was displaced, and for a
    /// single-leg (`answer_local`) takeover there is no second party that could ever be relayed to —
    /// so detaching one is refused rather than answered with a call that has no audio path at all.
    /// Re-point it with [`Command::AttachWsBridge`], or end it with [`Command::Delete`].
    DetachWsBridge { call_id: String, from_tag: String },
    /// Stream both legs of a live two-party call to one duplex stereo WebSocket and isolate the
    /// parties from each other ([`ws_split`]).
    AttachWsSplit(WsSplitAttach),
    /// End a split and put the direct path back, without a re-INVITE ([`ws_split`]).
    DetachWsSplit(WsSplitDetach),
    /// Begin capturing a live call into the engine's pcap spool ([`capture`]).
    StartCapture(CaptureStart),
    /// End a call's capture and finalise its file ([`capture`]).
    StopCapture(CaptureStop),
    /// Begin **lawful-interception content delivery** (ETSI TS 103 221-2 X3) for a call: the engine
    /// frames every accepted media packet on both legs as an X3 PDU and ships it to the Mediation
    /// Function over its own mutually-authenticated TLS connection.
    ///
    /// Additive, like [`Command::AttachWsTee`]: the call keeps relaying, recording and teeing
    /// exactly as it was. The engine delivers the media it *accepted* — after SRTP decryption and
    /// after the authentication and replay checks — so a secure leg yields plaintext RTP and a
    /// forged packet yields nothing.
    ///
    /// Refused when the daemon has no `x3_*` configuration: an intercept that was accepted and then
    /// silently delivered nowhere is the worst possible failure mode.
    AttachX3 {
        call_id: String,
        from_tag: String,
        /// Where the Mediation Function listens, as `host:port`. A hostname is resolved at dial
        /// time and is what the server certificate is verified against.
        delivery: String,
        /// The 16-byte interception task identifier provisioned over X1. Carried opaquely into
        /// every PDU header — the engine never interprets it.
        xid: Xid,
        /// The 8-byte session correlation provisioned over X1, which must be non-zero and must
        /// match the one the signalling plane puts on this session's X2 records (TS 103 221-2
        /// clause 6). Carried opaquely.
        correlation_id: u64,
        /// Which leg the warrant names. The engine knows which leg is the caller and which the
        /// callee, but only the warrant knows which is the *target*, and PDU direction is defined
        /// against the target rather than against a leg.
        target_leg: X3TargetLeg,
    },
    /// Stop lawful-interception content delivery for a call, closing the delivery connection.
    /// Idempotent: detaching a call with no interception is not an error.
    ///
    /// A call can carry several deliveries at once, one [`Command::AttachX3`] per `xid`, `delivery`
    /// and `correlation_id`. Two sessions of one warrant can share a delivery address and differ only
    /// in their Correlation ID: two calls bridged onto one engine call each keep their own LI session
    /// (TS 103 221-2 clause 6). With no selector every delivery on the call ends (the original
    /// meaning); each selector given narrows the match, and `delivery` or `correlation_id` without
    /// `xid` is refused, because either can be shared by two warrants. Each ended delivery reports its
    /// own [`Event::X3Ended`].
    DetachX3 {
        call_id: String,
        from_tag: String,
        /// Detach only this warrant's deliveries.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        xid: Option<Xid>,
        /// Detach only the delivery to this address (as given on the attach), within `xid`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        delivery: Option<String>,
        /// Detach only the session with this Correlation ID (as given on the attach), within `xid`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        correlation_id: Option<u64>,
    },
    /// Authenticate the control connection with the server's shared secret, and optionally present
    /// the stable identity the controller reconnects under. Handled by the control server (not the
    /// session engine); required as the first command when a secret is configured.
    Authenticate {
        token: String,
        /// Stable identity of the controller *process*, so the calls it owns, its event sink and
        /// its per-client quota row survive a reconnect instead of being stranded under an
        /// identity that can never be presented again (docs/security-and-nat.md §5). Derive it
        /// from something that outlives the connection *and* the process — a pod or host name —
        /// and never mix in a boot epoch, which would defeat the point.
        ///
        /// Absent ⇒ identity is the connection, which is exactly today's behaviour: `default`
        /// keeps a client that predates the field working against a newer engine, and
        /// `skip_serializing_if` keeps the frame byte-identical to the old one when there is no
        /// id to present, so a newer client also works against an older engine.
        ///
        /// It is an identity *claim*, not a credential: where a secret is configured the engine
        /// honours it only on a connection that presented the matching token. At most
        /// [`MAX_CONTROLLER_ID_LEN`] bytes, and not empty.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        controller_id: Option<String>,
    },
}

/// Which leg of a call the lawful-interception warrant names as the target
/// ([`Command::AttachX3`]). "Caller" is the offerer (leg A, the `from_tag` side); "callee" is the
/// answerer (leg B).
///
/// This exists separately from [`WsTeeDirection`] because it answers a different question.
/// `WsTeeDirection` is leg-relative and selects *which* audio to stream; this selects the reference
/// point for TS 103 221-2 §5.2.6's target-relative `Payload Direction`, where 2 is "sent to the
/// target" and 3 is "sent from the target". Both legs are always delivered; this decides which
/// direction value each one carries.
///
/// Deliberately **not** `#[non_exhaustive]`: a two-party call has exactly two legs, and mislabelling
/// which one is the target inverts the direction on every delivered packet.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum X3TargetLeg {
    /// The offerer (leg A) is the intercept target.
    Caller,
    /// The answerer (leg B) is the intercept target.
    Callee,
}

/// Which leg(s) of a call a [`Command::AttachWsTee`] streams. "Caller" is the offerer (leg A, the
/// `from_tag` side); "callee" is the answerer (leg B).
///
/// Deliberately **not** `#[non_exhaustive]`: a closed three-way selector describing which audio a
/// consumer receives. A fourth direction would change the shape of the stream, so every consumer
/// has to think about it — the broken `match` is the notification.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WsTeeDirection {
    /// Both legs — stereo (channel 0 = caller, channel 1 = callee) unless `channels = 1` mixes them.
    #[default]
    Both,
    /// Only the caller's (offerer's) audio, as a mono monologue.
    Caller,
    /// Only the callee's (answerer's) audio, as a mono monologue.
    Callee,
}

/// Which voice-activity detector the WS uplink runs (`ProfileFlags::ws_vad_engine`).
///
/// Deliberately **not** `#[non_exhaustive]`: this selects behaviour the caller asked for by name.
/// A consumer that met an unknown detector through a wildcard would have to fall back to the
/// detector the controller was explicitly avoiding — the silent downgrade the engine already
/// refuses at offer time. Exhaustiveness forces the fallback question to be answered in code.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WsVadEngine {
    /// Mean-square energy against a threshold, with a trailing hangover. Cheap and exact, but it
    /// answers "is something loud here", so breathing, mains hum, fan noise and uncancelled echo
    /// all read as speech. The default, and the right choice when a false turn start is harmless.
    #[default]
    Energy,
    /// A neural speech classifier (the Silero v5 network, hand-written in pure Rust and embedded —
    /// no inference runtime, no extra deployment artifact). Answers "is what is here speech", so it
    /// does not turn-start on non-speech noise. Runs on its own 32 ms cadence fed from the frame
    /// clock, which puts the turn-detection floor at 32 ms plus up to one media frame; costs tens
    /// of microseconds per window per call. Pick it for turn taking and barge-in.
    Neural,
}

/// Why a WebSocket tee stream ended, carried by [`Event::WsTeeEnded`].
///
/// `#[non_exhaustive]`: engine-emitted, purely informational. A reason a consumer has not heard of
/// still means "the stream ended", which is the part that drives its state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum WsTeeEndReason {
    /// The controller detached it ([`Command::DetachWsTee`]) or the call was torn down.
    Detached,
    /// The WS server closed the connection.
    ServerClosed,
    /// The WS server sent a `stop` control frame.
    ServerStopped,
    /// The call's media path went away, so no further audio can be teed.
    CallEnded,
    /// A WebSocket/transport error ended the stream.
    TransportError,
    /// A reason this build does not know: what a newer engine's reason decodes to here, so the event
    /// still arrives and still means "the stream ended". This engine never sends it.
    #[serde(other)]
    Unknown,
}

/// Which party of an answered two-party call a WebSocket takeover bot stands in for
/// ([`WsBridgeAttach::party`], echoed on [`Event::WsBridgeStarted`] and
/// [`Event::WsBridgeEnded`]).
///
/// Deliberately not `#[non_exhaustive]` and with no catch-all: a value this build does not know
/// fails the frame, because reading it as the offerer would take the wrong party of a live call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TakeoverParty {
    /// The party that sent the offer (the call's `from_tag`, leg A). What a takeover always took
    /// before this field existed.
    #[default]
    Offerer,
    /// The party that answered (the `to_tag` leg, leg B).
    Answerer,
}

/// Why a WebSocket **takeover** bridge ended, carried by [`Event::WsBridgeEnded`].
///
/// The takeover twin of [`WsTeeEndReason`], and the reason the event exists at all: a tee dying
/// costs a consumer its copy, while a takeover bridge dying costs the *call* its far side. Anything
/// other than [`WsBridgeEndReason::Detached`] means a live call is now one-way.
///
/// `#[non_exhaustive]`: engine-emitted, purely informational. A reason a consumer has not heard of
/// still means "the bridge ended", which is the part that drives its state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum WsBridgeEndReason {
    /// The controller detached it ([`Command::DetachWsBridge`]) or re-pointed it
    /// ([`Command::AttachWsBridge`] on a call that already had one) — the only orderly end.
    Detached,
    /// The WS server closed the connection.
    ServerClosed,
    /// The WS server sent a `stop` control frame.
    ServerStopped,
    /// The call was torn down, so the bridge went with it.
    CallEnded,
    /// A WebSocket/transport error ended it.
    TransportError,
    /// A standby restored a call that had a joined or whispering bot when it was checkpointed: the
    /// checkpoint holds the plain two-party call, so the bot is not part of it. Only the join and
    /// whisper modes end this way.
    Restored,
    /// A reason this build does not know: what a newer engine's reason decodes to here, so the event
    /// still arrives and still means "the bridge ended". This engine never sends it.
    #[serde(other)]
    Unknown,
}

/// The lender of a [`Command::JoinLeg`]: the single-leg call whose leg is joined to the host's.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinedLeg {
    /// The `call_id` of the lender call.
    pub call_id: String,
    /// The `from_tag` the lender call was made with.
    pub from_tag: String,
}

/// Why a join ended ([`Event::JoinEnded`]).
///
/// `#[non_exhaustive]`: engine-emitted, purely informational. A reason a consumer has not heard of
/// still means "the join ended", which is the part that drives its state machine.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum JoinEndReason {
    /// The controller ended it ([`Command::UnjoinLeg`]).
    Unjoined,
    /// The other call was deleted.
    PeerDeleted,
    /// The other call was reaped for want of media or a failed consent check.
    PeerMediaTimeout,
    /// An internal error ended it.
    Error,
    /// A reason this build does not know: what a newer engine's reason decodes to here. This engine
    /// never sends it.
    #[serde(other)]
    Unknown,
}

/// A participant's role in a conference — the audio routing matrix (call-centre / PBX). Tagged on
/// `"role"`. The symmetric "everyone hears everyone" conference is the [`ConferenceRole::Talker`] case.
///
/// Deliberately **not** `#[non_exhaustive]`: the role *is* the routing matrix. A new role is by
/// definition a new row and column in who-hears-whom, and a mixer that swept it into a wildcard
/// would seat the participant with the wrong audience — a privacy failure, not a missing feature.
/// Every consumer must be made to handle it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "role", rename_all = "snake_case")]
pub enum ConferenceRole {
    /// Hears the room (mixed-minus-self) and is heard — a normal participant (the default).
    #[default]
    Talker,
    /// Hears the room, contributes nothing (a webinar attendee / music-on-hold).
    Listener,
    /// Seated but muted — hears the room, contributes nothing.
    Muted,
    /// Whispers privately to one participant (supervisor coaching). Excluded from the public room mix.
    Whisper { target: String },
    /// Monitors one participant directly (supervisor listen), the target unaware; may also whisper.
    Monitor {
        target: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        whisper_target: Option<String>,
    },
}

/// What a conference seat's RFC 4733 telephone-events do ([`Command::ConferenceJoin`],
/// [`Command::ConferenceRoute`]).
///
/// Deliberately **not** `#[non_exhaustive]`: the value decides whether a seat's digits reach the
/// other seats, and a consumer must handle a new mode explicitly.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConferenceDtmf {
    /// The digits stay events: raised as `dtmf` and never sent on to another seat (the default).
    #[default]
    Events,
    /// The room also regenerates the seat's telephone-events toward every other seat, each in that
    /// seat's own payload type, clock and stream (RFC 4733).
    Forward,
}

/// Which of a party's streams an RTCP APP packet travels on ([`Command::SendRtcpApp`],
/// [`Event::RtcpApp`]).
///
/// Deliberately **not** `#[non_exhaustive]`: a controller sending on a stream the engine reads as
/// some other stream would put floor control where the client does not listen.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RtcpAppStream {
    /// The floor-control stream: `m=application <port> udp MCPTT` (3GPP TS 24.380), or a WebRTC
    /// seat's floor data channel.
    #[default]
    Floor,
    /// The audio stream's RTCP, which some clients use for APP packets too.
    Audio,
}

impl RtcpAppStream {
    /// Whether this is [`RtcpAppStream::Floor`], the value left off the wire.
    #[must_use]
    pub fn is_floor(&self) -> bool {
        matches!(self, Self::Floor)
    }
}

/// The direction(s) audio flows across a conference bridge ([`Command::ConferenceBridge`]).
///
/// Deliberately **not** `#[non_exhaustive]`: three values that exhaust the possibilities for two
/// rooms, and getting one wrong means audio crossing a bridge it was not meant to cross.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BridgeDirection {
    /// Both rooms hear each other (the default).
    #[default]
    Both,
    /// Only room A's participants are heard in room B.
    AToB,
    /// Only room B's participants are heard in room A.
    BToA,
}

/// How many times a [`Command::PlayMedia`] plays its source.
///
/// On the wire this is either a **number** — a total play count, where `0` and `1` both mean once —
/// or the **string `"inf"`**, which plays until the playback is stopped or its `duration_ms` cap
/// expires. `"inf"` deliberately mirrors the `*inf` suffix a [`PlayMediaSource::Tone`] cadence has
/// always accepted, so one spelling means "endless" everywhere in the contract.
///
/// Music on hold, queue music and park music are why it exists: they play for an unbounded time, and
/// approximating that with a large finite count leaves an audible gap at every re-issue and puts a
/// per-caller timer in the controller for something the engine's player already does internally. An
/// endless play's accept carries **no** `duration_ms`, because there is none to report.
///
/// Serde is hand-written rather than `#[serde(untagged)]`: untagged would accept any string as
/// `Forever` or silently fall through on a typo, and the error message matters more than the four
/// lines it saves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlayRepeat {
    /// Play the source this many times in total. `0` and `1` both mean once — `repeat_times` has
    /// always been a total play count on this wire, not a count of *extra* repeats.
    Times(u64),
    /// Play until stopped (`"inf"`).
    Forever,
}

impl PlayRepeat {
    /// The wire token for an endless play — the same one the tone cadence grammar uses.
    const FOREVER_TOKEN: &'static str = "inf";
}

impl From<u64> for PlayRepeat {
    fn from(times: u64) -> Self {
        PlayRepeat::Times(times)
    }
}

impl Serialize for PlayRepeat {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self {
            PlayRepeat::Times(times) => serializer.serialize_u64(*times),
            PlayRepeat::Forever => serializer.serialize_str(Self::FOREVER_TOKEN),
        }
    }
}

impl<'de> Deserialize<'de> for PlayRepeat {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RepeatVisitor;

        impl serde::de::Visitor<'_> for RepeatVisitor {
            type Value = PlayRepeat;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(
                    formatter,
                    "a play count (non-negative integer) or \"{}\"",
                    PlayRepeat::FOREVER_TOKEN
                )
            }

            fn visit_u64<E: serde::de::Error>(self, times: u64) -> Result<Self::Value, E> {
                Ok(PlayRepeat::Times(times))
            }

            // A JSON encoder that writes a small count as a signed integer still round-trips; a
            // negative one is refused rather than wrapping into an enormous play count.
            fn visit_i64<E: serde::de::Error>(self, times: i64) -> Result<Self::Value, E> {
                u64::try_from(times)
                    .map(PlayRepeat::Times)
                    .map_err(|_| E::custom(format!("repeat_times must not be negative: {times}")))
            }

            fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                if value.eq_ignore_ascii_case(PlayRepeat::FOREVER_TOKEN) {
                    Ok(PlayRepeat::Forever)
                } else {
                    Err(E::custom(format!(
                        "repeat_times must be a number or \"{}\", got {value:?}",
                        PlayRepeat::FOREVER_TOKEN
                    )))
                }
            }
        }

        deserializer.deserialize_any(RepeatVisitor)
    }
}

/// Source for [`Command::PlayMedia`]. Tagged on `"source"`.
///
/// `#[non_exhaustive]`: the source list grows with the engine (this release added `tone` and
/// `http`), and a controller should not have to be rebuilt for a source it does not use. The
/// engine refuses a source it cannot resolve with a `CmdResult::Error` rather than accepting the
/// play and never producing audio.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "source", rename_all = "snake_case")]
#[non_exhaustive]
pub enum PlayMediaSource {
    /// A path on the engine host.
    File { path: String },
    /// Raw audio bytes carried inline, at most [`MAX_PLAY_BLOB_LEN`].
    ///
    /// Sent as a base64 string under `data_base64` (RFC 4648 §4). Received from either that or the
    /// earlier `data` array of decimal byte values, which took roughly 3.5 characters per byte and
    /// so capped a blob near 300 KB. The key changed along with the encoding so that an engine which
    /// only knows `data` refuses the request outright rather than playing the base64 text as audio.
    Blob {
        #[serde(rename = "data_base64", alias = "data", with = "base64::blob_data")]
        data: Vec<u8>,
    },
    /// A prompt id in the engine's media database.
    DbId { id: u64 },
    /// A synthesised call-progress tone — no audio file to ship or provision.
    ///
    /// `tone` is either a **preset name** (`ringback_eu`, `busy_na`, `dial_uk`, …) or an explicit
    /// **cadence spec** in the engine's tone grammar, e.g. `425/1000,0/4000*inf` for 425 Hz one
    /// second on, four seconds off, forever. The two are told apart by the `/`: a preset name never
    /// contains one and a cadence spec is never valid without one. A tone is rendered directly at
    /// the leg's codec rate, so it is never resampled. See `docs/control/json.md` for the preset
    /// table (with the standard each entry comes from) and the grammar.
    Tone { tone: String },
    /// A WAV fetched over HTTP or HTTPS by the **engine**, from the engine's own network position.
    ///
    /// The fetch is bounded — connect timeout, first-byte timeout, overall deadline, response-size
    /// cap and a redirect cap, all configurable on the daemon — and runs off the media path, so a
    /// URL that never answers can never stall the leg. `play_media` accepts immediately with a
    /// `play_id` and `duration_ms` absent (the length is not known until the body has arrived); a
    /// fetch that fails for any reason ends the playback with
    /// [`Event::PlayFinished`]`{ reason: error }` carrying that `play_id`.
    ///
    /// Only `http://` and `https://` are accepted. The engine fetches from wherever it sits, so an
    /// operator who does not fully trust the controller should restrict the reachable hosts — see
    /// the security note in `docs/control/json.md`.
    Http { url: String },
}

/// The longest data channel label, in octets: the DCEP label length is a 16-bit field (RFC 8832
/// §5.1), and the label is capped at one octet's worth so it stays printable in a log line.
pub const MAX_FLOOR_CHANNEL_LABEL_LEN: usize = 255;

/// The format token of a transmission control stream's `m=application <port> udp <token>` line:
/// the media plane control channel the engine terminates (RTCP APP packets only).
///
/// The tokens are spec-defined, so they are typed rather than free text: `MCPTT` is the floor
/// control stream of 3GPP TS 24.380 §14, `MCVideo` the transmission control stream of 3GPP
/// TS 24.581 §4.3.3.1 (table 4.3.3.1-1: media `application`, port the RTCP port, protocol `udp`).
/// Any other token is refused when the frame is read.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum ControlFormat {
    /// `MCPTT`: floor control (TS 24.380).
    #[default]
    #[serde(rename = "MCPTT")]
    Mcptt,
    /// `MCVideo`: transmission control (TS 24.581).
    #[serde(rename = "MCVideo")]
    Mcvideo,
}

impl ControlFormat {
    /// The token as it appears on the `m=` line and after `a=fmtp:`.
    #[must_use]
    pub const fn token(self) -> &'static str {
        match self {
            Self::Mcptt => "MCPTT",
            Self::Mcvideo => "MCVideo",
        }
    }

    /// The format a media line's token names, or `None` for any other token. Exact, as the specs
    /// write them.
    #[must_use]
    pub fn from_token(token: &str) -> Option<Self> {
        match token {
            "MCPTT" => Some(Self::Mcptt),
            "MCVideo" => Some(Self::Mcvideo),
            _ => None,
        }
    }
}

/// How a forwarding room carries media ([`Command::ForwardJoin`], [`Command::ForwardOffer`]).
///
/// Deliberately **not** `#[non_exhaustive]`: the two modes differ in whether the engine may touch
/// the packets, and a controller must not guess.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ForwardMedia {
    /// The default: an RTP translator (RFC 3550 §7). Each seat gets its own SSRC with continuous
    /// sequence numbers and timestamps, and the engine may transcode.
    #[default]
    Translate,
    /// Forward the talker's RTP and audio SRTCP byte for byte: no SSRC, sequence number or
    /// timestamp rewrite, no transcoding, no engine-generated reports, and the receivers' RTCP is
    /// dropped. End-to-end SRTP (3GPP TS 33.180 §7.5.2 NOTE 3) needs the sender's SSRC kept. The
    /// first seat fixes the room's mode, and a WebRTC (DTLS-SRTP) seat is refused in a preserve room.
    Preserve,
}

impl ForwardMedia {
    fn is_translate(&self) -> bool {
        *self == Self::Translate
    }
}

/// Per-leg media-handling flags. JSON twin of SIPhon's `NgFlags` (rtpengine profile).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProfileFlags {
    /// e.g. `RTP/AVP`, `RTP/SAVP`, `RTP/AVPF`, `RTP/SAVPF`, `UDP/TLS/RTP/SAVPF`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_protocol: Option<String>,
    /// `remove` | `force` | `force-relay`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ice: Option<String>,
    /// `passive` | `active` | `actpass` | `off`: the offered far-leg `a=setup`, or `off` for a plain far
    /// leg (terminating a DTLS-SRTP caller); on `answer`, `passive` answers such a caller passive.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dtls: Option<String>,
    /// SDP fields to rewrite (e.g. `["origin"]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub replace: Vec<String>,
    /// Address family for the **far** (outbound) leg's engine endpoints (`"IP4"` | `"IP6"`), for
    /// IPv4↔IPv6 interworking — e.g. a v6 VoLTE access leg bridged to a v4 PSTN core. When unset the
    /// far leg uses the offer's family (single-family relay). The near leg always follows the offerer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address_family: Option<String>,
    /// Behavioral flags (e.g. `trust-address`, `symmetric`, `port-latching`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flags: Vec<String>,
    /// NAT leg designation pair (e.g. `["external", "internal"]`), reversed on answer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub direction: Vec<String>,
    /// Whether to record this call leg.
    #[serde(default, skip_serializing_if = "is_false")]
    pub record_call: bool,
    /// Recording output directory/path, when recording.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_path: Option<String>,
    /// Capture this call into the engine's pcap spool from its first packet ([`capture`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub capture: Option<CaptureRequest>,
    /// Apply single-channel noise suppression to this call's decoded ingress audio before it is
    /// transcoded/relayed toward the peer (and captured by recording/forks). Engaged only where the
    /// leg is transcoded through userspace and the ingress codec's native rate is 8 or 16 kHz (the
    /// rates the suppressor supports) — inert on an in-kernel passthrough or a 48 kHz codec. Setting
    /// it forces the call out of the in-kernel fast path onto the media slow path, exactly as
    /// `record_call` does. A native siphon-rtp extension — the NG/bencode front-end does not set it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub noise_suppression: bool,
    /// Apply acoustic/line echo cancellation (`siphon-rtp-dsp`'s `EchoCanceller`) to this leg's
    /// **send** path, using the audio played *toward* that party as the far-end reference. On a
    /// transcoding (or promoted same-codec) call the engine cancels each party's decoded uplink echo
    /// in the near-end codec domain (pre-resample/re-encode) before it is forwarded to the peer, the
    /// reference being the reverse direction's egress PCM (what the engine sent toward that party);
    /// on a WebSocket voice-AI bridge it cancels the phone uplink toward the AI using the AI downlink
    /// as the reference. The canceller runs at the codec's native rate — narrowband 8 kHz or wideband
    /// 16 kHz (G.711, AMR-WB, G.722) — so a codec at another rate passes through uncancelled. Like
    /// `noise_suppression`, setting it on a same-codec plaintext call promotes it from the in-kernel
    /// relay to the userspace media pipeline (decode → cancel → re-encode). A native siphon-rtp
    /// extension — the NG/bencode front-end does not set it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub echo_cancellation: bool,
    /// How far from the reference the echo canceller looks for the returning echo, in milliseconds —
    /// the GCC-PHAT bulk-delay search window. `None` uses the engine default (256 ms).
    ///
    /// The delay this must span is **not** an acoustic loudspeaker→microphone path. The reference is
    /// what the engine sent *toward* a party and the echo arrives on that party's uplink, so the
    /// entire media path sits in the loop twice with the acoustic reflection between: on a relayed
    /// call, access → carrier → access each way. A softphone on the same LAN comes back inside a few
    /// tens of milliseconds; a handset behind a mobile network and a PSTN carrier is conventionally
    /// 100–200 ms *each way* before the acoustic path is reached at all. Where the far party is, is
    /// a property of the deployment, which is why this is a knob and not a constant.
    ///
    /// **An echo outside the window is not found.** The estimator commits only a peak that stands
    /// clear of the correlation floor, and until it has one the leg passes through uncancelled. So a
    /// too-narrow window looks exactly like a line with no echo on it: no lock, nothing cancelled.
    /// The engine logs the committed delay and the window it was found in on the
    /// `siphon_rtp::media` target, logs when a search found no echo, and exports
    /// `siphon_rtp_aec_delay_weak_locks_total` (cancellers that found nothing to commit); on a
    /// voice-AI bridge the visible symptom of a window that is too short is an agent that barges in
    /// on its own voice.
    ///
    /// Accepted range [`ECHO_DELAY_SEARCH_MS_MIN`]–[`ECHO_DELAY_SEARCH_MS_MAX`] (16–1000 ms) as a
    /// search window, and [`ECHO_LONG_TAIL_MS_MIN`]–[`ECHO_LONG_TAIL_MS_MAX`] when `echo_long_tail`
    /// is set and this is read as a tail instead; a value outside the applicable one fails the
    /// offer/answer. The two currently coincide, but they are separate bounds and have differed
    /// before — validate against the constant for the reading you are asking for, not against one
    /// hardcoded range. Widening is not free:
    /// the estimation FFT is sized at ≥ 2× the window and rounded to a power of two, so crossing
    /// 256 ms at a 16 kHz rate doubles both the estimator's per-leg memory and the audio it needs
    /// before its first lock (roughly 1.5 s → 3 s of far-end speech). A value the negotiated rate
    /// cannot express is clamped down with a warning rather than rejected, since dropping the
    /// canceller entirely would be strictly worse than a narrower window. Inert without
    /// `echo_cancellation`. A native siphon-rtp extension — the NG/bencode front-end does not set it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub echo_delay_search_ms: Option<u32>,
    /// Span the echo path with the adaptive filter itself instead of estimating a bulk delay first —
    /// the posture for a leg whose delay the estimator cannot be trusted to find.
    ///
    /// The two modes differ in **how they fail**, which is the whole reason both exist. Estimation is
    /// cheap and precise when it works, but it commits the tallest correlation peak inside its search
    /// window whatever that peak is, so an echo beyond the window yields a lock on noise and a filter
    /// that adapts against a reference that is not the echo: it cancels nothing and looks perfectly
    /// healthy doing it. A long tail makes no alignment decision at all, so it has nothing to get
    /// wrong; it is simply slower to converge and more expensive per frame.
    ///
    /// With this set, `echo_delay_search_ms` names the **tail length** rather than a search window,
    /// and the two are mutually exclusive in meaning — setting this alongside a request the engine
    /// would have to interpret as a search window fails the offer/answer rather than silently
    /// preferring one reading.
    ///
    /// Not free, and deliberately opt-in: the MDF runs its gradient constraint's transform pair
    /// *inside* the per-partition loop, so per-frame cost scales with the tail. Going from the 64 ms
    /// default to a 512 ms long tail is roughly **6×** the canceller's per-frame work, and to the
    /// 1 s ceiling roughly **11.5×** (1.7× that on average with a caller one second in eight over
    /// the far end, 1.8× while both filters adapt): ~1.2 ms per 20 ms frame at 16 kHz on average, ~1.3 ms
    /// (about 6.5 % of a core) sustained, per call, with per-leg state from 303 KiB to 552 KiB. Inside a 20 ms budget
    /// throughout, and not something to pay on every call.
    ///
    /// Accepted range as a tail is [`ECHO_LONG_TAIL_MS_MIN`]–[`ECHO_LONG_TAIL_MS_MAX`], and that
    /// ceiling is a *duration* both supported media rates can serve. It was 512 ms until it was
    /// found to be short of a relayed echo path at 16 kHz — the tail cap is a tap count, so tying
    /// the published ceiling to it made the ceiling mean half as long at the wideband rate, on
    /// exactly the leg most likely to need it.
    ///
    /// Inert without `echo_cancellation`. A native siphon-rtp extension — the NG/bencode front-end
    /// does not set it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub echo_long_tail: bool,
    /// Chain the residual-echo suppressor after the linear canceller — a frequency-selective
    /// post-filter on what cancellation leaves behind, keyed on far-end activity.
    ///
    /// Even a well-aligned canceller leaves residual, and on a nonlinear endpoint (a handset that
    /// re-encodes, a speakerphone) it leaves a lot. The post-filter is the standard answer and is
    /// strictly better than the blanket half-duplex an application can implement without a reference
    /// signal, because it is proportional and per-band rather than muting a party outright.
    ///
    /// Opt-in because it costs **latency**, not just cycles: it adds one WOLA window (~32 ms) on top
    /// of the MDF's ~16 ms block delay, which is real on a turn-taking voice-AI bridge where the
    /// round trip is what an interruption feels like. Available at 8 and 16 kHz only; at any other
    /// rate the request is logged and the linear canceller runs without it, rather than the leg
    /// losing echo cancellation altogether. Inert without `echo_cancellation`. A native siphon-rtp
    /// extension — the NG/bencode front-end does not set it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub echo_residual_suppression: bool,
    /// Watch this call's decoded ingress audio for the short single tone an answering machine plays
    /// before it starts recording (the "voicemail beep"), and report it as [`Event::BeepDetected`].
    /// The media half of answering-machine detection: a controller that gets the event can abort an
    /// attended transfer instead of bridging the caller into a voicemail box.
    ///
    /// Set per leg — the flag arms the detector on the leg the `offer`/`answer` carrying it names, so
    /// arming it on the outbound (callee) leg is what watches the party that might be a machine. Like
    /// `noise_suppression` / `echo_cancellation` it needs decoded audio, so setting it promotes a
    /// same-codec plaintext call from the in-kernel relay to the userspace media pipeline; it is
    /// inert on a codec whose native rate is neither 8 nor 16 kHz. The event fires **once** per leg
    /// per call — there is no mid-call re-arm. A native siphon-rtp extension — the NG/bencode
    /// front-end does not set it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub beep_detection: bool,
    /// How long, in milliseconds, the beep detector waits after a candidate tone ends to confirm no
    /// repeat follows it — the discriminator that keeps a cadenced ringback / busy / congestion /
    /// special-information tone from reading as a record tone. It is also the detection latency: the
    /// event arrives this long after the beep. `None` uses the engine default (4500 ms, longer than
    /// the 4 s silent interval of the slowest widely deployed ringback cadence). Lower it to trade
    /// cadence robustness for latency. Inert without `beep_detection`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub beep_cadence_guard_ms: Option<u32>,
    /// Watch the caller's decoded audio for a fax machine's tones, CNG (it is calling, ITU-T T.30
    /// §4.2) and CED or ANSam (it answered, §4.1), and report each as [`Event::FaxDetected`], once
    /// per tone per call. What a controller waits on before arming `fax_receive` or `fax_send` and
    /// moving the call to T.38.
    ///
    /// Honoured on a call the engine terminates on its own media pipeline: `answer_local`, and an
    /// `offer_local` call (on the offer's profile or the answer's). Refused on a relayed call and on
    /// a `ws_uri` takeover. Inert on a codec whose native rate is neither 8 nor 16 kHz. A native
    /// siphon-rtp extension — the NG/bencode front-end does not set it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub fax_detection: bool,
    /// Pin this call to opaque relay: the engine forwards the payload it receives, byte for byte, and
    /// refuses anything that would decode the audio. Set it on a call carrying T.30 fax — either as
    /// G.711 passthrough or alongside a relayed T.38 stream.
    ///
    /// A fax is a modem signal, not speech. Every stage of the media pipeline that helps a voice call
    /// destroys it: noise suppression and echo cancellation subtract from the waveform, packet loss
    /// concealment invents samples the far modem's demodulator reads as data, and a codec cycle
    /// requantizes it. **A µ-law ↔ A-law transcode is enough**, which is the trap this flag exists to
    /// close: `transcode` is never asked for explicitly, it is derived from the two legs' primary
    /// codecs, so a G.711µ caller and a G.711A callee silently take the userspace media path.
    ///
    /// It is an assertion, so it fails loudly rather than quietly downgrading. Combined with
    /// `noise_suppression`, `echo_cancellation`, `beep_detection`, `record_call` or `ws_uri` — all of
    /// which need the decoded audio — the offer/answer is **refused**. So is an answer whose codec
    /// does not match the offer's, and a `codec-transcode-…` / `codec-mask-…` directive in `flags`.
    /// Mid-call, a verb that would pull the call into the processing pipeline (`play_media`, `echo`,
    /// WAV `start_recording`, a WebSocket tee, a local answer) is refused for as long as the pin
    /// holds; the verbs that promote for verbatim relay only — pcap `start recording`, `block DTMF`
    /// and X3 interception — are unaffected, because they never decode.
    ///
    /// Inert in the sense that it adds no processing of its own: a same-codec relay call already
    /// forwards opaquely and constructs no codec, so on a correctly configured fax call this flag
    /// changes nothing except what the engine will agree to do next. A native siphon-rtp extension —
    /// the NG/bencode front-end does not set it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub fax_passthrough: bool,
    /// Attach this call's offerer (leg A) audio to an external WebSocket media server (the
    /// mod_audio_stream / voice-AI integration). When set on `offer`/`answer`, the engine dials this
    /// URI as a WebSocket client and bridges leg A's RTP to it (decode → L16 uplink, L16 downlink →
    /// encode); the A↔B relay/transcode path is not wired in this mode (the WS server is A's far
    /// side). A native siphon-rtp extension — the NG/bencode front-end does not set it. Both `ws://`
    /// and `wss://` (TLS on ring/rustls, trust from the webpki-roots CA bundle) are dialled.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_uri: Option<String>,
    /// Run a local energy-VAD on the WS voice-AI uplink (`ws_uri`): the bridge emits
    /// `speech_started` / `speech_stopped` control frames on the caller's speech edges, so the
    /// inference server gets turn boundaries (and the turn **endpoint**) without running its own VAD —
    /// lower turn latency. Inert without `ws_uri`. A native siphon-rtp extension; the NG/bencode
    /// front-end does not set it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub ws_vad: bool,
    /// Local barge-in on the WS voice-AI leg: when the caller starts speaking, the bridge flushes the
    /// queued downlink playout in the same tick (no server round-trip) and notifies the server via
    /// `speech_started`. Implies `ws_vad`. Inert without `ws_uri`.
    #[serde(default, skip_serializing_if = "is_false")]
    pub ws_barge_in: bool,
    /// Mean-square energy threshold for the WS uplink VAD. `None` uses a sensible 8/16 kHz L16 default
    /// (~1_000_000); higher is less sensitive. Only meaningful with `ws_vad` / `ws_barge_in`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_vad_threshold: Option<i64>,
    /// Trailing hangover for the WS uplink VAD, in milliseconds — how long speech is held after energy
    /// drops before `speech_stopped` (the turn endpoint) fires. `None` uses ~200 ms. Only meaningful
    /// with `ws_vad` / `ws_barge_in`, and only with the `energy` detector (the `neural` one holds
    /// speech with its own probability hysteresis instead).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_vad_hangover_ms: Option<u32>,
    /// L16 wire sample rate in Hz for the `ws_uri` takeover bridge, **independent of the leg's codec
    /// rate** and applied in **both** directions: the engine resamples leg A's decoded uplink into it
    /// and resamples the server's downlink playout back into the leg's codec rate before re-encoding.
    /// So an 8 kHz G.711 call can speak 16 kHz L16 to the server, and a server rendering 24 kHz audio
    /// into that call is played at the right speed and pitch instead of the wrong one. It is also the
    /// domain the uplink noise suppressor and echo canceller run in — the audio the far side actually
    /// hears — and those engage only at 8 or 16 kHz, so another rate leaves them off without changing
    /// the wire rate. Must be a multiple of 1000 within 8000–48000; anything else fails the
    /// offer/answer rather than being clamped. `None` ⇒ today's behaviour: the leg codec's own PCM
    /// rate (8000 for G.711, 16000 for G.722/AMR-WB), with no conversion in either direction. Inert
    /// without `ws_uri`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_sample_rate: Option<u32>,
    /// Which detector the WS uplink VAD runs. `None` ⇒ [`WsVadEngine::Energy`], the historical
    /// behaviour. Only meaningful with `ws_vad` / `ws_barge_in`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_vad_engine: Option<WsVadEngine>,
    /// **Leading** minimum-speech run, in milliseconds: how long the uplink must read as speech
    /// *continuously* before the `speech_started` edge (and barge-in) fires. `None` ⇒ no leading
    /// requirement, i.e. the edge fires on the first speech frame, which is what lets a cough, a
    /// door or one burst of echo interrupt a prompt. Rounded up to whole ptime frames, and it adds
    /// directly to turn-start latency, so 60–120 ms is the useful range. Works with either
    /// detector. Only meaningful with `ws_vad` / `ws_barge_in`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_vad_min_speech_ms: Option<u32>,
    /// Observe this call's RFC 4103 Real-Time Text (`m=text`) stream at the control plane: when set (and
    /// the call negotiated a plaintext text stream and the owner has an event sink), the engine promotes
    /// **only** the low-rate text stream to a userspace processor that RED-depacketizes + reassembles it
    /// and emits [`Event::Text`] per recovered increment, plus per-leg [`TextStreamStats`] in the
    /// end-of-call [`Event::CallSummary`]. The audio relay/transcode path is untouched — text
    /// observability never promotes audio. Inert on an audio-only call. Recording (`start recording`)
    /// promotes the text stream too, independently of this flag. A native siphon-rtp extension — the
    /// NG/bencode front-end does not set it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub text_events: bool,
    /// The real post-NAT source IP the SIP proxy saw this request arrive from (rtpengine's
    /// `received-from`). When a NATed UA advertises a private `c=` address, its media actually
    /// originates from its NAT's *public* IP — this is that IP. The engine gates the leg's ingress to
    /// it, a **tighter** RTPBleed source gate than the (unusable) signalled private address would
    /// yield (docs/security-and-nat.md §4 layer 2). Only the IP is carried — the media port differs
    /// from the signalling port, so the port is never gated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub received_from: Option<std::net::IpAddr>,
    /// The SIP `Call-ID` of the dialog this leg belongs to, at most [`MAX_SIP_CALL_ID_LEN`] bytes.
    /// Named on the `offer` (or `answer_local`) for the offerer's leg and on the `answer` for the
    /// answerer's. It is the correlation id of every HEP capture exported for that leg — the raw
    /// RTCP, its QoS report, the text QoS report — which is what lets a collector file the media
    /// under the call's signalling. A B2BUA's two legs are two dialogs, so each leg carries its own.
    /// Absent, the leg is correlated by the engine's `call_id`, which is the `Call-ID` itself only
    /// when the controller used it as one (the NG front-end does).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sip_call_id: Option<String>,
    /// Attach a **WebSocket tee** to this call at offer/answer time — the declarative twin of
    /// [`Command::AttachWsTee`], so a controller does not need a second round-trip. Unlike `ws_uri`
    /// (takeover), a tee is send-only and leaves the A↔B relay/transcode path wired: the call relays
    /// normally *and* streams its decoded audio to this URI. Applied once the call's media path exists
    /// (i.e. on `answer` / `answer_local`), and torn down with the call. A native siphon-rtp extension
    /// — the NG/bencode front-end does not set it.
    ///
    /// A tee is a reason to decode, like `record_call`: a secure call the engine would otherwise carry
    /// on a crypto bridge is carried by its decoding pipeline instead. A tee attached later to such a
    /// bridge works too, decoding the plaintext the bridge holds between its transforms.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_tee: Option<String>,
    /// Which leg(s) `ws_tee` streams. `None` ⇒ both. Inert without `ws_tee`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_tee_direction: Option<WsTeeDirection>,
    /// Wire channel count for `ws_tee`: `2` = stereo caller/callee, `1` = mixed mono. `None` ⇒ 2 when
    /// both legs are teed, 1 for a single leg. Inert without `ws_tee`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_tee_channels: Option<u8>,
    /// L16 wire sample rate in Hz for `ws_tee` — the declarative twin of
    /// [`Command::AttachWsTee`]'s `sample_rate`, and independent of either leg's codec rate: each
    /// tapped leg's decoded PCM is resampled into it before framing. Must be a multiple of 1000
    /// within 8000–48000; anything else fails the answer rather than being clamped. `None` ⇒ today's
    /// behaviour: follow the tapped leg's own codec PCM rate. Inert without `ws_tee`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws_tee_sample_rate: Option<u32>,
    /// rtpengine `rtcp-mux` directive list (`offer` | `require` | `demux` | `accept` | `reject` |
    /// `remove`), letting the controller override the mux decision derived from the offered SDP
    /// (RFC 5761). Empty ⇒ mirror the offer (the default). See [`crate`] callers / the engine's
    /// `offer`/`answer` for the per-side resolution.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub rtcp_mux: Vec<String>,
    /// The parameters of the `a=fmtp:MCPTT` line the engine puts on an anchored floor-control
    /// stream (`m=application <port> udp MCPTT`, 3GPP TS 24.380 §14, SDP per TS 24.379), e.g.
    /// `mc_queueing;mc_priority=5;mc_granted;mc_implicit_request`. Emitted exactly as given, never
    /// edited: the floor-control server's capabilities are the controller's to declare. `None`
    /// answers the floor stream with no fmtp line; on a `forward_offer` it also leaves the floor
    /// stream out of the offer. A line break inside is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub floor_fmtp: Option<String>,
    /// Carry the seat's `m=video` in a translating forwarding room (`forward_join`, `forward_offer`;
    /// see [`VideoProfile`]). `None` declines every video stream at port 0.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub video: Option<VideoProfile>,
    /// SRTCP keys for the floor-control stream, AEAD_AES_128_GCM (3GPP TS 33.180 §9.4.6, §9.4.8,
    /// key derivation rate 0); see [`FloorKey`]. At most [`MAX_FLOOR_KEYS`]: more is refused when the
    /// frame is read. Outbound floor control uses the last one. Absent: none.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_floor_keys"
    )]
    pub floor_keys: Vec<FloorKey>,
    /// SRTCP keys for the media RTCP of a seat of a `media: preserve` forwarding room, the same
    /// AEAD_AES_128_GCM profile and shape as [`ProfileFlags::floor_keys`] (3GPP TS 33.180 §9.4.1:
    /// all RTCP, media RTCP included, is protected hop by hop under the client's key; §9.4.2, §9.4.6
    /// and §9.4.8 for the key and the profile). Only `forward_join`, `forward_offer` and
    /// `forward_answer` of a preserving room accept it; a translating room and a two-party call
    /// refuse it. Absent: the seat's audio SRTCP is forwarded byte for byte as before. At most
    /// [`MAX_FLOOR_KEYS`]; replace them later with [`Command::SetFloorKeys`] `stream: audio`.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "deserialize_floor_keys"
    )]
    pub media_srtcp_keys: Vec<FloorKey>,
    /// The controller's `a=key-mgmt` attribute value (RFC 4567) for the floor section. A pure
    /// passthrough exactly like [`ProfileFlags::floor_fmtp`]: the engine never invents, echoes or
    /// drops it. A line break inside is refused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_mgmt: Option<String>,
    /// The transmission control streams the engine accepts, by `m=application <port> udp <token>`
    /// format: `MCPTT` (3GPP TS 24.380 §14) and/or `MCVideo` (3GPP TS 24.581 §4.3.3.1). Empty means
    /// `[MCPTT]`, so a controller that never sets it sees no change; see
    /// [`ProfileFlags::control_formats`]. An offered control section whose token is not listed is
    /// declined (port 0, RFC 3264 §6), never passed through. The first entry is the token a
    /// `forward_offer` writes. [`ProfileFlags::floor_fmtp`], `floor_keys` and `key_mgmt` apply to
    /// whichever format is in play.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub transmission_control_formats: Vec<ControlFormat>,
    /// The label of the browser data channel that carries floor or transmission control (RFC 8831
    /// §6.4: a channel is named by a free-form label). `None` means `mcptt-floor`. Refused when
    /// empty, longer than [`MAX_FLOOR_CHANNEL_LABEL_LEN`] octets, or holding a control character.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub floor_channel_label: Option<String>,
    /// How a two-party relayed call carries an offered `m=video` stream (see [`VideoRelay`]); not
    /// the forwarding-room [`ProfileFlags::video`]. Honoured on `offer`, `answer` and `reoffer`.
    #[serde(default, skip_serializing_if = "VideoRelay::is_passthrough")]
    pub video_relay: VideoRelay,
    /// Binds the TURN credential of this call's WebRTC party to this call (RFC 8656 §21), at most
    /// [`MAX_TURN_TAG_LEN`] bytes of `[A-Za-z0-9._~-]`: the controller mints the credential
    /// `<unix-expiry>:tag.<turn_tag>` and an allocation made with it reaches this call's media endpoints
    /// only. One tag names one call. Honoured on `offer`, `answer`, `reoffer`, `answer_local`,
    /// `offer_local` and `offer_far`; any other verb refuses it. See `docs/control/json.md`. A native
    /// extension: the NG/bencode front-end does not set it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub turn_tag: Option<String>,
    /// The audio formats the party this command's resulting SDP is delivered to has already agreed in
    /// its own dialog, by its own payload-type numbers. The engine presents that party those numbers
    /// instead of the other party's (RFC 3264 §8.3.2: a number agreed for a format stays for the
    /// session). Empty, the default, presents the SDP as before. Honoured on `offer`, `answer` and
    /// `reoffer`; see `docs/control/json.md`. A native extension: the NG/bencode front-end does not
    /// set it.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub receiver_formats: Vec<AgreedFormat>,
}

/// The `flags` entry that opts a leg out of source learning: no latch, replies and relayed media go
/// to the signalled address only (rtpengine `asymmetric`; RFC 4961 symmetric RTP is what it turns off).
pub const ASYMMETRIC_FLAG: &str = "asymmetric";

/// The `flags` entry that opens a leg's source gate to any address and latches the first stream
/// (rtpengine `symmetric`). Contradicts [`ASYMMETRIC_FLAG`].
pub const SYMMETRIC_FLAG: &str = "symmetric";

impl ProfileFlags {
    /// Whether `flags` carries [`ASYMMETRIC_FLAG`]: the leg never learns its peer's source.
    #[must_use]
    pub fn asymmetric(&self) -> bool {
        self.flags.iter().any(|flag| flag == ASYMMETRIC_FLAG)
    }

    /// Whether `flags` carries [`SYMMETRIC_FLAG`].
    #[must_use]
    pub fn symmetric(&self) -> bool {
        self.flags.iter().any(|flag| flag == SYMMETRIC_FLAG)
    }

    /// The transmission control formats in force: [`ProfileFlags::transmission_control_formats`],
    /// or `[MCPTT]` when it is empty.
    #[must_use]
    pub fn control_formats(&self) -> &[ControlFormat] {
        if self.transmission_control_formats.is_empty() {
            &[ControlFormat::Mcptt]
        } else {
            &self.transmission_control_formats
        }
    }

    /// Check the floor-security fields: at most [`MAX_FLOOR_KEYS`] keys of the right lengths, and
    /// no line break in `key_mgmt`. Wire input already satisfies the first two; this is for a
    /// profile built in code, and for the line-break rule, which the wire does not enforce.
    ///
    /// # Errors
    /// The first [`FloorKeyError`] found.
    pub fn validate(&self) -> Result<(), FloorKeyError> {
        if self.floor_keys.len() > MAX_FLOOR_KEYS {
            return Err(FloorKeyError::TooMany(self.floor_keys.len()));
        }
        for key in &self.floor_keys {
            key.validate()?;
        }
        if self.media_srtcp_keys.len() > MAX_FLOOR_KEYS {
            return Err(FloorKeyError::TooMany(self.media_srtcp_keys.len()));
        }
        for key in &self.media_srtcp_keys {
            key.validate()?;
        }
        if let Some(key_mgmt) = &self.key_mgmt {
            if key_mgmt.contains(['\r', '\n']) {
                return Err(FloorKeyError::KeyMgmtLineBreak);
            }
        }
        if let Some(label) = &self.floor_channel_label {
            if label.is_empty()
                || label.len() > MAX_FLOOR_CHANNEL_LABEL_LEN
                || label.chars().any(char::is_control)
            {
                return Err(FloorKeyError::ChannelLabel);
            }
        }
        Ok(())
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// A response to a [`Request`], correlated by [`Response::id`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Response {
    pub id: u64,
    #[serde(flatten)]
    pub result: CmdResult,
}

/// The result payload of a [`Response`]. Tagged on `"result"`.
///
/// `#[non_exhaustive]`: a new result kind arrives only in answer to a verb the controller chose to
/// send, so a controller that never sends that verb never meets it, and one that does can treat
/// the unknown kind as "not the answer I awaited" without a rebuild.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "result", rename_all = "snake_case")]
#[non_exhaustive]
pub enum CmdResult {
    /// Success. Fields are populated per the originating command.
    Ok {
        /// Rewritten SDP (offer / answer / subscribe).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sdp: Option<String>,
        /// Duration of injected media (play_media).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        duration_ms: Option<u64>,
        /// The accepted playback's identifier (play_media). Unique per active playback on a
        /// `(call_id, from_tag)` leg; the matching [`Event::PlayFinished`] carries the same value so a
        /// controller correlates the completion with the accept it awaited.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        play_id: Option<u64>,
        /// The accepted recording's identifier (`start_recording` with a decoded format, `wav` or
        /// `ogg_opus`). The matching [`Event::RecordingFinished`] carries the same value, and
        /// [`Command::StopRecording`] takes it to stop this recording without disturbing another on
        /// the same call.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        recording_id: Option<String>,
        /// UAS To-tag (subscribe_request / siprec).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to_tag: Option<String>,
        /// Session statistics (query).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stats: Option<SessionStats>,
        /// The streams a forwarding seat's answer carries live (`forward_join`, `forward_answer`):
        /// any of `audio`, `video` and `floor`. A controller reads this instead of parsing the answer.
        /// Empty for every other verb.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        streams: Vec<String>,
        /// Why the seat's offered `m=video` was declined (`forward_join`, `forward_answer`), when the
        /// room was asked to carry video and could not for this seat; the seat is then audio-only.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        video_declined: Option<String>,
        /// The SCTP stream identifier of the channel a [`Command::OpenDataChannel`] opened.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stream_id: Option<u16>,
        /// The armed fax's identifier (`fax_receive`, `fax_send`); every `Fax*` event carries it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fax_id: Option<String>,
        /// The call's fax while one is armed or running (`query`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fax: Option<FaxStatus>,
    },
    /// Answer to [`Command::Ping`].
    Pong,
    /// Answer to [`Command::List`]: the live call-ids the calling client owns. Order is unspecified
    /// (the registry is unordered); an empty list means the client has no live calls.
    List { call_ids: Vec<String> },
    /// Answer to [`Command::ForwardList`]: the forwarding rooms the calling client has seats in,
    /// each with only its own seats. Order is unspecified; an empty list means it has none.
    ForwardList { rooms: Vec<ForwardListRoom> },
    /// Answer to [`Command::Statistics`]: the engine's global process counters.
    Statistics { statistics: EngineStatistics },
    /// Answer to [`Command::Load`]: this engine's live load snapshot for cluster placement.
    Load { load: NodeLoad },
    /// Answer to [`Command::NodeInfo`]: this engine's static identity and capabilities.
    NodeInfo { node: NodeInfo },
    /// Answer to [`Command::Checkpoint`]: the opaque HA snapshot blob for the call. The engine owns
    /// the format; the proxy stores it verbatim and returns it via [`Command::Restore`].
    Checkpoint { snapshot: String },
    /// Answer to [`Command::CheckpointSrtcpIndices`]: the opaque ledger blob. The engine owns the
    /// format; the controller stores it verbatim and returns it via [`Command::RestoreSrtcpIndices`].
    SrtcpIndices { snapshot: String },
    /// Failure with a human-readable reason.
    Error { reason: String },
}

/// One leg's end-of-call figures in an [`Event::CallSummary`]: the datapath byte/packet counters,
/// plus — when a userspace media actor measured it — the RFC 3550 reception quality and ITU-T G.107
/// MOS. The quality fields are omitted (`None`) on a leg with no actor (a plain in-kernel relay) or one
/// that never received media, so a consumer can tell "counters only" from "measured". `mos_basis` is
/// `"full"` when the MOS includes the G.107 delay term (an RTT was measured), else `"loss+jitter"`.
///
/// (No `Eq`: the MOS / loss / jitter figures are `f64`. `PartialEq` still derives.)
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LegSummary {
    /// The leg's tag: the offerer's `from_tag` (near) or the answerer's `to_tag` (far). On a
    /// single-leg call the sole entry carries the caller's `from_tag`.
    pub tag: String,
    /// The leg's negotiated audio codec name, if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub codec: Option<String>,
    pub packets_in: u64,
    pub bytes_in: u64,
    pub packets_out: u64,
    pub bytes_out: u64,
    /// Packets dropped on the engine's side of this leg (source-gate / latch / jitter overflow), not
    /// network loss — see `packets_lost` for the RFC 3550 network-loss estimate.
    pub packets_dropped: u64,
    /// `packets_dropped` by reason (`source`, `latch`, `auth`, `replay`, `not_srtp`, `unknown_mki`,
    /// `unkeyed`, `payload_type`, `mailbox_full`, `ice_pending`, `other`), for the legs whose
    /// consumer counts why it refused a datagram (today the WebSocket takeover, and `unkeyed` for the
    /// media a DTLS-SRTP leg whose media a userspace owner decodes receives before its handshake
    /// keys it). Only reasons that occurred are present; empty when none were counted, which does
    /// not mean none were dropped.
    #[serde(default, skip_serializing_if = "std::collections::BTreeMap::is_empty")]
    pub packets_dropped_by_reason: std::collections::BTreeMap<String, u64>,
    /// The inbound stream's SSRC (RFC 3550), when measured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ssrc: Option<u32>,
    /// Cumulative network packets lost on the inbound stream (RFC 3550 §6.4.1), when measured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub packets_lost: Option<u32>,
    /// Inbound network packet loss as a percentage, when measured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub loss_percent: Option<f64>,
    /// Inbound interarrival jitter in milliseconds (RFC 3550 §6.4.1), when measured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub jitter_ms: Option<f64>,
    /// Engine↔peer round-trip time in milliseconds, when a reception report yielded one (absent on the
    /// relay/transcode path without RTCP RTT — the MOS is then `loss+jitter`-based).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtt_ms: Option<f64>,
    /// Mean / lowest / highest ITU-T G.107 MOS across the call, when measured.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mos_average: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mos_min: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mos_max: Option<f64>,
    /// `"full"` (MOS includes the G.107 delay term) or `"loss+jitter"` — how the MOS was derived.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mos_basis: Option<String>,
    /// RFC 4103 Real-Time Text reception counters for this leg's **inbound** T.140 stream, present only
    /// when the call negotiated a plaintext `m=text` stream *and* a text-observability feature promoted
    /// it to the userspace text processor (recording, or `text_events`). `None` for an audio-only call,
    /// or a text stream left on the in-kernel relay (which contributes datapath packet/byte counts but
    /// no content-level text QoS — that is only measured when text is promoted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<TextStreamStats>,
    /// The call's anchored video stream, from this leg's video endpoints (absent without one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub video: Option<VideoStats>,
    /// The engine's media address toward this party: the advertised IP and the RTP port. The
    /// `LocalAddr` of an RFC 6035 report sent from the engine's side of the leg.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_address: Option<std::net::SocketAddr>,
    /// Where this party's media came from: the source the datapath latched, else its signalled
    /// address.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub remote_address: Option<std::net::SocketAddr>,
    /// The SSRC of the stream the engine sent this party (RFC 3550), when a userspace media actor
    /// originated it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub egress_ssrc: Option<u32>,
    /// The RTP payload type of the leg's negotiated audio codec.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub payload_type: Option<u8>,
    /// When this party's first packet cleared the engine's source gate ([`Event::MediaStarted`]), as
    /// Unix milliseconds. `None` when none ever did: a leg that never carried media, told apart from
    /// one that carried silence.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_started_at_unix_ms: Option<u64>,
}

/// Which of a call's two engine legs something happened on. `near` faces the offerer (the
/// `from_tag` side), `far` faces the answerer.
///
/// Deliberately **not** `#[non_exhaustive]`: a call has exactly two engine legs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LegSide {
    /// The leg facing the offerer.
    Near,
    /// The leg facing the answerer.
    Far,
}

/// RFC 4103 Real-Time Text reception counters for one leg's inbound T.140 stream, measured by the
/// userspace text processor (RED depacketization + T.140 reassembly) when text observability is active.
/// A content-level QoS surface distinct from the datapath's packet/byte counters: it reports what the
/// receiver actually recovered, including redundancy recovery and unrecoverable-loss markers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TextStreamStats {
    /// RTP packets accepted on this leg's inbound text stream (post source-gate).
    pub packets: u64,
    /// UTF-8 characters delivered to the far side after reassembly — includes characters recovered from
    /// RED redundancy and the U+FFFD missing-text markers (a consumer sees where loss occurred).
    pub characters: u64,
    /// Missing-text markers (U+FFFD) inserted for gaps redundancy could not recover (RFC 4103 §5.3).
    pub missing_markers: u64,
    /// Generations recovered from RFC 2198 RED redundancy (RFC 4103 §4.2 / §5) — loss the redundant
    /// copies repaired before it reached the receiver.
    pub recovered_from_redundancy: u64,
}

/// How a [`Command::PlayMedia`] playback ended, carried by [`Event::PlayFinished`]. Only
/// [`PlayEndReason::Completed`] means the prompt played out in full; the others resolve a controller's
/// await as *not* completed (the prompt did not finish on its own).
///
/// `#[non_exhaustive]`: the safe reading of an unknown reason is already the documented one —
/// anything that is not `Completed` resolves the await as not-completed — so a wildcard arm is
/// correct rather than lossy, and a new way for a prompt to end must not break a controller build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum PlayEndReason {
    /// The prompt drained naturally — all repeats done, or the `duration_ms` cap was hit.
    Completed,
    /// Ended by [`Command::StopMedia`].
    Stopped,
    /// A newer [`Command::PlayMedia`] replaced this one on the same leg.
    Superseded,
    /// Playback aborted — a decode / source error, or the leg was torn down mid-play.
    Error,
    /// A fax was armed on the call ([`Command::FaxReceive`], [`Command::FaxSend`]): the fax terminal
    /// takes the leg.
    Fax,
    /// A reason this build does not know: what a newer engine's reason decodes to here, so the event
    /// still arrives and still means "not completed". This engine never sends it.
    #[serde(other)]
    Unknown,
}

/// Which idle rule tore a call down ([`Event::MediaTimeout`]).
///
/// The engine judges a leg idle only while its peer is **expected to send**: a party that signalled
/// `a=recvonly` or `a=inactive` has told us it will send nothing (RFC 3264 §8.4), so its silence is
/// the session state the signalling asked for. A call where no leg is expected to send is *held*, and
/// held calls are measured against their own, much longer ceiling. A call that has not carried media
/// *yet* is in setup, and gets a third ceiling of its own.
///
/// `#[non_exhaustive]`: engine-emitted and purely informational. A consumer that does not recognise a
/// reason still knows the call is gone, which is the part it must act on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum MediaTimeoutReason {
    /// A leg that was expected to be sending stopped for `--media-timeout-secs` — the media path
    /// carried packets and then died. The historical, and still the default, reason.
    NoMedia,
    /// Every leg is held (`a=recvonly` / `a=inactive` / a `sendonly`+`recvonly` pair), so no silence
    /// was unexpected, but the call stayed that way past `--held-media-timeout-secs`. Nobody came back
    /// to it.
    HeldTooLong,
    /// The call was anchored but **never** carried a packet on any leg, and stayed that way past
    /// `--setup-timeout-secs`. Nothing ever arrived, so nothing died: a controller anchors media when
    /// it builds the offer, before it dials, so a call that is still ringing has no media by
    /// definition and its silence is not a fault. A controller should treat this as a call that never
    /// connected — the same class as its own ring timeout — not as a dead path on a live call.
    SetupTimeout,
    /// A reason this build does not know: what a newer engine's reason decodes to here, so the event
    /// still arrives and still means "the call is gone". This engine never sends it.
    #[serde(other)]
    Unknown,
}

/// An asynchronous event pushed from the engine to SIPhon (no request correlation).
/// `#[serde(other)]` keeps forward-compatibility: SIPhon tolerates new event kinds.
///
/// (No `Eq`: [`Event::CallQuality`] carries `f64` quality figures. `PartialEq` still derives, so
/// `assert_eq!` in tests and value comparisons keep working.)
///
/// `#[non_exhaustive]`: the Rust half of the forward compatibility `#[serde(other)]` already gives
/// the wire. An event is a notification the consumer did not ask for — one it does not recognise is
/// ignorable by construction, and every release adds some.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
#[non_exhaustive]
pub enum Event {
    /// Some SRTCP send-index counters have used half of the lease window opened by the last
    /// [`Command::CheckpointSrtcpIndices`]: take another checkpoint soon. Raised once per crossing, to
    /// the client that took the last checkpoint. Names nothing secret, only how many keys are due. A
    /// counter that reaches its lease refuses to seal until a checkpoint extends it, so a controller
    /// that relies on [`Command::RestoreSrtcpIndices`] must checkpoint on this event.
    SrtcpCheckpointDue {
        /// Keys whose counters are past half of their window.
        entries: u32,
    },
    /// A DTMF digit was detected on a leg. Deserializes 1:1 into SIPhon's `DtmfEvent`.
    Dtmf {
        call_id: String,
        from_tag: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to_tag: Option<String>,
        /// The room the leg that sent the digit is seated in: a [`Command::ConferenceSeat`] leg, whose
        /// `call_id` and `from_tag` are its call's own, or a joined seat. Absent for a call leg that is
        /// not in a room.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conference_id: Option<String>,
        digit: String,
        duration_ms: u32,
        volume: i32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source: Option<String>,
    },
    /// Newly-recovered RFC 4103 Real-Time Text (T.140) on a call's `m=text` stream, emitted by the
    /// userspace text processor as it RED-depacketizes + reassembles the stream. `text` is the UTF-8
    /// increment newly delivered by *this* packet ([`crate`] emits only non-empty increments, so a
    /// duplicate/reordered packet or idle keepalive produces no event); any U+FFFD marker stays in the
    /// text so a consumer sees where loss occurred (RFC 4103 §5.3). `from_tag` identifies the leg that
    /// *sent* the text; `direction` is `"a_to_b"` / `"b_to_a"` for the observed direction. Additive,
    /// snake_case-tagged, forward-compatible — the same `Vec<Event>` plumbing as [`Event::Dtmf`].
    Text {
        call_id: String,
        from_tag: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to_tag: Option<String>,
        text: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        direction: Option<String>,
    },
    /// A call's media went silent past a timeout and the engine tore it down. Lets SIPhon release its
    /// own per-call state. `reason` says **which** rule fired, because they mean different things
    /// operationally: [`MediaTimeoutReason::NoMedia`] is a path that died while a party was expected
    /// to be sending, [`MediaTimeoutReason::HeldTooLong`] is a call nobody ever took off hold, and
    /// [`MediaTimeoutReason::SetupTimeout`] is a call that never carried media at all — one that
    /// never connected, not one that failed.
    ///
    /// With `conference_id` set the silent leg is in that room, and what the engine did depends on
    /// `call_id`. A non-empty `call_id` names a call whose leg [`Command::ConferenceSeat`] seated: the
    /// engine raises the event and **keeps the leg allocated**, so the controller ends the dialog and
    /// then `delete`s the call. An empty `call_id` names a seat a `conference_join` /
    /// `conference_answer` made, which has no call: the engine has already removed it from the room
    /// and freed it, and `from_tag` is the seat's tag.
    MediaTimeout {
        call_id: String,
        from_tag: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conference_id: Option<String>,
        reason: MediaTimeoutReason,
    },
    /// The first packet arrived on one of a call's legs and cleared the source gate — media is
    /// flowing toward the engine on that leg. Emitted once per leg, so a two-party call raises two.
    ///
    /// `leg` names the engine leg rather than a party because on a call nobody has answered yet the
    /// engine cannot always tell who is sending: the far leg carries the callee's early media on a
    /// relayed call and the caller's own media on an offer-only one. `source` is where the packet
    /// came from when the engine latched it; set against `signalled`, a difference is a NAT between
    /// the party and the engine. Detected within one packetization interval (20 ms) of arrival.
    MediaStarted {
        call_id: String,
        from_tag: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to_tag: Option<String>,
        leg: LegSide,
        /// The room the leg is seated in, for a call leg [`Command::ConferenceSeat`] moved into one
        /// before its first packet arrived. Absent otherwise.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conference_id: Option<String>,
        /// The address the first packet came from, when the engine latched one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        source: Option<std::net::SocketAddr>,
        /// The address the SDP signalled for this leg's party.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        signalled: Option<std::net::SocketAddr>,
    },
    /// A [`Command::PlayMedia`] playback ended. Carries the `play_id` the play's accept returned, so a
    /// controller awaiting a specific prompt matches the completion to the accept it holds — the
    /// load-bearing correlation, since a leg may play several prompts in sequence. `reason` says *how*
    /// it ended: only [`PlayEndReason::Completed`] means the prompt played out in full (all repeats /
    /// the `duration_ms` cap); `Stopped` / `Superseded` / `Error` resolve the await as not-completed so
    /// a script does not run its next step on a prompt that never finished.
    PlayFinished {
        /// The call the playback ran on. Empty for a room playback, which names `conference_id`.
        call_id: String,
        /// The room a [`Command::ConferencePlay`] ran in. Absent for a leg playback.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conference_id: Option<String>,
        from_tag: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to_tag: Option<String>,
        /// Correlates with the `play_id` returned by the [`Command::PlayMedia`] accept.
        play_id: u64,
        reason: PlayEndReason,
        /// Actual played duration in milliseconds, for observability / CDR. `None` when not tracked.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        played_ms: Option<u64>,
    },
    /// A decoded ([`RecordingFormat::Wav`] or [`RecordingFormat::OggOpus`]) recording ended and its
    /// file is **closed**.
    ///
    /// Emitted after the file has been closed and synced to disk, so a consumer that acts on this
    /// event never reads a half-written file — which is the whole reason the event exists.
    /// `recording_id` is the one the [`Command::StartRecording`] accept returned.
    RecordingFinished {
        /// The call the recording ran on. Empty for a room recording, which names `conference_id`.
        call_id: String,
        /// The room a [`Command::ConferenceStartRecording`] recorded. Absent for a call recording.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conference_id: Option<String>,
        from_tag: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to_tag: Option<String>,
        /// Correlates with the `recording_id` returned by the accept.
        recording_id: String,
        /// The finished file. Absent only when the recording aborted before a file existed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        path: Option<String>,
        /// Audio actually written, in milliseconds.
        duration_ms: u64,
        reason: RecordingEndReason,
    },
    /// A source [`Command::AddRecordingSource`] added came off a recording that goes on.
    RecordingSourceRemoved {
        call_id: String,
        from_tag: String,
        recording_id: String,
        source: RecordingSource,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        label: Option<String>,
        reason: RecordingSourceRemovedReason,
    },
    /// The active (dominant) speaker in a conference changed. `from_tag` is the new speaker's leg
    /// tag, or `None` when the floor went silent (no one speaking). Drives floor control / UI.
    ActiveSpeaker {
        conference_id: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        from_tag: Option<String>,
    },
    /// One RTCP APP packet (RFC 3550 §6.7) received from a party, such as a TS 24.380 floor
    /// request. Pushed as soon as it is read, in arrival order per party; a datagram holding several
    /// APP packets (TS 24.380 §8.1.1) or a compound with APP parts raises one event per APP packet.
    /// Reports stay with the engine. Carries `call_id` for a two-party call or `conference_id` for a
    /// forwarding-room seat, never both.
    RtcpApp {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        call_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conference_id: Option<String>,
        from_tag: String,
        stream: RtcpAppStream,
        ssrc: u32,
        /// The 4-octet name (`MCPT`, `MCPC`, ...). Octets outside ASCII are replaced by `?`.
        name: String,
        /// The 5-bit subtype, the TS 24.380 acknowledgement bit included.
        subtype: u8,
        /// The application-dependent data after the name, padding removed, base64 on the wire.
        #[serde(with = "base64::strict")]
        payload: Vec<u8>,
    },
    /// A WebRTC data channel (RFC 8831) opened on a two-party call's DTLS leg: the peer opened it
    /// and the engine acknowledged (RFC 8832 §6), or the peer acknowledged one the engine opened
    /// ([`Command::OpenDataChannel`]). Never raised for the floor channel (`mcptt-floor`, or the
    /// profile's `floor_channel_label`), which surfaces as [`Event::RtcpApp`].
    ///
    /// The channel's events (this, its messages, its close) travel on one ordered queue per
    /// controller that is never shed: a controller that falls behind has the channel closed with
    /// [`DataChannelCloseReason::Overflow`] instead.
    DataChannelOpen {
        call_id: String,
        from_tag: String,
        label: String,
        stream_id: u16,
        /// The channel's sub-protocol (RFC 8832 §5.1); empty when none.
        protocol: String,
    },
    /// One message on an open data channel, in arrival order. `payload` is UTF-8 text when `binary`
    /// is false (an RFC 8831 §8 string message; an invalid sequence reads as U+FFFD) and base64
    /// (RFC 4648 §4) when it is true.
    DataChannelMessage {
        call_id: String,
        from_tag: String,
        label: String,
        stream_id: u16,
        binary: bool,
        payload: String,
    },
    /// A data channel that was reported open is closed, exactly once per channel, whatever the
    /// cause. When the whole association fails, one per channel is raised with
    /// [`DataChannelCloseReason::AssociationLost`].
    DataChannelClosed {
        call_id: String,
        from_tag: String,
        label: String,
        stream_id: u16,
        reason: DataChannelCloseReason,
    },
    /// The first packet from a forwarding room's new source after [`Command::ForwardSetSource`]
    /// arrived and is being forwarded. Once per source change.
    ForwardSourceStarted {
        conference_id: String,
        from_tag: String,
    },
    /// A forwarding room asked its new video source for a keyframe after
    /// [`Command::ForwardSetSource`] and has the answer: `timed_out` false when the source's first IDR
    /// picture arrived and started the receivers, `latency_ms` after the change; true when the room
    /// waited out its limit and forwarded without one (receivers recover on the source's next IDR).
    /// Once per source change, sent to the client that issued it. Only a source with video raises it.
    ForwardKeyframe {
        conference_id: String,
        from_tag: String,
        latency_ms: u64,
        timed_out: bool,
    },
    /// A forwarding-room seat has received nothing (no RTP, RTCP or floor control) for the media
    /// timeout. The seat stays seated; raised again only after it has been heard from in between.
    ForwardSeatInactive {
        conference_id: String,
        from_tag: String,
    },
    /// Periodic per-leg reception-quality estimate (RFC 3550 RTCP statistics + ITU-T G.107 MOS), so
    /// SIPhon surfaces live call quality without parsing RTCP itself. Emitted every few seconds for
    /// every relayed leg — a conference participant, a 2-party plain-relay call, or a transcode call.
    ///
    /// The event carries `conference_id` for a conference participant, `call_id` for a 2-party
    /// (relay/transcode) call, and **both** for a call leg [`Command::ConferenceSeat`] seated in a
    /// room (`from_tag` is then the call's own tag for that leg) — never neither. Both are optional
    /// and `skip_serializing_if` the absent one, so a joined participant's wire form stays
    /// byte-identical to before this field split (a consumer that ignores the absent field is
    /// unaffected — additive, backward-compatible).
    CallQuality {
        /// The conference this participant belongs to, for a conference-leg quality report. `None`
        /// on a 2-party (relay/transcode) call, where `call_id` identifies the stream instead.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        conference_id: Option<String>,
        /// The call this leg belongs to, for a 2-party plain-relay or transcode quality report, and for
        /// a call leg seated in a room. `None` on a joined conference participant, where
        /// `conference_id` identifies the stream instead.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        call_id: Option<String>,
        from_tag: String,
        /// Interarrival jitter in milliseconds (RFC 3550 §6.4.1).
        jitter_ms: f64,
        /// Residual inbound packet loss, as a percentage.
        loss_percent: f64,
        /// Estimated MOS-CQE (ITU-T G.107), in `1.0..=4.5`.
        mos: f64,
    },
    /// End-of-call summary (CDR), emitted once when a call is torn down (controller `delete` or the
    /// media-timeout reaper). Carries the per-leg byte/packet counters and, for a transcode/relay call
    /// with a userspace media actor, the RFC 3550 loss/jitter and ITU-T G.107 MOS shape across the
    /// call — the structured twin of the `siphon_rtp::cdr` log block, so SIPhon writes one merged CDR
    /// (its SIP side plus this media side) without scraping logs. Additive: a consumer predating this
    /// variant decodes it as [`Event::Unknown`] and ignores it.
    CallSummary {
        call_id: String,
        /// Why the call ended: `"delete"` (controller teardown) or `"media_timeout"` (dead-path reap).
        reason: String,
        /// Call lifetime in milliseconds (logical-clock resolution, ~1 s granularity).
        duration_ms: u64,
        /// When the call started by the wall clock, in milliseconds since the Unix epoch: the
        /// `Timestamps` an RFC 6035 report correlates with other records (§4.6.2.2). Absent on a call
        /// restored from an HA checkpoint, which does not carry it.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        started_at_unix_ms: Option<u64>,
        /// When the call ended by the wall clock, in milliseconds since the Unix epoch.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        ended_at_unix_ms: Option<u64>,
        /// One entry per **party**, not per socket. A two-party call has two: index 0 the near
        /// (offerer, `from_tag`) leg, index 1 the far (answerer, `to_tag`) leg. A **single-leg** call —
        /// one answered by the engine itself with no far party (IVR / announcement / echo / voice-AI,
        /// i.e. `answer_local` or an offer the controller answered itself) — has exactly **one**: the
        /// caller, carrying that call's whole packet/byte total and its measured quality. Match on
        /// `tag`, and iterate rather than indexing.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        legs: Vec<LegSummary>,
    },
    /// A WebSocket tee started streaming ([`Command::AttachWsTee`] or `ProfileFlags::ws_tee`): the
    /// engine dialled the server, sent `start`, and the call's decoded audio is now flowing. Carries
    /// the negotiated wire shape so a controller can decode the binary frames without guessing.
    WsTeeStarted {
        call_id: String,
        from_tag: String,
        /// The tee's `streamId`, matching the `start` frame on the WebSocket — the correlator between
        /// this control event and the media stream.
        stream_id: String,
        ws_uri: String,
        direction: WsTeeDirection,
        /// Wire channels: 1 = mono/mixed, 2 = caller/callee interleaved.
        channels: u8,
        /// Wire sample rate in Hz (L16, little-endian).
        sample_rate: u32,
    },
    /// A record tone (the "voicemail beep" an answering machine plays before it starts recording)
    /// was detected on a leg armed with `ProfileFlags::beep_detection`. The media half of
    /// answering-machine detection — a controller can abort an attended transfer on this rather than
    /// bridging the caller into a voicemail box.
    ///
    /// Emitted **once** per leg per call: the engine drops the detector after the first tone, so the
    /// controller never has to de-duplicate and there is no mid-call re-arm (a fresh `offer`/`answer`
    /// with the flag set re-arms it). `from_tag` names the leg the tone was heard *on*, matching the
    /// `call_id` / `from_tag` / `to_tag` triple of [`Event::Dtmf`]. Additive: a consumer predating
    /// this variant decodes it as [`Event::Unknown`] and ignores it.
    BeepDetected {
        call_id: String,
        from_tag: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to_tag: Option<String>,
        /// Measured tone frequency in Hz (sub-bin accurate, typically within a few Hz).
        frequency_hz: f32,
        /// Measured tone length in milliseconds, accurate to about one analysis window (±32 ms).
        duration_ms: u32,
        /// Milliseconds of decoded audio seen on this leg before the tone *started*. This is the
        /// offset of the tone itself, not of the event — the event is emitted after the detector's
        /// cadence guard (`ProfileFlags::beep_cadence_guard_ms`) has elapsed.
        offset_ms: u64,
    },
    /// A fax tone was heard on a call armed with `ProfileFlags::fax_detection`: `cng`, a fax
    /// machine calling (ITU-T T.30 §4.2), or `ced`, one answering (§4.1). Once per tone per call.
    /// `from_tag` names the leg it was heard on, as for [`Event::BeepDetected`].
    FaxDetected {
        call_id: String,
        from_tag: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        to_tag: Option<String>,
        /// The call's SIP `Call-ID`, from its profile, when it has one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sip_call_id: Option<String>,
        signal: FaxSignal,
        /// Measured tone frequency in Hz (sub-bin accurate).
        frequency_hz: f32,
        /// Milliseconds of decoded audio seen on the leg before the tone started.
        offset_ms: u64,
    },
    /// The armed fax moved to another transport: to `t38` when the remote's image-only re-offer
    /// was answered and the session starts on the image stream.
    FaxTransportChanged {
        call_id: String,
        from_tag: String,
        fax_id: String,
        /// The SIP `Call-ID` given to the verb that armed the fax, or the call's own.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sip_call_id: Option<String>,
        transport: FaxTransport,
    },
    /// One page was received and answered (receive), or answered by the remote receiver (send).
    FaxPage {
        call_id: String,
        from_tag: String,
        fax_id: String,
        /// The SIP `Call-ID` given to the verb that armed the fax, or the call's own.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sip_call_id: Option<String>,
        direction: FaxDirection,
        #[serde(flatten)]
        page: FaxPageReport,
    },
    /// The whole document went through. On receive it fires only once the file at `path` is
    /// complete: written, synced and renamed into place.
    FaxCompleted {
        call_id: String,
        from_tag: String,
        fax_id: String,
        /// The SIP `Call-ID` given to the verb that armed the fax, or the call's own.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sip_call_id: Option<String>,
        direction: FaxDirection,
        path: String,
        /// Every page kept (receive) or confirmed (send), in order.
        pages: Vec<FaxPageReport>,
        /// The remote terminal's TSI (receive) or CSI (send), if it sent one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        remote_station_id: Option<String>,
        transport: FaxTransport,
        /// The rate of the last page, in bit/s.
        rate_bps: u32,
        /// Whether the session ran with error correction mode.
        ecm: bool,
    },
    /// The fax ended without the whole document. Exactly one of this and [`Event::FaxCompleted`]
    /// ends every accepted `fax_receive` and `fax_send`.
    FaxFailed {
        call_id: String,
        from_tag: String,
        fax_id: String,
        /// The SIP `Call-ID` given to the verb that armed the fax, or the call's own.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        sip_call_id: Option<String>,
        direction: FaxDirection,
        reason: FaxFailReason,
        /// What went wrong in words, where the reason has more to say (`incompatible`,
        /// `file_error`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
        /// Pages kept (receive) or confirmed (send) before it ended.
        pages_transferred: u32,
        /// The file holding the pages kept, when there were any (receive): complete pages only.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        partial_path: Option<String>,
    },
    /// A WebSocket tee stopped. Emitted exactly once per started tee — including when the *server*
    /// ends it — so a controller learns the stream died rather than silently losing audio.
    ///
    /// **Always preceded by its own [`Event::WsTeeStarted`]**, on the same guarantee (and for the
    /// same reason) as [`Event::WsBridgeEnded`].
    WsTeeEnded {
        call_id: String,
        from_tag: String,
        stream_id: String,
        reason: WsTeeEndReason,
        /// Wire frames handed to the transport over the tee's lifetime.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        frames_sent: Option<u64>,
        /// Frames dropped because the server stalled (bounded queue full) or a channel ring overflowed.
        /// A non-zero value means the consumer could not keep up — the call itself was never affected.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        frames_dropped: Option<u64>,
    },
    /// Lawful-interception content delivery started ([`Command::AttachX3`]): the engine connected to
    /// the Mediation Function and the call's accepted media is now being framed and shipped.
    X3Started {
        call_id: String,
        from_tag: String,
        /// Where the Mediation Function was dialled, as given on the command.
        delivery: String,
        /// The interception task identifier, echoed so the controller can tie this to its warrant.
        xid: Xid,
        /// The session correlation, echoed. Must match the value on this session's X2 records.
        correlation_id: u64,
        /// Which leg the warrant named as the target.
        target_leg: X3TargetLeg,
    },
    /// Warranted content was **dropped** rather than delivered, because the delivery buffer filled —
    /// the Mediation Function was unreachable or too slow for longer than the buffer covers.
    ///
    /// This is a reportable failure, not a degraded recording: the controller is expected to raise
    /// the corresponding destination-level report toward the Administration Function. Emitted when
    /// loss begins and then rate-limited, so a long outage does not flood the control channel.
    ///
    /// Delivered content stays a contiguous prefix — the engine discards *arriving* packets when
    /// full rather than evicting buffered ones, so the gap is a single contiguous range starting at
    /// `dropped_since_ms`.
    X3Loss {
        call_id: String,
        from_tag: String,
        /// The warrant of the delivery that lost content. Always set by the engine; absent only
        /// from events written before a call could carry several deliveries.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        xid: Option<Xid>,
        /// The delivery address that lost content, as given on the attach. Always set by the engine.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        delivery: Option<String>,
        /// The Correlation ID of the session that lost content, as given on the attach. Always set by
        /// the engine.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        correlation_id: Option<u64>,
        /// Packets dropped on this interception so far.
        dropped: u64,
        /// Packets successfully handed to the delivery transport so far.
        delivered: u64,
        /// Milliseconds since this interception started, at the first drop of the current gap.
        dropped_since_ms: u64,
    },
    /// Lawful-interception content delivery ended, with the delivery counts for the record.
    X3Ended {
        call_id: String,
        from_tag: String,
        /// The warrant of the delivery that ended. Always set by the engine; absent only from
        /// events written before a call could carry several deliveries.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        xid: Option<Xid>,
        /// The delivery address that ended, as given on the attach. Always set by the engine.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        delivery: Option<String>,
        /// The Correlation ID of the session that ended, as given on the attach. Always set by
        /// the engine.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        correlation_id: Option<u64>,
        reason: X3EndReason,
        /// Packets handed to the delivery transport over the interception's lifetime.
        delivered: u64,
        /// Packets dropped because the buffer filled. **Non-zero means warranted content did not
        /// reach the agency** and a destination-level report is owed.
        dropped: u64,
    },
    /// A WebSocket **takeover** bridge started: the engine dialled the server, sent `start`, and
    /// leg A's audio is now flowing to and from it. Emitted for a bridge stood up at negotiation
    /// (`ProfileFlags::ws_uri`) as well as one attached or re-pointed with
    /// [`Command::AttachWsBridge`], so a controller sees every bridge this engine owns.
    #[non_exhaustive]
    WsBridgeStarted {
        call_id: String,
        from_tag: String,
        /// The bridge's `streamId`, matching the `start` frame on the WebSocket — the correlator
        /// between this control event and the media stream.
        stream_id: String,
        ws_uri: String,
        /// Negotiated L16 wire sample rate in Hz, in both directions (`ProfileFlags::ws_sample_rate`
        /// when it was set, else the leg codec's own PCM rate).
        sample_rate: u32,
        /// The party the bot took over. Present on every takeover this engine starts; omitted on
        /// the wire when `None` (an engine predating it), which reads as the offerer.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        party: Option<TakeoverParty>,
        /// `join` or `whisper` when the bot is not a takeover; omitted for a takeover.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<WsBridgeMode>,
        /// The party that hears a whispering bot; omitted unless `mode` is `whisper`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        whisper_to: Option<TakeoverParty>,
    },
    /// A WebSocket **takeover** bridge stopped. Emitted exactly once per started bridge, including
    /// when the *server* ends it — without which a takeover bridge dying is indistinguishable from a
    /// quiet call, and the controller learns nothing while its caller hears silence.
    ///
    /// **Always preceded by its own [`Event::WsBridgeStarted`].** The engine enqueues the start
    /// before the task that can report an end exists, so keying per-stream state on the start is
    /// safe: an end never arrives for a `stream_id` the consumer has not been told about. This is
    /// worth stating because the two are genuinely close together — a media server that closes on
    /// the handshake ends the bridge within microseconds of it starting, and both events are then
    /// in flight at once.
    #[non_exhaustive]
    WsBridgeEnded {
        call_id: String,
        from_tag: String,
        stream_id: String,
        reason: WsBridgeEndReason,
        /// The party the bot had taken over, as on [`Event::WsBridgeStarted`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        party: Option<TakeoverParty>,
        /// As on [`Event::WsBridgeStarted`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        mode: Option<WsBridgeMode>,
        /// As on [`Event::WsBridgeStarted`].
        #[serde(default, skip_serializing_if = "Option::is_none")]
        whisper_to: Option<TakeoverParty>,
    },
    /// A join made by [`Command::JoinLeg`] ended. Raised once for each of the two calls, to that
    /// call's owner, naming the call and the call it was joined with. Each call is back on its own
    /// local pipeline unless it is the one that ended (`reason` says which).
    JoinEnded {
        call_id: String,
        from_tag: String,
        peer_call_id: String,
        reason: JoinEndReason,
    },
    /// A split started ([`Command::AttachWsSplit`]); see [`ws_split`].
    WsSplitStarted(WsSplitStarted),
    /// A split ended, once per started one ([`ws_split`]).
    WsSplitEnded(WsSplitEnded),
    /// A capture file is closed and has its final name ([`capture`]).
    PcapFinalized(PcapFinalized),
    /// Unknown / future event kind (forward-compat).
    #[serde(other)]
    Unknown,
}

impl Event {
    /// A [`Event::WsBridgeStarted`], which is `#[non_exhaustive]` so a field added later does not
    /// break a consumer that builds one (a test, a stand-in engine).
    pub fn ws_bridge_started(
        call_id: String,
        from_tag: String,
        stream_id: String,
        ws_uri: String,
        sample_rate: u32,
        party: Option<TakeoverParty>,
    ) -> Self {
        Event::WsBridgeStarted {
            call_id,
            from_tag,
            stream_id,
            ws_uri,
            sample_rate,
            party,
            mode: None,
            whisper_to: None,
        }
    }

    /// A [`Event::WsBridgeEnded`]; see [`Event::ws_bridge_started`].
    pub fn ws_bridge_ended(
        call_id: String,
        from_tag: String,
        stream_id: String,
        reason: WsBridgeEndReason,
        party: Option<TakeoverParty>,
    ) -> Self {
        Event::WsBridgeEnded {
            call_id,
            from_tag,
            stream_id,
            reason,
            party,
            mode: None,
            whisper_to: None,
        }
    }

    /// Stamp a [`Event::WsBridgeStarted`] or [`Event::WsBridgeEnded`] with the bridge's mode and
    /// whisper target, as the wire carries them: a takeover is stamped with nothing (the fields
    /// are omitted, as for an engine that predates them) and `whisper_to` is kept for a whisper
    /// only. Any other event is returned unchanged.
    #[must_use]
    pub fn with_ws_bridge_mode(
        mut self,
        bridge_mode: WsBridgeMode,
        bridge_whisper_to: Option<TakeoverParty>,
    ) -> Self {
        if let Event::WsBridgeStarted {
            mode, whisper_to, ..
        }
        | Event::WsBridgeEnded {
            mode, whisper_to, ..
        } = &mut self
        {
            *mode = match bridge_mode {
                WsBridgeMode::Takeover => None,
                WsBridgeMode::Join | WsBridgeMode::Whisper => Some(bridge_mode),
            };
            *whisper_to = bridge_whisper_to.filter(|_| bridge_mode == WsBridgeMode::Whisper);
        }
        self
    }
}

/// Why lawful-interception content delivery ended, carried by [`Event::X3Ended`].
///
/// `#[non_exhaustive]`: engine-emitted and informational. A reason a consumer has not heard of still
/// means delivery stopped, which is the part that drives its state machine — and the delivered and
/// dropped counts on the event are what the compliance record actually needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum X3EndReason {
    /// The controller detached it ([`Command::DetachX3`]).
    Detached,
    /// The call was torn down, so there is no further media to intercept.
    CallEnded,
    /// The Mediation Function closed the delivery connection.
    MediationClosed,
    /// The delivery connection failed and could not be re-established.
    TransportError,
    /// The warrant's target is the leg a `join_leg` released: the call carries on with the other
    /// leg, which is not the target, so the delivery ends there (`target_left`).
    TargetLeft,
    /// A reason this build does not know: what a newer engine's reason decodes to here, so the event
    /// still arrives and still means "delivery stopped". This engine never sends it.
    #[serde(other)]
    Unknown,
}

/// Errors from the framing helpers.
///
/// `#[non_exhaustive]`: the standard posture for a public error type. A caller that cannot classify
/// a new failure mode still has `Display`/`source`, and a new one must not be a breaking change.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum ProtoError {
    /// JSON (de)serialization failure.
    #[error("json error: {0}")]
    Json(#[from] serde_json::Error),
    /// A frame's declared length exceeds [`MAX_FRAME_LEN`].
    #[error(
        "control frame of {len} bytes exceeds the {max}-byte maximum; a play_media blob is the only \
         payload that large, and must stay under {} bytes of audio — play longer audio by file path \
         or http url",
        MAX_PLAY_BLOB_LEN
    )]
    FrameTooLarge { len: usize, max: usize },
}

/// Frame helpers: big-endian `u32` length prefix + JSON body.
///
/// The async TCP server uses these to read/write frames off a stream; they are kept
/// transport-agnostic (operate on byte slices/vecs) so they are trivially unit-testable.
pub mod frame {
    use super::{ProtoError, MAX_FRAME_LEN};
    use serde::de::DeserializeOwned;
    use serde::Serialize;

    /// Length-prefix header size in bytes.
    pub const HEADER_LEN: usize = 4;

    /// Serialize `value` to a complete length-prefixed JSON frame.
    pub fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, ProtoError> {
        let body = serde_json::to_vec(value)?;
        if body.len() > MAX_FRAME_LEN {
            return Err(ProtoError::FrameTooLarge {
                len: body.len(),
                max: MAX_FRAME_LEN,
            });
        }
        let mut out = Vec::with_capacity(HEADER_LEN + body.len());
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(&body);
        Ok(out)
    }

    /// Try to decode one frame from the front of `buffer`.
    ///
    /// Returns `Ok(Some((value, consumed)))` when a whole frame is present (the caller should
    /// drop `consumed` bytes from the front), `Ok(None)` when more bytes are needed, or an
    /// error on an oversized or malformed frame.
    pub fn decode<T: DeserializeOwned>(buffer: &[u8]) -> Result<Option<(T, usize)>, ProtoError> {
        if buffer.len() < HEADER_LEN {
            return Ok(None);
        }
        let mut header = [0u8; HEADER_LEN];
        header.copy_from_slice(&buffer[..HEADER_LEN]);
        let len = u32::from_be_bytes(header) as usize;
        if len > MAX_FRAME_LEN {
            return Err(ProtoError::FrameTooLarge {
                len,
                max: MAX_FRAME_LEN,
            });
        }
        let total = HEADER_LEN + len;
        if buffer.len() < total {
            return Ok(None);
        }
        let value = serde_json::from_slice(&buffer[HEADER_LEN..total])?;
        Ok(Some((value, total)))
    }
}

mod base64;
mod data_channel;
mod echo_limits;
mod fax;
mod floor_key;
mod forward_list;
mod receiver_formats;
mod recording;
mod stats;
mod turn_tag;
mod video;
mod ws_metadata;
mod ws_tee;
mod xid;
pub use data_channel::{
    decode_data_channel_payload, encode_data_channel_payload, Association, AssociationSide,
    DataChannelCloseReason,
};
pub use echo_limits::{
    ECHO_DELAY_SEARCH_MS_MAX, ECHO_DELAY_SEARCH_MS_MIN, ECHO_LONG_TAIL_MS_MAX,
    ECHO_LONG_TAIL_MS_MIN,
};
pub use fax::{
    FaxCompression, FaxDirection, FaxFailReason, FaxPageReport, FaxPageResult, FaxSignal,
    FaxStatus, FaxTransport, FAX_MIN_RATE_BPS,
};
use floor_key::deserialize_floor_keys;
pub use floor_key::{
    FloorKey, FloorKeyError, FLOOR_KEY_LEN, FLOOR_SALT_LEN, FLOOR_SALT_LEN_LONG, MAX_FLOOR_KEYS,
};
pub use forward_list::{ForwardListRoom, ForwardListSeat};
pub use receiver_formats::{
    validate_receiver_formats, AgreedFormat, ReceiverFormatsError, MAX_RECEIVER_FORMATS,
};
pub use recording::{
    RecordingChannels, RecordingDirection, RecordingEndReason, RecordingFormat, RecordingInput,
    RecordingOwnerEgress, RecordingSource, RecordingSourceRemovedReason, MAX_RECORDING_SOURCES,
    RECORDING_OPUS_BITRATE_BPS_MAX, RECORDING_OPUS_BITRATE_BPS_MIN,
    RECORDING_OPUS_BITRATE_BPS_PER_CHANNEL_DEFAULT,
};
pub use stats::{EngineStatistics, NodeInfo, NodeLoad, SessionStats};
pub use turn_tag::{is_valid_turn_tag, MAX_TURN_TAG_LEN};
pub use video::{VideoProfile, VideoProfileError, VideoRelay, VideoStats};
pub use ws_metadata::{validate_ws_metadata, WsMetadataError, MAX_WS_METADATA_BYTES};
pub use ws_tee::{
    validate_ws_tee_stream_id, WsTeeStreamIdError, MAX_WS_TEES_PER_CALL, MAX_WS_TEE_STREAM_ID_LEN,
};
pub use xid::{Xid, XidParseError};
pub mod capture;
pub use capture::{
    validate_capture_name, CaptureCoverage, CaptureEndReason, CaptureNameError, CapturePayload,
    CapturePayloadPolicy, CaptureRequest, CaptureStart, CaptureStop, PcapFinalized,
    MAX_CAPTURE_NAME_LEN,
};
pub mod scope;
pub mod vq_rtcpxr;
pub mod ws_bridge;
pub mod ws_split;
pub use scope::{normalize_scope, validate_scope, ScopeError, Scoped, MAX_SCOPE_LEN};
pub use ws_bridge::{WsBridgeAttach, WsBridgeMode};
pub use ws_split::{
    resolve_ws_split_sample_rate, WsSplitAttach, WsSplitDetach, WsSplitEndReason, WsSplitEnded,
    WsSplitRateError, WsSplitStarted, WS_SPLIT_DEFAULT_SAMPLE_RATE, WS_SPLIT_SAMPLE_RATES,
};

#[cfg(test)]
mod association_tests;
#[cfg(test)]
mod forward_compat_tests;

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip<T>(value: &T)
    where
        T: Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
    {
        let json = serde_json::to_string(value).expect("serialize");
        let back: T = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(value, &back, "roundtrip mismatch via {json}");
    }

    #[test]
    fn an_ogg_opus_recording_is_spelled_ogg_opus_and_carries_its_bitrate() {
        let wire = concat!(
            r#"{"command":"start_recording","call_id":"c1","from_tag":"t1","#,
            r#""format":"ogg_opus","channels":"stereo","bitrate_bps":24000}"#
        );
        let command: Command = serde_json::from_str(wire).expect("parse");
        match &command {
            Command::StartRecording {
                format,
                bitrate_bps,
                channels,
                ..
            } => {
                assert_eq!(*format, Some(RecordingFormat::OggOpus));
                assert_eq!(*bitrate_bps, Some(24_000));
                assert_eq!(*channels, Some(RecordingChannels::Stereo));
            }
            other => panic!("expected start_recording, got {other:?}"),
        }
        roundtrip(&command);
        assert_eq!(
            serde_json::to_value(RecordingFormat::OggOpus).expect("serialize"),
            serde_json::json!("ogg_opus")
        );
    }

    #[test]
    fn a_start_recording_without_a_bitrate_keeps_its_old_wire_form() {
        // Additive on the wire: an existing `wav` caller sends and receives exactly what it did.
        let command = Command::StartRecording {
            call_id: "c1".into(),
            from_tag: "t1".into(),
            recording_dir: None,
            format: Some(RecordingFormat::Wav),
            direction: None,
            channels: None,
            max_duration_ms: None,
            silence_ms: None,
            path: None,
            bitrate_bps: None,
            additional_sources: Vec::new(),
        };
        assert_eq!(
            serde_json::to_string(&command).expect("serialize"),
            r#"{"command":"start_recording","call_id":"c1","from_tag":"t1","format":"wav"}"#
        );
    }

    #[test]
    fn a_multi_source_recording_names_its_extra_calls_in_order() {
        let wire = concat!(
            r#"{"command":"start_recording","call_id":"c1","from_tag":"t1","format":"wav","#,
            r#""channels":"stereo","additional_sources":[{"call_id":"c2","from_tag":"t2"}]}"#
        );
        let command: Command = serde_json::from_str(wire).expect("deserialize");
        let Command::StartRecording {
            additional_sources, ..
        } = &command
        else {
            panic!("not a start_recording: {command:?}");
        };
        assert_eq!(
            additional_sources,
            &[RecordingSource {
                call_id: "c2".into(),
                from_tag: "t2".into()
            }]
        );
        assert_eq!(serde_json::to_string(&command).expect("serialize"), wire);
    }

    #[test]
    fn a_recording_without_extra_sources_keeps_its_old_wire_shape() {
        // An older controller's frame has no `additional_sources`, and a one-call recording must not
        // grow one on the wire.
        let wire = r#"{"command":"start_recording","call_id":"c1","from_tag":"t1","format":"wav"}"#;
        let command: Command = serde_json::from_str(wire).expect("deserialize");
        let Command::StartRecording {
            additional_sources, ..
        } = &command
        else {
            panic!("not a start_recording: {command:?}");
        };
        assert!(additional_sources.is_empty());
        assert_eq!(serde_json::to_string(&command).expect("serialize"), wire);
    }

    #[test]
    fn a_multi_source_tee_round_trips_and_an_old_attach_still_parses() {
        let wire = concat!(
            r#"{"command":"attach_ws_tee","call_id":"c1","from_tag":"t1","ws_uri":"ws://192.0.2.1/tee","#,
            r#""direction":"caller","channels":2,"additional_sources":"#,
            r#"[{"call_id":"c2","from_tag":"t2"}]}"#
        );
        let command: Command = serde_json::from_str(wire).expect("deserialize");
        let Command::AttachWsTee {
            additional_sources, ..
        } = &command
        else {
            panic!("not an attach_ws_tee: {command:?}");
        };
        assert_eq!(additional_sources.len(), 1);
        assert_eq!(serde_json::to_string(&command).expect("serialize"), wire);

        let old = r#"{"command":"attach_ws_tee","call_id":"c1","from_tag":"t1","ws_uri":"ws://192.0.2.1/tee"}"#;
        let command: Command = serde_json::from_str(old).expect("deserialize");
        let Command::AttachWsTee {
            additional_sources, ..
        } = &command
        else {
            panic!("not an attach_ws_tee: {command:?}");
        };
        assert!(additional_sources.is_empty());
        assert!(!serde_json::to_string(&command)
            .expect("serialize")
            .contains("additional_sources"));
    }

    #[test]
    fn an_unknown_recording_format_is_refused_not_defaulted() {
        // What an engine that predates a format sees: the variant does not deserialize, so the
        // command fails as a whole. It must never come out as a `pcap` recording because `format`
        // is optional and defaults to it.
        let wire = concat!(
            r#"{"command":"start_recording","call_id":"c1","from_tag":"t1","#,
            r#""format":"mp3"}"#
        );
        let error = serde_json::from_str::<Command>(wire).expect_err("an unknown format refuses");
        assert!(error.to_string().contains("unknown variant"), "{error}");
    }

    #[test]
    fn the_exported_opus_bitrate_bounds_are_the_rfc_6716_range() {
        assert_eq!(RECORDING_OPUS_BITRATE_BPS_MIN, 6_000);
        assert_eq!(RECORDING_OPUS_BITRATE_BPS_MAX, 510_000);
        assert_eq!(RECORDING_OPUS_BITRATE_BPS_PER_CHANNEL_DEFAULT, 16_000);
    }

    #[test]
    fn offer_roundtrip_and_wire_shape() {
        let request = Request {
            id: 7,
            command: Command::Offer {
                call_id: "abc@host".to_string(),
                from_tag: "ft1".to_string(),
                sdp: "v=0\r\n".to_string(),
                profile: ProfileFlags {
                    transport_protocol: Some("RTP/SAVP".to_string()),
                    ice: Some("remove".to_string()),
                    replace: vec!["origin".to_string()],
                    direction: vec!["external".to_string(), "internal".to_string()],
                    ws_uri: Some("ws://127.0.0.1:9001/stream".to_string()),
                    ..Default::default()
                },
                association: None,
            },
        };
        roundtrip(&request);

        // Lock the flattened, internally-tagged wire shape.
        let json = serde_json::to_value(&request).expect("to_value");
        assert_eq!(json["id"], 7);
        assert_eq!(json["command"], "offer");
        assert_eq!(json["call_id"], "abc@host");
        assert_eq!(json["profile"]["transport_protocol"], "RTP/SAVP");
        assert_eq!(json["profile"]["ws_uri"], "ws://127.0.0.1:9001/stream");
    }

    #[test]
    fn call_summary_event_roundtrip_and_wire_shape() {
        let event = Event::CallSummary {
            call_id: "abc@host".to_string(),
            reason: "delete".to_string(),
            duration_ms: 94_000,
            started_at_unix_ms: Some(1_757_000_000_000),
            ended_at_unix_ms: Some(1_757_000_094_000),
            legs: vec![
                // A measured (transcode) leg carries the full quality set.
                LegSummary {
                    tag: "ft-a".to_string(),
                    codec: Some("PCMA".to_string()),
                    packets_in: 2720,
                    bytes_in: 467_840,
                    packets_out: 3469,
                    bytes_out: 596_468,
                    packets_dropped: 0,
                    packets_dropped_by_reason: Default::default(),
                    ssrc: Some(0x8a8b_25c0),
                    packets_lost: Some(1),
                    loss_percent: Some(0.04),
                    jitter_ms: Some(0.8),
                    rtt_ms: Some(37.8),
                    mos_average: Some(4.30),
                    mos_min: Some(4.21),
                    mos_max: Some(4.40),
                    mos_basis: Some("full".to_string()),
                    text: None,
                    video: None,
                    local_address: Some("192.0.2.10:30000".parse().expect("address")),
                    remote_address: Some("198.51.100.7:4000".parse().expect("address")),
                    egress_ssrc: Some(0x1f2e_3d4c),
                    payload_type: Some(8),
                    media_started_at_unix_ms: None,
                },
                // A counters-only leg (no media actor) omits every quality field.
                LegSummary {
                    tag: "ft-b".to_string(),
                    codec: None,
                    packets_in: 0,
                    bytes_in: 0,
                    packets_out: 32,
                    bytes_out: 5388,
                    packets_dropped: 0,
                    packets_dropped_by_reason: Default::default(),
                    ssrc: None,
                    packets_lost: None,
                    loss_percent: None,
                    jitter_ms: None,
                    rtt_ms: None,
                    mos_average: None,
                    mos_min: None,
                    mos_max: None,
                    mos_basis: None,
                    local_address: None,
                    remote_address: None,
                    egress_ssrc: None,
                    payload_type: None,
                    media_started_at_unix_ms: None,
                    text: Some(TextStreamStats {
                        packets: 5,
                        characters: 11,
                        missing_markers: 1,
                        recovered_from_redundancy: 2,
                    }),
                    video: None,
                },
            ],
        };
        roundtrip(&event);

        let json = serde_json::to_value(&event).expect("to_value");
        assert_eq!(json["event"], "call_summary", "snake_case event tag");
        assert_eq!(json["duration_ms"], 94_000);
        assert_eq!(json["started_at_unix_ms"], 1_757_000_000_000_u64);
        assert_eq!(json["legs"][0]["local_address"], "192.0.2.10:30000");
        assert_eq!(json["legs"][0]["egress_ssrc"], 0x1f2e_3d4c);
        assert!(
            json["legs"][1].get("local_address").is_none(),
            "an address the engine does not know is omitted, never zeroed"
        );
        assert_eq!(json["legs"][0]["mos_basis"], "full");
        assert!(
            json["legs"][1].get("mos_average").is_none(),
            "a counters-only leg omits its quality fields on the wire"
        );
        // The RFC 4103 text QoS rides the far leg (it received text); an audio-only leg omits it.
        assert!(
            json["legs"][0].get("text").is_none(),
            "a leg with no text stream omits the text QoS block"
        );
        assert_eq!(json["legs"][1]["text"]["characters"], 11);
        assert_eq!(json["legs"][1]["text"]["missing_markers"], 1);
        assert_eq!(json["legs"][1]["text"]["recovered_from_redundancy"], 2);

        // Forward-compat (the property that lets a not-yet-updated SIPhon tolerate this new event): an
        // unrecognized event tag decodes to `Unknown` via `#[serde(other)]`, never a hard error.
        let future: Event =
            serde_json::from_str(r#"{"event":"some_future_kind","x":1}"#).expect("tolerated");
        assert_eq!(future, Event::Unknown);
    }

    #[test]
    fn ws_uri_defaults_to_none_and_is_omitted_when_unset() {
        // Additive, optional: an offer without ws_uri deserializes fine and the field is omitted from
        // the wire when unset (skip_serializing_if), so the native extension stays invisible to the
        // NG/bencode front-end which never sets it.
        let json = r#"{"command":"offer","call_id":"c","from_tag":"f","sdp":"v=0\r\n"}"#;
        let command: Command = serde_json::from_str(json).expect("deserialize");
        match command {
            Command::Offer { profile, .. } => assert_eq!(profile.ws_uri, None),
            other => panic!("expected offer, got {other:?}"),
        }
        let serialized = serde_json::to_value(ProfileFlags::default()).expect("to_value");
        assert!(
            serialized.get("ws_uri").is_none(),
            "ws_uri omitted when unset"
        );
        // The voice-AI turn-taking knobs are all off/omitted by default, so an existing ws_uri user
        // (or the NG front-end) is unaffected.
        for field in [
            "ws_vad",
            "ws_barge_in",
            "ws_vad_threshold",
            "ws_vad_hangover_ms",
            "ws_vad_engine",
            "ws_vad_min_speech_ms",
        ] {
            assert!(
                serialized.get(field).is_none(),
                "{field} omitted when unset"
            );
        }
        let profile = ProfileFlags::default();
        assert!(!profile.ws_vad);
        assert!(!profile.ws_barge_in);
        assert_eq!(profile.ws_vad_threshold, None);
        assert_eq!(profile.ws_vad_hangover_ms, None);
        assert_eq!(profile.ws_vad_engine, None);
        assert_eq!(profile.ws_vad_min_speech_ms, None);
    }

    #[test]
    fn default_profile_serializes_to_an_empty_object() {
        // The strongest statement of "additive": a controller that sets nothing produces byte-identical
        // JSON before and after the detector-selection fields were added. Any new field that forgets
        // `skip_serializing_if` breaks this, not just a review.
        let serialized = serde_json::to_string(&ProfileFlags::default()).expect("to_string");
        assert_eq!(serialized, "{}");
    }

    #[test]
    fn ws_vad_engine_selects_the_detector_and_round_trips_in_snake_case() {
        // Default stays the energy detector: an existing controller's JSON means what it always did.
        assert_eq!(WsVadEngine::default(), WsVadEngine::Energy);

        let json = concat!(
            r#"{"command":"offer","call_id":"c","from_tag":"f","sdp":"v=0\r\n","#,
            r#""profile":{"ws_uri":"ws://[2001:db8::1]:8080/","ws_vad":true,"ws_barge_in":true,"#,
            r#""ws_vad_engine":"neural","ws_vad_min_speech_ms":80}}"#
        );
        let command: Command = serde_json::from_str(json).expect("deserialize");
        match command {
            Command::Offer { profile, .. } => {
                assert_eq!(profile.ws_vad_engine, Some(WsVadEngine::Neural));
                assert_eq!(profile.ws_vad_min_speech_ms, Some(80));
                assert!(profile.ws_vad);
                assert!(profile.ws_barge_in);
            }
            other => panic!("expected offer, got {other:?}"),
        }

        let profile = ProfileFlags {
            ws_vad_engine: Some(WsVadEngine::Neural),
            ws_vad_min_speech_ms: Some(80),
            ..Default::default()
        };
        let value = serde_json::to_value(&profile).expect("to_value");
        assert_eq!(value["ws_vad_engine"], "neural");
        assert_eq!(value["ws_vad_min_speech_ms"], 80);
        let energy = ProfileFlags {
            ws_vad_engine: Some(WsVadEngine::Energy),
            ..Default::default()
        };
        assert_eq!(
            serde_json::to_value(&energy).expect("to_value")["ws_vad_engine"],
            "energy"
        );

        // An unrecognised detector name is a hard error, not a silent fall back to energy: a
        // controller asking for a detector this engine does not have must be told, not quietly
        // given the one it was trying to avoid.
        let unknown = r#"{"ws_vad_engine":"telepathy"}"#;
        assert!(serde_json::from_str::<ProfileFlags>(unknown).is_err());
    }

    #[test]
    fn attach_ws_tee_wire_shape_and_defaults() {
        // `direction` defaults to both and `channels` is optional, so the minimal form is three fields.
        let json =
            r#"{"command":"attach_ws_tee","call_id":"c","from_tag":"f","ws_uri":"ws://h/s"}"#;
        match serde_json::from_str::<Command>(json).expect("deserialize") {
            Command::AttachWsTee {
                call_id,
                from_tag,
                ws_uri,
                direction,
                channels,
                sample_rate,
                additional_sources: _,
                stream_id,
            } => {
                assert_eq!(stream_id, None);
                assert_eq!(call_id, "c");
                assert_eq!(from_tag, "f");
                assert_eq!(ws_uri, "ws://h/s");
                assert_eq!(direction, WsTeeDirection::Both, "both legs by default");
                assert_eq!(channels, None);
                assert_eq!(sample_rate, None, "unset ⇒ follow the leg codec's rate");
            }
            other => panic!("expected attach_ws_tee, got {other:?}"),
        }

        let explicit = Command::AttachWsTee {
            call_id: "c".into(),
            from_tag: "f".into(),
            ws_uri: "wss://h/s".into(),
            direction: WsTeeDirection::Caller,
            channels: Some(1),
            sample_rate: None,
            additional_sources: Vec::new(),
            stream_id: None,
        };
        let value = serde_json::to_value(&explicit).expect("to_value");
        assert_eq!(value["command"], "attach_ws_tee");
        assert_eq!(value["direction"], "caller");
        assert_eq!(value["channels"], 1);

        match serde_json::from_str::<Command>(
            r#"{"command":"detach_ws_tee","call_id":"c","from_tag":"f"}"#,
        )
        .expect("deserialize")
        {
            Command::DetachWsTee {
                call_id,
                from_tag,
                stream_id,
            } => {
                assert_eq!((call_id.as_str(), from_tag.as_str()), ("c", "f"));
                assert_eq!(stream_id, None);
            }
            other => panic!("expected detach_ws_tee, got {other:?}"),
        }
    }

    #[test]
    fn attach_ws_tee_stream_id_round_trips_and_an_old_attach_has_none() {
        let wire = concat!(
            r#"{"command":"attach_ws_tee","call_id":"c1","from_tag":"t1","ws_uri":"ws://192.0.2.1/tee","#,
            r#""direction":"both","stream_id":"transcript-1"}"#
        );
        let command: Command = serde_json::from_str(wire).expect("deserialize");
        let Command::AttachWsTee { stream_id, .. } = &command else {
            panic!("not an attach_ws_tee: {command:?}");
        };
        assert_eq!(stream_id.as_deref(), Some("transcript-1"));
        assert_eq!(serde_json::to_string(&command).expect("serialize"), wire);

        let old = r#"{"command":"attach_ws_tee","call_id":"c1","from_tag":"t1","ws_uri":"ws://192.0.2.1/tee"}"#;
        let command: Command = serde_json::from_str(old).expect("deserialize");
        let Command::AttachWsTee { stream_id, .. } = &command else {
            panic!("not an attach_ws_tee: {command:?}");
        };
        assert_eq!(*stream_id, None);
        assert!(!serde_json::to_string(&command)
            .expect("serialize")
            .contains("stream_id"));
    }

    #[test]
    fn detach_ws_tee_stream_id_round_trips_and_an_old_detach_has_none() {
        let wire =
            r#"{"command":"detach_ws_tee","call_id":"c1","from_tag":"t1","stream_id":"listener"}"#;
        let command: Command = serde_json::from_str(wire).expect("deserialize");
        let Command::DetachWsTee { stream_id, .. } = &command else {
            panic!("not a detach_ws_tee: {command:?}");
        };
        assert_eq!(stream_id.as_deref(), Some("listener"));
        assert_eq!(serde_json::to_string(&command).expect("serialize"), wire);

        let old = r#"{"command":"detach_ws_tee","call_id":"c1","from_tag":"t1"}"#;
        let command: Command = serde_json::from_str(old).expect("deserialize");
        let Command::DetachWsTee { stream_id, .. } = &command else {
            panic!("not a detach_ws_tee: {command:?}");
        };
        assert_eq!(*stream_id, None);
        assert_eq!(serde_json::to_string(&command).expect("serialize"), old);
    }

    #[test]
    fn a_ws_tee_stream_id_is_bounded_and_limited_to_a_safe_set() {
        for good in [
            "a",
            "transcript-1",
            "A.b_c:d-9",
            &"x".repeat(MAX_WS_TEE_STREAM_ID_LEN),
        ] {
            assert_eq!(validate_ws_tee_stream_id(good), Ok(()), "{good}");
        }
        assert_eq!(
            validate_ws_tee_stream_id(""),
            Err(WsTeeStreamIdError::Empty)
        );
        assert_eq!(
            validate_ws_tee_stream_id(&"x".repeat(MAX_WS_TEE_STREAM_ID_LEN + 1)),
            Err(WsTeeStreamIdError::TooLong)
        );
        for bad in ["a b", "a/b", "a\n", "caf\u{e9}", "a\"b", "a#b", "a\u{0}"] {
            assert_eq!(
                validate_ws_tee_stream_id(bad),
                Err(WsTeeStreamIdError::BadCharacter),
                "{bad:?}"
            );
        }
        assert!(WsTeeStreamIdError::Empty
            .to_string()
            .starts_with("ws-tee-stream-id:"));
        assert_eq!(MAX_WS_TEES_PER_CALL, 4);
    }

    #[test]
    fn the_asymmetric_flag_defaults_off_and_round_trips_as_a_flags_entry() {
        assert!(!ProfileFlags::default().asymmetric());
        assert!(!ProfileFlags::default().symmetric());
        let profile: ProfileFlags =
            serde_json::from_str(r#"{"flags":["trust-address","asymmetric"]}"#).expect("parse");
        assert!(profile.asymmetric());
        assert!(!profile.symmetric());
        let back = serde_json::to_string(&profile).expect("serialize");
        assert_eq!(back, r#"{"flags":["trust-address","asymmetric"]}"#);
        let both: ProfileFlags =
            serde_json::from_str(r#"{"flags":["symmetric","asymmetric"]}"#).expect("parse");
        assert!(both.asymmetric() && both.symmetric());
        // A flag name that merely contains the word is not the flag.
        let other: ProfileFlags =
            serde_json::from_str(r#"{"flags":["asymmetric-video"]}"#).expect("parse");
        assert!(!other.asymmetric());
    }

    #[test]
    fn ws_tee_profile_flags_are_additive_and_omitted_when_unset() {
        let serialized = serde_json::to_value(ProfileFlags::default()).expect("to_value");
        for field in ["ws_tee", "ws_tee_direction", "ws_tee_channels"] {
            assert!(
                serialized.get(field).is_none(),
                "{field} omitted when unset"
            );
        }
        let json = concat!(
            r#"{"command":"offer","call_id":"c","from_tag":"f","sdp":"v=0\r\n",""#,
            r#"profile":{"ws_tee":"ws://h/tee","ws_tee_direction":"callee","ws_tee_channels":1}}"#
        );
        match serde_json::from_str::<Command>(json).expect("deserialize") {
            Command::Offer { profile, .. } => {
                assert_eq!(profile.ws_tee.as_deref(), Some("ws://h/tee"));
                assert_eq!(profile.ws_tee_direction, Some(WsTeeDirection::Callee));
                assert_eq!(profile.ws_tee_channels, Some(1));
                // A tee is additive: it never implies takeover.
                assert_eq!(profile.ws_uri, None);
            }
            other => panic!("expected offer, got {other:?}"),
        }
    }

    /// The three selectable-wire-rate fields are strictly **additive**: absent from the serialization
    /// when unset, so an existing controller's JSON round-trips byte-identically, and `None`
    /// everywhere means "follow the leg codec's rate" — exactly the behaviour that shipped before.
    #[test]
    fn ws_wire_sample_rate_fields_are_additive_and_omitted_when_unset() {
        let flags = serde_json::to_value(ProfileFlags::default()).expect("to_value");
        for field in ["ws_sample_rate", "ws_tee_sample_rate"] {
            assert!(flags.get(field).is_none(), "{field} omitted when unset");
        }
        // The whole default profile still serializes to the empty object it always did.
        assert_eq!(
            serde_json::to_string(&ProfileFlags::default()).expect("to_string"),
            "{}",
            "an unset wire rate must not change one byte of an existing controller's profile"
        );

        let attach = Command::AttachWsTee {
            stream_id: None,
            call_id: "c".into(),
            from_tag: "f".into(),
            ws_uri: "ws://h/tee".into(),
            direction: WsTeeDirection::Both,
            channels: None,
            sample_rate: None,
            additional_sources: Vec::new(),
        };
        let value = serde_json::to_value(&attach).expect("to_value");
        assert!(
            value.get("sample_rate").is_none(),
            "attach_ws_tee omits sample_rate when unset"
        );
    }

    /// An existing controller's JSON — written before the field existed — still deserializes, and
    /// leaves every wire rate `None` (the "follow the codec rate" default).
    #[test]
    fn a_pre_wire_rate_controllers_json_still_means_follow_the_codec_rate() {
        let json = concat!(
            r#"{"command":"attach_ws_tee","call_id":"c","from_tag":"f","#,
            r#""ws_uri":"ws://h/tee","direction":"both"}"#
        );
        match serde_json::from_str::<Command>(json).expect("deserialize") {
            Command::AttachWsTee {
                sample_rate,
                channels,
                ..
            } => {
                assert_eq!(sample_rate, None, "no rate requested ⇒ follow the codec");
                assert_eq!(channels, None);
            }
            other => panic!("expected attach_ws_tee, got {other:?}"),
        }

        let offer = concat!(
            r#"{"command":"offer","call_id":"c","from_tag":"f","sdp":"v=0\r\n",""#,
            r#"profile":{"ws_uri":"ws://h/s","ws_tee":"ws://h/tee"}}"#
        );
        match serde_json::from_str::<Command>(offer).expect("deserialize") {
            Command::Offer { profile, .. } => {
                assert_eq!(profile.ws_sample_rate, None);
                assert_eq!(profile.ws_tee_sample_rate, None);
            }
            other => panic!("expected offer, got {other:?}"),
        }
    }

    #[test]
    fn a_requested_wire_sample_rate_survives_the_wire() {
        let attach = Command::AttachWsTee {
            stream_id: None,
            call_id: "c".into(),
            from_tag: "f".into(),
            ws_uri: "ws://h/tee".into(),
            direction: WsTeeDirection::Caller,
            channels: Some(1),
            sample_rate: Some(16_000),
            additional_sources: Vec::new(),
        };
        let value = serde_json::to_value(&attach).expect("to_value");
        assert_eq!(value["sample_rate"], 16_000);
        assert_eq!(
            serde_json::from_value::<Command>(value).expect("roundtrip"),
            attach
        );

        let json = concat!(
            r#"{"command":"answer","call_id":"c","from_tag":"f","to_tag":"t","sdp":"v=0\r\n",""#,
            r#"profile":{"ws_uri":"ws://h/s","ws_sample_rate":24000,"#,
            r#""ws_tee":"ws://h/tee","ws_tee_sample_rate":16000}}"#
        );
        match serde_json::from_str::<Command>(json).expect("deserialize") {
            Command::Answer { profile, .. } => {
                assert_eq!(profile.ws_sample_rate, Some(24_000));
                assert_eq!(profile.ws_tee_sample_rate, Some(16_000));
            }
            other => panic!("expected answer, got {other:?}"),
        }
    }

    #[test]
    fn xid_parses_a_uuid_with_or_without_dashes() {
        let dashed: Xid = "8c292fa1-5831-46ec-86be-bd85f2083299"
            .parse()
            .expect("dashed");
        let bare: Xid = "8c292fa1583146ec86bebd85f2083299".parse().expect("bare");
        assert_eq!(dashed, bare);
        assert_eq!(
            dashed.as_bytes(),
            &[
                0x8c, 0x29, 0x2f, 0xa1, 0x58, 0x31, 0x46, 0xec, 0x86, 0xbe, 0xbd, 0x85, 0xf2, 0x08,
                0x32, 0x99
            ]
        );
    }

    #[test]
    fn xid_renders_canonically_so_a_round_trip_normalises() {
        let xid: Xid = "8C292FA1583146EC86BEBD85F2083299".parse().expect("upper");
        assert_eq!(xid.to_string(), "8c292fa1-5831-46ec-86be-bd85f2083299");
        assert_eq!(xid.to_string().parse::<Xid>().expect("reparse"), xid);
    }

    #[test]
    fn xid_refuses_anything_that_is_not_exactly_sixteen_bytes() {
        // A mis-pasted identifier must be refused, never silently truncated into something that
        // would be delivered as a valid-looking task id.
        for bad in [
            "",
            "8c292fa1",
            "8c292fa1583146ec86bebd85f208329",   // 31 digits
            "8c292fa1583146ec86bebd85f20832990", // 33 digits
            "8c292fa1583146ec86bebd85f208329g",  // non-hex
            "8c292fa1583146ec86bebd85f2083299 ", // trailing whitespace
        ] {
            assert!(bad.parse::<Xid>().is_err(), "{bad:?} must be refused");
        }
    }

    #[test]
    fn xid_ignores_dash_placement_entirely() {
        // Dashes are separators, not structure: X1 systems and operators vary in where they put
        // them, and all of these name the same task.
        let canonical: Xid = "8c292fa1-5831-46ec-86be-bd85f2083299".parse().expect("xid");
        for equivalent in [
            "8c292fa1583146ec86bebd85f2083299",
            "8c29-2fa1-5831-46ec-86be-bd85-f208-3299",
            "8c292fa1-5831-46ec-86be-bd85f2083299-",
        ] {
            assert_eq!(
                equivalent.parse::<Xid>().expect(equivalent),
                canonical,
                "{equivalent}"
            );
        }
    }

    #[test]
    fn xid_reports_the_nil_value() {
        assert!(Xid::default().is_nil());
        assert!("00000000-0000-0000-0000-000000000000"
            .parse::<Xid>()
            .expect("nil")
            .is_nil());
        assert!(!"8c292fa1583146ec86bebd85f2083299"
            .parse::<Xid>()
            .expect("xid")
            .is_nil());
    }

    #[test]
    fn attach_x3_wire_shape() {
        let json = concat!(
            r#"{"command":"attach_x3","call_id":"c","from_tag":"f","#,
            r#""delivery":"mdf.example.net:8090","#,
            r#""xid":"8c292fa1-5831-46ec-86be-bd85f2083299","#,
            r#""correlation_id":72623859790382856,"target_leg":"caller"}"#
        );
        match serde_json::from_str::<Command>(json).expect("deserialize") {
            Command::AttachX3 {
                call_id,
                delivery,
                xid,
                correlation_id,
                target_leg,
                ..
            } => {
                assert_eq!(call_id, "c");
                assert_eq!(delivery, "mdf.example.net:8090");
                assert_eq!(xid.to_string(), "8c292fa1-5831-46ec-86be-bd85f2083299");
                assert_eq!(correlation_id, 0x0102_0304_0506_0708);
                assert_eq!(target_leg, X3TargetLeg::Caller);
            }
            other => panic!("expected attach_x3, got {other:?}"),
        }
    }

    #[test]
    fn detach_x3_wire_shape() {
        let json = r#"{"command":"detach_x3","call_id":"c","from_tag":"f"}"#;
        match serde_json::from_str::<Command>(json).expect("deserialize") {
            Command::DetachX3 {
                call_id,
                from_tag,
                xid,
                delivery,
                correlation_id,
            } => {
                assert_eq!(call_id, "c");
                assert_eq!(from_tag, "f");
                assert_eq!(xid, None);
                assert_eq!(delivery, None);
                assert_eq!(correlation_id, None);
            }
            other => panic!("expected detach_x3, got {other:?}"),
        }
    }

    #[test]
    fn detach_x3_names_a_warrant_a_delivery_and_a_correlation_id_when_asked_to() {
        let xid: Xid = "8c292fa1-5831-46ec-86be-bd85f2083299".parse().expect("xid");
        let wire = concat!(
            r#"{"command":"detach_x3","call_id":"c","from_tag":"f","#,
            r#""xid":"8c292fa1-5831-46ec-86be-bd85f2083299","delivery":"mdf.example.net:8090","#,
            r#""correlation_id":72623859790382856}"#,
        );
        match serde_json::from_str::<Command>(wire).expect("deserialize") {
            Command::DetachX3 {
                xid: decoded_xid,
                delivery,
                correlation_id,
                ..
            } => {
                assert_eq!(decoded_xid, Some(xid));
                assert_eq!(delivery.as_deref(), Some("mdf.example.net:8090"));
                assert_eq!(correlation_id, Some(0x0102_0304_0506_0708));
            }
            other => panic!("expected detach_x3, got {other:?}"),
        }
    }

    #[test]
    fn detach_x3_without_selectors_serializes_without_them() {
        let detach = Command::DetachX3 {
            call_id: "c".into(),
            from_tag: "f".into(),
            xid: None,
            delivery: None,
            correlation_id: None,
        };
        let value = serde_json::to_value(&detach).expect("to_value");
        assert!(value.get("xid").is_none(), "{value}");
        assert!(value.get("delivery").is_none(), "{value}");
        assert!(value.get("correlation_id").is_none(), "{value}");
    }

    #[test]
    fn old_shape_x3_events_still_decode() {
        let ended = r#"{"event":"x3_ended","call_id":"c","from_tag":"f","reason":"detached","delivered":3,"dropped":0}"#;
        match serde_json::from_str::<Event>(ended).expect("x3_ended") {
            Event::X3Ended {
                xid,
                delivery,
                correlation_id,
                ..
            } => {
                assert_eq!(xid, None);
                assert_eq!(delivery, None);
                assert_eq!(correlation_id, None);
            }
            other => panic!("expected x3_ended, got {other:?}"),
        }
        let loss = r#"{"event":"x3_loss","call_id":"c","from_tag":"f","dropped":1,"delivered":2,"dropped_since_ms":3}"#;
        match serde_json::from_str::<Event>(loss).expect("x3_loss") {
            Event::X3Loss {
                xid,
                delivery,
                correlation_id,
                ..
            } => {
                assert_eq!(xid, None);
                assert_eq!(delivery, None);
                assert_eq!(correlation_id, None);
            }
            other => panic!("expected x3_loss, got {other:?}"),
        }
    }

    #[test]
    fn x3_end_and_loss_events_name_their_warrant_delivery_and_correlation_id() {
        let xid: Xid = "8c292fa1-5831-46ec-86be-bd85f2083299".parse().expect("xid");
        let ended = Event::X3Ended {
            call_id: "c".into(),
            from_tag: "f".into(),
            xid: Some(xid),
            delivery: Some("mdf.example.net:8090".into()),
            correlation_id: Some(0x0102_0304_0506_0708),
            reason: X3EndReason::Detached,
            delivered: 1,
            dropped: 0,
        };
        let value = serde_json::to_value(&ended).expect("to_value");
        assert_eq!(value["xid"], "8c292fa1-5831-46ec-86be-bd85f2083299");
        assert_eq!(value["delivery"], "mdf.example.net:8090");
        assert_eq!(value["correlation_id"], 0x0102_0304_0506_0708_u64);
        assert_eq!(
            serde_json::from_value::<Event>(value).expect("roundtrip"),
            ended
        );
        let loss = Event::X3Loss {
            call_id: "c".into(),
            from_tag: "f".into(),
            xid: Some(xid),
            delivery: Some("mdf.example.net:8090".into()),
            correlation_id: Some(0x0102_0304_0506_0708),
            dropped: 1,
            delivered: 2,
            dropped_since_ms: 3,
        };
        let value = serde_json::to_value(&loss).expect("to_value");
        assert_eq!(value["delivery"], "mdf.example.net:8090");
        assert_eq!(value["correlation_id"], 0x0102_0304_0506_0708_u64);
        assert_eq!(
            serde_json::from_value::<Event>(value).expect("roundtrip"),
            loss
        );
    }

    #[test]
    fn x3_target_leg_names_the_two_legs() {
        assert_eq!(
            serde_json::to_value(X3TargetLeg::Caller).expect("caller"),
            serde_json::json!("caller")
        );
        assert_eq!(
            serde_json::to_value(X3TargetLeg::Callee).expect("callee"),
            serde_json::json!("callee")
        );
    }

    #[test]
    fn x3_events_wire_shape() {
        let xid: Xid = "8c292fa1-5831-46ec-86be-bd85f2083299".parse().expect("xid");
        let started = Event::X3Started {
            call_id: "c".into(),
            from_tag: "f".into(),
            delivery: "mdf.example.net:8090".into(),
            xid,
            correlation_id: 1,
            target_leg: X3TargetLeg::Callee,
        };
        let value = serde_json::to_value(&started).expect("to_value");
        assert_eq!(value["event"], "x3_started");
        assert_eq!(value["xid"], "8c292fa1-5831-46ec-86be-bd85f2083299");
        assert_eq!(value["target_leg"], "callee");
        assert_eq!(
            serde_json::from_value::<Event>(value).expect("roundtrip"),
            started
        );

        let loss = Event::X3Loss {
            call_id: "c".into(),
            from_tag: "f".into(),
            xid: None,
            delivery: None,
            correlation_id: None,
            dropped: 12,
            delivered: 20_000,
            dropped_since_ms: 45_000,
        };
        let value = serde_json::to_value(&loss).expect("to_value");
        assert_eq!(value["event"], "x3_loss");
        assert_eq!(value["dropped"], 12);
        assert_eq!(
            serde_json::from_value::<Event>(value).expect("roundtrip"),
            loss
        );

        let ended = Event::X3Ended {
            call_id: "c".into(),
            from_tag: "f".into(),
            xid: None,
            delivery: None,
            correlation_id: None,
            reason: X3EndReason::Detached,
            delivered: 20_000,
            dropped: 0,
        };
        let value = serde_json::to_value(&ended).expect("to_value");
        assert_eq!(value["event"], "x3_ended");
        assert_eq!(value["reason"], "detached");
        assert_eq!(
            serde_json::from_value::<Event>(value).expect("roundtrip"),
            ended
        );
    }

    #[test]
    fn attach_ws_bridge_carries_an_optional_profile() {
        let wire = concat!(
            r#"{"command":"attach_ws_bridge","call_id":"c","from_tag":"f","ws_uri":"ws://h/s","#,
            r#""profile":{"ws_sample_rate":16000,"ws_vad":true,"ws_barge_in":true,"#,
            r#""echo_cancellation":true,"noise_suppression":true}}"#,
        );
        let decoded = serde_json::from_str::<Command>(wire).expect("decode attach_ws_bridge");
        let Command::AttachWsBridge(WsBridgeAttach {
            profile: Some(profile),
            ..
        }) = &decoded
        else {
            panic!("expected attach_ws_bridge with a profile, got {decoded:?}");
        };
        assert_eq!(profile.ws_sample_rate, Some(16000));
        assert!(profile.ws_vad && profile.ws_barge_in);
        assert!(profile.echo_cancellation && profile.noise_suppression);
        // The profile rides the wire as the same object `offer` / `answer_local` carry.
        let value = serde_json::to_value(&decoded).expect("serialize");
        assert_eq!(value["profile"]["ws_sample_rate"], 16000);
        assert_eq!(
            serde_json::from_value::<Command>(value).expect("roundtrip"),
            decoded
        );
    }

    #[test]
    fn attach_ws_bridge_carries_optional_metadata() {
        let wire = concat!(
            r#"{"command":"attach_ws_bridge","call_id":"c","from_tag":"f","ws_uri":"ws://h/s","#,
            r#""metadata":{"reason":"breakout","attempt":2}}"#,
        );
        let decoded = serde_json::from_str::<Command>(wire).expect("decode attach_ws_bridge");
        let Command::AttachWsBridge(WsBridgeAttach {
            metadata: Some(metadata),
            ..
        }) = &decoded
        else {
            panic!("expected attach_ws_bridge with metadata, got {decoded:?}");
        };
        assert_eq!(metadata["reason"], "breakout");
        assert_eq!(metadata["attempt"], 2);
        let value = serde_json::to_value(&decoded).expect("serialize");
        assert_eq!(value["metadata"]["reason"], "breakout");
        assert_eq!(
            serde_json::from_value::<Command>(value).expect("roundtrip"),
            decoded
        );
    }

    #[test]
    fn attach_ws_bridge_without_metadata_decodes_and_omits_the_field() {
        let wire =
            r#"{"command":"attach_ws_bridge","call_id":"c","from_tag":"f","ws_uri":"ws://h/s"}"#;
        let decoded = serde_json::from_str::<Command>(wire).expect("old controller decodes");
        let Command::AttachWsBridge(WsBridgeAttach { metadata, .. }) = &decoded else {
            panic!("expected attach_ws_bridge, got {decoded:?}");
        };
        assert_eq!(*metadata, None);
        let value = serde_json::to_value(&decoded).expect("serialize");
        assert!(
            value.get("metadata").is_none(),
            "no metadata, no field: an engine predating it sees the wire it always did"
        );
    }

    #[test]
    fn attach_ws_bridge_null_metadata_is_the_same_as_absent() {
        let wire = concat!(
            r#"{"command":"attach_ws_bridge","call_id":"c","from_tag":"f","ws_uri":"ws://h/s","#,
            r#""metadata":null}"#,
        );
        let decoded = serde_json::from_str::<Command>(wire).expect("decode");
        let Command::AttachWsBridge(WsBridgeAttach { metadata, .. }) = decoded else {
            panic!("expected attach_ws_bridge");
        };
        assert_eq!(metadata, None);
    }

    #[test]
    fn ws_metadata_accepts_an_object_within_the_bound() {
        assert_eq!(validate_ws_metadata(&serde_json::json!({})), Ok(2));
        assert_eq!(
            validate_ws_metadata(&serde_json::json!({"reason":"breakout","nested":{"a":[1,2]}})),
            Ok(r#"{"nested":{"a":[1,2]},"reason":"breakout"}"#.len())
        );
    }

    #[test]
    fn ws_metadata_refuses_anything_but_an_object() {
        for value in [
            serde_json::json!([1, 2]),
            serde_json::json!("breakout"),
            serde_json::json!(7),
            serde_json::json!(true),
            serde_json::Value::Null,
        ] {
            assert_eq!(
                validate_ws_metadata(&value),
                Err(WsMetadataError::NotAnObject),
                "{value}"
            );
        }
    }

    #[test]
    fn ws_metadata_bound_is_on_the_serialized_length() {
        // `{"k":"` + value + `"}` is eight bytes of framing around the value.
        let fits = serde_json::json!({ "k": "x".repeat(MAX_WS_METADATA_BYTES - 8) });
        assert_eq!(
            serde_json::to_string(&fits).expect("serialize").len(),
            MAX_WS_METADATA_BYTES
        );
        assert_eq!(validate_ws_metadata(&fits), Ok(MAX_WS_METADATA_BYTES));
        let over = serde_json::json!({ "k": "x".repeat(MAX_WS_METADATA_BYTES - 7) });
        assert_eq!(
            validate_ws_metadata(&over),
            Err(WsMetadataError::TooLarge {
                length: MAX_WS_METADATA_BYTES + 1,
                maximum: MAX_WS_METADATA_BYTES,
            })
        );
        assert_eq!(MAX_WS_METADATA_BYTES, 4096);
    }

    #[test]
    fn ws_metadata_error_names_its_reason() {
        assert!(WsMetadataError::NotAnObject
            .to_string()
            .starts_with("ws-metadata-not-an-object"));
        assert!(WsMetadataError::TooLarge {
            length: 5000,
            maximum: 4096
        }
        .to_string()
        .starts_with("ws-metadata-too-large"));
    }

    #[test]
    fn attach_detach_ws_bridge_wire_shape() {
        // The takeover twin of `attach_ws_tee`: same keying triple, and deliberately no direction /
        // channels — a takeover is one leg, duplex, and its wire rate comes from the negotiation.
        let wire =
            r#"{"command":"attach_ws_bridge","call_id":"c","from_tag":"f","ws_uri":"ws://h/s"}"#;
        match serde_json::from_str::<Command>(wire).expect("decode attach_ws_bridge") {
            Command::AttachWsBridge(WsBridgeAttach {
                call_id,
                from_tag,
                ws_uri,
                profile,
                ..
            }) => {
                assert_eq!(call_id, "c");
                assert_eq!(from_tag, "f");
                assert_eq!(ws_uri, "ws://h/s");
                assert_eq!(
                    profile, None,
                    "a controller predating the profile still decodes"
                );
            }
            other => panic!("expected attach_ws_bridge, got {other:?}"),
        }
        let value = serde_json::to_value(Command::AttachWsBridge(WsBridgeAttach::new(
            "c".into(),
            "f".into(),
            "wss://h/s".into(),
        )))
        .expect("serialize");
        assert_eq!(value["command"], "attach_ws_bridge");
        assert_eq!(value["ws_uri"], "wss://h/s");
        assert!(
            value.get("profile").is_none(),
            "no profile, no field: an engine predating it sees the exact wire it always did"
        );

        match serde_json::from_str::<Command>(
            r#"{"command":"detach_ws_bridge","call_id":"c","from_tag":"f"}"#,
        )
        .expect("decode detach_ws_bridge")
        {
            Command::DetachWsBridge { call_id, from_tag } => {
                assert_eq!((call_id.as_str(), from_tag.as_str()), ("c", "f"));
            }
            other => panic!("expected detach_ws_bridge, got {other:?}"),
        }
    }

    #[test]
    fn ws_bridge_events_wire_shape() {
        let started = Event::ws_bridge_started(
            "c".into(),
            "f".into(),
            "ws-c".into(),
            "ws://h/s".into(),
            16_000,
            None,
        );
        let value = serde_json::to_value(&started).expect("serialize");
        assert_eq!(value["event"], "ws_bridge_started");
        assert_eq!(value["stream_id"], "ws-c");
        assert_eq!(value["sample_rate"], 16_000);

        let ended = Event::ws_bridge_ended(
            "c".into(),
            "f".into(),
            "ws-c".into(),
            WsBridgeEndReason::ServerClosed,
            None,
        );
        let value = serde_json::to_value(&ended).expect("serialize");
        assert_eq!(value["event"], "ws_bridge_ended");
        assert_eq!(value["reason"], "server_closed");

        // Round-trips, and an end reason a peer has never heard of is still an end reason: the enum
        // is `#[non_exhaustive]`, so a consumer keeps compiling — the *wire* is what has to decode.
        for reason in [
            WsBridgeEndReason::Detached,
            WsBridgeEndReason::ServerClosed,
            WsBridgeEndReason::ServerStopped,
            WsBridgeEndReason::CallEnded,
            WsBridgeEndReason::TransportError,
        ] {
            let text = serde_json::to_string(&reason).expect("serialize reason");
            let decoded: WsBridgeEndReason = serde_json::from_str(&text).expect("decode reason");
            assert_eq!(decoded, reason);
        }
    }

    #[test]
    fn takeover_party_serialises_as_offerer_and_answerer() {
        assert_eq!(
            serde_json::to_string(&TakeoverParty::Offerer).expect("serialize"),
            r#""offerer""#
        );
        assert_eq!(
            serde_json::to_string(&TakeoverParty::Answerer).expect("serialize"),
            r#""answerer""#
        );
        assert_eq!(TakeoverParty::default(), TakeoverParty::Offerer);
    }

    #[test]
    fn a_party_this_build_does_not_know_fails_the_frame_instead_of_taking_the_offerer() {
        let wire = concat!(
            r#"{"command":"attach_ws_bridge","call_id":"c","from_tag":"f","ws_uri":"ws://h/s","#,
            r#""party":"callee"}"#,
        );
        assert!(serde_json::from_str::<Command>(wire).is_err());
    }

    #[test]
    fn attach_ws_bridge_carries_an_optional_party() {
        let wire = concat!(
            r#"{"command":"attach_ws_bridge","call_id":"c","from_tag":"f","ws_uri":"ws://h/s","#,
            r#""party":"answerer"}"#,
        );
        let decoded = serde_json::from_str::<Command>(wire).expect("decode");
        let Command::AttachWsBridge(WsBridgeAttach { party, .. }) = &decoded else {
            panic!("expected attach_ws_bridge, got {decoded:?}");
        };
        assert_eq!(*party, Some(TakeoverParty::Answerer));
        let value = serde_json::to_value(&decoded).expect("serialize");
        assert_eq!(value["party"], "answerer");
        assert_eq!(
            serde_json::from_value::<Command>(value).expect("roundtrip"),
            decoded
        );
    }

    #[test]
    fn attach_ws_bridge_without_party_decodes_as_absent_and_omits_the_field() {
        let wire =
            r#"{"command":"attach_ws_bridge","call_id":"c","from_tag":"f","ws_uri":"ws://h/s"}"#;
        let decoded = serde_json::from_str::<Command>(wire).expect("old controller decodes");
        let Command::AttachWsBridge(WsBridgeAttach { party, .. }) = &decoded else {
            panic!("expected attach_ws_bridge, got {decoded:?}");
        };
        assert_eq!(*party, None);
        let value = serde_json::to_value(&decoded).expect("serialize");
        assert!(value.get("party").is_none());
    }

    #[test]
    fn ws_bridge_events_carry_the_party_and_old_json_without_it_still_decodes() {
        let started = Event::ws_bridge_started(
            "c".into(),
            "f".into(),
            "ws-c".into(),
            "ws://h/s".into(),
            8_000,
            Some(TakeoverParty::Answerer),
        );
        let value = serde_json::to_value(&started).expect("serialize");
        assert_eq!(value["party"], "answerer");
        assert_eq!(
            serde_json::from_value::<Event>(value).expect("roundtrip"),
            started
        );
        let ended = Event::ws_bridge_ended(
            "c".into(),
            "f".into(),
            "ws-c".into(),
            WsBridgeEndReason::Detached,
            Some(TakeoverParty::Offerer),
        );
        let value = serde_json::to_value(&ended).expect("serialize");
        assert_eq!(value["party"], "offerer");
        assert_eq!(
            serde_json::from_value::<Event>(value).expect("roundtrip"),
            ended
        );
        let old = concat!(
            r#"{"event":"ws_bridge_ended","call_id":"c","from_tag":"f","stream_id":"ws-c","#,
            r#""reason":"detached"}"#,
        );
        let Event::WsBridgeEnded { party, .. } =
            serde_json::from_str::<Event>(old).expect("an engine predating party decodes")
        else {
            panic!("expected ws_bridge_ended");
        };
        assert_eq!(party, None);
        // A future engine's extra field is ignored too.
        let newer = concat!(
            r#"{"event":"ws_bridge_started","call_id":"c","from_tag":"f","stream_id":"s","#,
            r#""ws_uri":"ws://h/s","sample_rate":8000,"party":"answerer","mode":"whisper"}"#,
        );
        assert!(serde_json::from_str::<Event>(newer).is_ok());
    }

    #[test]
    fn ws_bridge_events_carry_the_mode_and_omit_it_when_absent() {
        let started = Event::ws_bridge_started(
            "c".into(),
            "f".into(),
            "ws-c".into(),
            "ws://h/s".into(),
            8_000,
            None,
        );
        let wire = serde_json::to_string(&started).expect("serialize");
        assert_eq!(
            wire,
            concat!(
                r#"{"event":"ws_bridge_started","call_id":"c","from_tag":"f","#,
                r#""stream_id":"ws-c","ws_uri":"ws://h/s","sample_rate":8000}"#
            )
        );
        let started =
            started.with_ws_bridge_mode(WsBridgeMode::Whisper, Some(TakeoverParty::Answerer));
        let wire = serde_json::to_string(&started).expect("serialize");
        assert_eq!(
            wire,
            concat!(
                r#"{"event":"ws_bridge_started","call_id":"c","from_tag":"f","#,
                r#""stream_id":"ws-c","ws_uri":"ws://h/s","sample_rate":8000,"#,
                r#""mode":"whisper","whisper_to":"answerer"}"#
            )
        );
        assert_eq!(
            serde_json::from_str::<Event>(&wire).expect("decode"),
            started
        );

        let ended = Event::ws_bridge_ended(
            "c".into(),
            "f".into(),
            "ws-c".into(),
            WsBridgeEndReason::Restored,
            None,
        );
        let wire = serde_json::to_string(&ended).expect("serialize");
        assert_eq!(
            wire,
            concat!(
                r#"{"event":"ws_bridge_ended","call_id":"c","from_tag":"f","#,
                r#""stream_id":"ws-c","reason":"restored"}"#
            )
        );
        let ended = ended.with_ws_bridge_mode(WsBridgeMode::Join, None);
        let wire = serde_json::to_string(&ended).expect("serialize");
        assert!(
            wire.ends_with(r#""reason":"restored","mode":"join"}"#),
            "{wire}"
        );
        assert_eq!(serde_json::from_str::<Event>(&wire).expect("decode"), ended);
    }

    #[test]
    fn a_takeover_stamp_leaves_the_event_byte_identical() {
        let ended = Event::ws_bridge_ended(
            "c".into(),
            "f".into(),
            "ws-c".into(),
            WsBridgeEndReason::Detached,
            None,
        );
        let plain = serde_json::to_string(&ended).expect("serialize");
        let stamped =
            ended.with_ws_bridge_mode(WsBridgeMode::Takeover, Some(TakeoverParty::Answerer));
        assert_eq!(serde_json::to_string(&stamped).expect("serialize"), plain);
    }

    #[test]
    fn a_join_stamp_never_emits_whisper_to() {
        let started = Event::ws_bridge_started(
            "c".into(),
            "f".into(),
            "ws-c".into(),
            "ws://h/s".into(),
            8_000,
            None,
        )
        .with_ws_bridge_mode(WsBridgeMode::Join, Some(TakeoverParty::Answerer));
        let wire = serde_json::to_string(&started).expect("serialize");
        assert!(wire.ends_with(r#""mode":"join"}"#), "{wire}");
        assert!(!wire.contains("whisper_to"), "{wire}");
    }

    #[test]
    fn with_ws_bridge_mode_leaves_other_events_alone() {
        let event = Event::Unknown;
        assert_eq!(
            event.clone().with_ws_bridge_mode(WsBridgeMode::Join, None),
            event
        );
    }

    #[test]
    fn an_older_consumer_reads_the_restored_reason_as_unknown() {
        // Additive: an engine that does not know `restored` decodes it as the catch-all.
        assert_eq!(
            serde_json::from_str::<WsBridgeEndReason>(r#""restored""#).expect("decode"),
            WsBridgeEndReason::Restored
        );
        #[derive(Debug, serde::Deserialize, PartialEq)]
        #[serde(rename_all = "snake_case")]
        enum OldReason {
            Detached,
            #[serde(other)]
            Unknown,
        }
        assert_eq!(
            serde_json::from_str::<OldReason>(r#""restored""#).expect("decode"),
            OldReason::Unknown
        );
        let _ = OldReason::Detached;
    }

    #[test]
    fn an_older_consumer_reads_a_ws_bridge_event_as_unknown() {
        // The JSON-wire half of forward compatibility: a controller built before these variants
        // existed decodes them as `Event::Unknown` rather than failing the frame.
        #[derive(Debug, serde::Deserialize)]
        #[serde(tag = "event", rename_all = "snake_case")]
        enum OldEvent {
            Dtmf,
            #[serde(other)]
            Unknown,
        }
        let wire = serde_json::to_string(&Event::ws_bridge_ended(
            "c".into(),
            "f".into(),
            "ws-c".into(),
            WsBridgeEndReason::TransportError,
            None,
        ))
        .expect("serialize");
        assert!(matches!(
            serde_json::from_str::<OldEvent>(&wire).expect("decode"),
            OldEvent::Unknown
        ));
    }

    /// A blob as the controller receives it back from the wire, via the play request that carries it.
    fn blob_request(data: Vec<u8>) -> Request {
        serde_json::from_value(serde_json::json!({
            "id": u64::MAX,
            "command": "play_media",
            "call_id": "b2b-00000000-0000-0000-0000-000000000000",
            "from_tag": "0123456789abcdef0123456789abcdef",
            "source": { "source": "blob", "data_base64": base64::encode(&data) },
        }))
        .expect("a blob request parses")
    }

    #[test]
    fn a_blob_goes_out_as_base64_under_its_own_key() {
        let source = PlayMediaSource::Blob {
            data: b"RIFF\x00\xff".to_vec(),
        };
        let value = serde_json::to_value(&source).expect("to_value");
        assert_eq!(value["source"], "blob");
        assert_eq!(value["data_base64"], "UklGRgD/");
        assert!(
            value.get("data").is_none(),
            "an engine that only knows `data` must refuse it, not play base64 text as audio"
        );
        assert_eq!(
            serde_json::from_value::<PlayMediaSource>(value).expect("roundtrip"),
            source
        );
    }

    #[test]
    fn a_blob_in_the_earlier_array_form_is_still_read() {
        let source: PlayMediaSource =
            serde_json::from_str(r#"{"source":"blob","data":[82,73,70,70,0,255]}"#)
                .expect("the earlier form parses");
        assert_eq!(
            source,
            PlayMediaSource::Blob {
                data: b"RIFF\x00\xff".to_vec()
            }
        );
    }

    #[test]
    fn a_corrupt_base64_blob_is_refused_with_the_reason() {
        let error = serde_json::from_str::<PlayMediaSource>(
            r#"{"source":"blob","data_base64":"UklG%gD/"}"#,
        )
        .expect_err("not base64");
        assert!(error.to_string().contains("base64"), "{error}");
    }

    #[test]
    fn the_largest_blob_fits_one_frame_and_the_next_size_up_names_the_bound() {
        let fits = blob_request(vec![0xa5; MAX_PLAY_BLOB_LEN]);
        let encoded = frame::encode(&fits).expect("the documented maximum fits a frame");
        assert!(encoded.len() <= frame::HEADER_LEN + MAX_FRAME_LEN);
        let (decoded, _) = frame::decode::<Request>(&encoded)
            .expect("decode")
            .expect("a whole frame");
        assert_eq!(decoded, fits);

        // Well past the budget: the refusal says what is too large and what to do instead.
        let too_large = blob_request(vec![0xa5; MAX_PLAY_BLOB_LEN + 4096]);
        let error = frame::encode(&too_large).expect_err("over the frame");
        let message = error.to_string();
        assert!(message.contains("play_media blob"), "{message}");
        assert!(
            message.contains(&MAX_PLAY_BLOB_LEN.to_string()),
            "{message}"
        );
    }

    #[test]
    fn a_blob_that_did_not_fit_as_an_array_fits_as_base64() {
        // Half a megabyte of audio — about 31 s of G.711 — was beyond the array encoding.
        let half_megabyte: Vec<u8> = (0..512 * 1024).map(|index| (index % 251) as u8).collect();
        let legacy = serde_json::json!({ "source": "blob", "data": half_megabyte });
        assert!(serde_json::to_vec(&legacy).expect("json").len() > MAX_FRAME_LEN);
        assert!(frame::encode(&blob_request(half_megabyte)).is_ok());
    }

    #[test]
    fn media_started_event_wire_shape() {
        let started = Event::MediaStarted {
            call_id: "c".into(),
            from_tag: "f".into(),
            to_tag: Some("t".into()),
            leg: LegSide::Far,
            conference_id: None,
            source: Some("203.0.113.7:40000".parse().expect("addr")),
            signalled: Some("192.0.2.10:4000".parse().expect("addr")),
        };
        let value = serde_json::to_value(&started).expect("to_value");
        assert_eq!(value["event"], "media_started");
        assert_eq!(value["leg"], "far");
        assert_eq!(value["source"], "203.0.113.7:40000");
        assert_eq!(value["signalled"], "192.0.2.10:4000");
        assert_eq!(
            serde_json::from_value::<Event>(value).expect("roundtrip"),
            started
        );

        // Nothing latched and nothing signalled: both fields are omitted, not null.
        let bare = Event::MediaStarted {
            call_id: "c".into(),
            from_tag: "f".into(),
            to_tag: None,
            leg: LegSide::Near,
            conference_id: None,
            source: None,
            signalled: None,
        };
        let value = serde_json::to_value(&bare).expect("to_value");
        assert!(value.get("source").is_none());
        assert!(value.get("signalled").is_none());
        assert!(value.get("to_tag").is_none());
    }

    #[test]
    fn a_leg_summary_without_a_media_start_omits_it() {
        let summary: LegSummary = serde_json::from_value(serde_json::json!({
            "tag": "a",
            "packets_in": 0,
            "bytes_in": 0,
            "packets_out": 0,
            "bytes_out": 0,
            "packets_dropped": 0
        }))
        .expect("an older summary still parses");
        assert_eq!(summary.media_started_at_unix_ms, None);
        let value = serde_json::to_value(&summary).expect("to_value");
        assert!(value.get("media_started_at_unix_ms").is_none());
    }

    #[test]
    fn ws_tee_events_wire_shape() {
        let started = Event::WsTeeStarted {
            call_id: "c".into(),
            from_tag: "f".into(),
            stream_id: "tee-c".into(),
            ws_uri: "ws://h/s".into(),
            direction: WsTeeDirection::Both,
            channels: 2,
            sample_rate: 8000,
        };
        let value = serde_json::to_value(&started).expect("to_value");
        assert_eq!(value["event"], "ws_tee_started");
        assert_eq!(value["stream_id"], "tee-c");
        assert_eq!(value["channels"], 2);
        assert_eq!(
            serde_json::from_value::<Event>(value).expect("roundtrip"),
            started
        );

        let ended = Event::WsTeeEnded {
            call_id: "c".into(),
            from_tag: "f".into(),
            stream_id: "tee-c".into(),
            reason: WsTeeEndReason::ServerClosed,
            frames_sent: Some(1500),
            frames_dropped: Some(0),
        };
        let value = serde_json::to_value(&ended).expect("to_value");
        assert_eq!(value["event"], "ws_tee_ended");
        assert_eq!(value["reason"], "server_closed");
        assert_eq!(
            serde_json::from_value::<Event>(value).expect("roundtrip"),
            ended
        );
    }

    #[test]
    fn ws_vad_flags_parse_when_set() {
        let json = concat!(
            r#"{"command":"offer","call_id":"c","from_tag":"f","sdp":"v=0\r\n",""#,
            r#"profile":{"ws_uri":"ws://h/s","ws_vad":true,"ws_barge_in":true,"#,
            r#""ws_vad_threshold":2000000,"ws_vad_hangover_ms":300}}"#
        );
        let command: Command = serde_json::from_str(json).expect("deserialize");
        match command {
            Command::Offer { profile, .. } => {
                assert!(profile.ws_vad);
                assert!(profile.ws_barge_in);
                assert_eq!(profile.ws_vad_threshold, Some(2_000_000));
                assert_eq!(profile.ws_vad_hangover_ms, Some(300));
            }
            other => panic!("expected offer, got {other:?}"),
        }
    }

    #[test]
    fn all_commands_roundtrip() {
        let commands = vec![
            Command::FaxReceive {
                call_id: "c".into(),
                from_tag: "f".into(),
                path: "/tmp/fax.tif".into(),
                local_station_id: Some("0002".into()),
                ecm: Some(true),
                max_rate_bps: Some(14_400),
                sip_call_id: Some("a84b4c76e66710@pc33.example.com".into()),
            },
            Command::FaxSend {
                call_id: "c".into(),
                from_tag: "f".into(),
                path: "/tmp/out.tif".into(),
                local_station_id: None,
                ecm: None,
                max_rate_bps: None,
                sip_call_id: None,
            },
            Command::FaxStop {
                call_id: "c".into(),
                from_tag: "f".into(),
                fax_id: "fax-1".into(),
            },
            Command::FaxT38Offer {
                call_id: "c".into(),
                from_tag: "f".into(),
            },
            Command::FaxT38Answer {
                call_id: "c".into(),
                from_tag: "f".into(),
                sdp: "v=0".into(),
                profile: ProfileFlags::default(),
            },
            Command::FaxT38Cancel {
                call_id: "c".into(),
                from_tag: "f".into(),
            },
            Command::Answer {
                call_id: "c".into(),
                from_tag: "f".into(),
                to_tag: "t".into(),
                sdp: "v=0".into(),
                profile: ProfileFlags::default(),
                association: None,
            },
            Command::AnswerLocal {
                call_id: "c".into(),
                from_tag: "f".into(),
                sdp: "v=0".into(),
                profile: ProfileFlags::default(),
            },
            Command::OfferLocal {
                call_id: "c".into(),
                from_tag: "f".into(),
                profile: ProfileFlags::default(),
            },
            Command::Delete {
                call_id: "c".into(),
                from_tag: "f".into(),
                to_tag: Some("t".into()),
            },
            Command::Query {
                call_id: "c".into(),
                from_tag: "f".into(),
                to_tag: None,
            },
            Command::Ping,
            Command::List,
            Command::Statistics,
            Command::Load,
            Command::NodeInfo,
            Command::Drain,
            Command::Undrain,
            Command::Checkpoint {
                call_id: "c".into(),
                from_tag: "f".into(),
            },
            Command::Restore {
                snapshot: "{\"version\":1}".into(),
            },
            Command::PlayMedia {
                call_id: "c".into(),
                from_tag: "f".into(),
                source: PlayMediaSource::File {
                    path: "/p.wav".into(),
                },
                repeat_times: Some(PlayRepeat::Times(2)),
                start_pos_ms: None,
                duration_ms: Some(5000),
                overlay: false,
                gain_decibels: None,
                to_tag: None,
            },
            Command::PlayMedia {
                call_id: "c".into(),
                from_tag: "f".into(),
                source: PlayMediaSource::Tone {
                    tone: "ringback_eu".into(),
                },
                repeat_times: None,
                start_pos_ms: None,
                duration_ms: Some(30_000),
                overlay: true,
                gain_decibels: Some(-9),
                to_tag: None,
            },
            Command::PlayMedia {
                call_id: "c".into(),
                from_tag: "f".into(),
                source: PlayMediaSource::Http {
                    url: "https://example.invalid/hold.wav".into(),
                },
                repeat_times: Some(PlayRepeat::Times(0)),
                start_pos_ms: None,
                duration_ms: None,
                overlay: true,
                gain_decibels: Some(-15),
                to_tag: None,
            },
            Command::StopMedia {
                call_id: "c".into(),
                from_tag: "f".into(),
                play_id: None,
            },
            Command::StopMedia {
                call_id: "c".into(),
                from_tag: "f".into(),
                play_id: Some(3),
            },
            Command::SetPlayGain {
                call_id: "c".into(),
                from_tag: "f".into(),
                play_id: 3,
                gain_decibels: -6,
                to_tag: Some("t".into()),
            },
            Command::PlayDtmf {
                call_id: "c".into(),
                from_tag: "f".into(),
                code: "123#".into(),
                duration_ms: Some(100),
                volume_dbm0: Some(-8),
                pause_ms: Some(60),
                to_tag: None,
            },
            Command::SilenceMedia {
                call_id: "c".into(),
                from_tag: "f".into(),
            },
            Command::BlockDtmf {
                call_id: "c".into(),
                from_tag: "f".into(),
                to_tag: Some("t".into()),
            },
            Command::UnblockDtmf {
                call_id: "c".into(),
                from_tag: "f".into(),
                to_tag: None,
            },
            Command::Echo {
                call_id: "c".into(),
                from_tag: "f".into(),
                to_tag: None,
                enabled: true,
            },
            Command::SubscribeRequest {
                call_id: "c".into(),
                from_tags: vec!["a".into(), "b".into()],
                sdp: Some("v=0".into()),
                profile: ProfileFlags::default(),
            },
            Command::Unsubscribe {
                call_id: "c".into(),
                from_tag: "f".into(),
                to_tag: "t".into(),
            },
            Command::Authenticate {
                token: "s3cret".into(),
                controller_id: None,
            },
            Command::Authenticate {
                token: "s3cret".into(),
                controller_id: Some("sbc-1".into()),
            },
            Command::ConferenceOffer {
                conference_id: "room".into(),
                from_tag: "f".into(),
                role: ConferenceRole::Listener,
                profile: ProfileFlags::default(),
                dtmf: ConferenceDtmf::Events,
            },
            Command::ConferenceAnswer {
                conference_id: "room".into(),
                from_tag: "f".into(),
                sdp: "v=0".into(),
                received_from: Some("198.51.100.7".parse().expect("ip")),
            },
            Command::ConferenceUnbridge {
                conference_id_a: "a".into(),
                conference_id_b: "b".into(),
            },
        ];
        for command in &commands {
            roundtrip(&Request {
                id: 1,
                command: command.clone(),
            });
        }
    }

    #[test]
    fn conference_dtmf_defaults_to_events_when_absent() {
        let join =
            r#"{"command":"conference_join","conference_id":"room","from_tag":"f","sdp":"v=0"}"#;
        match serde_json::from_str::<Command>(join).expect("deserialize") {
            Command::ConferenceJoin { dtmf, .. } => assert_eq!(dtmf, ConferenceDtmf::Events),
            other => panic!("expected conference_join, got {other:?}"),
        }
        let offer = r#"{"command":"conference_offer","conference_id":"room","from_tag":"f"}"#;
        match serde_json::from_str::<Command>(offer).expect("deserialize") {
            Command::ConferenceOffer { dtmf, .. } => assert_eq!(dtmf, ConferenceDtmf::Events),
            other => panic!("expected conference_offer, got {other:?}"),
        }
        let seat =
            r#"{"command":"conference_seat","call_id":"c","from_tag":"f","conference_id":"room"}"#;
        match serde_json::from_str::<Command>(seat).expect("deserialize") {
            Command::ConferenceSeat { dtmf, .. } => assert_eq!(dtmf, ConferenceDtmf::Events),
            other => panic!("expected conference_seat, got {other:?}"),
        }
    }

    #[test]
    fn conference_dtmf_forward_wire_shape_round_trips() {
        let join = r#"{"command":"conference_join","conference_id":"room","from_tag":"f","sdp":"v=0","dtmf":"forward"}"#;
        let parsed = serde_json::from_str::<Command>(join).expect("deserialize");
        match &parsed {
            Command::ConferenceJoin { dtmf, .. } => assert_eq!(*dtmf, ConferenceDtmf::Forward),
            other => panic!("expected conference_join, got {other:?}"),
        }
        roundtrip(&Request {
            id: 2,
            command: parsed,
        });
        assert_eq!(
            serde_json::to_string(&ConferenceDtmf::Events).expect("serialize"),
            r#""events""#
        );
        assert_eq!(
            serde_json::to_string(&ConferenceDtmf::Forward).expect("serialize"),
            r#""forward""#
        );
    }

    #[test]
    fn conference_route_dtmf_is_optional_and_omitted_when_none() {
        let role_only = r#"{"command":"conference_route","conference_id":"room","from_tag":"f","role":{"role":"muted"}}"#;
        let parsed = serde_json::from_str::<Command>(role_only).expect("deserialize");
        match &parsed {
            Command::ConferenceRoute { dtmf, role, .. } => {
                assert_eq!(*dtmf, None, "an absent dtmf leaves the seat alone");
                assert_eq!(*role, ConferenceRole::Muted);
            }
            other => panic!("expected conference_route, got {other:?}"),
        }
        let encoded = serde_json::to_string(&parsed).expect("serialize");
        assert!(
            !encoded.contains("dtmf"),
            "None is not serialized: {encoded}"
        );
        let with_dtmf = r#"{"command":"conference_route","conference_id":"room","from_tag":"f","role":{"role":"talker"},"dtmf":"forward"}"#;
        match serde_json::from_str::<Command>(with_dtmf).expect("deserialize") {
            Command::ConferenceRoute { dtmf, .. } => {
                assert_eq!(dtmf, Some(ConferenceDtmf::Forward));
            }
            other => panic!("expected conference_route, got {other:?}"),
        }
    }

    #[test]
    fn conference_seat_wire_shape_and_defaults() {
        let json = r#"{"command":"conference_seat","call_id":"c1@example.com","from_tag":"far-1","conference_id":"room-1"}"#;
        match serde_json::from_str::<Command>(json).expect("deserialize") {
            Command::ConferenceSeat {
                call_id,
                from_tag,
                conference_id,
                role,
                ..
            } => {
                assert_eq!(call_id, "c1@example.com");
                assert_eq!(from_tag, "far-1");
                assert_eq!(conference_id, "room-1");
                assert_eq!(role, ConferenceRole::Talker, "role defaults to talker");
            }
            other => panic!("expected conference_seat, got {other:?}"),
        }
        let request = Request {
            id: 7,
            command: Command::ConferenceSeat {
                call_id: "c1@example.com".into(),
                from_tag: "far-1".into(),
                conference_id: "room-1".into(),
                role: ConferenceRole::Talker,
                dtmf: ConferenceDtmf::Events,
            },
        };
        assert_eq!(
            serde_json::to_string(&request).expect("serialize"),
            r#"{"id":7,"command":"conference_seat","call_id":"c1@example.com","from_tag":"far-1","conference_id":"room-1","role":{"role":"talker"},"dtmf":"events"}"#
        );
        roundtrip(&request);
    }

    #[test]
    fn conference_seat_names_a_call_so_a_scope_keys_it() {
        let mut command = Command::ConferenceSeat {
            call_id: "c1".into(),
            from_tag: "f".into(),
            conference_id: "room".into(),
            role: ConferenceRole::Talker,
            dtmf: ConferenceDtmf::Events,
        };
        assert!(
            !command.is_conference(),
            "a seat names a call, so the frame's scope applies to it"
        );
        assert_eq!(command.call_id_mut().map(|id| id.as_str()), Some("c1"));
    }

    #[test]
    fn a_seated_legs_events_carry_the_room_beside_the_call() {
        let timeout = Event::MediaTimeout {
            call_id: "c1".into(),
            from_tag: "far-1".into(),
            conference_id: Some("room-1".into()),
            reason: MediaTimeoutReason::NoMedia,
        };
        roundtrip(&timeout);
        let value = serde_json::to_value(&timeout).expect("to_value");
        assert_eq!(value["conference_id"], "room-1");
        assert_eq!(value["call_id"], "c1");
        let digit = Event::Dtmf {
            call_id: "c1".into(),
            from_tag: "far-1".into(),
            to_tag: None,
            conference_id: Some("room-1".into()),
            digit: "7".into(),
            duration_ms: 100,
            volume: -10,
            source: None,
        };
        roundtrip(&digit);
        assert_eq!(
            serde_json::to_value(&digit).expect("to_value")["conference_id"],
            "room-1"
        );
        // The pre-seat wire form is unchanged: no `conference_id` key when absent.
        let plain = Event::MediaTimeout {
            call_id: "c1".into(),
            from_tag: "far-1".into(),
            conference_id: None,
            reason: MediaTimeoutReason::NoMedia,
        };
        assert_eq!(
            serde_json::to_string(&plain).expect("serialize"),
            r#"{"event":"media_timeout","call_id":"c1","from_tag":"far-1","reason":"no_media"}"#
        );
    }

    #[test]
    fn conference_answer_carries_an_optional_received_from() {
        let bare =
            r#"{"command":"conference_answer","conference_id":"r","from_tag":"f","sdp":"v=0"}"#;
        assert!(matches!(
            serde_json::from_str::<Command>(bare).expect("deserialize"),
            Command::ConferenceAnswer {
                received_from: None,
                ..
            }
        ));
        let hinted = Request {
            id: 3,
            command: Command::ConferenceAnswer {
                conference_id: "r".into(),
                from_tag: "f".into(),
                sdp: "v=0".into(),
                received_from: Some("198.51.100.7".parse().expect("ip")),
            },
        };
        assert_eq!(
            serde_json::to_string(&hinted).expect("serialize"),
            r#"{"id":3,"command":"conference_answer","conference_id":"r","from_tag":"f","sdp":"v=0","received_from":"198.51.100.7"}"#
        );
        roundtrip(&hinted);
    }

    #[test]
    fn forward_join_wire_shape_with_a_floor_fmtp() {
        let request = Request {
            id: 11,
            command: Command::ForwardJoin {
                conference_id: "group-1".into(),
                from_tag: "a7c31f".into(),
                sdp: "v=0\r\n".into(),
                profile: ProfileFlags {
                    floor_fmtp: Some("mc_queueing;mc_priority=5;mc_granted".into()),
                    ..Default::default()
                },
                media: ForwardMedia::default(),
            },
        };
        let json = serde_json::to_string(&request).expect("serialize");
        assert_eq!(
            json,
            r#"{"id":11,"command":"forward_join","conference_id":"group-1","from_tag":"a7c31f","sdp":"v=0\r\n","profile":{"floor_fmtp":"mc_queueing;mc_priority=5;mc_granted"}}"#
        );
        roundtrip(&request);
        let bare = r#"{"command":"forward_join","conference_id":"g","from_tag":"f","sdp":"v=0"}"#;
        assert!(matches!(
            serde_json::from_str::<Command>(bare).expect("deserialize"),
            Command::ForwardJoin { profile, .. } if profile == ProfileFlags::default()
        ));
    }

    #[test]
    fn forward_offer_answer_and_leave_wire_shapes() {
        let offer = Request {
            id: 12,
            command: Command::ForwardOffer {
                conference_id: "group-1".into(),
                from_tag: "b19e02".into(),
                profile: ProfileFlags::default(),
                media: ForwardMedia::default(),
            },
        };
        assert_eq!(
            serde_json::to_string(&offer).expect("serialize"),
            r#"{"id":12,"command":"forward_offer","conference_id":"group-1","from_tag":"b19e02","profile":{}}"#
        );
        roundtrip(&offer);
        let answer = Request {
            id: 13,
            command: Command::ForwardAnswer {
                conference_id: "group-1".into(),
                from_tag: "b19e02".into(),
                sdp: "v=0\r\n".into(),
                received_from: Some("203.0.113.9".parse().expect("ip")),
            },
        };
        assert_eq!(
            serde_json::to_string(&answer).expect("serialize"),
            r#"{"id":13,"command":"forward_answer","conference_id":"group-1","from_tag":"b19e02","sdp":"v=0\r\n","received_from":"203.0.113.9"}"#
        );
        roundtrip(&answer);
        let leave = Request {
            id: 14,
            command: Command::ForwardLeave {
                conference_id: "group-1".into(),
                from_tag: "b19e02".into(),
            },
        };
        assert_eq!(
            serde_json::to_string(&leave).expect("serialize"),
            r#"{"id":14,"command":"forward_leave","conference_id":"group-1","from_tag":"b19e02"}"#
        );
        roundtrip(&leave);
    }

    #[test]
    fn forward_list_wire_shape() {
        let list = Request {
            id: 20,
            command: Command::ForwardList,
        };
        assert_eq!(
            serde_json::to_string(&list).expect("serialize"),
            r#"{"id":20,"command":"forward_list"}"#
        );
        roundtrip(&list);
        assert_eq!(
            serde_json::from_str::<Command>(r#"{"command":"forward_list"}"#).expect("forward_list"),
            Command::ForwardList
        );

        let answer = Response {
            id: 20,
            result: CmdResult::ForwardList {
                rooms: vec![ForwardListRoom {
                    conference_id: "group-1".into(),
                    seats: vec![
                        ForwardListSeat {
                            from_tag: "a7c31f".into(),
                            pending: false,
                            idle_secs: 412,
                        },
                        ForwardListSeat {
                            from_tag: "b19e02".into(),
                            pending: true,
                            idle_secs: 3,
                        },
                    ],
                }],
            },
        };
        assert_eq!(
            serde_json::to_string(&answer).expect("serialize"),
            r#"{"id":20,"result":"forward_list","rooms":[{"conference_id":"group-1","seats":[{"from_tag":"a7c31f","pending":false,"idle_secs":412},{"from_tag":"b19e02","pending":true,"idle_secs":3}]}]}"#
        );
        roundtrip(&answer);
        roundtrip(&Response {
            id: 21,
            result: CmdResult::ForwardList { rooms: Vec::new() },
        });
        assert_eq!(
            serde_json::from_str::<CmdResult>(r#"{"result":"forward_list","rooms":[]}"#)
                .expect("empty"),
            CmdResult::ForwardList { rooms: Vec::new() }
        );
    }

    #[test]
    fn forward_set_reception_takes_both_streams_as_required_booleans() {
        let set = Request {
            id: 16,
            command: Command::ForwardSetReception {
                conference_id: "group-1".into(),
                from_tag: "a7c31f".into(),
                audio: true,
                video: false,
            },
        };
        assert_eq!(
            serde_json::to_string(&set).expect("serialize"),
            r#"{"id":16,"command":"forward_set_reception","conference_id":"group-1","from_tag":"a7c31f","audio":true,"video":false}"#
        );
        roundtrip(&set);
        for incomplete in [
            r#"{"command":"forward_set_reception","conference_id":"g","from_tag":"f","audio":true}"#,
            r#"{"command":"forward_set_reception","conference_id":"g","from_tag":"f","video":true}"#,
            r#"{"command":"forward_set_reception","conference_id":"g","audio":true,"video":true}"#,
        ] {
            assert!(
                serde_json::from_str::<Command>(incomplete).is_err(),
                "{incomplete}"
            );
        }
    }

    #[test]
    fn forward_set_source_names_a_seat_or_nobody() {
        let set = Request {
            id: 15,
            command: Command::ForwardSetSource {
                conference_id: "group-1".into(),
                from_tag: Some("a7c31f".into()),
            },
        };
        assert_eq!(
            serde_json::to_string(&set).expect("serialize"),
            r#"{"id":15,"command":"forward_set_source","conference_id":"group-1","from_tag":"a7c31f"}"#
        );
        roundtrip(&set);
        for nobody in [
            r#"{"command":"forward_set_source","conference_id":"group-1"}"#,
            r#"{"command":"forward_set_source","conference_id":"group-1","from_tag":null}"#,
        ] {
            assert!(matches!(
                serde_json::from_str::<Command>(nobody).expect("deserialize"),
                Command::ForwardSetSource { from_tag: None, .. }
            ));
        }
    }

    #[test]
    fn send_rtcp_app_to_a_room_except_the_talker() {
        // Floor Taken (TS 24.380 §8.2.9) to every seat but the talker; payload bytes base64.
        let request = Request {
            id: 16,
            command: Command::SendRtcpApp {
                call_id: None,
                conference_id: Some("group-1".into()),
                from_tag: None,
                except_from_tags: vec!["a7c31f".into()],
                stream: RtcpAppStream::Floor,
                ssrc: None,
                name: "MCPT".into(),
                subtype: 2,
                payload: vec![0x00, 0x02, 0x05, 0x00],
            },
        };
        let json = serde_json::to_string(&request).expect("serialize");
        assert_eq!(
            json,
            r#"{"id":16,"command":"send_rtcp_app","conference_id":"group-1","except_from_tags":["a7c31f"],"stream":"floor","name":"MCPT","subtype":2,"payload":"AAIFAA=="}"#
        );
        roundtrip(&request);
    }

    #[test]
    fn send_rtcp_app_to_one_leg_of_a_call() {
        let request = Request {
            id: 17,
            command: Command::SendRtcpApp {
                call_id: Some("7f9a2b1c@192.0.2.20".into()),
                conference_id: None,
                from_tag: Some("a7c31f".into()),
                except_from_tags: Vec::new(),
                stream: RtcpAppStream::Audio,
                ssrc: Some(0xAABB_CCDD),
                name: "MCPT".into(),
                subtype: 17,
                payload: Vec::new(),
            },
        };
        let json = serde_json::to_string(&request).expect("serialize");
        assert_eq!(
            json,
            r#"{"id":17,"command":"send_rtcp_app","call_id":"7f9a2b1c@192.0.2.20","from_tag":"a7c31f","stream":"audio","ssrc":2864434397,"name":"MCPT","subtype":17,"payload":""}"#
        );
        roundtrip(&request);
    }

    #[test]
    fn send_rtcp_app_refuses_a_payload_that_is_not_base64() {
        for bad in [
            r#"{"command":"send_rtcp_app","call_id":"c","from_tag":"f","stream":"floor","name":"MCPT","subtype":0,"payload":"AAIFAA"}"#,
            r#"{"command":"send_rtcp_app","call_id":"c","from_tag":"f","stream":"floor","name":"MCPT","subtype":0,"payload":[0,2,5,0]}"#,
            r#"{"command":"send_rtcp_app","call_id":"c","from_tag":"f","stream":"video","name":"MCPT","subtype":0,"payload":""}"#,
        ] {
            assert!(serde_json::from_str::<Command>(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn rtcp_app_event_wire_shape() {
        let event = Event::RtcpApp {
            call_id: None,
            conference_id: Some("group-1".into()),
            from_tag: "a7c31f".into(),
            stream: RtcpAppStream::Floor,
            ssrc: 0x1122_3344,
            name: "MCPT".into(),
            subtype: 0,
            payload: vec![0x00, 0x02, 0x05, 0x00],
        };
        let json = serde_json::to_string(&event).expect("serialize");
        assert_eq!(
            json,
            r#"{"event":"rtcp_app","conference_id":"group-1","from_tag":"a7c31f","stream":"floor","ssrc":287454020,"name":"MCPT","subtype":0,"payload":"AAIFAA=="}"#
        );
        assert_eq!(
            serde_json::from_str::<Event>(&json).expect("deserialize"),
            event
        );
    }

    #[test]
    fn data_channel_event_wire_shapes() {
        // RFC 8831 §6.6: a string message is UTF-8 text on the wire, a binary one base64.
        let open = Event::DataChannelOpen {
            call_id: "7f9a2b1c@192.0.2.20".into(),
            from_tag: "a7c31f".into(),
            label: "chat".into(),
            stream_id: 2,
            protocol: "v1.example".into(),
        };
        assert_eq!(
            serde_json::to_string(&open).expect("serialize"),
            r#"{"event":"data_channel_open","call_id":"7f9a2b1c@192.0.2.20","from_tag":"a7c31f","label":"chat","stream_id":2,"protocol":"v1.example"}"#
        );
        let text = Event::DataChannelMessage {
            call_id: "7f9a2b1c@192.0.2.20".into(),
            from_tag: "a7c31f".into(),
            label: "chat".into(),
            stream_id: 2,
            binary: false,
            payload: "hello".into(),
        };
        assert_eq!(
            serde_json::to_string(&text).expect("serialize"),
            r#"{"event":"data_channel_message","call_id":"7f9a2b1c@192.0.2.20","from_tag":"a7c31f","label":"chat","stream_id":2,"binary":false,"payload":"hello"}"#
        );
        let binary = Event::DataChannelMessage {
            call_id: "c".into(),
            from_tag: "f".into(),
            label: "chat".into(),
            stream_id: 4,
            binary: true,
            payload: encode_data_channel_payload(true, &[0x00, 0x02, 0x05, 0x00]),
        };
        assert_eq!(
            serde_json::to_string(&binary).expect("serialize"),
            r#"{"event":"data_channel_message","call_id":"c","from_tag":"f","label":"chat","stream_id":4,"binary":true,"payload":"AAIFAA=="}"#
        );
        for (reason, token) in [
            (DataChannelCloseReason::Peer, "peer"),
            (DataChannelCloseReason::Overflow, "overflow"),
            (DataChannelCloseReason::Rate, "rate"),
            (DataChannelCloseReason::TooLarge, "too_large"),
            (DataChannelCloseReason::AssociationLost, "association_lost"),
            (DataChannelCloseReason::Local, "local"),
        ] {
            let closed = Event::DataChannelClosed {
                call_id: "c".into(),
                from_tag: "f".into(),
                label: "chat".into(),
                stream_id: 2,
                reason,
            };
            let json = serde_json::to_string(&closed).expect("serialize");
            assert_eq!(
                json,
                format!(
                    r#"{{"event":"data_channel_closed","call_id":"c","from_tag":"f","label":"chat","stream_id":2,"reason":"{token}"}}"#
                )
            );
            assert_eq!(serde_json::from_str::<Event>(&json).expect("parse"), closed);
        }
        for event in [open, text, binary] {
            let json = serde_json::to_string(&event).expect("serialize");
            assert_eq!(serde_json::from_str::<Event>(&json).expect("parse"), event);
        }
    }

    #[test]
    fn send_data_channel_wire_shapes() {
        let by_label = Request {
            id: 30,
            command: Command::SendDataChannel {
                call_id: "7f9a2b1c@192.0.2.20".into(),
                from_tag: "a7c31f".into(),
                label: Some("chat".into()),
                stream_id: None,
                binary: false,
                payload: "hello".into(),
            },
        };
        assert_eq!(
            serde_json::to_string(&by_label).expect("serialize"),
            r#"{"id":30,"command":"send_data_channel","call_id":"7f9a2b1c@192.0.2.20","from_tag":"a7c31f","label":"chat","binary":false,"payload":"hello"}"#
        );
        roundtrip(&by_label);
        let by_stream = Request {
            id: 31,
            command: Command::SendDataChannel {
                call_id: "c".into(),
                from_tag: "f".into(),
                label: None,
                stream_id: Some(4),
                binary: true,
                payload: "AAIFAA==".into(),
            },
        };
        assert_eq!(
            serde_json::to_string(&by_stream).expect("serialize"),
            r#"{"id":31,"command":"send_data_channel","call_id":"c","from_tag":"f","stream_id":4,"binary":true,"payload":"AAIFAA=="}"#
        );
        roundtrip(&by_stream);
        // `binary` left off is a string message.
        let text: Command = serde_json::from_str(
            r#"{"command":"send_data_channel","call_id":"c","from_tag":"f","label":"chat","payload":"x"}"#,
        )
        .expect("parse");
        assert!(matches!(
            text,
            Command::SendDataChannel { binary: false, .. }
        ));
    }

    #[test]
    fn open_data_channel_wire_shapes_and_its_result() {
        let request = Request {
            id: 32,
            command: Command::OpenDataChannel {
                call_id: "c".into(),
                from_tag: "f".into(),
                label: "chat".into(),
                protocol: Some("v1.example".into()),
            },
        };
        assert_eq!(
            serde_json::to_string(&request).expect("serialize"),
            r#"{"id":32,"command":"open_data_channel","call_id":"c","from_tag":"f","label":"chat","protocol":"v1.example"}"#
        );
        roundtrip(&request);
        let bare: Command = serde_json::from_str(
            r#"{"command":"open_data_channel","call_id":"c","from_tag":"f","label":"chat"}"#,
        )
        .expect("parse");
        assert!(matches!(
            bare,
            Command::OpenDataChannel { protocol: None, .. }
        ));
        let result = CmdResult::Ok {
            sdp: None,
            duration_ms: None,
            play_id: None,
            recording_id: None,
            to_tag: None,
            stats: None,
            streams: Vec::new(),
            video_declined: None,
            stream_id: Some(3),
            fax_id: None,
            fax: None,
        };
        assert_eq!(
            serde_json::to_string(&result).expect("serialize"),
            r#"{"result":"ok","stream_id":3}"#
        );
    }

    #[test]
    fn a_data_channel_payload_is_text_or_base64_by_its_binary_flag() {
        assert_eq!(
            encode_data_channel_payload(false, "h\u{e9}llo".as_bytes()),
            "h\u{e9}llo"
        );
        assert_eq!(encode_data_channel_payload(true, &[0xFF, 0x00]), "/wA=");
        assert_eq!(
            decode_data_channel_payload(false, "h\u{e9}llo").expect("text"),
            "h\u{e9}llo".as_bytes()
        );
        assert_eq!(
            decode_data_channel_payload(true, "/wA=").expect("binary"),
            vec![0xFF, 0x00]
        );
        assert!(decode_data_channel_payload(true, "/wA").is_err());
        // Invalid UTF-8 never becomes text: the lossy form carries the replacement character.
        assert_eq!(
            encode_data_channel_payload(false, &[0x68, 0xFF]),
            "h\u{fffd}"
        );
    }

    #[test]
    fn forward_room_events_wire_shapes() {
        let started = Event::ForwardSourceStarted {
            conference_id: "group-1".into(),
            from_tag: "a7c31f".into(),
        };
        assert_eq!(
            serde_json::to_string(&started).expect("serialize"),
            r#"{"event":"forward_source_started","conference_id":"group-1","from_tag":"a7c31f"}"#
        );
        let keyframe = Event::ForwardKeyframe {
            conference_id: "group-1".into(),
            from_tag: "a7c31f".into(),
            latency_ms: 240,
            timed_out: false,
        };
        let json = serde_json::to_string(&keyframe).expect("serialize");
        assert_eq!(
            json,
            r#"{"event":"forward_keyframe","conference_id":"group-1","from_tag":"a7c31f","latency_ms":240,"timed_out":false}"#
        );
        assert_eq!(
            serde_json::from_str::<Event>(&json).expect("deserialize"),
            keyframe
        );
        let inactive = Event::ForwardSeatInactive {
            conference_id: "group-1".into(),
            from_tag: "b19e02".into(),
        };
        let json = serde_json::to_string(&inactive).expect("serialize");
        assert_eq!(
            json,
            r#"{"event":"forward_seat_inactive","conference_id":"group-1","from_tag":"b19e02"}"#
        );
        assert_eq!(
            serde_json::from_str::<Event>(&json).expect("deserialize"),
            inactive
        );
    }

    #[test]
    fn conference_offer_wire_shape_and_defaults() {
        let json = r#"{"command":"conference_offer","conference_id":"room-1","from_tag":"carol"}"#;
        match serde_json::from_str::<Command>(json).expect("deserialize") {
            Command::ConferenceOffer {
                conference_id,
                from_tag,
                role,
                profile,
                ..
            } => {
                assert_eq!(conference_id, "room-1");
                assert_eq!(from_tag, "carol");
                assert_eq!(role, ConferenceRole::Talker, "role defaults to talker");
                assert_eq!(
                    profile,
                    ProfileFlags::default(),
                    "profile defaults to empty"
                );
            }
            other => panic!("expected conference_offer, got {other:?}"),
        }
        let request = Request {
            id: 4,
            command: Command::ConferenceOffer {
                conference_id: "room-1".into(),
                from_tag: "carol".into(),
                role: ConferenceRole::Muted,
                profile: ProfileFlags {
                    flags: vec!["codec-strip-OPUS".into()],
                    ..Default::default()
                },
                dtmf: ConferenceDtmf::Events,
            },
        };
        assert_eq!(
            serde_json::to_string(&request).expect("serialize"),
            r#"{"id":4,"command":"conference_offer","conference_id":"room-1","from_tag":"carol","role":{"role":"muted"},"profile":{"flags":["codec-strip-OPUS"]},"dtmf":"events"}"#
        );
    }

    #[test]
    fn conference_answer_wire_shape() {
        let request = Request {
            id: 5,
            command: Command::ConferenceAnswer {
                conference_id: "room-1".into(),
                from_tag: "carol".into(),
                sdp: "v=0\r\n".into(),
                received_from: None,
            },
        };
        let json = serde_json::to_string(&request).expect("serialize");
        assert_eq!(
            json,
            r#"{"id":5,"command":"conference_answer","conference_id":"room-1","from_tag":"carol","sdp":"v=0\r\n"}"#
        );
        assert_eq!(
            serde_json::from_str::<Request>(&json).expect("deserialize"),
            request
        );
    }

    #[test]
    fn conference_unbridge_wire_shape() {
        let request = Request {
            id: 6,
            command: Command::ConferenceUnbridge {
                conference_id_a: "room-1".into(),
                conference_id_b: "room-2".into(),
            },
        };
        let json = serde_json::to_string(&request).expect("serialize");
        assert_eq!(
            json,
            r#"{"id":6,"command":"conference_unbridge","conference_id_a":"room-1","conference_id_b":"room-2"}"#
        );
        assert_eq!(
            serde_json::from_str::<Request>(&json).expect("deserialize"),
            request
        );
    }

    #[test]
    fn the_dial_out_and_unbridge_verbs_name_a_room_not_a_call() {
        let mut commands = [
            Command::ConferenceOffer {
                conference_id: "room".into(),
                from_tag: "f".into(),
                role: ConferenceRole::Talker,
                profile: ProfileFlags::default(),
                dtmf: ConferenceDtmf::Events,
            },
            Command::ConferenceAnswer {
                conference_id: "room".into(),
                from_tag: "f".into(),
                sdp: "v=0".into(),
                received_from: Some("198.51.100.7".parse().expect("ip")),
            },
            Command::ConferenceUnbridge {
                conference_id_a: "a".into(),
                conference_id_b: "b".into(),
            },
        ];
        for command in &mut commands {
            assert!(command.is_conference(), "{command:?}");
            assert!(command.call_id_mut().is_none(), "{command:?}");
        }
    }

    #[test]
    fn authenticate_accepts_a_frame_without_a_controller_id() {
        // Forward compatibility in the direction that matters most: a controller built before the
        // field exists sends exactly this frame, and a newer engine must still authenticate it.
        let json = r#"{"command":"authenticate","token":"s3cret"}"#;
        match serde_json::from_str::<Command>(json).expect("deserialize") {
            Command::Authenticate {
                token,
                controller_id,
            } => {
                assert_eq!(token, "s3cret");
                assert_eq!(controller_id, None, "absent ⇒ identity is the connection");
            }
            other => panic!("expected authenticate, got {other:?}"),
        }
    }

    #[test]
    fn authenticate_without_a_controller_id_keeps_the_old_wire_shape() {
        // The other direction: a newer controller with no id to present must not emit a field an
        // older engine would have to tolerate, so `None` serialises the key away entirely.
        let frame = serde_json::to_string(&Command::Authenticate {
            token: "s3cret".into(),
            controller_id: None,
        })
        .expect("serialize");
        assert_eq!(frame, r#"{"command":"authenticate","token":"s3cret"}"#);

        let frame = serde_json::to_string(&Command::Authenticate {
            token: "s3cret".into(),
            controller_id: Some("sbc-1".into()),
        })
        .expect("serialize");
        assert_eq!(
            frame,
            r#"{"command":"authenticate","token":"s3cret","controller_id":"sbc-1"}"#
        );
    }

    #[test]
    fn echo_enabled_defaults_to_true_and_wire_shape() {
        // Minimal echo frame (no to_tag, no enabled) — `enabled` must default to true so
        // `rtpengine.echo(call)` turns echo on with the smallest possible payload.
        let json = r#"{"command":"echo","call_id":"c","from_tag":"f"}"#;
        match serde_json::from_str::<Command>(json).expect("deserialize") {
            Command::Echo {
                enabled, to_tag, ..
            } => {
                assert!(enabled, "enabled must default to true");
                assert_eq!(to_tag, None);
            }
            other => panic!("expected echo, got {other:?}"),
        }

        // Explicit disable roundtrips and keeps the snake_case verb tag.
        let request = Request {
            id: 9,
            command: Command::Echo {
                call_id: "abc@host".into(),
                from_tag: "ft".into(),
                to_tag: Some("tt".into()),
                enabled: false,
            },
        };
        roundtrip(&request);
        let value = serde_json::to_value(&request).expect("to_value");
        assert_eq!(value["command"], "echo");
        assert_eq!(value["enabled"], false);
        assert_eq!(value["to_tag"], "tt");
    }

    #[test]
    fn answer_local_wire_shape_and_no_to_tag() {
        // Minimal single-leg answer frame: call_id + from_tag + offer sdp, profile omitted (defaults).
        // No `to_tag` field — there is no far leg (RFC 3264: the engine answers for itself).
        let json = r#"{"command":"answer_local","call_id":"c","from_tag":"f","sdp":"v=0\r\n"}"#;
        match serde_json::from_str::<Command>(json).expect("deserialize") {
            Command::AnswerLocal {
                call_id,
                from_tag,
                sdp,
                profile,
            } => {
                assert_eq!(call_id, "c");
                assert_eq!(from_tag, "f");
                assert_eq!(sdp, "v=0\r\n");
                assert_eq!(profile, ProfileFlags::default());
            }
            other => panic!("expected answer_local, got {other:?}"),
        }

        // A codec-policy profile roundtrips and keeps the snake_case verb tag.
        let request = Request {
            id: 11,
            command: Command::AnswerLocal {
                call_id: "abc@host".into(),
                from_tag: "ft".into(),
                sdp: "v=0\r\n".into(),
                profile: ProfileFlags {
                    transport_protocol: Some("RTP/AVP".into()),
                    flags: vec!["codec-transcode-PCMU".into()],
                    ..Default::default()
                },
            },
        };
        roundtrip(&request);
        let value = serde_json::to_value(&request).expect("to_value");
        assert_eq!(value["command"], "answer_local");
        assert_eq!(value["profile"]["flags"][0], "codec-transcode-PCMU");
        assert!(
            value.get("to_tag").is_none(),
            "answer_local carries no to_tag"
        );
    }

    #[test]
    fn offer_far_wire_shape_carries_no_sdp_and_no_to_tag() {
        let json = r#"{"command":"offer_far","call_id":"c","from_tag":"f"}"#;
        match serde_json::from_str::<Command>(json).expect("deserialize") {
            Command::OfferFar {
                call_id,
                from_tag,
                profile,
            } => {
                assert_eq!(call_id, "c");
                assert_eq!(from_tag, "f");
                assert_eq!(profile, ProfileFlags::default());
            }
            other => panic!("expected offer_far, got {other:?}"),
        }

        let request = Request {
            id: 12,
            command: Command::OfferFar {
                call_id: "abc@host".into(),
                from_tag: "ft".into(),
                profile: ProfileFlags {
                    flags: vec!["codec-transcode-PCMA".into()],
                    ..Default::default()
                },
            },
        };
        roundtrip(&request);
        let value = serde_json::to_value(&request).expect("to_value");
        assert_eq!(value["command"], "offer_far");
        assert_eq!(value["profile"]["flags"][0], "codec-transcode-PCMA");
        assert!(value.get("sdp").is_none(), "offer_far carries no sdp");
        assert!(value.get("to_tag").is_none(), "offer_far carries no to_tag");
    }

    #[test]
    fn offer_local_wire_shape_carries_no_sdp_and_no_to_tag() {
        let json = r#"{"command":"offer_local","call_id":"c","from_tag":"f"}"#;
        match serde_json::from_str::<Command>(json).expect("deserialize") {
            Command::OfferLocal {
                call_id,
                from_tag,
                profile,
            } => {
                assert_eq!(call_id, "c");
                assert_eq!(from_tag, "f");
                assert_eq!(profile, ProfileFlags::default());
            }
            other => panic!("expected offer_local, got {other:?}"),
        }

        let request = Request {
            id: 13,
            command: Command::OfferLocal {
                call_id: "abc@host".into(),
                from_tag: "ft".into(),
                profile: ProfileFlags {
                    transport_protocol: Some("UDP/TLS/RTP/SAVPF".into()),
                    ice: Some("force".into()),
                    ws_uri: Some("wss://bot.example.net/stream".into()),
                    ..Default::default()
                },
            },
        };
        roundtrip(&request);
        let value = serde_json::to_value(&request).expect("to_value");
        assert_eq!(value["command"], "offer_local");
        assert_eq!(value["profile"]["transport_protocol"], "UDP/TLS/RTP/SAVPF");
        assert!(value.get("sdp").is_none(), "offer_local carries no sdp");
        assert!(
            value.get("to_tag").is_none(),
            "offer_local carries no to_tag"
        );
    }

    #[test]
    fn play_media_blob_roundtrip() {
        let request = Request {
            id: 3,
            command: Command::PlayMedia {
                call_id: "c".into(),
                from_tag: "f".into(),
                source: PlayMediaSource::Blob {
                    data: vec![0u8, 1, 2, 255, 128],
                },
                repeat_times: None,
                start_pos_ms: None,
                duration_ms: None,
                overlay: false,
                gain_decibels: None,
                to_tag: None,
            },
        };
        roundtrip(&request);
    }

    #[test]
    fn repeat_times_accepts_a_count_or_inf_and_writes_back_what_it_read() {
        for (json, expected) in [
            ("0", PlayRepeat::Times(0)),
            ("1", PlayRepeat::Times(1)),
            ("5", PlayRepeat::Times(5)),
            (r#""inf""#, PlayRepeat::Forever),
        ] {
            let parsed: PlayRepeat = serde_json::from_str(json).expect("deserialize");
            assert_eq!(parsed, expected, "{json}");
            assert_eq!(
                serde_json::to_string(&parsed).expect("serialize"),
                json,
                "a count stays a number and inf stays a string"
            );
        }
    }

    #[test]
    fn repeat_times_refuses_anything_that_is_not_a_count_or_inf() {
        // A typo must be a loud parse error rather than silently becoming an endless bed on every
        // caller — which is what an untagged enum with a string variant would have done.
        for json in [r#""forever""#, r#""INFINITE""#, r#""""#, "-1", "true"] {
            assert!(
                serde_json::from_str::<PlayRepeat>(json).is_err(),
                "{json} must not parse"
            );
        }
        // The token is matched case-insensitively, like the tone cadence grammar's `*inf`.
        assert_eq!(
            serde_json::from_str::<PlayRepeat>(r#""INF""#).expect("deserialize"),
            PlayRepeat::Forever
        );
    }

    #[test]
    fn an_endless_play_media_keeps_the_wire_shape_a_finite_one_has() {
        let endless = serde_json::to_value(Command::PlayMedia {
            call_id: "c".into(),
            from_tag: "f".into(),
            source: PlayMediaSource::File {
                path: "/hold.wav".into(),
            },
            repeat_times: Some(PlayRepeat::Forever),
            start_pos_ms: None,
            duration_ms: None,
            overlay: true,
            gain_decibels: Some(-12),
            to_tag: None,
        })
        .expect("serialize");
        assert_eq!(endless["command"], "play_media");
        assert_eq!(endless["repeat_times"], "inf");

        // And `0` still means once, so nothing a controller sends today changes meaning.
        let once = serde_json::to_value(Command::PlayMedia {
            call_id: "c".into(),
            from_tag: "f".into(),
            source: PlayMediaSource::File {
                path: "/hold.wav".into(),
            },
            repeat_times: Some(PlayRepeat::Times(0)),
            start_pos_ms: None,
            duration_ms: None,
            overlay: false,
            gain_decibels: None,
            to_tag: None,
        })
        .expect("serialize");
        assert_eq!(once["repeat_times"], 0);
    }

    #[test]
    fn play_media_tolerates_the_removed_wait_field() {
        // `wait` was an early on-the-wire field; it is now purely a controller-side concept (await the
        // completion event, or don't). An older frame that still carries `wait` must deserialize fine —
        // serde ignores the now-unknown key, so a mixed-version deployment never fails to parse a play.
        let json = r#"{"command":"play_media","call_id":"c","from_tag":"f","source":{"source":"file","path":"/p.wav"},"wait":true}"#;
        match serde_json::from_str::<Command>(json).expect("deserialize") {
            Command::PlayMedia { call_id, .. } => assert_eq!(call_id, "c"),
            other => panic!("expected play_media, got {other:?}"),
        }
    }

    #[test]
    fn play_media_without_the_overlay_extensions_keeps_its_original_wire_shape() {
        // The overlay/gain/tone additions are strictly additive: a controller that does not use them
        // must serialize byte-for-byte what it serialized before. `overlay` is `skip_serializing_if`
        // false and `gain_decibels` is an `Option`, so neither key appears; and a frame written by an
        // older controller still deserializes with the new fields at their defaults.
        let request = Request {
            id: 11,
            command: Command::PlayMedia {
                call_id: "c".into(),
                from_tag: "f".into(),
                source: PlayMediaSource::File {
                    path: "/prompt.wav".into(),
                },
                repeat_times: None,
                start_pos_ms: None,
                duration_ms: None,
                overlay: false,
                gain_decibels: None,
                to_tag: None,
            },
        };
        let json = serde_json::to_string(&request).expect("serialize");
        assert_eq!(
            json,
            concat!(
                r#"{"id":11,"command":"play_media","call_id":"c","from_tag":"f","#,
                r#""source":{"source":"file","path":"/prompt.wav"}}"#
            ),
            "an unset overlay/gain must not appear on the wire"
        );
        // The pre-extension frame, verbatim, still parses — with the new fields defaulted.
        let legacy = r#"{"id":11,"command":"play_media","call_id":"c","from_tag":"f","source":{"source":"file","path":"/prompt.wav"}}"#;
        let parsed: Request = serde_json::from_str(legacy).expect("deserialize");
        assert_eq!(parsed, request);
        match parsed.command {
            Command::PlayMedia {
                overlay,
                gain_decibels,
                ..
            } => {
                assert!(
                    !overlay,
                    "overlay defaults off — supersede stays the default"
                );
                assert_eq!(
                    gain_decibels, None,
                    "gain defaults to the source's own level"
                );
            }
            other => panic!("expected play_media, got {other:?}"),
        }
    }

    #[test]
    fn play_media_overlay_and_gain_appear_only_when_set() {
        let request = Request {
            id: 12,
            command: Command::PlayMedia {
                call_id: "c".into(),
                from_tag: "f".into(),
                source: PlayMediaSource::Tone {
                    tone: "ringback_eu".into(),
                },
                repeat_times: None,
                start_pos_ms: None,
                duration_ms: Some(30_000),
                overlay: true,
                gain_decibels: Some(-12),
                to_tag: Some("t".into()),
            },
        };
        roundtrip(&request);
        let value = serde_json::to_value(&request).expect("to_value");
        assert_eq!(value["command"], "play_media");
        assert_eq!(value["overlay"], true);
        assert_eq!(value["gain_decibels"], -12);
        assert_eq!(value["duration_ms"], 30_000);
        assert_eq!(value["source"]["source"], "tone");
        assert_eq!(value["source"]["tone"], "ringback_eu");
    }

    #[test]
    fn play_media_sources_keep_their_tags() {
        // Every source variant, so a rename or a re-tag is caught here rather than by a controller.
        for (source, expected_tag) in [
            (
                PlayMediaSource::File {
                    path: "/p.wav".into(),
                },
                "file",
            ),
            (PlayMediaSource::Blob { data: vec![1, 2] }, "blob"),
            (PlayMediaSource::DbId { id: 9 }, "db_id"),
            (
                PlayMediaSource::Tone {
                    tone: "425/1000,0/4000*inf".into(),
                },
                "tone",
            ),
            (
                PlayMediaSource::Http {
                    url: "https://example.invalid/p.wav".into(),
                },
                "http",
            ),
        ] {
            roundtrip(&source);
            let value = serde_json::to_value(&source).expect("to_value");
            assert_eq!(value["source"], expected_tag);
        }
    }

    #[test]
    fn stop_media_targets_one_playback_only_when_a_play_id_is_given() {
        // No `play_id` ⇒ the original call-wide stop, and the original wire shape.
        let all = Request {
            id: 13,
            command: Command::StopMedia {
                call_id: "c".into(),
                from_tag: "f".into(),
                play_id: None,
            },
        };
        let json = serde_json::to_string(&all).expect("serialize");
        assert_eq!(
            json,
            r#"{"id":13,"command":"stop_media","call_id":"c","from_tag":"f"}"#
        );
        let legacy: Request = serde_json::from_str(
            r#"{"id":13,"command":"stop_media","call_id":"c","from_tag":"f"}"#,
        )
        .expect("deserialize");
        assert_eq!(legacy, all);

        let one = Request {
            id: 14,
            command: Command::StopMedia {
                call_id: "c".into(),
                from_tag: "f".into(),
                play_id: Some(4),
            },
        };
        roundtrip(&one);
        let value = serde_json::to_value(&one).expect("to_value");
        assert_eq!(value["play_id"], 4);
    }

    #[test]
    fn set_play_gain_roundtrip_and_wire_shape() {
        let request = Request {
            id: 15,
            command: Command::SetPlayGain {
                call_id: "c".into(),
                from_tag: "f".into(),
                play_id: 4,
                gain_decibels: -18,
                to_tag: None,
            },
        };
        roundtrip(&request);
        let json = serde_json::to_string(&request).expect("serialize");
        assert_eq!(
            json,
            concat!(
                r#"{"id":15,"command":"set_play_gain","call_id":"c","from_tag":"f","#,
                r#""play_id":4,"gain_decibels":-18}"#
            )
        );
    }

    #[test]
    fn play_media_accept_carries_a_play_id() {
        // The accept answers immediately (accept-on-start) with the playback's `play_id` and the total
        // duration; the matching PlayFinished later carries the same `play_id`.
        let response = Response {
            id: 3,
            result: CmdResult::Ok {
                sdp: None,
                duration_ms: Some(4000),
                play_id: Some(7),
                recording_id: None,
                to_tag: None,
                stats: None,
                streams: Vec::new(),
                video_declined: None,
                stream_id: None,
                fax_id: None,
                fax: None,
            },
        };
        roundtrip(&response);
        let value = serde_json::to_value(&response).expect("to_value");
        assert_eq!(value["result"], "ok");
        assert_eq!(value["play_id"], 7);
        assert_eq!(value["duration_ms"], 4000);
        // An `ok` with no play (offer/answer) omits `play_id` on the wire.
        let no_play = serde_json::to_value(CmdResult::Ok {
            sdp: Some("v=0".into()),
            duration_ms: None,
            play_id: None,
            recording_id: None,
            to_tag: None,
            stats: None,
            streams: Vec::new(),
            video_declined: None,
            stream_id: None,
            fax_id: None,
            fax: None,
        })
        .expect("to_value");
        assert!(
            no_play.get("play_id").is_none(),
            "play_id omitted when absent"
        );
    }

    #[test]
    fn results_roundtrip() {
        roundtrip(&Response {
            id: 1,
            result: CmdResult::Ok {
                sdp: Some("v=0".into()),
                duration_ms: None,
                play_id: None,
                recording_id: None,
                to_tag: None,
                stats: None,
                streams: Vec::new(),
                video_declined: None,
                stream_id: None,
                fax_id: None,
                fax: None,
            },
        });
        roundtrip(&Response {
            id: 2,
            result: CmdResult::Pong,
        });
        roundtrip(&Response {
            id: 3,
            result: CmdResult::Error {
                reason: "no such call".into(),
            },
        });
        roundtrip(&Response {
            id: 5,
            result: CmdResult::List {
                call_ids: vec!["a@host".into(), "b@host".into()],
            },
        });
        // An empty list (no live calls) round-trips too.
        roundtrip(&Response {
            id: 6,
            result: CmdResult::List {
                call_ids: Vec::new(),
            },
        });
        roundtrip(&Response {
            id: 7,
            result: CmdResult::Statistics {
                statistics: EngineStatistics {
                    offers_total: 10,
                    answers_total: 9,
                    deletes_total: 8,
                    control_errors_total: 1,
                    sessions: 2,
                    rtcp_app_dropped_total: 0,
                },
            },
        });
        roundtrip(&Response {
            id: 8,
            result: CmdResult::Load {
                load: NodeLoad {
                    node_id: "rtp-node-1".into(),
                    sessions: 812,
                    max_sessions: 4000,
                    load_permille: 203,
                    transcode_sessions: 140,
                    cpu_permille: Some(247),
                    jemalloc_allocated_bytes: 734_003_200,
                    draining: false,
                },
            },
        });
        // A load snapshot with no CPU sample omits `cpu_permille` on the wire and round-trips.
        roundtrip(&Response {
            id: 9,
            result: CmdResult::Load {
                load: NodeLoad {
                    node_id: "rtp-node-2".into(),
                    sessions: 0,
                    max_sessions: 0,
                    load_permille: 0,
                    transcode_sessions: 0,
                    cpu_permille: None,
                    jemalloc_allocated_bytes: 0,
                    draining: true,
                },
            },
        });
        roundtrip(&Response {
            id: 10,
            result: CmdResult::NodeInfo {
                node: NodeInfo {
                    node_id: "rtp-node-1".into(),
                    version: "0.1.0".into(),
                    media_addresses: vec!["203.0.113.10".into(), "2001:db8::10".into()],
                    codecs: vec!["PCMU".into(), "PCMA".into(), "AMR-WB".into()],
                    features: vec!["relay".into(), "transcode".into(), "srtp".into()],
                    max_sessions: 4000,
                    draining: false,
                },
            },
        });
        roundtrip(&Response {
            id: 11,
            result: CmdResult::Checkpoint {
                snapshot: "{\"version\":1,\"call_id\":\"c\"}".into(),
            },
        });
        roundtrip(&Response {
            id: 4,
            result: CmdResult::Ok {
                sdp: None,
                duration_ms: None,
                play_id: None,
                recording_id: None,
                to_tag: None,
                stats: Some(SessionStats {
                    packets_in: 100,
                    packets_out: 99,
                    bytes_in: 16000,
                    bytes_out: 15840,
                    packets_lost: 1,
                    video: None,
                }),
                streams: Vec::new(),
                video_declined: None,
                stream_id: None,
                fax_id: None,
                fax: None,
            },
        });
    }

    #[test]
    fn list_and_statistics_wire_shape() {
        // The verbs are bare, internally-tagged on "command" in snake_case.
        let list = serde_json::to_value(&Request {
            id: 1,
            command: Command::List,
        })
        .expect("to_value");
        assert_eq!(list["command"], "list");
        let statistics = serde_json::to_value(&Request {
            id: 2,
            command: Command::Statistics,
        })
        .expect("to_value");
        assert_eq!(statistics["command"], "statistics");

        // The minimal verbs deserialize from just their command tag.
        assert_eq!(
            serde_json::from_str::<Command>(r#"{"command":"list"}"#).expect("list"),
            Command::List
        );
        assert_eq!(
            serde_json::from_str::<Command>(r#"{"command":"statistics"}"#).expect("statistics"),
            Command::Statistics
        );

        // The results tag on "result" in snake_case and carry their payload fields.
        let list_result = serde_json::to_value(&Response {
            id: 3,
            result: CmdResult::List {
                call_ids: vec!["c1".into()],
            },
        })
        .expect("to_value");
        assert_eq!(list_result["result"], "list");
        assert_eq!(list_result["call_ids"][0], "c1");

        let stats_result = serde_json::to_value(&Response {
            id: 4,
            result: CmdResult::Statistics {
                statistics: EngineStatistics {
                    offers_total: 3,
                    sessions: 1,
                    ..Default::default()
                },
            },
        })
        .expect("to_value");
        assert_eq!(stats_result["result"], "statistics");
        assert_eq!(stats_result["statistics"]["offers_total"], 3);
        assert_eq!(stats_result["statistics"]["sessions"], 1);
        // A field left at its default still serializes (no skip on the counters).
        assert_eq!(stats_result["statistics"]["answers_total"], 0);
    }

    #[test]
    fn cluster_commands_wire_shape() {
        // The cluster verbs are bare, internally-tagged on "command" in snake_case.
        for (command, tag) in [
            (Command::Load, "load"),
            (Command::NodeInfo, "node_info"),
            (Command::Drain, "drain"),
            (Command::Undrain, "undrain"),
        ] {
            let value = serde_json::to_value(&Request {
                id: 1,
                command: command.clone(),
            })
            .expect("to_value");
            assert_eq!(value["command"], tag, "{command:?} serializes as {tag}");
            let json = format!(r#"{{"command":"{tag}"}}"#);
            assert_eq!(
                serde_json::from_str::<Command>(&json).expect("deserialize bare verb"),
                command,
            );
        }
    }

    #[test]
    fn cluster_results_wire_shape() {
        // `load` tags on "result":"load" and nests the snapshot under "load"; a present CPU sample is
        // carried and an absent one is omitted (skip_serializing_if).
        let load = serde_json::to_value(&Response {
            id: 1,
            result: CmdResult::Load {
                load: NodeLoad {
                    node_id: "rtp-node-1".into(),
                    sessions: 812,
                    max_sessions: 4000,
                    load_permille: 203,
                    transcode_sessions: 140,
                    cpu_permille: Some(247),
                    jemalloc_allocated_bytes: 734_003_200,
                    draining: false,
                },
            },
        })
        .expect("to_value");
        assert_eq!(load["result"], "load");
        assert_eq!(load["load"]["node_id"], "rtp-node-1");
        assert_eq!(load["load"]["load_permille"], 203);
        assert_eq!(load["load"]["cpu_permille"], 247);
        assert_eq!(load["load"]["draining"], false);

        let no_cpu = serde_json::to_value(&CmdResult::Load {
            load: NodeLoad {
                cpu_permille: None,
                ..Default::default()
            },
        })
        .expect("to_value");
        assert!(
            no_cpu["load"].get("cpu_permille").is_none(),
            "cpu_permille omitted when unsampled"
        );

        // `node_info` tags on "result":"node_info" and nests under "node".
        let info = serde_json::to_value(&Response {
            id: 2,
            result: CmdResult::NodeInfo {
                node: NodeInfo {
                    node_id: "rtp-node-1".into(),
                    version: "0.1.0".into(),
                    media_addresses: vec!["203.0.113.10".into()],
                    codecs: vec!["PCMU".into(), "AMR-WB".into()],
                    features: vec!["relay".into(), "srtp".into()],
                    max_sessions: 4000,
                    draining: false,
                },
            },
        })
        .expect("to_value");
        assert_eq!(info["result"], "node_info");
        assert_eq!(info["node"]["codecs"][1], "AMR-WB");
        assert_eq!(info["node"]["max_sessions"], 4000);
    }

    #[test]
    fn checkpoint_wire_shape() {
        // The command tags on "command":"checkpoint" and carries the call keys.
        let command = serde_json::to_value(&Request {
            id: 1,
            command: Command::Checkpoint {
                call_id: "call-x".into(),
                from_tag: "ft".into(),
            },
        })
        .expect("to_value");
        assert_eq!(command["command"], "checkpoint");
        assert_eq!(command["call_id"], "call-x");
        assert_eq!(command["from_tag"], "ft");

        // The result tags on "result":"checkpoint" and carries the opaque blob under "snapshot".
        let result = serde_json::to_value(&Response {
            id: 2,
            result: CmdResult::Checkpoint {
                snapshot: "{\"version\":1}".into(),
            },
        })
        .expect("to_value");
        assert_eq!(result["result"], "checkpoint");
        assert_eq!(result["snapshot"], "{\"version\":1}");
    }

    #[test]
    fn srtcp_index_ledger_verbs_wire_shape() {
        let command = serde_json::to_value(&Request {
            id: 1,
            command: Command::CheckpointSrtcpIndices,
        })
        .expect("to_value");
        assert_eq!(command["command"], "checkpoint_srtcp_indices");
        let command = serde_json::to_value(&Request {
            id: 2,
            command: Command::RestoreSrtcpIndices {
                snapshot: "{\"version\":1}".into(),
            },
        })
        .expect("to_value");
        assert_eq!(command["command"], "restore_srtcp_indices");
        assert_eq!(command["snapshot"], "{\"version\":1}");
        let confirm = serde_json::to_value(&Request {
            id: 5,
            command: Command::ConfirmSrtcpIndices {
                generation: "00000000000000ab-3".into(),
            },
        })
        .expect("to_value");
        assert_eq!(confirm["command"], "confirm_srtcp_indices");
        assert_eq!(confirm["generation"], "00000000000000ab-3");
        let parsed: Request =
            serde_json::from_str(r#"{"id":3,"command":"checkpoint_srtcp_indices"}"#)
                .expect("parse");
        assert!(matches!(parsed.command, Command::CheckpointSrtcpIndices));
        let result = serde_json::to_value(&Response {
            id: 4,
            result: CmdResult::SrtcpIndices {
                snapshot: "{}".into(),
            },
        })
        .expect("to_value");
        assert_eq!(result["result"], "srtcp_indices");
        assert_eq!(result["snapshot"], "{}");
    }

    #[test]
    fn srtcp_checkpoint_due_event_wire_shape() {
        let json =
            serde_json::to_value(Event::SrtcpCheckpointDue { entries: 3 }).expect("to_value");
        assert_eq!(json["event"], "srtcp_checkpoint_due");
        assert_eq!(json["entries"], 3);
        let back: Event =
            serde_json::from_str(r#"{"event":"srtcp_checkpoint_due","entries":3}"#).expect("parse");
        assert_eq!(back, Event::SrtcpCheckpointDue { entries: 3 });
    }

    #[test]
    fn dtmf_event_roundtrip() {
        roundtrip(&Event::Dtmf {
            call_id: "c".into(),
            from_tag: "f".into(),
            to_tag: None,
            conference_id: None,
            digit: "5".into(),
            duration_ms: 120,
            volume: -8,
            source: Some("rtp".into()),
        });
    }

    #[test]
    fn text_event_roundtrip_and_snake_case_tagged() {
        let event = Event::Text {
            call_id: "c@host".into(),
            from_tag: "ft-a".into(),
            to_tag: Some("tt-b".into()),
            text: "Hi \u{FFFD}there".into(),
            direction: Some("a_to_b".into()),
        };
        roundtrip(&event);

        let json = serde_json::to_value(&event).expect("to_value");
        assert_eq!(json["event"], "text", "snake_case event tag");
        assert_eq!(json["call_id"], "c@host");
        assert_eq!(json["from_tag"], "ft-a");
        assert_eq!(json["to_tag"], "tt-b");
        assert_eq!(json["text"], "Hi \u{FFFD}there");
        assert_eq!(json["direction"], "a_to_b");

        // The optional fields are omitted on the wire when absent (forward-compatible minimal form).
        let minimal = Event::Text {
            call_id: "c".into(),
            from_tag: "ft".into(),
            to_tag: None,
            text: "x".into(),
            direction: None,
        };
        roundtrip(&minimal);
        let minimal_json = serde_json::to_value(&minimal).expect("to_value");
        assert!(minimal_json.get("to_tag").is_none(), "to_tag omitted");
        assert!(minimal_json.get("direction").is_none(), "direction omitted");
    }

    #[test]
    fn beep_detected_event_wire_shape() {
        let event = Event::BeepDetected {
            call_id: "c@host".into(),
            from_tag: "ft-a".into(),
            to_tag: Some("tt-b".into()),
            frequency_hz: 1402.5,
            duration_ms: 496,
            offset_ms: 8_144,
        };
        roundtrip(&event);

        let json = serde_json::to_value(&event).expect("to_value");
        assert_eq!(json["event"], "beep_detected", "snake_case event tag");
        assert_eq!(json["call_id"], "c@host");
        assert_eq!(json["from_tag"], "ft-a");
        assert_eq!(json["to_tag"], "tt-b");
        assert_eq!(json["frequency_hz"], 1402.5);
        assert_eq!(json["duration_ms"], 496);
        assert_eq!(json["offset_ms"], 8_144);

        // The optional leg tag is omitted when absent (minimal, forward-compatible form).
        let minimal = Event::BeepDetected {
            call_id: "c".into(),
            from_tag: "ft".into(),
            to_tag: None,
            frequency_hz: 1000.0,
            duration_ms: 320,
            offset_ms: 0,
        };
        roundtrip(&minimal);
        let minimal_json = serde_json::to_value(&minimal).expect("to_value");
        assert!(minimal_json.get("to_tag").is_none(), "to_tag omitted");
    }

    #[test]
    fn an_unrecognised_event_tag_decodes_to_unknown() {
        // A controller pinned to an older contract must not hard-fail on a newer engine's event —
        // `#[serde(other)]` is what makes `beep_detected` safe to add.
        let json = concat!(
            r#"{"event":"beep_detected","call_id":"c","from_tag":"f","frequency_hz":1000.0,"#,
            r#""duration_ms":320,"offset_ms":0}"#
        );
        assert!(matches!(
            serde_json::from_str::<Event>(json).expect("deserialize"),
            Event::BeepDetected { .. }
        ));
        let future = r#"{"event":"a_verb_from_a_newer_engine","whatever":1}"#;
        assert_eq!(
            serde_json::from_str::<Event>(future).expect("deserialize"),
            Event::Unknown
        );
    }

    #[test]
    fn beep_detection_profile_flags_are_additive_and_omitted_when_unset() {
        // Existing controller JSON must deserialize unchanged...
        let json = r#"{"command":"offer","call_id":"c","from_tag":"f","sdp":"v=0\r\n"}"#;
        match serde_json::from_str::<Command>(json).expect("deserialize") {
            Command::Offer { profile, .. } => {
                assert!(!profile.beep_detection);
                assert_eq!(profile.beep_cadence_guard_ms, None);
                assert_eq!(profile, ProfileFlags::default());
            }
            other => panic!("expected offer, got {other:?}"),
        }
        // ...and re-serialize byte-identically: the new fields never appear while unset.
        let serialized = serde_json::to_value(ProfileFlags::default()).expect("to_value");
        for field in ["beep_detection", "beep_cadence_guard_ms"] {
            assert!(
                serialized.get(field).is_none(),
                "{field} omitted when unset"
            );
        }
        assert_eq!(
            serde_json::to_string(&ProfileFlags::default()).expect("to_string"),
            "{}",
            "an all-default profile still serializes to the empty object"
        );

        // And both are honoured when a controller does set them.
        let armed = concat!(
            r#"{"command":"offer","call_id":"c","from_tag":"f","sdp":"v=0\r\n","#,
            r#""profile":{"beep_detection":true,"beep_cadence_guard_ms":1500}}"#
        );
        match serde_json::from_str::<Command>(armed).expect("deserialize") {
            Command::Offer { profile, .. } => {
                assert!(profile.beep_detection);
                assert_eq!(profile.beep_cadence_guard_ms, Some(1500));
            }
            other => panic!("expected offer, got {other:?}"),
        }
    }

    /// The published echo bounds are internally consistent, and every one of them is expressible at
    /// both supported media rates.
    ///
    /// These constants exist so the engine and a controller stop restating the same digits — which
    /// is how a controller came to accept a long-tail profile the engine refused on every call. A
    /// bound that no rate can serve would recreate that from the other direction, so the reach check
    /// is the load-bearing half: at 8 kHz a millisecond ceiling costs `rate × ms / 1000` taps, and
    /// that has to stay inside what the canceller accepts at **both** 8 and 16 kHz.
    #[test]
    fn the_published_echo_bounds_are_consistent_and_reachable_at_both_media_rates() {
        // The floor-below-ceiling half is a static assert beside the constants — a `const` compared
        // against a `const` is knowable at compile time, so asserting it at run time proves nothing
        // a build could not already have refused.

        // The tail ceiling in taps at each supported rate, against the canceller's own tap cap. Kept
        // as a literal rather than importing siphon-rtp-dsp: this crate is the wire contract and
        // deliberately depends on nothing, so the check is that the published number is *sane*, with
        // the exact cap asserted on the dsp side.
        const MAX_TAIL_SAMPLES_SUPPORTED: u32 = 16_384;
        for rate in [8_000u32, 16_000] {
            let taps = rate * ECHO_LONG_TAIL_MS_MAX / 1_000;
            assert!(
                taps <= MAX_TAIL_SAMPLES_SUPPORTED,
                "a {ECHO_LONG_TAIL_MS_MAX} ms tail is {taps} taps at {rate} Hz, past the cap"
            );
        }
    }

    /// The echo canceller's search window is a per-leg override, so it has to be additive: a
    /// controller that never heard of it must produce and consume byte-identical JSON.
    #[test]
    fn the_echo_delay_search_window_is_additive_and_omitted_when_unset() {
        let json = r#"{"command":"offer","call_id":"c","from_tag":"f","sdp":"v=0\r\n"}"#;
        match serde_json::from_str::<Command>(json).expect("deserialize") {
            Command::Offer { profile, .. } => {
                assert_eq!(profile.echo_delay_search_ms, None);
                assert_eq!(profile, ProfileFlags::default());
            }
            other => panic!("expected offer, got {other:?}"),
        }
        let serialized = serde_json::to_value(ProfileFlags::default()).expect("to_value");
        assert!(
            serialized.get("echo_delay_search_ms").is_none(),
            "echo_delay_search_ms omitted when unset"
        );

        // Set, it carries the duration through untouched — the engine converts to samples at the
        // negotiated rate, which the controller cannot know when it writes this.
        let relay = concat!(
            r#"{"command":"offer","call_id":"c","from_tag":"f","sdp":"v=0\r\n","#,
            r#""profile":{"echo_cancellation":true,"echo_delay_search_ms":512}}"#
        );
        match serde_json::from_str::<Command>(relay).expect("deserialize") {
            Command::Offer { profile, .. } => {
                assert!(profile.echo_cancellation);
                assert_eq!(profile.echo_delay_search_ms, Some(512));
            }
            other => panic!("expected offer, got {other:?}"),
        }
    }

    /// The canceller's two posture flags are additive the same way: a controller that never heard of
    /// either must still produce and consume byte-identical JSON, and both must default to off so
    /// upgrading the engine cannot change how an existing leg cancels.
    #[test]
    fn the_echo_posture_flags_are_additive_and_default_to_off() {
        let json = r#"{"command":"offer","call_id":"c","from_tag":"f","sdp":"v=0\r\n"}"#;
        match serde_json::from_str::<Command>(json).expect("deserialize") {
            Command::Offer { profile, .. } => {
                assert!(!profile.echo_long_tail);
                assert!(!profile.echo_residual_suppression);
                assert_eq!(profile, ProfileFlags::default());
            }
            other => panic!("expected offer, got {other:?}"),
        }
        let serialized = serde_json::to_value(ProfileFlags::default()).expect("to_value");
        assert!(serialized.get("echo_long_tail").is_none());
        assert!(serialized.get("echo_residual_suppression").is_none());

        let posture = concat!(
            r#"{"command":"offer","call_id":"c","from_tag":"f","sdp":"v=0\r\n","#,
            r#""profile":{"echo_cancellation":true,"echo_long_tail":true,"#,
            r#""echo_residual_suppression":true,"echo_delay_search_ms":512}}"#
        );
        match serde_json::from_str::<Command>(posture).expect("deserialize") {
            Command::Offer { profile, .. } => {
                assert!(profile.echo_long_tail);
                assert!(profile.echo_residual_suppression);
                // In long-tail mode this is the tail length, not a search window — same field, and
                // the engine decides which reading applies from `echo_long_tail`.
                assert_eq!(profile.echo_delay_search_ms, Some(512));
            }
            other => panic!("expected offer, got {other:?}"),
        }
    }

    #[test]
    fn media_timeout_event_roundtrip_for_each_reason() {
        for reason in [
            MediaTimeoutReason::NoMedia,
            MediaTimeoutReason::HeldTooLong,
            MediaTimeoutReason::SetupTimeout,
        ] {
            roundtrip(&Event::MediaTimeout {
                call_id: "c".into(),
                from_tag: "f".into(),
                conference_id: None,
                reason,
            });
        }
    }

    #[test]
    fn media_timeout_reason_serializes_snake_case() {
        // The wire token is what a controller branches on, so pin it rather than trusting the derive.
        let json = serde_json::to_value(Event::MediaTimeout {
            call_id: "c".into(),
            from_tag: "f".into(),
            conference_id: None,
            reason: MediaTimeoutReason::HeldTooLong,
        })
        .expect("serialize");
        assert_eq!(json["event"], "media_timeout");
        assert_eq!(json["reason"], "held_too_long");

        let json = serde_json::to_value(Event::MediaTimeout {
            call_id: "c".into(),
            from_tag: "f".into(),
            conference_id: None,
            reason: MediaTimeoutReason::SetupTimeout,
        })
        .expect("serialize");
        assert_eq!(json["reason"], "setup_timeout");
    }

    #[test]
    fn play_finished_event_roundtrip_for_each_reason() {
        for reason in [
            PlayEndReason::Completed,
            PlayEndReason::Stopped,
            PlayEndReason::Superseded,
            PlayEndReason::Error,
        ] {
            roundtrip(&Event::PlayFinished {
                conference_id: None,
                call_id: "c".into(),
                from_tag: "f".into(),
                to_tag: Some("t".into()),
                play_id: 42,
                reason,
                played_ms: Some(1234),
            });
        }
        // The wire tag is snake_case (SIPhon dispatches on "play_finished"), the reason is snake_case,
        // and an absent `to_tag` / `played_ms` are omitted.
        let event = Event::PlayFinished {
            conference_id: None,
            call_id: "c".into(),
            from_tag: "f".into(),
            to_tag: None,
            play_id: 9,
            reason: PlayEndReason::Superseded,
            played_ms: None,
        };
        roundtrip(&event);
        let value = serde_json::to_value(&event).expect("to_value");
        assert_eq!(value["event"], "play_finished");
        assert_eq!(value["play_id"], 9);
        assert_eq!(value["reason"], "superseded");
        assert!(value.get("to_tag").is_none(), "absent to_tag omitted");
        assert!(value.get("played_ms").is_none(), "absent played_ms omitted");
    }

    #[test]
    fn call_quality_event_roundtrip() {
        let event = Event::CallQuality {
            conference_id: Some("room".into()),
            call_id: None,
            from_tag: "party-0".into(),
            jitter_ms: 1.125,
            loss_percent: 0.0,
            mos: 4.41,
        };
        roundtrip(&event);
        // The wire tag is snake_case, so SIPhon dispatches on "call_quality".
        assert!(serde_json::to_string(&event)
            .expect("serialize")
            .contains("\"event\":\"call_quality\""));
    }

    #[test]
    fn conference_call_quality_serializes_byte_identical_after_the_call_id_split() {
        // Backward-compat regression: adding the optional `call_id` must not change a conference
        // event's wire form. `conference_id` is `Some` (serializes as the bare string, as it did when
        // it was a plain `String`), and the absent `call_id` is `skip_serializing_if`'d — so the JSON
        // is exactly what a pre-split consumer expects (field order + contents unchanged).
        let event = Event::CallQuality {
            conference_id: Some("room".into()),
            call_id: None,
            from_tag: "party-0".into(),
            jitter_ms: 1.125,
            loss_percent: 0.0,
            mos: 4.41,
        };
        let json = serde_json::to_string(&event).expect("serialize");
        assert_eq!(
            json,
            r#"{"event":"call_quality","conference_id":"room","from_tag":"party-0","jitter_ms":1.125,"loss_percent":0.0,"mos":4.41}"#
        );
        // No `call_id` key leaks onto a conference event.
        assert!(!json.contains("call_id"), "absent call_id must be omitted");
    }

    #[test]
    fn call_id_call_quality_roundtrips_with_conference_id_absent() {
        // A 2-party (relay/transcode) quality event carries `call_id` and omits `conference_id`.
        let event = Event::CallQuality {
            conference_id: None,
            call_id: Some("call-42".into()),
            from_tag: "caller".into(),
            jitter_ms: 3.5,
            loss_percent: 1.25,
            mos: 4.2,
        };
        roundtrip(&event);
        let json = serde_json::to_string(&event).expect("serialize");
        assert!(
            json.contains(r#""call_id":"call-42""#),
            "call_id present: {json}"
        );
        assert!(
            !json.contains("conference_id"),
            "absent conference_id must be omitted: {json}"
        );
    }

    #[test]
    fn call_quality_deserializes_either_identifier_alone() {
        // A consumer receiving only `conference_id` (old wire) or only `call_id` (new wire) decodes
        // with the other identifier defaulting to `None` (forward/backward compatible).
        let conference: Event = serde_json::from_str(
            r#"{"event":"call_quality","conference_id":"room","from_tag":"p","jitter_ms":0.0,"loss_percent":0.0,"mos":4.4}"#,
        )
        .expect("deserialize conference quality");
        assert!(matches!(
            conference,
            Event::CallQuality { conference_id: Some(ref id), call_id: None, .. } if id == "room"
        ));
        let call: Event = serde_json::from_str(
            r#"{"event":"call_quality","call_id":"c1","from_tag":"p","jitter_ms":0.0,"loss_percent":0.0,"mos":4.4}"#,
        )
        .expect("deserialize call quality");
        assert!(matches!(
            call,
            Event::CallQuality { conference_id: None, call_id: Some(ref id), .. } if id == "c1"
        ));
    }

    #[test]
    fn unknown_event_is_forward_compatible() {
        let json = r#"{"event":"some_future_event","detail":"x"}"#;
        let event: Event = serde_json::from_str(json).expect("deserialize unknown");
        assert_eq!(event, Event::Unknown);
    }

    #[test]
    fn frame_roundtrip() {
        let request = Request {
            id: 42,
            command: Command::Ping,
        };
        let bytes = frame::encode(&request).expect("encode");
        let (decoded, consumed): (Request, usize) =
            frame::decode(&bytes).expect("decode").expect("complete");
        assert_eq!(decoded, request);
        assert_eq!(consumed, bytes.len());
    }

    #[test]
    fn frame_partial_returns_none() {
        let request = Request {
            id: 1,
            command: Command::Ping,
        };
        let bytes = frame::encode(&request).expect("encode");
        // Header present but body truncated.
        let decoded: Option<(Request, usize)> =
            frame::decode(&bytes[..bytes.len() - 1]).expect("decode");
        assert!(decoded.is_none());
        // Only part of the header.
        let decoded: Option<(Request, usize)> = frame::decode(&bytes[..2]).expect("decode");
        assert!(decoded.is_none());
    }

    #[test]
    fn frame_decodes_consecutive_frames() {
        let first = Request {
            id: 1,
            command: Command::Ping,
        };
        let second = Request {
            id: 2,
            command: Command::Delete {
                call_id: "c".into(),
                from_tag: "f".into(),
                to_tag: None,
            },
        };
        let mut buffer = frame::encode(&first).expect("encode");
        buffer.extend(frame::encode(&second).expect("encode"));

        let (decoded_first, consumed): (Request, usize) =
            frame::decode(&buffer).expect("decode").expect("complete");
        assert_eq!(decoded_first, first);

        let (decoded_second, _): (Request, usize) = frame::decode(&buffer[consumed..])
            .expect("decode")
            .expect("complete");
        assert_eq!(decoded_second, second);
    }

    #[test]
    fn frame_rejects_oversized_length() {
        let mut buffer = ((MAX_FRAME_LEN + 1) as u32).to_be_bytes().to_vec();
        buffer.extend_from_slice(b"{}");
        let result: Result<Option<(Request, usize)>, _> = frame::decode(&buffer);
        assert!(matches!(result, Err(ProtoError::FrameTooLarge { .. })));
    }

    use proptest::prelude::*;

    proptest! {
        /// The control framing eats untrusted bytes — arbitrary input must decode-or-error, never
        /// panic (a corrupt length prefix or body is an `Err`, not a crash).
        #[test]
        fn frame_decode_never_panics(bytes in prop::collection::vec(any::<u8>(), 0..4096)) {
            let _ = frame::decode::<Request>(&bytes);
        }

        /// `decode(encode(request))` round-trips over arbitrary ids/tags.
        #[test]
        fn request_survives_frame_roundtrip(
            id in any::<u64>(),
            call_id in "[a-z0-9@._-]{0,40}",
            from_tag in "[a-z0-9]{0,20}",
        ) {
            let request = Request {
                id,
                command: Command::Delete { call_id, from_tag, to_tag: None },
            };
            let bytes = frame::encode(&request).expect("encode");
            let (decoded, consumed): (Request, usize) =
                frame::decode(&bytes).expect("decode").expect("complete");
            prop_assert_eq!(decoded, request);
            prop_assert_eq!(consumed, bytes.len());
        }
    }

    const FLOOR_KEY_JSON: &str =
        r#"{"mki":4660,"key":"AAECAwQFBgcICQoLDA0ODw==","salt":"EBESExQVFhcYGRob"}"#;

    fn floor_key() -> FloorKey {
        FloorKey {
            mki: 0x1234,
            key: (0..16).collect(),
            salt: (16..28).collect(),
        }
    }

    #[test]
    fn a_floor_key_has_an_exact_wire_shape_and_round_trips() {
        assert_eq!(
            serde_json::to_string(&floor_key()).expect("serialize"),
            FLOOR_KEY_JSON
        );
        let decoded: FloorKey = serde_json::from_str(FLOOR_KEY_JSON).expect("deserialize");
        assert_eq!(decoded, floor_key());
    }

    #[test]
    fn a_floor_key_of_the_wrong_length_or_encoding_is_refused() {
        for bad in [
            // 15-octet key
            r#"{"mki":1,"key":"AAECAwQFBgcICQoLDA0O","salt":"EBESExQVFhcYGRob"}"#,
            // 11-octet salt
            r#"{"mki":1,"key":"AAECAwQFBgcICQoLDA0ODw==","salt":"EBESExQVFhcYGR8="}"#,
            // not base64
            r#"{"mki":1,"key":"AAECAwQFBgcICQoLDA0ODw%=","salt":"EBESExQVFhcYGRob"}"#,
            // no padding
            r#"{"mki":1,"key":"AAECAwQFBgcICQoLDA0ODw","salt":"EBESExQVFhcYGRob"}"#,
            // an array of bytes is not base64
            r#"{"mki":1,"key":[0,1],"salt":"EBESExQVFhcYGRob"}"#,
        ] {
            assert!(serde_json::from_str::<FloorKey>(bad).is_err(), "{bad}");
        }
        let short = FloorKey {
            mki: 0x1234,
            key: vec![0; 15],
            salt: (16..28).collect(),
        };
        assert_eq!(short.validate(), Err(FloorKeyError::KeyLength(15)));
        for (length, accepted) in [(12, true), (14, true), (13, false), (16, false)] {
            let salty = FloorKey {
                mki: 0x1234,
                key: (0..16).collect(),
                salt: vec![0; length],
            };
            let json = serde_json::to_string(&salty).expect("serialize");
            assert_eq!(
                serde_json::from_str::<FloorKey>(&json).is_ok(),
                accepted,
                "{length}"
            );
            assert_eq!(
                salty.validate(),
                if accepted {
                    Ok(())
                } else {
                    Err(FloorKeyError::SaltLength(length))
                }
            );
        }
    }

    #[test]
    fn zeroizing_a_floor_key_overwrites_key_and_salt_in_place() {
        use zeroize::Zeroize as _;
        let mut key = floor_key();
        key.zeroize();
        assert_eq!(key.key, vec![0u8; 16], "same length, every octet zero");
        assert_eq!(key.salt, vec![0u8; 12]);
        assert_eq!(key.mki, 0x1234, "the MKI is wire data and stays");
    }

    #[test]
    fn the_wire_form_hands_its_secrets_over_and_keeps_none() {
        // A 15-octet key fails validation after the bytes were decoded; the wire form wipes them.
        let mut wire = crate::floor_key::FloorKeyWire {
            mki: 1,
            key: vec![0x55; 15],
            salt: vec![0x66; 12],
        };
        let taken = wire.take_secrets();
        assert_eq!(taken.0, vec![0x55; 15]);
        assert_eq!(wire.key, Vec::<u8>::new(), "moved out, nothing left behind");
        assert!(serde_json::from_str::<FloorKey>(
            r#"{"mki":1,"key":"AAECAwQFBgcICQoLDA0O","salt":"EBESExQVFhcYGRob"}"#
        )
        .is_err());
    }

    #[test]
    fn a_floor_key_never_shows_its_bytes_in_debug() {
        let shown = format!("{:?}", floor_key());
        assert_eq!(
            shown,
            r#"FloorKey { mki: 4660, key: "<redacted>", salt: "<redacted>" }"#
        );
        let profile = ProfileFlags {
            floor_keys: vec![floor_key()],
            ..Default::default()
        };
        let shown = format!("{profile:?}");
        assert!(shown.contains("<redacted>"), "{shown}");
        assert!(
            !shown.contains("AAECAw") && !shown.contains("[0, 1, 2"),
            "{shown}"
        );
    }

    #[test]
    fn profile_floor_keys_and_key_mgmt_have_exact_wire_shapes() {
        let profile = ProfileFlags {
            floor_keys: vec![floor_key(), floor_key()],
            key_mgmt: Some("mikey AQAFgM0XflABAAAAAAAAAAAAAAsAyONQ".into()),
            ..Default::default()
        };
        let json = serde_json::to_string(&profile).expect("serialize");
        assert_eq!(
            json,
            format!(
                r#"{{"floor_keys":[{FLOOR_KEY_JSON},{FLOOR_KEY_JSON}],"key_mgmt":"mikey AQAFgM0XflABAAAAAAAAAAAAAAsAyONQ"}}"#
            )
        );
        let decoded: ProfileFlags = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded, profile);
        assert_eq!(decoded.validate(), Ok(()));
        // Absent on the wire (an older controller) means none.
        let old: ProfileFlags =
            serde_json::from_str(r#"{"floor_fmtp":"mc_granted"}"#).expect("old");
        assert!(old.floor_keys.is_empty() && old.key_mgmt.is_none());
        assert_eq!(
            serde_json::to_string(&ProfileFlags::default()).expect("ser"),
            "{}"
        );
    }

    #[test]
    fn control_formats_and_channel_label_wire_shape() {
        let profile = ProfileFlags {
            transmission_control_formats: vec![ControlFormat::Mcvideo, ControlFormat::Mcptt],
            floor_channel_label: Some("tc".into()),
            ..Default::default()
        };
        let json = serde_json::to_string(&profile).expect("serialize");
        assert_eq!(
            json,
            r#"{"transmission_control_formats":["MCVideo","MCPTT"],"floor_channel_label":"tc"}"#
        );
        let decoded: ProfileFlags = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded, profile);
        assert_eq!(
            decoded.control_formats(),
            &[ControlFormat::Mcvideo, ControlFormat::Mcptt]
        );
        // An old frame without them: MCPTT only, the default label.
        let old: ProfileFlags =
            serde_json::from_str(r#"{"floor_fmtp":"mc_granted"}"#).expect("old");
        assert!(old.transmission_control_formats.is_empty() && old.floor_channel_label.is_none());
        assert_eq!(old.control_formats(), &[ControlFormat::Mcptt]);
        assert_eq!(
            serde_json::to_string(&ProfileFlags::default()).expect("ser"),
            "{}"
        );
    }

    #[test]
    fn an_unknown_control_format_token_is_refused() {
        for bad in ["mcvideo", "MCData", "MCPTT ", ""] {
            let json = format!(r#"{{"transmission_control_formats":["{bad}"]}}"#);
            assert!(
                serde_json::from_str::<ProfileFlags>(&json).is_err(),
                "{bad}"
            );
        }
        assert_eq!(
            ControlFormat::from_token("MCVideo"),
            Some(ControlFormat::Mcvideo)
        );
        assert_eq!(
            ControlFormat::from_token("MCPTT"),
            Some(ControlFormat::Mcptt)
        );
        assert_eq!(ControlFormat::from_token("mcptt"), None);
        assert_eq!(ControlFormat::Mcvideo.token(), "MCVideo");
        assert_eq!(ControlFormat::Mcptt.token(), "MCPTT");
    }

    #[test]
    fn a_bad_floor_channel_label_is_refused_by_validate() {
        let long = "x".repeat(MAX_FLOOR_CHANNEL_LABEL_LEN + 1);
        for bad in ["", "a\nb", "a\u{0}b", "\t", long.as_str()] {
            let profile = ProfileFlags {
                floor_channel_label: Some(bad.into()),
                ..Default::default()
            };
            assert_eq!(
                profile.validate(),
                Err(FloorKeyError::ChannelLabel),
                "{bad:?}"
            );
        }
        let longest = "x".repeat(MAX_FLOOR_CHANNEL_LABEL_LEN);
        for good in ["mcvideo-tc", "mcptt-floor", longest.as_str()] {
            let profile = ProfileFlags {
                floor_channel_label: Some(good.into()),
                ..Default::default()
            };
            assert_eq!(profile.validate(), Ok(()));
        }
    }

    #[test]
    fn three_floor_keys_in_a_profile_are_refused() {
        let json =
            format!(r#"{{"floor_keys":[{FLOOR_KEY_JSON},{FLOOR_KEY_JSON},{FLOOR_KEY_JSON}]}}"#);
        let error = serde_json::from_str::<ProfileFlags>(&json).expect_err("three keys");
        assert!(error.to_string().contains("at most 2"), "{error}");
        let built = ProfileFlags {
            floor_keys: vec![floor_key(), floor_key(), floor_key()],
            ..Default::default()
        };
        assert_eq!(built.validate(), Err(FloorKeyError::TooMany(3)));
    }

    #[test]
    fn a_line_break_in_key_mgmt_is_refused_by_validate() {
        for bad in ["mikey x\r\na=sendrecv", "mikey x\ny", "a\rb"] {
            let profile = ProfileFlags {
                key_mgmt: Some(bad.into()),
                ..Default::default()
            };
            assert_eq!(
                profile.validate(),
                Err(FloorKeyError::KeyMgmtLineBreak),
                "{bad:?}"
            );
        }
        let fine = ProfileFlags {
            key_mgmt: Some("mikey AQAF".into()),
            ..Default::default()
        };
        assert_eq!(fine.validate(), Ok(()));
    }

    #[test]
    fn set_floor_keys_has_an_exact_wire_shape_and_round_trips() {
        let request = Request {
            id: 18,
            command: Command::SetFloorKeys {
                call_id: None,
                conference_id: Some("group-1".into()),
                from_tag: "a7c31f".into(),
                keys: vec![floor_key()],
                stream: RtcpAppStream::Floor,
            },
        };
        let json = serde_json::to_string(&request).expect("serialize");
        assert_eq!(
            json,
            format!(
                r#"{{"id":18,"command":"set_floor_keys","conference_id":"group-1","from_tag":"a7c31f","keys":[{FLOOR_KEY_JSON}]}}"#
            )
        );
        roundtrip(&request);
        // More than two are accepted on the wire: the engine keeps the newest two.
        let many = format!(
            r#"{{"command":"set_floor_keys","conference_id":"g","from_tag":"f","keys":[{FLOOR_KEY_JSON},{FLOOR_KEY_JSON},{FLOOR_KEY_JSON}]}}"#
        );
        assert!(matches!(
            serde_json::from_str::<Command>(&many).expect("deserialize"),
            Command::SetFloorKeys { keys, .. } if keys.len() == 3
        ));
        let bad = r#"{"command":"set_floor_keys","conference_id":"g","from_tag":"f","keys":[{"mki":1,"key":"AA==","salt":"AA=="}]}"#;
        assert!(serde_json::from_str::<Command>(bad).is_err());
    }

    #[test]
    fn set_floor_keys_stream_audio_is_written_and_an_old_frame_means_floor() {
        let request = Request {
            id: 20,
            command: Command::SetFloorKeys {
                call_id: None,
                conference_id: Some("group-1".into()),
                from_tag: "a7c31f".into(),
                keys: vec![floor_key()],
                stream: RtcpAppStream::Audio,
            },
        };
        let json = serde_json::to_string(&request).expect("serialize");
        assert_eq!(
            json,
            format!(
                r#"{{"id":20,"command":"set_floor_keys","conference_id":"group-1","from_tag":"a7c31f","keys":[{FLOOR_KEY_JSON}],"stream":"audio"}}"#
            )
        );
        roundtrip(&request);
        // A frame written before `stream` existed addresses the floor stream.
        let old = format!(
            r#"{{"command":"set_floor_keys","conference_id":"g","from_tag":"f","keys":[{FLOOR_KEY_JSON}]}}"#
        );
        assert!(matches!(
            serde_json::from_str::<Command>(&old).expect("old frame"),
            Command::SetFloorKeys {
                stream: RtcpAppStream::Floor,
                ..
            }
        ));
    }

    #[test]
    fn profile_media_srtcp_keys_have_an_exact_wire_shape_and_the_floor_key_limits() {
        let profile = ProfileFlags {
            media_srtcp_keys: vec![floor_key(), floor_key()],
            ..Default::default()
        };
        let json = serde_json::to_string(&profile).expect("serialize");
        assert_eq!(
            json,
            format!(r#"{{"media_srtcp_keys":[{FLOOR_KEY_JSON},{FLOOR_KEY_JSON}]}}"#)
        );
        let decoded: ProfileFlags = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(decoded, profile);
        assert_eq!(decoded.validate(), Ok(()));
        let old: ProfileFlags = serde_json::from_str(r#"{"floor_fmtp":"x"}"#).expect("old");
        assert!(old.media_srtcp_keys.is_empty());
        let three = format!(
            r#"{{"media_srtcp_keys":[{FLOOR_KEY_JSON},{FLOOR_KEY_JSON},{FLOOR_KEY_JSON}]}}"#
        );
        assert!(serde_json::from_str::<ProfileFlags>(&three).is_err());
        let built = ProfileFlags {
            media_srtcp_keys: vec![floor_key(), floor_key(), floor_key()],
            ..Default::default()
        };
        assert_eq!(built.validate(), Err(FloorKeyError::TooMany(3)));
        let short = ProfileFlags {
            media_srtcp_keys: vec![FloorKey {
                mki: 1,
                key: vec![0; 3],
                salt: vec![0; 12],
            }],
            ..Default::default()
        };
        assert_eq!(short.validate(), Err(FloorKeyError::KeyLength(3)));
    }

    #[test]
    fn video_relay_defaults_to_passthrough_is_not_written_and_each_mode_is_snake_case() {
        assert_eq!(VideoRelay::default(), VideoRelay::Passthrough);
        assert_eq!(
            serde_json::to_string(&ProfileFlags::default()).expect("serialize"),
            "{}"
        );
        for (mode, text) in [
            (VideoRelay::Anchor, "anchor"),
            (VideoRelay::Decline, "decline"),
        ] {
            let profile = ProfileFlags {
                video_relay: mode,
                ..Default::default()
            };
            let json = serde_json::to_string(&profile).expect("serialize");
            assert_eq!(json, format!(r#"{{"video_relay":"{text}"}}"#));
            let back: ProfileFlags = serde_json::from_str(&json).expect("parse");
            assert_eq!(back.video_relay, mode);
        }
        assert!(serde_json::from_str::<ProfileFlags>(r#"{"video_relay":"relay"}"#).is_err());
    }

    #[test]
    fn forward_media_defaults_to_translate_is_not_written_and_preserve_is_explicit() {
        let preserve = Request {
            id: 19,
            command: Command::ForwardJoin {
                conference_id: "group-1".into(),
                from_tag: "a7c31f".into(),
                sdp: "v=0\r\n".into(),
                profile: ProfileFlags::default(),
                media: ForwardMedia::Preserve,
            },
        };
        assert_eq!(
            serde_json::to_string(&preserve).expect("serialize"),
            r#"{"id":19,"command":"forward_join","conference_id":"group-1","from_tag":"a7c31f","sdp":"v=0\r\n","profile":{},"media":"preserve"}"#
        );
        roundtrip(&preserve);
        let offer = Request {
            id: 20,
            command: Command::ForwardOffer {
                conference_id: "group-1".into(),
                from_tag: "b19e02".into(),
                profile: ProfileFlags::default(),
                media: ForwardMedia::Translate,
            },
        };
        assert_eq!(
            serde_json::to_string(&offer).expect("serialize"),
            r#"{"id":20,"command":"forward_offer","conference_id":"group-1","from_tag":"b19e02","profile":{}}"#
        );
        roundtrip(&offer);
        for old in [
            r#"{"command":"forward_join","conference_id":"g","from_tag":"f","sdp":"v=0"}"#,
            r#"{"command":"forward_offer","conference_id":"g","from_tag":"f"}"#,
        ] {
            let media = match serde_json::from_str::<Command>(old).expect("old frame") {
                Command::ForwardJoin { media, .. } | Command::ForwardOffer { media, .. } => media,
                other => panic!("unexpected {other:?}"),
            };
            assert_eq!(media, ForwardMedia::Translate);
        }
        let unknown =
            r#"{"command":"forward_offer","conference_id":"g","from_tag":"f","media":"relay"}"#;
        assert!(serde_json::from_str::<Command>(unknown).is_err());
    }

    #[test]
    fn join_leg_wire_shape_and_scope_keying() {
        let json = r#"{"id":41,"command":"join_leg","call_id":"caller-dialog","from_tag":"caller-tag","leg":{"call_id":"browser-dialog","from_tag":"browser-tag"}}"#;
        let request: Request = serde_json::from_str(json).expect("deserialize");
        assert_eq!(serde_json::to_string(&request).expect("serialize"), json);
        roundtrip(&request);
        let mut command = request.command;
        assert!(
            !command.is_conference(),
            "a join names calls, so the frame's scope applies to it"
        );
        assert_eq!(
            command.call_id_mut().map(|id| id.as_str()),
            Some("caller-dialog")
        );
        // A join without its lender is not a join.
        assert!(serde_json::from_str::<Command>(
            r#"{"command":"join_leg","call_id":"c","from_tag":"t"}"#
        )
        .is_err());
    }

    #[test]
    fn unjoin_leg_wire_shape() {
        let request = Request {
            id: 42,
            command: Command::UnjoinLeg {
                call_id: "caller-dialog".into(),
                from_tag: "caller-tag".into(),
            },
        };
        assert_eq!(
            serde_json::to_string(&request).expect("serialize"),
            r#"{"id":42,"command":"unjoin_leg","call_id":"caller-dialog","from_tag":"caller-tag"}"#
        );
        roundtrip(&request);
    }

    #[test]
    fn join_ended_wire_shape_and_unknown_reason() {
        for (reason, wire) in [
            (JoinEndReason::Unjoined, "unjoined"),
            (JoinEndReason::PeerDeleted, "peer_deleted"),
            (JoinEndReason::PeerMediaTimeout, "peer_media_timeout"),
            (JoinEndReason::Error, "error"),
        ] {
            let ended = Event::JoinEnded {
                call_id: "c".into(),
                from_tag: "f".into(),
                peer_call_id: "p".into(),
                reason,
            };
            let value = serde_json::to_value(&ended).expect("to_value");
            assert_eq!(value["event"], "join_ended");
            assert_eq!(value["peer_call_id"], "p");
            assert_eq!(value["reason"], wire);
            roundtrip(&ended);
        }
        // A reason a newer engine added still decodes as a join that ended.
        let future = r#"{"event":"join_ended","call_id":"c","from_tag":"f","peer_call_id":"p","reason":"from_the_future"}"#;
        match serde_json::from_str::<Event>(future).expect("decode") {
            Event::JoinEnded { reason, .. } => assert_eq!(reason, JoinEndReason::Unknown),
            other => panic!("expected join_ended, got {other:?}"),
        }
        // An older controller that has never heard of the event decodes it as unknown.
        #[derive(serde::Deserialize)]
        #[serde(tag = "event", rename_all = "snake_case")]
        enum OldEvent {
            Dtmf,
            #[serde(other)]
            Unknown,
        }
        assert!(matches!(
            serde_json::from_str::<OldEvent>(future).expect("decode"),
            OldEvent::Unknown
        ));
    }
}
