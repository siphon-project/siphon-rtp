//! The pipeline kinds a call's media is carried by, their classification and checkpoint eligibility.

/// How a call's media is carried once answered. The resolver picks this from the profile + the two
/// legs' negotiated codecs (see [`super::Engine::resolve_pipeline`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PipelineKind {
    /// Plain in-datapath relay (the `Forward` fast path) — both legs share a codec, no record/stream.
    Passthrough,
    /// Userspace SRTP bridge (an `RTP/AVP` ↔ `RTP/SAVP` secure leg) — the **far** (answerer) leg is
    /// the secure one.
    Srtp,
    /// Userspace SRTP bridge where the **near** (offerer) leg is the secure one: a secure caller
    /// toward a plain callee. The mirror of [`PipelineKind::Srtp`] — the same flows with the
    /// endpoints and crypto ops swapped — over the engine's own key toward A.
    SrtpOfferer,
    /// Userspace SRTP **transcrypt** bridge: *both* parties negotiated SDES-SRTP (RFC 4568), under
    /// keys that have nothing to do with each other. The engine is the cryptographic far side of
    /// each, holding one [`SecureLeg`](siphon_rtp_srtp::leg::SecureLeg) per party, and re-encrypts
    /// every datagram from one party's key to the other's. It is a crypto bridge, not a transcode:
    /// the payload is never decoded, so any codec crosses — including ones the engine has no decoder
    /// for — and neither party's key is ever presented to the other. Two SRTP-only desk phones
    /// calling each other resolve here, which used to be refused outright.
    SrtpTranscrypt,
    /// Userspace media slow path: transcode / record / DTMF-extraction via a [`MediaCall`] actor.
    Media,
    /// Secure **and** transcoding: the far (`RTP/SAVP`) leg's codec differs from the near (plaintext)
    /// leg's, so the [`MediaCall`] actor decrypts the secure ingress, transcodes, and encrypts the
    /// secure egress — one shared SRTP leg threaded into both directions (BGCF/SBC PSTN breakout).
    SrtpMedia,
    /// **Both** parties on SDES-SRTP *and* the call needs the decoded audio: the transcode twin of
    /// [`PipelineKind::SrtpTranscrypt`]. The crypto bridge relays the payload without ever decoding
    /// it, so a recording, a prompt, noise suppression, echo cancellation, beep detection or a codec
    /// mismatch has nothing to attach to — and two SRTP desk phones calling each other is exactly
    /// the call an operator wants to record. The [`MediaCall`] actor therefore holds **two**
    /// [`SecureLeg`](siphon_rtp_srtp::leg::SecureLeg)s, one per party, and each direction decrypts
    /// under the sending party's and encrypts under the receiving party's. Neither party's key is
    /// ever presented to the other, exactly as on the bridge; what differs is that the plaintext
    /// reaches the pipeline instead of living only in a stack buffer.
    SrtpTranscryptMedia,
    /// A secure **offerer** toward a plain callee *and* the call needs the decoded audio: the
    /// transcode twin of [`PipelineKind::SrtpOfferer`]. The [`MediaCall`] actor holds the caller's
    /// [`SecureLeg`](siphon_rtp_srtp::leg::SecureLeg) — decrypting what A sends, encrypting what
    /// goes back to A — and the callee's side is plaintext. Without it an SRTP phone calling out to
    /// a plain trunk could be bridged but never transcoded, recorded, teed or noise-suppressed.
    SrtpOffererMedia,
    /// WebSocket bridge: leg A's audio is attached to an external WS media server (mod_audio_stream /
    /// voice-AI). The A↔B relay/transcode path is not wired — the WS server is A's far side.
    Ws,
    /// Userspace DTLS-SRTP bridge (an `RTP/AVP` ↔ `UDP/TLS/RTP/SAVPF` secure leg, RFC 5764): like
    /// [`PipelineKind::Srtp`] but the far leg is keyed by a DTLS handshake, not SDES.
    Dtls,
    /// DTLS-SRTP **and** media-processing: the DTLS analogue of [`PipelineKind::SrtpMedia`]. The
    /// far (`UDP/TLS/RTP/SAVPF`) leg's media reaches the [`MediaCall`] actor instead of being relayed
    /// opaquely, so a WebRTC leg can be transcoded, recorded, noise-suppressed, WS-bridged or teed.
    /// The [`crate::dtls_bridge::DtlsBridge`] keeps the RFC 7983 demux and the handshake; the actor
    /// owns the crypto and is keyed asynchronously when the handshake completes.
    DtlsMedia,
    /// Userspace DTLS-SRTP bridge where the **near** (offerer) leg is the DTLS one: a WebRTC caller
    /// toward a plain callee. The mirror of [`PipelineKind::Dtls`], with the bridge's secure side
    /// facing A and the engine's own fingerprint in A's answer, as [`PipelineKind::SrtpOfferer`]
    /// mirrors [`PipelineKind::Srtp`].
    DtlsOfferer,
    /// A DTLS-SRTP **offerer** toward a plain callee *and* the call needs the decoded audio: the
    /// transcode twin of [`PipelineKind::DtlsOfferer`], as [`PipelineKind::SrtpOffererMedia`] is of
    /// [`PipelineKind::SrtpOfferer`]. The bridge keeps the RFC 7983 demux and the handshake on A's
    /// endpoint; the [`MediaCall`] actor holds A's leg once the handshake delivers it, and both of its
    /// directions stay pending until then.
    DtlsOffererMedia,
    /// A DTLS-SRTP **offerer** (A, a browser: RFC 5764) toward an **SDES-SRTP** callee (B, a desk
    /// phone: RFC 4568), the engine keying each side under its own mechanism. The DTLS bridge
    /// terminates A's association exactly as for [`PipelineKind::DtlsOfferer`]; B's plain side is
    /// re-keyed with the engine's own SDES key, so A's media is DTLS-decrypted and SDES-encrypted on
    /// its way to B and the reverse (RFC 3711 on both). Neither party's keying is ever shown to the
    /// other, and the payload is never decoded.
    DtlsOffererTranscrypt,
    /// The transcode twin of [`PipelineKind::DtlsOffererTranscrypt`], for a call that needs the
    /// decoded audio (a codec mismatch, a recording, a tee). The [`MediaCall`] actor holds B's SDES
    /// [`SecureLeg`](siphon_rtp_srtp::leg::SecureLeg) from the start and A's once the handshake
    /// delivers it, so A's directions stay pending until then.
    DtlsOffererTranscryptMedia,
    /// An **SDES-SRTP** offerer (A, a desk phone: RFC 4568) toward a **DTLS-SRTP** callee (B, a
    /// browser: RFC 5764), the mirror of [`PipelineKind::DtlsOffererTranscrypt`]. The engine answers
    /// A's key with its own and terminates B's DTLS association on the bridge's secure side; A's plain
    /// side is re-keyed with A's SDES leg, so what B sends is DTLS-decrypted and SDES-encrypted on its
    /// way to A and the reverse (RFC 3711 on both). Neither party's keying is shown to the other and
    /// the payload is never decoded.
    DtlsTranscrypt,
    /// The transcode twin of [`PipelineKind::DtlsTranscrypt`], for a call that needs the decoded
    /// audio. The [`MediaCall`] actor holds A's SDES [`SecureLeg`](siphon_rtp_srtp::leg::SecureLeg)
    /// from the start and B's once the handshake delivers it, so B's directions stay pending until
    /// then.
    DtlsTranscryptMedia,
    /// **Both** parties on DTLS-SRTP (two WebRTC endpoints calling each other, RFC 5764 on each leg):
    /// the engine terminates each association itself, as the DTLS peer of each party, and re-encrypts
    /// media between them (RFC 3711). Each leg is presented the engine's own certificate fingerprint
    /// (one certificate on both legs, which RFC 8842 allows) in the setup role that leg's own exchange
    /// settled, and each handshake is authenticated against that party's own fingerprint (RFC 5763
    /// §5); neither party's fingerprint is ever presented to the other. The [`MediaCall`] actor holds
    /// both parties' legs, each delivered by its own handshake, and a direction carries media only
    /// once both its ingress and its egress leg are keyed, so nothing crosses, and nothing is taken
    /// for plaintext, while either association is still handshaking.
    ///
    /// The transcode twin of [`PipelineKind::DtlsBoth`], for a call with DTLS on both legs that needs
    /// the decoded audio (a codec mismatch, a recording, a tee, noise suppression). Passing the
    /// parties' keying through end to end is never an option: the datapath drops DTLS on a relayed
    /// flow (RFC 7983 demux happens only in userspace), so such a call could never carry media.
    DtlsBothMedia,
    /// **Both** parties on DTLS-SRTP and nothing needs the decoded audio: the crypto bridge between
    /// two associations, the DTLS twin of [`PipelineKind::SrtpTranscrypt`]. The engine terminates each
    /// association exactly as for [`PipelineKind::DtlsBothMedia`] (its own fingerprint on each leg,
    /// each handshake authenticated against that party's own, RFC 5763 §5 / RFC 8842), and the
    /// [`crate::dtls_bridge::DtlsBridge`] unprotects each datagram under the sender's association and
    /// protects it under the receiver's (RFC 3711), the payload never decoded. Nothing crosses while
    /// either association is still handshaking.
    DtlsBoth,
    /// The call's one remaining leg is a seat in a conference room (`conference_seat`): the room's
    /// actor owns its media, decrypting and mixing it like any participant's, and the call is kept so
    /// the controller's view of it — `delete`, the summary, the events, the timeout — survives the
    /// move. Also the kind of a seated leg the controller has taken back out with `conference_leave`.
    Seated,
    /// A call whose one leg is a WebRTC data channel and nothing else (`answer_local` or
    /// `offer_local` of an SDP whose only section is `m=application`, RFC 8841). The leg owns a
    /// transport endpoint, its ICE and the DTLS association SCTP rides on (RFC 8261), and no media
    /// actor: there is no audio pipeline behind it until a later re-offer adds one.
    DataOnly,
    /// The call is the **host** of a `join_leg`: its one leg and the lender's leg are one relay in
    /// a media actor registered under this call's id, which owns both legs' media (each keeps its own
    /// SRTP contexts, source gate and reply latch). The call stays in the registry as a one-legged
    /// call so the controller's view of it (`delete`, the summary, the events, the timeout) survives
    /// the join.
    Joined,
    /// The call is the **lender** of a `join_leg`: its one leg's media is carried by the host call's
    /// actor. The call keeps its dialog state, its endpoint, its ICE agent and its DTLS association,
    /// and has no media actor of its own while lent.
    Lent,
}

impl PipelineKind {
    /// Why this call's media path cannot be replicated to a standby, or `None` when it can.
    ///
    /// The HA snapshot record describes exactly one topology: a two-party call whose **far** (B) side
    /// may be secure. Everything else has state it has nowhere to put — the caller's own keying, a
    /// second secure leg, keys that came from a handshake rather than from SDP. `restore` has always
    /// rejected those, but it rejected them *at failover*, having accepted a `checkpoint` that looked
    /// like it worked; and because a secure **offerer** is recorded as a plain `Srtp` bridge, the
    /// rejection it eventually produced named a kind the call never was. Refusing here instead means
    /// the operator learns at checkpoint time, while they can still act on it, and the reason names
    /// the real obstacle. `restore`'s own checks stay as defence in depth.
    pub(super) fn checkpoint_refusal(self) -> Option<&'static str> {
        match self {
            Self::Passthrough | Self::Srtp | Self::Media | Self::SrtpMedia => None,
            Self::SrtpOfferer | Self::SrtpOffererMedia => Some(
                "a secure caller's own keying is not carried in the snapshot record, so a standby \
                 would resume the call with the caller demoted to plaintext",
            ),
            Self::SrtpTranscrypt | Self::SrtpTranscryptMedia => Some(
                "a secure↔secure (transcrypt) call has two secure legs and the snapshot record \
                 carries one",
            ),
            Self::Dtls
            | Self::DtlsMedia
            | Self::DtlsOfferer
            | Self::DtlsOffererMedia
            | Self::DtlsOffererTranscrypt
            | Self::DtlsOffererTranscryptMedia
            | Self::DtlsTranscrypt
            | Self::DtlsTranscryptMedia
            | Self::DtlsBothMedia
            | Self::DtlsBoth => Some(
                "a DTLS-SRTP call's keys come from the handshake rather than the SDP, so an \
                 established association cannot move to a standby",
            ),
            // Deliberately `None`: a WebSocket takeover has no far leg at all, so `to_snapshot`
            // yields nothing and the single-leg refusal declines it with a more specific reason
            // than this function could give.
            Self::Ws => None,
            Self::Seated => Some(
                "the call's leg is seated in a conference room, whose mixer state the snapshot \
                 record does not carry",
            ),
            Self::DataOnly => Some(
                "a data-only call's SCTP association and DTLS keys live in the handshake, not in \
                 the SDP, so an established association cannot move to a standby",
            ),
            Self::Joined => Some(
                "call-joined: the call's leg is joined with another call's leg in one relay, whose \
                 state the snapshot record does not carry; unjoin_leg first",
            ),
            Self::Lent => Some(
                "call-leg-lent: the call's leg is lent to another call's relay, whose state the \
                 snapshot record does not carry; unjoin_leg first",
            ),
        }
    }

    /// Whether the call's media runs through a crypto bridge, which relays SRTP without decoding it.
    /// Nothing that needs the decoded audio (a recording, a tee, a SIPREC fork, a DTMF block) has
    /// anything to attach to on such a call.
    pub(super) fn is_crypto_bridge(self) -> bool {
        matches!(
            self,
            Self::Srtp
                | Self::SrtpOfferer
                | Self::SrtpTranscrypt
                | Self::Dtls
                | Self::DtlsOfferer
                | Self::DtlsOffererTranscrypt
                | Self::DtlsTranscrypt
                | Self::DtlsBoth
        )
    }

    /// Whether the call's SDES party (or parties) is relayed by the SDES bridge
    /// ([`crate::srtp_bridge::SrtpBridge`]), which holds its key and follows the pair ICE selected. An
    /// SDES party that the DTLS bridge carries on its plain side (`DtlsOffererTranscrypt`,
    /// `DtlsTranscrypt`) is not.
    pub(super) fn bridges_sdes(self) -> bool {
        matches!(self, Self::Srtp | Self::SrtpOfferer | Self::SrtpTranscrypt)
    }

    /// Whether the call's media is decoded to PCM and re-encoded on its way through the engine — the
    /// complement of the payload leaving exactly as it arrived. The relay and the crypto bridges
    /// forward the payload verbatim (a bridge re-encrypts, it does not re-encode); the rest run a
    /// [`MediaCall`] actor over decoded samples.
    ///
    /// Used to refuse a call that asked for opaque relay (`fax_passthrough`) and then resolved to a
    /// pipeline that would requantize it.
    pub(super) fn decodes_audio(self) -> bool {
        self.is_transcode() || self == Self::Ws
    }

    /// Whether A↔B runs through a [`MediaCall`] actor that decodes what each party sends and
    /// re-encodes it for the other, so each party is presented its own codec. The one list every
    /// "is this call transcoded" decision reads — three copies of it had drifted, each missing the
    /// secure↔secure kind.
    pub(super) fn is_transcode(self) -> bool {
        matches!(
            self,
            Self::Media
                | Self::SrtpMedia
                | Self::DtlsMedia
                | Self::SrtpTranscryptMedia
                | Self::SrtpOffererMedia
                | Self::DtlsOffererMedia
                | Self::DtlsOffererTranscryptMedia
                | Self::DtlsTranscryptMedia
                | Self::DtlsBothMedia
        )
    }
}
