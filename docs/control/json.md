# Native JSON control protocol

siphon-rtp's native control interface is length-prefixed JSON over a persistent TCP
connection. SIPhon speaks it directly; anything else that can frame JSON can too. The wire
types live in the [`siphon-rtp-proto`](https://crates.io/crates/siphon-rtp-proto) crate,
shared by both ends, so the Rust types *are* the contract.

The daemon listens on `--control` (default `127.0.0.1:8080`). The verb set and session
keying (`call_id` / `from_tag` / `to_tag`) mirror the rtpengine NG semantics, only the
encoding differs. If you need the actual bencode wire format for an existing
Kamailio/OpenSIPS deployment, use the [NG front-end](ng.md) instead.

## Framing

Each frame is a big-endian `u32` byte length followed by a JSON body:

```
+----------------+----------------------------+
| length (4B BE) | JSON body (length bytes)   |
+----------------+----------------------------+
```

- Maximum frame size is 1 MiB. A length prefix beyond that is treated as corruption and
  the connection is closed.
- A write to a connection that makes no progress for 5 seconds (the peer has stopped reading)
  closes the connection; it is never resumed.
- Requests are processed in order per connection; connections are handled concurrently.
  One kind of request is the exception: a command that makes the engine dial a WebSocket server
  (`attach_ws_tee`, `attach_ws_bridge`, and `offer` / `answer` / `answer_local` / `reoffer` with
  a `ws_uri` or `ws_tee` profile) runs beside the connection's loop, because it takes as long as
  that server takes to answer, up to `--ws-connect-timeout-ms` (3 s by default). While it runs,
  requests for the **same call** wait behind it and are then served in the order they were sent;
  requests for any other call, and `ping`, `node_info`, `load`, `list` and `statistics`, are
  served at once. Its response is therefore the one response that may arrive after those of
  requests sent later: match responses on `id`, not on position.
- A request carries a numeric `id`; the matching response echoes it. Asynchronous events
  are server-initiated frames with no `id`.
- Commands are tagged on `"command"`, results on `"result"`, events on `"event"`, all in
  snake_case. Unknown event kinds must be tolerated by clients (the engine reserves the
  right to add more).

A request and its response:

```json
{"id": 1, "command": "ping"}
```

```json
{"id": 1, "result": "pong"}
```

## Authentication

Set `SIPHON_RTP_CONTROL_SECRET` in the daemon's environment to require a shared secret, or
point `--control-secret-file` (equivalently `SIPHON_RTP_CONTROL_SECRET_FILE`) at a file
holding it — the convention for a container whose secrets are generated at first start into
a volume. Surrounding whitespace, including the trailing newline every tool writes, is
trimmed. Setting both forms is a fatal startup error, and an empty file is refused rather
than read as "no secret".

When set, the first command on every connection must be:

```json
{"id": 0, "command": "authenticate", "token": "the-shared-secret"}
```

Any other command before a successful `authenticate` is answered
`{"result": "error", "reason": "authentication required"}`. The token comparison is
length-checked and constant-time. With no secret configured, connections start
authenticated; run that posture only on a trusted, private control network.

Two more per-connection guards apply regardless of auth:

- A token-bucket rate cap (`--max-control-rps`, default 5000 requests/second, 0 disables), per
  connection. A controller drives every call over one connection, so size it for the node's whole
  call rate (three requests per basic anchored call).
  A breach is answered `{"result": "error", "reason": "rate limit exceeded"}` before any
  work is done.
- Ownership: a call is private to the client that created it — the connection, unless it
  presented a `controller_id` (below). `query`, `delete`, `checkpoint`, and the
  media-control verbs on someone else's call answer as if the call did not exist, and `list`
  returns only your own calls. See [Security and NAT](../security-and-nat.md) for the threat
  model. A call anchored under a [scope](#call-scope) is the exception: every client that names
  the scope may act on it.

## Controller identity

`authenticate` carries an optional `controller_id` — the stable identity of the controller
*process*, not of the connection:

```json
{"id": 0, "command": "authenticate", "token": "the-shared-secret", "controller_id": "sbc-1"}
```

Present it and the engine resolves it to the same internal client identity on every
connection, so a reconnect re-attaches to the calls that identity already owns, to its event
stream and to its quota. Omit it and identity is the connection, which is the behaviour of
every client built before the field existed: those calls become unreachable the moment the
socket drops, `delete` answers `unknown call`, and their `call_summary` CDRs are lost.

Send `authenticate` **unconditionally** when a controller id is configured, including when
the engine has no secret — otherwise the id is never presented and the reconnect gets a fresh
identity. With no secret the `token` is ignored.

Derive the id from something that outlives both the connection and the process (a pod or host
name) and never mix in a boot epoch or a PID, which defeats the point. Rules:

- Claimed once per connection: re-presenting the same id is a no-op, a different one is
  refused. It cannot be claimed by a connection that has already created calls or joined a
  conference seat.
- The engine keeps an identity that has no connection for as long as it owns a call or a seat
  that joined a conference room (`conference_join`), so a reconnect can still `detach_x3` the
  seat and receives its events. It drops the identity once no connection is attached and none of
  those is left.
- At most 128 bytes and not empty.
- It is an identity claim, not a credential. Where a secret is configured the engine honours
  it only on a connection that presented the matching token; where none is configured any
  client can claim any id, exactly as any client can already reach the whole control plane.
- One live connection per identity. A second connection claiming an identity that is already
  attached takes it, and the older connection is closed. A real controller pool sharing one
  identity is not supported yet.

Ownership is unaffected: a stable identity does not widen `list` or `delete`, so a controller
still sees and deletes only its own calls, and a shared engine stays safe to enumerate.

## Call scope

A SIP proxy does not change the `Call-ID`, so every function that anchors media on one call path
names its engine call by the same id: a P-CSCF, a BGCF on breakout, an MRF playing an
announcement into the call. Each of those is its own pair of legs with its own offer/answer
state. To hold them on one engine, a frame may carry a `scope`, and the engine keys the call by
`(scope, call_id)`:

```json
{"id": 3, "scope": "bgcf", "command": "offer", "call_id": "7f9a2b1c@198.51.100.20", "from_tag": "a7c31f", "sdp": "..."}
```

`scope` is a top-level key of the frame, beside `id` and `command`, on **every** verb that names
a `call_id`. Two scopes of one `call_id` are two calls: separate ports, separate offer/answer
state, separate timers. Deleting one leaves the other relaying. Without the key the frame
addresses the unscoped call, exactly as it did before scopes existed, and the unscoped call is a
third call beside any scoped ones.

- **What a scope is.** A name the controller chooses: 1 to 64 bytes of ASCII letters, digits, `-`
  and `_`. Anything else is refused before any work (`scope is 65 bytes; the maximum is 64`,
  `scope may hold only ASCII letters, digits, '-' and '_'`), on every verb including `ping`. An
  empty string is the same as no scope.
- **One scope per function, not per instance.** Give every instance of a function the same
  scope (`pcscf` on both P-CSCF instances of a pair) and each other function its own (`bgcf`,
  `mrf`). An on-net call whose parties sit on two instances is then one call with two legs, as
  it is on a single instance: one instance sends the `offer`, the other the `answer`.
- **Who may act on a scoped call.** Every client that names its scope. That is what lets the
  second instance answer, re-offer or delete what the first one offered, and it is the one place
  ownership is relaxed. The client that created the call still owns it for the per-client quota
  and for `list`.
- **`list`** returns the calls the calling client created in the frame's scope: one scope per
  request, and the unscoped calls when the frame carries none. It never returns a call another
  client created, shared scope or not, because a controller deletes what it lists and does not
  recognise.
- **Events** for a scoped call carry the same top-level `scope` key, beside `event`, and
  `call_id` is the id the controller sent. An event for the unscoped call has no `scope` key.
  Every event of a call goes to the client that created it, whichever client sent the command
  behind it. The one exception is `play_finished`, which goes to the client that sent the
  `play_media` it completes.
- **`checkpoint` and `restore`.** A snapshot records the scope, and `restore` puts the call back
  under it whatever scope the restoring frame names. See
  [Scaling & HA](../scaling-and-ha.md#scopes-across-a-failover).
- **Names the engine derives** include the scope, so two scopes never write one file or share a
  stream id: a recording is `<call_id>.<scope>.pcap`, `<call_id>.<scope>-a.wav` and so on, a tee's
  default `stream_id` is `tee-<call_id>.<scope>` (a `stream_id` the controller names is used as given), a takeover bridge's `ws-<call_id>.<scope>`. The WebSocket
  `start` frame's `callId` and the HEP correlation id stay the plain `call_id`. In an error string
  the call reads `unknown call: <call_id> (scope <scope>)`.
- **Conference verbs take no scope.** A room is named by an id its controller chose, not by a
  `Call-ID`, so there is nothing to tell apart. A scope on a `conference_*` verb is refused
  rather than dropped; put the function in the `conference_id`.
- **A `call_id` may not contain U+001F** (the unit separator), scoped or not. No SIP `Call-ID`
  can (RFC 3261 section 25.1).

!!! warning "A scope is a name, not a credential"
    Any client that may speak to the control port may name any scope, and so reach every call
    in it. A scope separates functions that cooperate; it does not protect one from another.
    The engine has one shared secret for all controllers and no per-connection permissions, so
    restricting which scopes a connection may name would need per-controller credentials first:
    a secret per `controller_id`, with the allowed scopes listed beside it in the engine's
    configuration, checked where the frame's scope is validated. That is not built. Until it
    is, put functions that must not reach each other's calls on separate engines.

**Detecting support.** `node_info` lists `scope` in `features`. An engine without it reads a
scoped frame as an unscoped one, silently: two functions would then meet in one call. Check the
feature once per connection before relying on scopes.

In Rust the key is carried by `siphon_rtp_proto::Scoped<T>`, around `Request` on the way in and
around `Event` on the way out. `Request`, `Command` and `Event` are unchanged, and still decode a
frame that carries a scope, ignoring it.

## Request catalogue

### Session lifecycle

| Verb | Fields | Purpose |
|---|---|---|
| `offer` | `call_id`, `from_tag`, `sdp`, `profile`, optional `association` | SDP offer (A to B). Allocates media ports, rewrites the SDP (RFC 3264 offer/answer), returns the rewritten SDP. With an `association` the offerer is a WebRTC app whose [data-only call](#data-only-calls) already runs: its `sdp` is the app's session re-offer (`m=application` and a bundled `m=audio`), and the call rides that call's transport, see [A phone call on a data-only association](#a-phone-call-on-a-data-only-association). |
| `reoffer` | `call_id`, `from_tag`, `sdp`, `profile` | SDP re-offer (SIP re-INVITE, RFC 3264 §8) on a live call: renegotiate **on the existing media ports** instead of replacing the call. `from_tag` is the re-offering party's tag: the call's `from_tag` for A, its `to_tag` for B (only once B has answered; anything else is `unknown call`). The returned SDP is for the **other** party, so it presents the leg facing that party exactly as it last saw it — the far leg (as in the original offer) for a re-offer from A, the near leg (as in the answer) for one from B — including its ICE candidates, its SRTP keying, the `rtcp-mux` directive and, toward B, the profile's codec policy and `replace`. The profile's `received_from` replaces the re-offering party's stored hint; absent, the stored one is kept. A re-offer whose `a=ice-ufrag`/`a=ice-pwd` differ triggers an RFC 8445 §9 ICE restart while media keeps flowing. Refused: a re-offer that drops the negotiated codec, and one from B that drops the far leg's SRTP keying. A WebSocket tee and every answered SIPREC subscription on the call keep streaming across the renegotiation: the `answer` that completes it moves them onto the re-installed media path, the tee in the format and channel layout it announced (a tee that cannot follow is ended with `ws_tee_ended` reason `call_ended`). Owner-only. On a single-leg call (`answer_local` / `offer_local`) the returned SDP is the engine's own description and carries its `o=` with the version raised by one; on a relay it keeps the other party's. Where the call has no far leg and is not joined (`answer_local`, `offer_local`, a takeover), the engine answers as itself: its own DTLS fingerprint and the `a=setup` of the role its association runs (the association and its keys are kept, RFC 8842 §5.5), the complement of the offered direction (RFC 3264 §6.1), and a declined video section with none of the offerer's transport or keying lines. On a call served by the media pipeline a `sendonly`, `inactive` or zero-address (no ICE) caller is also sent no media until it resumes; a seat in a room has no such gate. Refused before anything changes: `reoffer-dtls-changed` for a re-offer of a DTLS-SRTP caller that carries another certificate fingerprint, swaps the DTLS roles or is plain RTP or SDES, and `reoffer-gate-undelivered` when the media pipeline could not take the new direction. |
| `answer` | `call_id`, `from_tag`, `to_tag`, `sdp`, `profile`, optional `association` | SDP answer (B to A). Completes negotiation, returns the rewritten SDP. A's answer to a `reoffer` from B is sent with the tags **reversed** (`from_tag` = B's, `to_tag` = A's); it is accepted only while that re-offer is outstanding, re-wires the media path against B's re-offer, and returns A's SDP presenting the far leg to B. Its `received_from` is A's. On a call made by `offer_local` it is the caller's answer to the engine's offer: see `offer_local`. On a call that rides an `association` the answer returned is the app's **session answer**: its sections in the order it offered them, the data channel as the data-only call answered it and the audio as the far party's answer made it. |
| `answer_local` | `call_id`, `from_tag`, `sdp`, `profile` | Single-leg UAS answer — the engine *is* the far side (IVR / echo / announcement). Picks one encodable codec from the offer, synthesises the RFC 3264 answer, and engages the transcoder now. The answer echoes none of the offerer's `a=ssrc`, `a=msid` or `a=extmap` lines (it names no SSRC of its own; a WebRTC peer receives it as an unsignalled stream). The answer carries the complement of the offer's direction (RFC 3264 §6.1: `sendonly` is answered `recvonly`, `recvonly` `sendonly`), and a caller that offered `sendonly` or `inactive` is sent no RTP at all (no idle comfort noise, no prompt), while its audio is decoded for a tee or a recording as usual: one stream of a SIPREC session (RFC 7866 §6) answered as its own call. It carries one audio stream: every other stream in the offer (`m=video`, `m=text`, `m=image`, `m=application`, a second `m=audio`) is declined with port 0 (RFC 3264 §6), except that `profile.video_relay: "anchor"` answers the caller's first live `m=video` on engine endpoints of its own (the caller's payload types, `fmtp` and `rtcp-fb` as offered, the complement direction with `sendrecv` staying `sendrecv`; see `video_relay`), and drops that video until a far party answers an `offer_far`. Anchored video needs a plain RTP caller: a secure (SDES, DTLS-SRTP), ICE or `ws_uri` caller with a live `m=video` is refused with `answer_local: video-needs-a-plain-caller`, because the caller's answer cannot change once sent. No `to_tag` (there is no far leg). **ICE:** a caller that offers ICE is answered with the engine's own credentials and host candidates and served on the leg, by the full agent under `--ice-full` and by the ICE-lite responder (`a=ice-lite` in the answer, RFC 8445 §2.5) otherwise, for a local pipeline and a `ws_uri` takeover alike. The leg sends nothing (no prompt, no comfort noise, no downlink) until a connectivity check validates a source (the selected pair under the full agent, the source of a nominating `USE-CANDIDATE` check under ICE-lite, RFC 8445 §7.3.1.5 and §12), then sends there and not to the signalled `c=`, and follows a later nomination or restart (§12.1.1); ingress is accepted only from that source. A DTLS-SRTP caller's handshake goes to it too. An ICE offer that carries no ICE credentials (`ice: force` on a plain offer) is declined on a local leg, which runs on the signalled address, and refused on a takeover with `ws-takeover-ice-unsupported`; `ice: remove` strips the caller's ICE on either. Repeated on the client's own single-leg call-id, it replaces that call on fresh ports (an in-dialog re-offer). On a call-id that has a far leg (a relay, or an offer awaiting its answer) it is refused with `answer_local: call-has-a-far-leg` and the call is untouched. The answer carries the engine's **own `o=`** (RFC 4566 §5.2): username `-`, a 63-bit `sess-id` the engine mints once per call, `sess-version` 1, and the engine's advertised address, never the caller's `o=` copied from the offer. A re-answer of the same `call_id`, and the answer to a `reoffer` on the call, keep the `sess-id` and raise the `sess-version` by exactly one (RFC 3264 §8); an `offer_local` call continues the session its offer opened. A relay (`offer` / `answer` between two parties) is unchanged: the far party's `o=` stays. **A data-only offer** (its only section is `m=application <port> UDP/DTLS/SCTP webrtc-datachannel`, RFC 8841) has no audio to answer: the engine terminates it itself on a call with data channels and no media, see [Data-only calls](#data-only-calls). |
| `offer_far` | `call_id`, `from_tag`, `profile` | Grow an `answer_local` call into a relay toward a far party, for an announcement played in early media before the callee is dialled. Binds a far leg and returns an SDP **offer** for it; the caller's leg, its answer and the local pipeline are untouched (a prompt keeps playing). The offer leads with the codec the caller was answered with, then the caller's other offered codecs the engine can transcode it to, then the profile's `codec-transcode-X` additions, then telephone-event; the other codec flags apply as on `offer`. An `answer` with the far party's `to_tag` then stops the local pipeline, relays the two legs (transcoding when the far party picked another codec), and returns the caller's original `answer_local` SDP **byte for byte**, since the caller already holds it (RFC 3261 §13.2.1, RFC 3264 §8). That `answer` is refused, leaving the far leg offered and the prompt running, when the far party picks a codec the offer did not list (`codec-not-offered`). A far party that numbers the caller's codec or its telephone-event differently is not refused: the relay carries each party's packets on the number the other expects (RFC 3264 §8.3.2; the call is held in the userspace relay while the numbers differ), and `profile.receiver_formats` on `offer_far` presents the far party the numbers it has already agreed. A `delete` with a `to_tag` drops the far leg and puts the caller back on the local pipeline, for another prompt or another `offer_far`. Refused on a call that is not a plain `answer_local` call (`not-a-local-answer`, including a `ws_uri` takeover), on an SRTP or ICE caller (`near-leg-not-plain`), and while a far leg already exists (`far-leg-exists`). While the far leg waits for its answer, `reoffer` (`far-offer-pending`) and `checkpoint` are refused. |
| `offer_local` | `call_id`, `from_tag`, `profile` | Single-leg UAS **offer**: the engine makes its own SDP offer for a call whose INVITE carried no SDP (a delayed offer, RFC 3261 §13.2.1), to be answered by the controller itself (a voice bot, a prompt, a menu, voicemail, a recording). It binds the one leg toward the caller and returns the engine's offer SDP, which the controller puts in its 2xx. The offer is one audio stream (no video, a text or fax stream is not offered) on the engine's media address: every codec this build can both encode and decode, widest band first (Opus, AMR-WB, G.722, AMR, PCMU, PCMA, G.729, G.726, GSM where built), edited by the profile's codec flags (`codec-strip`, `codec-mask`, `codec-except`, `codec-offer`, `codec-transcode`) with the rules `answer_local` applies to an offer's codecs, then telephone-event (RFC 4733). The profile picks the security: `transport_protocol` `RTP/AVP` (default) is plain RTP, `RTP/SAVP` is SDES-SRTP (RFC 4568: one `a=crypto` line, tag 1, `AES_CM_128_HMAC_SHA1_80`, a fresh key), `UDP/TLS/RTP/SAVPF` is DTLS-SRTP (RFC 5763 / RFC 8842: the engine's fingerprint, `a=setup:actpass` unless `dtls` pins `active` or `passive`, an `a=tls-id`; `dtls: off` downgrades it to plain), and `ice: force` runs ICE (RFC 8839: credentials, the gathered candidates, `a=end-of-candidates`, **not** ice-lite) as the controlling agent (RFC 8445 §6.1.1: the offerer controls). ICE needs the full agent (`--ice-full`) and is refused with `ice-unsupported` otherwise (there is no ice-lite posture for a one-legged call); it multiplexes RTCP, and a `rtcp-mux` directive that refuses that is refused with `ice-needs-rtcp-mux`. RTCP is offered on its own port (`a=rtcp`) by default. `rtcp_mux: offer` offers `a=rtcp-mux` with that separate port still advertised as the fallback (RFC 5761 §5.1.1): an answer that declines multiplexing is accepted and RTCP runs on its port, and an answer that accepts it frees the fallback port. `rtcp_mux: require` offers one multiplexed port and says so with `a=rtcp-mux-only` (RFC 8858), and an answer that declines is refused (`rtcp-mux-not-accepted`). A DTLS or ICE leg **requires** multiplexing by default. Refused: a call-id that already names a call (`call-exists`; the verb never replaces one, delete it first), `fax_passthrough`, `video_relay: anchor` (`video-not-supported`: video is out of scope for this verb), and a profile that leaves no codec (`no-offerable-codec`). `ws_uri` and `ws_tee` in the profile are applied when the answer arrives. Until then the call is **pending**: nothing is sent toward the caller and nothing received is forwarded or latched (there is no signalled peer to gate on, and the engine never forwards into the void), and the only verbs it answers are `answer`, `delete`, `query`, `attach_x3` and `detach_x3`; every other verb that names the call is refused with `offer-local-pending`, and `checkpoint` is refused (nothing is negotiated yet to replicate; offer the call again on a standby). An interception attached at the offer is accepted and delivers from the answer on. A pending call that never gets its answer is reaped by the setup timeout like any call that carried no media. A profile with `transport_protocol: "UDP/DTLS/SCTP"` offers a **data channel only** (no audio): see [Data-only calls](#data-only-calls). |
| `answer` on an `offer_local` call | `call_id`, `from_tag`, `to_tag`, `sdp`, `profile` | The caller's answer, from the ACK: `from_tag` is the caller's tag (the one `offer_local` was called with), `to_tag` the one the controller put in its 2xx. The `to_tag` is recorded and echoed in the result; it selects no leg, the call stays one-legged. The answer must pick from the offered formats (RFC 3264 §6.1): the first answered format that was offered is the codec, matched by encoding name, clock rate and channels and not by payload number, so a renumbered dynamic format (and a renumbered `telephone-event`) is accepted: the caller is received on the payload types of the **offer** and sent to on those of the **answer**. The single-leg media pipeline holds one decoder, so when the answer lists several formats only the first is decoded there: audio on another payload type is refused and counted, never fed to the wrong decoder (a stated limitation of RFC 3264 §6.1, which lets the caller send any answered format; answer with one format to avoid it). A `ws_uri` takeover decodes **every** answered format the offer carried and the engine can decode at the same rate, channel count and packetization as the first (G.711 PCMU and PCMA, for one), each by its own decoder built when the bridge is stood up; a format that cannot share that PCM shape, and any payload type the answer never settled, is refused and counted as `payload_type`. The downlink is always the first answered format. (A telephone-event on the offered event payload type is not audio: it is not refused, and on a `ws_uri` takeover it is never decoded but reported to the server once per press as a `dtmf` control message, `{"type": "dtmf", "data": {"streamId", "digit", "track": "inbound", "durationMs"}}`, timed by the event stream's own clock; a press whose End packets are all lost is still reported, once the next event starts, audio resumes or 500 ms pass without an update). `offer_far` on such a call carries the renumbering: the caller is relayed on the numbers of the engine's offer (what it sends) and of its answer (what it is sent), and the far party on its own. It is refused only when the answer listed several formats (`several-formats-answered`): the caller may send any of them, and a relay would forward the others unchanged. `answer_local` answers on the numbers of the caller's offer, so `receiver_formats` has nothing to renumber there and is ignored. The separate RTCP port an unmultiplexed offer (or `rtcp_mux: offer` with a declining answer) leaves the call is not processed, exactly as for an `answer_local` caller that offered its own RTCP port: it is an existing single-leg limitation, and datagrams on it are counted as dropped. A **refused answer is a `CmdResult::Error` that leaves the call allocated and pending**, since an ACK cannot be answered with a 488; the controller deletes the call. The reason leads with a stable token after `answer:`: `answer-sdp-invalid`, `answer-rejected` (port 0), `codec-not-offered`, `security-mismatch` (the answer's transport is not the offered one), `sdes-no-acceptable-crypto` (no `a=crypto` naming the offered tag and suite), `dtls-fingerprint-missing`, `dtls-setup-invalid` (`a=setup` missing or not answering the offered role: RFC 5763 §5 wants `active` or `passive`), `ice-no-candidates`, `rtcp-mux-not-accepted` (the offer required multiplexing and the answer did not), `rtcp-mux-not-offered`, `offer-local-superseded` (the call was deleted and offered again while the answer was being checked; the replacement is left pending), `address-family-mismatch`; `from_tag mismatch` leaves it pending too. A valid answer engages the call exactly as `answer_local` does: the engine's single-leg pipeline (`play_media`, `echo`, recording, X3 single-leg taps, `answer_local` as the in-dialog re-answer, `offer_far` on a plain RTP caller, `delete`), or the WebSocket takeover when the offer's profile has `ws_uri` (an answer of `sendonly` or `inactive` is sent no downlink at all, comfort idle included, RFC 3264 §6.1, and the downlink follows the caller's direction across a later hold or resume, in a `reoffer`, the answer to one or a re-pointed bridge: for every takeover, `answer_local`, `offer` and `attach_ws_bridge` included), which is dialled **now** and not at the offer because the bridge's wire format is the codec the answer chose (a dial failure fails the answer and ends the call, as for `answer_local`). The keying comes from the answer: SDES encrypts with the engine's offered key and decrypts with the answer's key; DTLS takes its role from the answer's `a=setup` (`active` makes the engine the DTLS server, `passive` the client) and verifies the answer's fingerprint; ICE starts the agent with the answer's credentials and candidates (an answer without ICE attributes means ICE is not used, RFC 8839 §5.1, and the leg runs on the signalled address; one whose `c=` matches none of its candidates was rewritten in transit, §5.3, and does the same). From the answer on the call is reaped like an `answer_local` one: its media timeout runs from the moment of the answer, not the setup ceiling that ran from the offer. The latch is gated on the answer's signalled address like every other leg: only that source (or its subnet under `subnet-source`, or any under `symmetric`) is accepted, and nothing is sent before ICE or DTLS has keyed the path. The result is the engine's own offer SDP, **unchanged**, with the `to_tag`. A second `answer` is refused (`offer-local-already-answered`, naming the first `to_tag`). A completing answer whose offer had a `ws_uri` or `ws_tee` runs as a task of its own on the control connection, like any command that dials. `node_info` lists `offer_local`. |
| `ice_candidate` | `call_id`, `from_tag`, `to_tag?`, `candidates`, `end_of_candidates?` | A trickled ICE candidate from a peer (RFC 8838), arriving after its offer/answer. Each `a=candidate:` line is paired and checked as a triggered check. `to_tag` absent ⇒ near (offerer) leg, present ⇒ far (answerer) leg. Owner-only; requires `--ice-full`. |
| `delete` | `call_id`, `from_tag`, `to_tag?` | Tear down the session. With a `to_tag` on a call grown by `offer_far`, drop only the far leg and return the caller to the local pipeline (a `to_tag` other than the one the far party answered with is refused); on any other call the `to_tag` changes nothing. |
| `query` | `call_id`, `from_tag`, `to_tag?` | Session statistics: `packets_in/out`, `bytes_in/out`, `packets_lost`. |

The `profile` object is the JSON twin of rtpengine's flag set. Most fields change behaviour; `ice`
and `dtls` override the SDP-derived ICE/DTLS posture on `offer` (below); `direction` selects the
per-leg media interface (below).

| `profile` field | Type | Meaning |
|---|---|---|
| `transport_protocol` | string | Far-leg transport, e.g. `RTP/AVP`, `RTP/SAVP` (SDES-SRTP, RFC 4568), `UDP/TLS/RTP/SAVPF` (DTLS-SRTP, RFC 5764). Naming `RTP/SAVP` on an `offer` whose caller is *also* SDES-SRTP anchors a **transcrypt**: the engine advertises its own key to each party and re-encrypts every datagram from one party's key to the other's, so neither key reaches the other side. The payload is not decoded, so any codec crosses — but nothing that needs the decoded audio (`record_call`, `noise_suppression`, `echo_cancellation`, `beep_detection`) can run on such a call, and asking for one is refused on the `answer` (`secure-offerer-unsupported`), as is a codec mismatch. `checkpoint` is refused for a transcrypt call (the snapshot record holds one secure leg, the call has two); the call itself is unaffected. Naming a **DTLS** far leg (`UDP/TLS/RTP/SAVPF`) for an SDES caller anchors the mirror transcrypt: the engine answers the caller's key with its own and offers the callee DTLS-SRTP with its own `a=fingerprint`, terminating the callee's association (RFC 4568 toward RFC 5764), so no keying reaches the other side. The caller's separate RTCP port is carried, and an `answer` that needs the decoded audio is transcoded. Bundled video on such a call is declined (`video_declined`), and an `answer` that would move a live transcrypt between the bridge and its transcode twin is refused (`secure-transcrypt-renegotiation-unsupported`). An `answer` for a call held on the decoding actor is refused `secure-release-in-progress` while the call is being handed back to its bridge (retry once that has finished), and a DTLS re-handshake whose hand-back fails is refused `secure-release-failed` (the new association is not installed; retry, or detach first). |
| `ice` | string | Override the SDP-derived ICE posture on the far offer (RFC 8445 / RFC 8839 §5). `force` (and `force-relay`) advertise engine ICE (ICE-lite, or the full agent without `a=ice-lite` under `--ice-full`) even when the offer carried no ICE (the far leg only: a caller that offered no ICE is answered without it and its leg stays on the signalled-source gate, since it never sends a check); `remove` applies to the far leg only: the offer to the answerer carries no ICE (the offerer's is stripped and none of ours is advertised), the far leg is never armed with ICE whatever the answerer's SDP carries, and a re-offer from A keeps presenting it without ICE. An ICE offerer still gets the engine's ICE-lite (`a=ice-ufrag`/`a=ice-pwd`/candidates) in its answer, since without it the offerer cannot use ICE (RFC 8839 §4.2.5). The exception is a `ws_uri` takeover, which runs no ICE agent on `offer`/`answer`: there `remove` drops ICE from the offerer's leg too. Unset ⇒ mirror the offer. `force-relay` is treated as `force` (the relay-only restriction is not honored). The engine advertises its host candidate, a server-reflexive candidate when `--stun-server` answers, and — when a TURN server is configured for the engine to allocate against (`--turn-client`, with `--ice-full`) — a relayed candidate; a plain `force` leg offers the same set. |
| `dtls` | string | On `offer`, override the DTLS-SRTP posture of a secure (`UDP/TLS/RTP/SAVP[F]`) far leg: `off` downgrades it to plaintext `RTP/AVP` (strips `a=fingerprint`/`a=setup`); `passive` / `active` / `actpass` set the offerer `a=setup` role (RFC 4145 §4 / RFC 5763 §5) instead of the default `actpass`. On an `offer` *from* a DTLS-SRTP caller, `off` (like a `transport_protocol` without `SAVP`) asks for a plaintext far leg, and the engine terminates the caller's DTLS: it answers the caller with its own `a=fingerprint`, an `a=setup` from the RFC 4145 §4.1 answer table, and an `a=tls-id` only when the offer carried one (RFC 8842 §5.3). An SDES far leg (`transport_protocol: RTP/SAVP`) keeps the caller's DTLS terminated and keys the callee with the engine's own `a=crypto` (a DTLS-to-SDES transcrypt, RFC 5764 toward RFC 4568, offered no keying of the caller's); a DTLS far leg (`transport_protocol: UDP/TLS/RTP/SAVPF`, and the default when neither `transport_protocol` nor `dtls` is given) terminates the caller's and the callee's DTLS each on its own association under the engine's one certificate (RFC 5764, RFC 8842), media opening once both handshakes are done and re-keyed between the two associations without decoding unless the answer needs the decoded audio (an answer that would switch a live call between the two is refused, `secure-dtls-both-renegotiation-unsupported`); such a call can be split (`attach_ws_split`) and either party seated (`conference_seat`), each keeping its own association (on the bridge the call moves into the media pipeline first, both associations kept), and it declines bundled video; a caller without `a=rtcp-mux` is refused (`secure-offerer-unsupported`), and an `answer` needing the decoded audio is transcoded, the handshake keying the media pipeline; a caller without `a=fingerprint` is refused as `secure-offerer-unkeyable`. The callee is offered `a=rtcp-mux` together with a separate RTCP port, which its `answer` keeps if it declines multiplexing and frees if it multiplexes. On the `answer` to such a caller, `passive` makes the engine `passive` where the offer left the role open (`actpass`); otherwise it answers `active` to `actpass`. Elsewhere the field is a no-op. |
| `replace` | string list | SDP fields to rewrite, e.g. `["origin"]`. On `answer_local` the origin is always the engine's, so `origin` is accepted and changes nothing there. |
| `address_family` | string | `IP4` \| `IP6` for the far leg's engine endpoints (v4/v6 interworking). |
| `flags` | string list | Behavioral flags plus the codec directives (`codec-transcode-X`, `codec-mask-X`, `codec-strip-X`, `codec-offer-X`, `codec-except-X`, `ptime=N`, ...). `symmetric` accepts media from any source and latches the first stream (a NATed peer whose signalled address is unusable). `asymmetric` (rtpengine's flag) is the opposite, and applies to the leg of the party whose profile carries it: that leg never learns a source from media, the other leg of the call keeps its normal latch. The engine sends only to the signalled address (the `received-from` hint included), a re-offer moves it at once, and a stray from another port can never take the reply direction; the source gate (the signalled IP, or its subnet under `subnet-source`) and the SRTP authentication still apply. It is for a hop between two engines with no NAT (flag only the hop leg), since a NATed peer behind an `asymmetric` leg gets no media (no symmetric RTP, RFC 4961). Which profile flags which leg: `offer`, `offer_local` and `answer_local` the offerer's leg; `answer` the answerer's leg; a re-offer the leg of the party sending it; `offer_far` the far leg. A leg is sticky: once flagged it stays so across later re-offers and answers, even when that party's profile omits the flag, and checkpoint/restore keeps the split. A leg is flagged when it is created (the offerer's on `offer`, the answerer's on its first `answer`); `asymmetric` on a leg that already learns is refused with `asymmetric-after-setup`. `asymmetric` and `symmetric` on one profile (any verb that carries a profile), or `symmetric` on a profile of a flagged leg, is refused with `asymmetric-conflicts-with-symmetric`. A subscription (`subscribe_request`) is send-only and installs no ingress leg, so the flag changes nothing there beyond that check. Datagrams from the signalled IP on any port are still relayed, they just never move the reply. On an ICE leg it changes nothing (ICE already decides the transport). |
| `direction` | string list | Named-interface selection (rtpengine-style). Two interface names: the first for the caller-facing (A / near) leg, the second for the callee-facing (B / far) leg — so an inbound leg lands on `internal` and the outbound leg on `external`. Each interface has a bind IP and an advertised (public) IP (see the daemon `[[interface]]` config). An absent or unknown name falls back to the default interface (logged). With no `[[interface]]` configured, both legs use the single synthesised `default` interface. |
| `record_call`, `record_path` | bool, string | Record this call from the answer on, one mono WAV per party at that party's decoded rate; `record_path` is the output **directory**. What the offerer (leg A) sent goes to `<call_id>-a.wav`, what the answerer (leg B) sent to `<call_id>-b.wav`. Each is streamed to disk as `<name>.partial` while the call runs and renamed into place when it ends, and each ends with its own `recording_finished` (`recording_id` `<call_id>-a` / `<call_id>-b`, sent after the rename), including `reason: no_audio` with no `path` for a party that never sent audio (no file is kept for it). The streams follow a re-offer and its answer, codec changes included, so a call has one file per party however often it is renegotiated; a later answer neither restarts nor stops them, and `stop_recording` with the id ends one early. Recording needs the decoded audio, so naming it forces the call onto the media path even where the two legs share a codec and would otherwise have been relayed or crypto-bridged — including on a secure leg, where the engine decrypts, records and re-encrypts. |
| `noise_suppression` | bool | Single-channel noise suppression on this leg's decoded ingress before it is transcoded/relayed (and captured by recording/forks). Engaged only on a userspace-transcoded leg whose codec is 8 or 16 kHz; inert on an in-kernel passthrough or a 48 kHz codec. Setting it forces a same-codec call off the in-kernel fast path onto the media slow path (like `record_call`). Native extension; not set over NG. |
| `echo_cancellation` | bool | Acoustic/line echo cancellation on this leg's send path, using the audio played *toward* that party as the far-end reference (on a WebSocket voice-AI bridge, the AI downlink cancels the phone's echo of the AI). Runs at the codec's native 8 or 16 kHz; a codec at another rate passes through uncancelled. Wired on transcode and WebSocket-bridge legs, **not** on SRTP/DTLS-secured legs. Setting it promotes a same-codec plaintext call to the userspace pipeline. Native extension; not set over NG. |
| `echo_delay_search_ms` | int | How far from the reference the echo canceller looks for the returning echo — the GCC-PHAT bulk-delay search window. Unset ⇒ 256 ms. This is **not** an acoustic loudspeaker→mic delay: the reference is what the engine sent *toward* a party and the echo arrives on that party's uplink, so the whole media path is in the loop twice with the acoustic reflection between. A LAN softphone returns inside tens of ms; a handset behind a mobile network and a PSTN carrier is conventionally 100–200 ms *each way* first. **An echo outside the window is not found**: the estimator commits only a peak that stands clear of the correlation floor and passes the leg through uncancelled until it has one, so a too-narrow window looks exactly like a line with no echo. Watch `siphon_rtp_aec_delay_weak_locks_total` and the `siphon_rtp::media` log target. Range 16–1000 ms as a search window, and the same 16–1000 ms when `echo_long_tail` reads it as a tail instead — two separate bounds that happen to coincide, so validate against the reading you are asking for; outside the applicable one the offer/answer is rejected, and a value the negotiated rate cannot express is clamped down with a warning rather than dropping the canceller. Widening is not free — crossing 256 ms at a 16 kHz rate doubles the estimator's per-leg memory and its time to first lock (1.5 s → 3.1 s of far-end speech). Inert without `echo_cancellation`. Native extension; not set over NG. |
| `echo_long_tail` | bool | Span the echo path with the adaptive filter itself instead of estimating a bulk delay first. The two postures differ in **how they fail**: estimation is cheap and exact when it works, but commits the tallest correlation peak inside its window whatever that peak is, so an echo beyond the window leaves the filter adapting against a reference that is not the echo — cancelling nothing while looking healthy. A long tail makes no alignment decision, so it has nothing to get wrong; it is simply slower to converge and more expensive per frame (~6× the canceller's per-frame cost at a 512 ms tail and ~11.5× at the 1 s ceiling, because the MDF runs its gradient constraint's transform pair inside the per-partition loop; once a caller has frozen the foreground the second filter runs too, about 1.7× on top as the mean over a call with a caller one second in eight, ~1.8× while both filters adapt, so at 16 kHz the ceiling is ~1.2 ms per 20 ms frame on average and ~1.3 ms (~6.5 % of a core) sustained, per call, with per-leg state going 303 KiB → 552 KiB). With this set, `echo_delay_search_ms` names the **tail length**, accepted range 16–1000 ms — a duration both media rates can serve. It was 16–512 until 512 ms proved short of a relayed echo path at 16 kHz: the tap cap is a *sample* count, so a ceiling derived from it is worth half as many milliseconds at the wideband rate, on exactly the leg most likely to need the reach. Such a leg has no estimator and therefore emits **no delay-lock, weak-lock or never-locked reporting** — the build line names the mode instead. Inert without `echo_cancellation`; setting it without one fails the offer/answer. Native extension; not set over NG. |
| `echo_residual_suppression` | bool | Chain the residual-echo suppressor after the linear canceller — a frequency-selective post-filter on what cancellation leaves behind. Even a well-aligned canceller leaves residual, and a nonlinear endpoint (a re-encoding mobile leg, a speakerphone) leaves a lot; this is proportional and per-band, unlike the blanket half-duplex an application can implement without a reference signal. Opt-in because it costs **latency**: one WOLA window (~32 ms) on top of the MDF's ~16 ms block delay, which is material on a turn-taking voice-AI bridge. 8/16 kHz only; at any other rate it is logged and the linear canceller runs without it rather than the leg losing echo cancellation. Inert without `echo_cancellation`; setting it without one fails the offer/answer. Native extension; not set over NG. |
| `beep_detection` | bool | Watch this call's decoded ingress audio for the short single tone an answering machine plays before it records (the "voicemail beep"), and report it as a `beep_detected` event — the media half of answering-machine detection. Armed on **both** legs of the call; the event's `from_tag` names the leg the tone was heard on. Needs decoded audio, so setting it promotes a same-codec plaintext call to the userspace media pipeline (like `noise_suppression`); inert on a codec whose native rate is neither 8 nor 16 kHz. Fires **once** per leg per call — no mid-call re-arm. See [Answering-machine (beep) detection](#answering-machine-beep-detection). Native extension; not set over NG. |
| `beep_cadence_guard_ms` | int | How long the beep detector waits after a candidate tone to rule out a repeat — the discriminator that keeps a cadenced ringback / busy / congestion / special-information tone from reading as a record tone, and therefore also the detection latency. Unset ⇒ 4500 ms. Inert without `beep_detection`. |
| `fax_detection` | bool | Listen for a fax machine on a call the engine terminates (`answer_local`, `offer_local`) and report its tone as a `fax_detected` event: CNG, the calling tone (T.30 §4.2, 1100 Hz), or CED, the answer tone (T.30 §4.1.1, 2100 Hz; ANSam as well). It listens to the far party's decoded audio, also while a prompt plays toward it or the call is recorded, and reports each tone once. Set on `answer_local`, or on `offer_local` or the `answer` that completes it. Inert on a codec whose native rate is neither 8 nor 16 kHz. Refused on a relayed `offer`/`answer` (`fax-detection-needs-a-local-call`) and on a `ws_uri` takeover (`fax-detection-needs-the-engine-pipeline`), whose audio the engine does not decode. See [Fax](#fax). Native extension; not set over NG. |
| `fax_passthrough` | bool | Pin this call to opaque relay: the engine forwards the payload it receives byte for byte and refuses anything that would decode it. Set it on a call carrying T.30 fax, whether as G.711 passthrough or alongside a relayed T.38 stream. A fax is a modem signal, not speech — noise suppression and echo cancellation subtract from the waveform, loss concealment invents samples the far modem reads as data, and a codec cycle requantizes it. **A µ-law ↔ A-law transcode is enough**, which is the trap this closes: a transcode is never asked for, it is derived from the two legs' codecs, so a G.711µ caller and a G.711A callee silently take the media slow path. It is an assertion, so it fails loudly rather than downgrading quietly. Combined with `noise_suppression`, `echo_cancellation`, `beep_detection`, `record_call` or `ws_uri` the offer/answer is **rejected** (`fax-passthrough-needs-decoded-audio`); so is a `codec-transcode-` / `codec-mask-` / `codec-consume-` / `codec-strip-` / `codec-offer-` directive in `flags`, and an answer whose codec does not match the offer's (`fax-passthrough-would-transcode`). Mid-call, `play_media`, `echo`, a `wav` `start_recording` and a WebSocket tee are refused for as long as the call lives; the verbs that promote for verbatim relay only — `pcap` `start_recording`, `block_dtmf`, X3 interception — are unaffected, because they never decode. It adds no processing of its own: a same-codec relay already forwards opaquely, so on a correctly configured fax call this changes nothing except what the engine will agree to do next. Carried in the HA checkpoint, so a restored call keeps the pin. Native extension; not set over NG. |
| `capture` | object | Capture the call to the node's pcap spool from its first packet: `{name, payload?, coverage?}`. `name` is the controller's key for the capture (letters, digits, `.`, `_`, `-`; anything else is refused) and becomes `<name>.<node_id>.media.pcap` in the spool. Both hops are always written: what the engine received from a party and what it sent onward (after any transcode, RTCP translation and before SRTP protection), each with its own source and destination, so a file is about twice the size of an ingress-only one. `coverage` is `leg` (default) or `call`. `leg` captures one party's media both ways, ingress from that party and the engine's egress to it, into a file named by that leg: on `offer` / `offer_local` it is the offerer's leg, on `answer` / `answer_local` the answerer's, so a B2BUA names each leg and gets one file per leg. `call` writes everything of the call into one file (what a proxied call wants). Two captures on the same party, or a `call` one over any other, are refused unless identical. `payload` sets what each kind keeps, `header_only` or `full`: `audio` (default `header_only`), `dtmf` and `text` (default `full`); RTCP is always whole. Taken on `offer`, `answer`, `answer_local`, `offer_local` and `reoffer`; the capture starts once the call has its media path (at the answer for a two-party call). Refused, before anything is allocated, on a node with no `pcap_spool_dir` and for `audio: full` on a node whose `pcap_audio_max` is `header_only`; also refused on `offer_far`, `attach_ws_bridge` and a data-only `offer_local` / `answer_local` / re-offer (`data-only-no-media`) (use `start_capture` on the call). `node_info` lists `pcap_capture` on a node with a spool, and `pcap_capture_audio_full` where `pcap_audio_max` allows full audio: a controller that checks them never offers a capture the node refuses. Native extension; not set over NG. |
| `ws_uri` | string | Attach leg A to an external WebSocket media server (`ws://` or `wss://`; `wss://` on ring/rustls with webpki-roots trust). A native extension; not available over NG. |

| `ws_uri` | string | Attach leg A to an external WebSocket media server (`ws://` or `wss://`; `wss://` on ring/rustls with webpki-roots trust). A native extension; not available over NG. On a **secure** (`RTP/SAVP` + `a=crypto`, or `UDP/TLS/RTP/SAVPF`) or **ICE** offerer this is supported on `answer_local` only, and refused at offer time on `offer`/`answer` with a leading reason token — see the [voice-AI cookbook](../cookbook/voice-ai.md#which-callers-a-takeover-supports) for the full matrix. |
| `ws_vad`, `ws_barge_in` | bool | Voice-AI turn-taking on the `ws_uri` bridge. `ws_vad` runs a local energy-VAD on the uplink and emits `speech_started` / `speech_stopped` WS control frames on the caller's speech edges (turn boundaries without a server-side VAD). `ws_barge_in` additionally flushes the queued downlink playout in the same tick when the caller starts speaking (no server round-trip); it implies `ws_vad`. Both inert without `ws_uri`. |
| `ws_sample_rate` | int | L16 wire sample rate in Hz for the `ws_uri` takeover bridge, independent of the leg's codec rate and applied in **both** directions (uplink is resampled leg→wire, downlink wire→leg before re-encoding). Also the domain the uplink noise suppressor / echo canceller run in; they engage only at 8/16 kHz, so another rate leaves them off without changing the wire rate. Must be a multiple of 1000 within 8000–48000, else the offer/answer is rejected (never clamped). Unset ⇒ the leg codec's own PCM rate, no conversion. Inert without `ws_uri`. |
| `ws_vad_threshold`, `ws_vad_hangover_ms` | int, int | Tune the WS uplink VAD: mean-square energy threshold (`None` ≈ 1_000_000; higher is less sensitive) and trailing hangover in ms before `speech_stopped` fires (`None` ≈ 200 ms). Only meaningful with `ws_vad` / `ws_barge_in`. |

| `ws_vad`, `ws_barge_in` | bool | Voice-AI turn-taking on the `ws_uri` bridge. `ws_vad` runs a local VAD on the uplink (which detector is `ws_vad_engine`, below) and emits `speech_started` / `speech_stopped` WS control frames on the caller's speech edges (turn boundaries without a server-side VAD). `ws_barge_in` additionally flushes the queued downlink playout in the same tick when the caller starts speaking (no server round-trip); it implies `ws_vad`. Both inert without `ws_uri`. |
| `ws_vad_threshold`, `ws_vad_hangover_ms` | int, int | Tune the WS uplink **energy** VAD: mean-square energy threshold (`None` ≈ 1_000_000; higher is less sensitive) and trailing hangover in ms before `speech_stopped` fires (`None` ≈ 200 ms). Only meaningful with `ws_vad` / `ws_barge_in`, and only with `ws_vad_engine: "energy"`. |
| `ws_vad_engine` | string | Which detector the WS uplink VAD runs: `energy` (default — a mean-square threshold with hangover) or `neural` (an embedded speech classifier that does not fire on breathing, hum or fan noise). See [Turn-taking, barge-in, and echo control](../cookbook/voice-ai.md#turn-taking-barge-in-and-echo-control). Only meaningful with `ws_vad` / `ws_barge_in`; an unbuildable selection fails the offer rather than downgrading. The detector runs in the **wire**-rate domain (`ws_sample_rate`), the same domain as the noise suppressor and echo canceller, because the rate conversion happens before the frame reaches them. |
| `ws_vad_min_speech_ms` | int | **Leading** minimum-speech run: how long the uplink must read as speech *continuously* before `speech_started` (and barge-in) fires. Unset ⇒ no leading requirement, i.e. the edge fires on the first speech frame. Rounded up to whole ptime frames and added directly to turn-start latency; 60–120 ms is the useful range. Works with either detector. |
| `received_from` | IP string | The real post-NAT source IP the SIP proxy saw. Tightens the ingress source gate (anti-RTPBleed, see [Security and NAT](../security-and-nat.md)). On `conference_join` it gates the seat and aims the mix, as below; a `conference_answer` carries it as its own `received_from` field. |
| `sip_call_id` | string | The SIP `Call-ID` of this leg's dialog: on the offer (or `answer_local`) for the offerer's leg, on the answer for the answerer's. It is the correlation id of every HEP capture exported for the leg, so a collector files its RTCP under the call's signalling. Visible ASCII, at most 256 bytes. Unset, the leg is correlated by `call_id`. |
| `turn_tag` | string | Binds the TURN credential of this call's WebRTC party to this call (RFC 8656 §21). 1 to 64 bytes of `[A-Za-z0-9._~-]`. Under the built-in TURN server's default `own-media` peer policy a valid credential reaches **every** live media endpoint of the node, and a browser holds its credential by construction, so a credential handed out for call A could relay into call B. Name the call here and mint the browser's coturn REST credential with the id `tag.<turn_tag>`, i.e. username `<unix-expiry>:tag.<turn_tag>` (the HMAC covers the whole username, so the id cannot be forged). The `tag.` prefix is what marks the credential: an allocation made with it is call-bound **for life, whenever it allocates** (a browser gathers before it offers, so it may allocate before the call exists), and reaches nothing until a call registers the tag, then that call's media endpoints only, in both directions, and nothing again once the call ends (see [Security and NAT](../security-and-nat.md#turn-bound-to-one-call)). Any other id (a node name, none) keeps the node-wide behaviour. Mint at any time. Honoured on `offer`, `answer`, `reoffer`, `answer_local`, `offer_local` and `offer_far`; the same tag on the offer and the answer of one call is expected, and the endpoints it covers follow the call as legs are added or dropped. One tag names one call, and a tag a call has held stays taken after it ends for `--turn-tag-retention` (default 24 h), so a credential minted for one call never reaches another; the first call an allocation resolves to is the only one it ever reaches. A verb whose call-id was deleted and made again while it ran is answered `call-replaced` and binds nothing. Refused, before anything is allocated or changed, with a leading reason token: `turn-tag-invalid` (malformed), `turn-tag-in-use` (another call holds it, or held it within the retention window: a tag is single-use, see [Security and NAT](../security-and-nat.md#turn-bound-to-one-call)), `turn-tag-mismatch` (the call already carries a different tag), `turn-tag-unsupported` (any other verb that takes a profile, and `conference_seat` of a call that holds a tag: refused rather than ignored, so a credential the controller believes bound is never node-wide). A call bound to a tag cannot be checkpointed (`checkpoint` answers `turn-tag-unsupported`: a restore would drop the binding). A native extension: the NG/bencode front-end has no equivalent, so an NG-controlled call keeps node-wide credentials. |
| `receiver_formats` | array of objects | The audio formats the party this command's resulting SDP is delivered to has already agreed in its own dialog, by its own payload-type numbers: `{"payload_type": 101, "encoding": "telephone-event", "clock_rate": 8000, "channels": 1}` per format (`channels` defaults to 1). RFC 3264 §8.3.2 keeps a number agreed for a format steady for the session, and a bridge presents one party's SDP to the other, so left alone the receiver is told the other party's numbers. The engine renumbers the first audio `m=` line to the receiver's: a format it agreed (same encoding without regard to case, same clock rate and channels, so a `telephone-event` is matched per clock rate) takes its number, and the `m=` list, `a=rtpmap`, `a=fmtp` and `a=rtcp-fb` lines follow. A format the receiver never saw keeps its number when no agreed number holds it, else takes the lowest free dynamic number (96 to 127) no agreed number uses; a static number (0 to 34) never moves unless the receiver agreed the format on another one. It applies on top of the codec policy and a transcoded presentation, so a transcoded party is shown, and stored on, its own numbers. Name the formats of **the party the result goes to**: on `offer` the answerer, on `answer` the offerer (or, when the offerer answers a re-offer from the answerer, the answerer), on `reoffer` the party the offerer is not. Empty or absent presents the SDP as it always was. The engine keeps where the two parties' numbers now differ, replaced by every presentation (so a `reoffer` or `answer` that names none returns the call to no difference) and carried in the `checkpoint` blob (absent when nothing differs). The relay then carries each packet on the number its receiver expects (the marker bit stays the sender's): while the numbers differ the call is held in the userspace relay (a plain relay leaves the in-kernel path, and returns to it when a later presentation makes the numbers agree), and an SDES or DTLS-SRTP bridge rewrites the payload type on the plaintext between decrypt and encrypt; a transcoded call stamps the numbers of its own codecs. Taps, recordings and interception see the sender's numbering. Refused with a reason when a number is above 127, two entries share a number, an entry has an empty encoding or a zero clock rate or channel count, or the list is longer than 128, and with `payload-type-map-needs-termination` when the numbers differ on a call whose SRTP (SDES keying the engine holds no key for; a DTLS-SRTP offerer is terminated on the engine, so its numbers can differ) runs end to end between the parties: the payload type is authenticated by SRTP (RFC 3711 §3.4), so a packet carried on another number would fail its tag. Terminate the keying on the engine (a `transport_protocol` directive) or present both parties the same numbers. Honoured on `offer`, `answer`, `reoffer` and `offer_far` (the far party's numbers); other verbs ignore it. A call completed by the far party's answer to an `offer_far` takes its translation from the numbers the far party actually answered, not from the profile. A native extension: the NG/bencode front-end has no equivalent. |
| `rtcp_mux` | string list | rtpengine `rtcp-mux` directives (`offer`, `require`, `demux`, `accept`, `reject`, `remove`) overriding the RFC 5761 mux decision. |
| `text_events` | bool | Emit `text` events for recovered RFC 4103 real-time text on the call's `m=text` stream (routes the text through the userspace text processor). Native extension; not set over NG. |
| `ws_tee` | string | Attach a send-only WebSocket tee at answer time (the `attach_ws_tee` twin): a `ws://` / `wss://` URI the engine streams the call's decoded audio to while it keeps relaying. Counts as a reason to decode, so a secure callee or an SDES↔SDES pair is carried by its decoding pipeline rather than the crypto bridge (which cannot be teed, and cannot be converted mid-call). A secure caller toward a plain callee is carried by its transcode twin (`SrtpOffererMedia` or `DtlsOffererMedia`). Refused with `fax_passthrough`. Native extension; not over NG. |
| `ws_tee_direction` | string | Which leg(s) `ws_tee` streams: `both` (default) / `caller` / `callee`. Inert without `ws_tee`. |
| `ws_tee_channels` | int | Wire channel count for `ws_tee`: `2` = stereo caller/callee, `1` = mixed mono. Unset ⇒ 2 when both legs are teed, 1 for a single leg. Inert without `ws_tee`. |
| `ws_tee_sample_rate` | int | L16 wire sample rate in Hz for `ws_tee`, independent of either leg's codec rate: each tapped leg is resampled into it before framing. Must be a multiple of 1000 within 8000–48000, else the answer is rejected (never clamped). Unset ⇒ the tapped leg's own codec PCM rate. Inert without `ws_tee`. |
| `floor_keys` | array | SRTCP keys for the floor-control stream, at most two `{mki, key, salt}` objects (see `set_floor_keys`); outbound uses the last. More than two, or a key or salt of the wrong length or not base64, fails the frame. When set, the floor stream (a room seat's, or a call leg's: the offerer's from `offer`, the answerer's from `answer`, the only leg's from `answer_local`) is AEAD_AES_128_GCM SRTCP (3GPP TS 33.180 §9.4): plaintext, an unknown MKI, a failed tag and a replay are dropped and counted, outbound floor control is always protected, and `node_info` lists the feature `floor_srtcp`. A key set that lists the same key and salt under two MKIs is refused (the MKI only selects a key and is not authenticated, so two copies would be two replay tables for one key). The audio stream's RTCP never uses these keys (a `media: preserve` seat's has `media_srtcp_keys`). Keys the engine cannot apply (a duplicate MKI) fail the verb before anything is allocated. |
| `media_srtcp_keys` | array | SRTCP keys for the audio RTCP of a seat of a `media: preserve` forwarding room, the shape and limits of `floor_keys` (at most two `{mki, key, salt}`, outbound uses the last). AEAD_AES_128_GCM SRTCP (3GPP TS 33.180 §9.4.1: all RTCP, media RTCP included, is protected hop by hop under each client's key; §9.4.2, §9.4.6, §9.4.8). The seat's audio RTCP must then authenticate under a held key (plaintext, an unknown MKI, a failed tag and a replay are dropped and counted, `media_srtcp_refused`); a keyed talker's RTCP is sealed again for each receiver under that receiver's own key, a receiver with no media key is sent nothing of it (`media_srtcp_unkeyed_receiver`), and a keyed receiver's RTCP is read and not forwarded. Accepted by `forward_join`, `forward_offer` and `forward_answer` of a preserve room only; a translate room, `conference_join` and a two-party call refuse it before anything is allocated. `node_info` lists `forward_preserve_media_srtcp`. |
| `key_mgmt` | string | The controller's `a=key-mgmt` attribute value (RFC 4567, e.g. `mikey AQAF...`): written verbatim as `a=key-mgmt:<value>` on the audio section, and on each live video section, of the SDP the engine produces (answers, `forward_offer` offers, and `offer`/`answer`/`answer_local`/`offer_far`), a pure passthrough like `floor_fmtp`. The engine never echoes the offerer's `a=key-mgmt`, never invents one and never drops yours. A line break inside is refused, and so is `key_mgmt` beside keying the engine terminates itself on that stream (SDES `a=crypto` or DTLS-SRTP), on a mixing conference seat, and in a `translate` forwarding room (`forward_join`, `forward_offer`: it sets up end-to-end SRTP the translator would break; use `media: preserve`). |
| `transmission_control_formats` | array of `"MCPTT"` \| `"MCVideo"` | Which transmission control streams the engine accepts, by the format token of the `m=application <port> udp <token>` line: `MCPTT` (the floor control stream, 3GPP TS 24.380 §14) and `MCVideo` (the transmission control stream, 3GPP TS 24.581 §4.3.3.1 table 4.3.3.1-1: media `application`, port the RTCP port, protocol `udp`). Empty or absent means `["MCPTT"]`, so a controller that never sets it sees no change. An unknown token fails the frame. The answer echoes the offered token on the `m=` line and in `a=fmtp:<token> <floor_fmtp>` (RFC 3264 §6; `floor_fmtp` is verbatim, e.g. `mc_queueing;mc_priority=5;mc_granted;mc_transmission_ssrc=12345678`, TS 24.581 §12.1.2). An offered control section whose token is not listed is **declined with port 0**, never passed through (passing it would hand the other party the offerer's private address). `forward_offer` writes the first entry. A re-offer, and a call restored from a checkpoint, keep the format the stream was set up with. `floor_fmtp`, `floor_keys` and `key_mgmt` apply to whichever format is in play. The engine terminates the stream and surfaces its RTCP APP packets as `rtcp_app`; the APP **names** (`MCPT`, and for MCVideo `MCV0`, `MCV1`, `MCV2`, TS 24.581 §9.1.2) and **subtypes**, and the whole TS 24.581 message set, are opaque to the engine and are the controller's. `node_info` lists `transmission_control`. |
| `video_relay` | `passthrough` \| `anchor` \| `decline` | How a two-party relayed call carries an offered `m=video` stream, on `offer`, `answer` and `reoffer` (every other verb that takes a profile, a forwarding room, a conference, a subscription and `attach_ws_bridge`, refuses anything but the default rather than ignore it; `answer_local` and `offer_far` take it as described below; the forwarding-room `video` above is a different field). `passthrough` (default): the section is copied through, so the two parties exchange video directly at their own addresses (each keeps its own `c=` in it, RFC 4566 §5.7). `anchor`: the engine takes the stream like the audio one: an endpoint pair per leg (one under `a=rtcp-mux`), the same gated latch (the signalled address, a `received-from` hint, `subnet-source`, `symmetric`), RTCP relayed, and the parties' `sendonly`/`recvonly`/`inactive` respected, so a door-station camera that is `sendonly` and answered `recvonly` forwards one way. Codecs, payload types, `fmtp` and `rtcp-fb` are the two parties' own: the engine relays and never transcodes video. Plain `RTP/AVP[F]`, DTLS-SRTP `UDP/TLS/RTP/SAVP[F]` (bundled with the audio on its association, RFC 8843, or on an association of the video's own; the other party is plain RTP; unbundled video with ICE, video without `a=rtcp-mux`, DTLS toward SDES, passed-through DTLS audio and a transcoded DTLS leg are declined) and SDES-SRTP `RTP/SAVP[F]` (one `a=crypto` per video section; the engine mints its own key toward each secure party and echoes the offered tag, the far party is offered SRTP when `transport_protocol` asks for `RTP/SAVP`; plain to SDES, SDES to plain and SDES to SDES transcrypt, SRTCP per stream, rollover carried across a re-offer): a secure answer to a plain offer or the reverse, a section with no usable `a=crypto`, and a party that answers `a=rtcp-mux` the other way than it was offered are declined (`m=video 0`) with the reason in `video_declined`. `decline`: `m=video 0`. On `answer_local`, `anchor` answers a plain RTP caller's `m=video` up front on the engine's own endpoints (RTCP muxed as the caller offered it): the caller is answered exactly one format, the first it offered that is not `rtx` (RFC 3264 §6.1 lets an answerer pick a subset), with that format's `rtpmap`, `fmtp` and `rtcp-fb`; the direction is the complement of the offered one, written explicitly on the video section even when the offer inherited it from the session level (`sendrecv` answered `sendrecv`, so the far party's video is not forbidden for the whole call), and the caller's own `a=ssrc`/`a=msid` are not echoed. Until a far party answers, the caller's video is dropped and nothing is sent toward it. `offer_far` then offers the far party the same video formats on a far video leg; its answer must carry exactly that format with its meaning unchanged and format parameters each side can decode (H.264: the same sub-profile and a level not below the caller's, a higher one only with `level-asymmetry-allowed` on both sides, RFC 6184 §8.2.2; VP8: no `max-fr`/`max-fs` below the caller's, RFC 7741 §6.1), and a stream that does not keep them, or is declined, is declined alone: the audio relay stands, the caller's answer bytes are unchanged and `video_declined` says why. When the relay goes live each party that sends and accepts `a=rtcp-fb ... nack pli` is sent one Picture Loss Indication (an RFC 3550 compound: receiver report, CNAME, PLI), on the once-a-second sweep and only once that party's SSRC is known: the `a=ssrc` its SDP declared (RFC 5576 §4.1; the caller's offer, the far party's answer), else the one the relay latched (a backend that keeps none, XDP, relies on the SDP; with neither, nothing is sent). The far party's out-of-band `sprop-parameter-sets` (RFC 6184 §8.1) cannot go in the caller's frozen answer, so the engine delivers them in-band: while the far video is held back for its first IDR, every far packet that does not begin one is dropped, and at the IDR the SPS and PPS that packet does not itself carry go ahead of it as single NAL unit packets (RFC 6184 §5.6) under the two sequence numbers before it, on the IDR's timestamp and SSRC, so numbering stays contiguous and nothing after the IDR is renumbered; sets the far party sent in-band win over its SDP ones. The stream then returns to the kernel fast path on the next sweeps. If no IDR arrives within 2 to 3 seconds the stream is forwarded unchanged, the far party is asked for one more keyframe, and the stream returns to the kernel path. A limit: this needs packetization mode 0 or 1 (default 0); in mode 2 (interleaved, which forbids single NAL unit packets) and for an unusable `sprop-parameter-sets` (malformed, or a unit that is not an SPS or PPS) the relay relies on the in-band SPS and PPS that come with the IDR (RFC 6184 §8.4), which the go-live PLI asks for. One SPS and one PPS are sent (the first of each in the attribute), and a call restored from a checkpoint is not armed. `delete` with the far `to_tag` frees the far video leg and puts the caller's video back to dropping. `node_info` lists `answer_local_video`. Only the first video section is anchored, a second is declined. A re-offer re-gates the relay on a moved address and a changed direction, adds endpoints for a stream added mid-call and frees them for one dropped. `query` and the end-of-call record carry the stream's packets and bytes (`video`), and `siphon_rtp_video_packets_total` / `siphon_rtp_video_bytes_total` count them by direction. `node_info` lists `call_video_anchor`. |
| `video` | object `{fmtp?, bandwidth_kbps?}` | Carry a seat's `m=video` in a forwarding room (`forward_join`, `forward_offer`; 3GPP TS 24.281 §6.2). Absent: every video stream is declined with port 0, as before. Video is opaque to the engine and never transcoded, so every seat of a room speaks one H.264 flavour (RFC 6184 §8.1): the first seat with live video fixes the room's `packetization-mode` (0 or 1; mode 2, interleaved, is refused) and `profile-level-id`, or `fmtp` does when set (verbatim as `a=fmtp:<pt> <fmtp>`, e.g. `profile-level-id=640c1f;packetization-mode=1`, 3GPP TS 26.281 §4.1.1: Constrained High Profile level 3.1; a line break is refused before anything is allocated). A later seat must offer `H264/90000` with the same mode and the same sub-profile (RFC 6184 §8.1 Table 5 spellings of one sub-profile count as one); a seat that receives video must decode the room's level, and is answered at it in its own spelling (RFC 6184 §8.2.2), one that only sends may be lower, and `level-asymmetry-allowed=1` with `max-recv-level` is honoured on `forward_join` (see the forwarding cookbook's "Matching a later seat"). One that does not fit joins audio-only and the result's `video_declined` says why. `bandwidth_kbps` writes `b=AS` on each video section. Plain `RTP/AVP` and `RTP/AVPF` seats, and browser seats (`UDP/TLS/RTP/SAVPF`) whose video is bundled with their audio (RFC 8843: no endpoint of its own, protected under the seat's DTLS-SRTP key; `forward_offer` with `transport_protocol` `UDP/TLS/RTP/SAVPF` offers one; only `nack`, `nack pli`, `ccm fir` are answered, never `transport-cc`, `goog-remb` or an `a=extmap`). A SDES seat and a browser video on a transport of its own decline video with the reason; `node_info` lists `forward_video_webrtc` for the browser case. **A `media: preserve` room carries video too** (`node_info` lists `forward_video_preserve`): the seat's `m=video` is `RTP/SAVP`, `RTP/SAVPF` or plain, on an endpoint of its own, with no `a=crypto`, no DTLS and no `a=group:BUNDLE` with the audio (the engine holds no key; a video that has one declines with the reason), answered in the offered transport with the offered `a=rtcp-fb`. The source's video is handed on byte for byte, never rewritten, so every seat uses the one video payload type the room's first video seat fixed (another declines with the reason, RFC 3550 §7.1), the source never hears itself and a seat whose `forward_set_reception` video is off is sent none (`reception_off_dropped_video`). There is no keyframe gate, no SPS/PPS replay and no `forward_keyframe` event, since the payload is encrypted: a source change and a late joiner are sent exactly one PLI (one FIR when only FIR was accepted) under the source's media key, to a source that holds `media_srtcp_keys` only, and then nothing. Video RTCP is hop by hop like the audio's (TS 33.180 §9.4.1): a keyed seat's video RTCP must authenticate on a replay window per sender SSRC (RFC 3711 §3.2.3: eight per key, a ninth SSRC is refused), a keyed source's is sealed again for each keyed receiver, a receiver's PLI, FIR and NACK for the source's stream are read (a PLI or FIR is passed to the source at most once a second; a NACK is answered from the stored original SRTP bytes when the receiver accepted `nack`). The controller's `key_mgmt` is written on the video section as on the audio one. An `RTP/AVPF` offer is answered with the `a=rtcp-fb` types it lists for the chosen payload type (or `*`) that the room supports (`nack`, `nack pli`, `ccm fir`, RFC 4585 §4.2, RFC 5104 §7); an `RTP/AVP` offer is answered none, and `forward_offer` offers `RTP/AVPF` with all three. A source change in a translate room then starts every receiver on a keyframe (see `forward_keyframe`). `node_info` lists `forward_video` and, for the keyframe handling, `forward_video_keyframe`. |
| `floor_channel_label` | string | The label of the browser data channel that carries floor or transmission control ([below](#floor-control-over-a-webrtc-data-channel)). Unset means `mcptt-floor`. Refused (the frame is accepted, the verb fails before anything is allocated) when empty, longer than 255 bytes, or containing a control character. Any other channel label is still accepted at the DCEP level and its messages ignored. |

**T.38 fax needs no control surface.** An `m=image <port> udptl t38` section in the offer or answer
is anchored to a UDPTL endpoint of the engine's own on each leg and relayed transparently, with its
own source gate and latch — there is no flag to set and nothing reported back, exactly as the RFC
4103 text stream needs nothing beyond `text_events`. The T.30 switchover shape that carries **no**
`m=audio` line at all is handled too. A transport the engine cannot relay (T.38 over TCP or over
DTLS) is declined with `m=image 0` rather than passed through. For a fax that stays on G.711 instead
of switching to T.38, see `fax_passthrough` above. There is no T.38 **gateway**: the engine will not
bridge a T.38 leg to a G.711 one.

### Liveness and census

| Verb | Fields | Result |
|---|---|---|
| `ping` | none | `{"result": "pong"}`. |
| `list` | none | `{"result": "list", "call_ids": [...]}`, scoped to the calling connection and to the frame's [scope](#call-scope). |
| `statistics` | none | Global process counters: `offers_total`, `answers_total`, `deletes_total`, `control_errors_total`, live `sessions`. |

### Cluster placement

| Verb | Fields | Result |
|---|---|---|
| `load` | none | Live load snapshot for a dispatcher: `node_id`, `sessions`, `max_sessions`, `load_permille` (0..=1000), `transcode_sessions`, `cpu_permille?`, `jemalloc_allocated_bytes`, `draining`. |
| `node_info` | none | Static identity: `node_id`, `version`, `media_addresses`, `codecs`, `features`, `max_sessions`, `draining`. Read once and cache; poll `load` instead. `codecs` names what this build transcodes in both directions, the licensed codecs (`G729`, `AMR`, `AMR-WB`) included when it was built with them; match on the names, not on their order. `features` includes `scope` on an engine that keys calls by [scope](#call-scope), and `record_ogg_opus` on one that writes `start_recording` `format: "ogg_opus"`. `record_multi_source` and `ws_tee_multi_source` on one that takes `additional_sources` on `start_recording` and `attach_ws_tee`. `record_live_sources` on one that takes `add_recording_source` and `remove_recording_source`. `answer_local_direction` on one whose `answer_local` answers the complement of the offered direction and sends no RTP to a caller that offered `sendonly` or `inactive`; check it before answering a SIPREC stream locally, since an engine without it answers `sendonly` and sends that caller comfort noise. `conference_seat` on one that serves the `conference_seat` verb, `ws_bridge_metadata` on one whose `attach_ws_bridge` takes `metadata` (check it before sending the field: an engine without it ignores it silently), `conference_dtmf` on one whose conference seating verbs take `dtmf: "forward"` and `conference_route` takes `dtmf`, and `conference_received_from` on one whose `conference_join` and `conference_answer` honour a `received-from` hint. `forward_room` on one that serves `forward_join`, `forward_leave` and `forward_set_source`, `forward_dialout` on one that also serves `forward_offer` and `forward_answer`, and `forward_transcode` on one whose forwarding rooms transcode for a seat in another codec than the room's, and `forward_preserve` on one that serves `media: preserve` and writes `profile.key_mgmt` as `a=key-mgmt`, and `forward_preserve_media_srtcp` on one that also takes `profile.media_srtcp_keys` and `set_floor_keys` with `stream: audio` on a preserve seat. `mcptt_floor` and `rtcp_app` on one that carries MCPTT floor control, `transmission_control` on one that also takes `profile.transmission_control_formats` (MCVideo) and `profile.floor_channel_label`, `turn_client` on one configured with `--turn-client`, which offers relayed ICE candidates, and `webrtc_floor_channel` on one that also carries it over a WebRTC data channel for a browser seat (see [Floor control over a WebRTC data channel](#floor-control-over-a-webrtc-data-channel)); check it before offering a data channel to a browser. `forward_offer_webrtc` on one whose `forward_offer` can offer a browser a WebRTC seat, `forward_video` on one whose forwarding rooms carry a seat's video (`profile.video`) and report `streams` and `video_declined`, and `forward_video_keyframe` on one whose video rooms start receivers on a keyframe at a source change, answer `a=rtcp-fb` and raise `forward_keyframe`, and `forward_video_h264` on one that matches a later video seat by H.264 sub-profile and level rather than by the exact `profile-level-id`, and `forward_video_webrtc` on one that carries video on a browser seat, bundled with its audio (`forward_join` answers the browser's `m=video`; `forward_offer` with `transport_protocol` `UDP/TLS/RTP/SAVPF` offers one), and `call_video_anchor` on one whose two-party `offer`, `answer` and `reoffer` anchor video with `profile.video_relay: "anchor"`, and `call_video_sdes` on one that also carries that stream as SDES-SRTP, and `call_video_dtls` on one that also carries it as DTLS-SRTP, and `answer_local_video` on one whose `answer_local` and `offer_far` take `profile.video_relay: "anchor"` and relay a plain caller's video through the far party, and `forward_seat_reception` on one that serves `forward_set_reception`, and `forward_video_preserve` on one whose `media: preserve` rooms carry video (`profile.video`) under the seats' own SRTP keys, and `srtcp_index_ledger` on one that keeps one SRTCP send-index counter per key across seats, rooms and calls and serves `checkpoint_srtcp_indices` and `restore_srtcp_indices`, and `ws_split` on one that serves `attach_ws_split` and `detach_ws_split`, and `ws_takeover_actor` on one whose `attach_ws_bridge` takes over a secure, ICE or transcoding call inside the media actor, and `ws_takeover_party` on one whose `attach_ws_bridge` takes `party` (`offerer`, the default, or `answerer`) and whose `ws_bridge_started` and `ws_bridge_ended` carry it, and `data_channels` on one that raises `data_channel_open`, `data_channel_message` and `data_channel_closed` and serves `send_data_channel` and `open_data_channel` (see [Data channels](#data-channels)), `fax_t38` on one that is a T.38 fax terminal on the calls it terminates (`fax_receive`, `fax_send`, `fax_stop`, `fax_t38_offer`, `fax_t38_answer`, `fax_t38_cancel` and `fax_detection`; see [Fax](#fax)), and `offer_local` on one that serves `offer_local` (the engine's own offer for an INVITE without SDP, completed by `answer`). `data_only_calls` on one whose `answer_local` and `offer_local` serve a data-channel-only session (see [Data-only calls](#data-only-calls)), and `data_only_association` on one whose `offer` and `answer` take an `association` that puts a phone call on that session's transport (see [A phone call on a data-only association](#a-phone-call-on-a-data-only-association)), and `data_only_association_ring` on one that also serves it with `side: far` (the app is rung), and `ws_bridge_join` on one whose `attach_ws_bridge` takes `mode` `join` or `whisper` and `whisper_to` (an engine without it ignores both and takes over the offerer). `join_leg` in `features` means `join_leg` and `unjoin_leg` are served and a call's decoded recordings, DTMF blocks, interceptions, WebSocket tees, SIPREC subscriptions, a two-party host's recording and pcap captures all follow its leg through a join (what is still refused is listed under `join_leg`). |
| `drain` | none | Stop admitting new sessions (`offer`, `answer_local`, `offer_local`, `conference_join`, `forward_join`, `forward_offer`, `conference_offer` and `conference_seat` are rejected); live calls run to completion. Idempotent. |
| `undrain` | none | Resume admitting new sessions. |

### High availability

| Verb | Fields | Result |
|---|---|---|
| `checkpoint` | `call_id`, `from_tag` | `{"result": "checkpoint", "snapshot": "..."}`. An opaque blob; store it verbatim, keyed by call. Ownership-gated. A call whose media path the snapshot cannot describe is **refused here**, naming what is missing, rather than returning a blob that fails at failover. A two-party call with an MCPTT floor stream is carried: each party's floor stream (its port, signalled address, source gate, learned reply address, engine SSRC, `floor_fmtp`, SRTCP keys and the highest SRTCP index received per key) is in the record, which then has a higher snapshot `version` that an older standby refuses instead of dropping the stream. The record holds the floor SRTCP keys, so treat the blob as a secret. A DTLS or data-channel floor stream is refused with the rest of its call. |
| `restore` | `snapshot` | Rebuilds the call on this (standby) node at the snapshot's exact ports, so a floating-IP failover needs no re-INVITE. |
| `checkpoint_srtcp_indices` | none | `{"result": "srtcp_indices", "snapshot": "..."}`. The engine-wide SRTCP send-index ledger: one counter per key SRTCP is sent under, one that is installed and has sent nothing included (forward-room seats, floor streams, two-party floor legs), named by an HMAC fingerprint of the key material and carrying the next index (RFC 7714 §8, §9.4). An opaque blob; the key bytes are not in it. Store it on your schedule next to the call checkpoints. `node_info` lists `srtcp_index_ledger`. The ledger holds at most `srtcp_ledger_max_entries` keys (default 100000): at the cap a verb that installs a **new** SRTCP key (`forward_join`, `forward_offer`, a dial-out, `offer`, `answer`, `answer_local` with `floor_keys`, `set_floor_keys`) fails with a "ledger is full" error, an entry is never evicted to make room (its key would restart at index 0, RFC 7714 §8), and a key already in the ledger still installs. **The first checkpoint puts a lease on every counter** (its exported index plus 65536; a key installed later is leased from 65536); **a later checkpoint moves a lease only when you send `confirm_srtcp_indices` with its `generation` after storing the blob** (the lease is always the last confirmed index plus 65536): the engine raises `srtcp_checkpoint_due` to the client that took it when a counter is half way, and a counter that reaches the lease refuses to seal (`rtcp_app` to a keyed seat fails with `SRTCP protect failed`, counted in `siphon_rtp_srtcp_lease_refused_total`) until the next checkpoint. A controller that relies on `restore_srtcp_indices` must checkpoint on the event and at least often enough that no key sends 32768 SRTCP packets between two checkpoints. Without a checkpoint there is no lease. |
| `confirm_srtcp_indices` | `generation` | Answered `ok`. The controller has **durably stored** the `checkpoint_srtcp_indices` blob of that generation (the blob carries it): only now do the engine's leases move to that checkpoint's indices plus 65536. The first checkpoint takes effect at export and needs no confirmation. Send it only after the blob is stored, never before; a generation older than the last confirmed is ignored, one that was never taken is an error. The duty is: checkpoint, store, confirm, on the `srtcp_checkpoint_due` event and regularly. |
| `restore_srtcp_indices` | `snapshot` | Seed this (standby) engine's ledger from a `checkpoint_srtcp_indices` blob, before any room or call is rebuilt on it. **A blob this same engine process exported is a no-op:** its `origin_tag` (an HMAC under a secret that never leaves the process) verifies, so the engine never restarted, its counters are already at or above the blob, nothing is gated, and the reply is a plain `ok` (the engine logs "same engine, nothing to restore"); restoring a blob whose bytes this engine already restored is the same no-op. A blob that only names this engine's epoch, or has no tag (blob version 1), is treated as another engine's. So a controller may restore its stored blob on every connection, reconnects included, without stopping the keys that engine serves. A blob from another process (a restart, a standby) seeds each counter 65536 indices (the floor checkpoint margin) past its checkpointed index, because the primary went on sending after the checkpoint; an import never lowers a counter, so it is safe to repeat or to apply an older blob. **Every key is gated:** each key the blob lists, each key the engine already held (raised to at least the blob's `unlisted_ceiling` if the blob does not list it) and each key installed afterwards has no send window until one of this engine's own exports, taken after the restore, is confirmed (`checkpoint_srtcp_indices`, store, `confirm_srtcp_indices`; the controller's duty after a foreign restore and after rebuilding its rooms). An engine built without system randomness refuses to start; an embedded one has a poisoned ledger that refuses every key install, every seal, and these verbs. An export taken before the restore can no longer be confirmed. A blob that does not parse is refused whole, and so is one whose keys the ledger does not hold would take it past `srtcp_ledger_max_entries` (error `restore_srtcp_indices: ... ledger is full`, nothing imported, counted in `siphon_rtp_srtcp_ledger_install_refused_total`). A key installed after the restore starts at the blob's `unlisted_ceiling` (a key installed after the checkpoint has sent below that ceiling on the primary, whose lease capped it). An engine that restarted or failed over with no restored ledger knows nothing of what the primary sent: issue fresh keys (RFC 7714 §8). |

`restore` also brings the floor streams of a checkpointed call back on their ports, with the
latch pinned to the source the primary had learned and the SSRC unchanged, and registers the
audio RTCP relay of a plain-relay floor call, so `rtcp_app` keeps flowing on the standby. A keyed
floor stream resumes its outgoing SRTCP index 65536 past the checkpointed one, so the standby never
reuses an index the primary sent after the checkpoint (RFC 7714 §9.4); a record whose index leaves
no room for that margin in the 31-bit space is refused. The standby accepts nothing at or below
the highest index the checkpoint saw per key. Packets the primary consumed after the checkpoint
and the phone sent once are accepted once more, and the controller must be registered (its event
queue exists) before it issues `restore`, because the restored stream reports to it.

`restore` rebuilds four call shapes: a plain passthrough relay, an SDES-SRTP bridge, a
plaintext transcode call, and a secure transcode call (`SrtpMedia`). Everything else is
refused by `checkpoint` in the first place, because the snapshot record describes exactly
one topology — a two-party call whose *far* side may be secure — and the rest have state
it has nowhere to put:

- a **secure caller** (its own keying is not in the record, so a standby would resume the
  call with the caller demoted to plaintext);
- a **secure↔secure** call, bridged or transcoding (two secure legs, one record);
- a **DTLS-SRTP** call (keys come from the handshake, not the SDP);
- a **WebSocket-bridged** call (no far leg to replicate at all).

`restore` keeps its own checks as defence in depth, so a hand-crafted blob is still
rejected with `restore of a ... call is not yet supported`. Restoring a `call_id` that
already exists on the node is also rejected.

### Media control

| Verb | Fields | Purpose |
|---|---|---|
| `play_media` | `call_id`, `from_tag`, `source`, `repeat_times?`, `start_pos_ms?`, `duration_ms?`, `overlay?`, `gain_decibels?`, `to_tag?` | Play audio toward a leg. `source` is tagged — see [Playback sources](#playback-sources). `repeat_times` is a **total play count** (`0` and `1` both mean once) **or** the string `"inf"` to play until stopped, which is what hold, queue and park music need; an endless play's accept carries no `duration_ms`, and it ends only on `stop_media`, on a `duration_ms` cap, or with the leg. Accepts immediately (accept-on-start) with a `play_id`; the playback's end is reported later by a matching `play_finished` event carrying the same `play_id`, so a controller correlates the completion without a late response racing the request timeout. By default the playback **supersedes** the leg's egress; `overlay` mixes it **under** the live stream instead — see [Overlay playback](#overlay-playback). **During a WebSocket takeover on the actor path** (the call's media runs in the decoding actor: a secure, ICE, transcoding or held call) a play naming the **parked** party's tag plays to it, on the stream it already had: the same SSRC, sequence and timestamp clock through the silence, the prompt and the silence after it (RFC 3550 §5.1), sealed under its own keys, and `play_finished` fires as usual. The taken party and the bot never hear it, and the bot goes on hearing the taken party through it; `overlay` and `stop_media` work toward the parked party too. A play naming the **taken** party is refused `play-media-party-taken-over` with nothing changed (the taken party hears the bot, and a prompt would replace it; overlays included, there are none toward it). A prompt still playing toward the parked party when the bot hangs up goes on until the detach. An unheld plain relay is taken over on the registry path, which has no pipeline to play into: a play toward the parked party answers an error there, and one toward the taken party the same refusal token. A play naming the taken party is refused from the moment the takeover is registered, but one sent on another connection while the attach is still being applied (before the call has a takeover view) is not: that window is closed only for the connection that sent the attach. `detach_ws_bridge` stops every prompt playing toward the parked party (see there). |
| `stop_media` | `call_id`, `from_tag`, `play_id?` | Stop playback. Without `play_id`, stops everything on the call (the superseding prompt, any DTMF burst, every overlay) — the original behaviour. With one, stops only that playback. Each stopped playback reports `play_finished` with reason `stopped`. During a takeover only the parked party can have a playback, so a call-wide stop (or a `play_id`) stops its prompts and nothing else. |
| `set_play_gain` | `call_id`, `from_tag`, `play_id`, `gain_decibels`, `to_tag?` | Retune a running playback's level without restarting it — how a music bed is ducked under a prompt and lifted again. An unknown `play_id` is an error, not a silent success. |
| `play_dtmf` | `call_id`, `from_tag`, `code`, `duration_ms?`, `volume_dbm0?`, `pause_ms?`, `to_tag?` | Inject RFC 4733 telephone-events toward a leg. Answered from what the media actor actually did: a leg that negotiated **no** `telephone-event` payload type is an error naming that, not an `ok` that sends nothing. In-band (tone) generation is not a fallback — the leg must have negotiated RFC 4733. During a takeover a burst toward the parked party is sent on its stream as ever; one naming the taken party is refused `play-dtmf-party-taken-over`, because it would replace the bot's audio. |
| `silence_media` / `unsilence_media` | `call_id`, `from_tag` | Replace egress audio with comfort silence / resume. |
| `block_media` / `unblock_media` | `call_id`, `from_tag` | Drop egress packets entirely / resume. |
| `block_dtmf` / `unblock_dtmf` | `call_id`, `from_tag`, `to_tag?` | Stop relaying one leg's RFC 4733 telephone-events to the peer. The digit is still detected and surfaced as a `dtmf` event; only the relay is suppressed. Drop mode only (no tone/PCM replacement yet). |
| `echo` | `call_id`, `from_tag`, `to_tag?`, `enabled` | Loop a leg's inbound audio back to itself (echo test). `enabled` defaults to `true`; send `false` to stop. |
| `attach_ws_tee` | `call_id`, `from_tag`, `ws_uri`, `direction?`, `channels?`, `sample_rate?`, `additional_sources?`, `stream_id?` | Attach a send-only WebSocket tee to a live call: stream its decoded audio to `ws_uri` while the call keeps relaying. **Several tees per call:** `stream_id` (1 to 64 bytes of `[A-Za-z0-9._:-]`, `MAX_WS_TEE_STREAM_ID_LEN`) names the tee, so a call can be transcribed to one consumer and streamed to a second listener at once. Tees with distinct ids run side by side, each with its own direction, channels, rate, WebSocket and task, and a slow consumer drops its own frames (`frames_dropped`) without touching another tee or the call. The id is the WebSocket `start` frame's `streamId` and the `stream_id` of `ws_tee_started` / `ws_tee_ended`. Attaching an id the call already has replaces **only that tee** (the old one ends with `detached`). Without `stream_id` the tee is the call's *default tee*, a slot of its own with the stream id `tee-<call_id>`: it is replaced only by another attach without an id, and it never replaces a named one, so a controller that never sends `stream_id` sees exactly the old single-tee behaviour. The default tee's own id (`tee-<call_id>`, as `ws_tee_started` reports it) names the default slot, so passing it back to `attach_ws_tee` or `detach_ws_tee` reaches the default tee. A tee whose server closed or failed on its own frees its slot, its hold on the call and its gauge count at once (it is reaped before the next attach and by the idle sweep), so it never counts against the bound. A bad id is refused with `ws-tee-stream-id` (nothing is dialled, the call is untouched). A call carries at most 4 tees (`MAX_WS_TEES_PER_CALL`, the default tee included); attaching a **new** id past that is refused with `ws-tee-limit`, and replacing an existing id never counts against it. A multi-source tee (`additional_sources`) is the only tee its first source call can carry, and is refused beside another. Check `node_info` `features` for `ws_tee_streams`: an older engine ignores the field and replaces the call's one tee. Tees are not part of a `checkpoint`: a restored call has none and the controller re-attaches. `additional_sources` (`[{call_id, from_tag}]`) feeds **one** tee from several calls, as a SIPREC recorder needs when each recorded stream is an `answer_local` call of its own: `call_id` / `from_tag` are source 0 (channel 0, the call `detach_ws_tee` and every event name), each entry adds the next channel, 2 to 8 sources in all. `channels: 2` needs exactly 2 sources (left source 0, right source 1), `1` mixes them (saturating sum), and absent is stereo for 2 sources and mono above. Each source contributes what its call received, so `direction` must be `caller` or `both` (a source has no callee leg); `callee` is refused, as is a source another tee already carries, a call listed twice and a call the client does not own. The sources are kept on one 20 ms clock, so a source that starts late or goes quiet is silence in its channel and the others do not slide; the stream starts at the first audio. One `ws_tee_started` and one `ws_tee_ended` are emitted, naming source 0; the tee ends when **any** source call ends (`call_ended`) or on `detach_ws_tee` (`detached`). A source call cannot be seated or taken over by a bot while it feeds the tee. Check `node_info` `features` for `ws_tee_multi_source`. `direction` is `both` (default) / `caller` / `callee`; `channels` is `2` (stereo caller/callee) or `1` (mono mix), both-legs only. `sample_rate` is the L16 wire rate in Hz, independent of the codec rate (multiple of 1000, 8000–48000; rejected, never clamped) — unset follows the tapped leg's own PCM rate. A plain relay is promoted to the userspace pipeline for the tee's lifetime and keeps forwarding every packet exactly as it arrived (same header, payload, SSRC and sequence): the tee decodes a copy for itself, so a tee on its own never makes a relayed call a transcoded one (after a bot has taken the call over and detached, a plain relay whose remaining taps need only a verbatim relay goes back to a relay-only actor, and a crypto bridge whose remaining holds are an interception or a capture goes back to its bridge, see `attach_ws_bridge`), and a frame it cannot decode (a codec mode the build lacks, a corrupted packet) is skipped on the tee, counted in its `frames_dropped`, and still relayed. AMR / AMR-WB SID and NO_DATA frames reach the tee as 20 ms of silence each. On a secure call carried by a crypto bridge (SDES or DTLS-SRTP), the tee decodes the plaintext the bridge holds between its transforms; the bridge keeps relaying and is not rebuilt. Native extension; not over NG. |
| `detach_ws_tee` | `call_id`, `from_tag`, `stream_id?` | Detach one WebSocket tee and close its stream. With `stream_id` it detaches the tee attached under that id; without one it detaches the call's default tee (the one attached without an id) and leaves named tees running. A bad id is refused with `ws-tee-stream-id`, as on attach. Idempotent: an id the call does not have, or a call with no tee, answers `ok`. Deleting the call ends **every** tee, each with its own `ws_tee_ended`. |
| `attach_ws_bridge` | `call_id`, `from_tag`, `ws_uri`, `profile?`, `metadata?`, `party?`, `mode?`, `whisper_to?` | Attach — or **re-point** — the WebSocket **takeover** bridge on a live call. On a call that already has a registry takeover (a plain relay) this closes the current connection and dials `ws_uri`, keeping the leg's codec, wire rate, source gate, SRTP keying and ICE-selected egress — this is how you move a live call's audio to a different consumer without a re-INVITE. On a call with none it takes over the **offerer** of an answered two-party call: A's media goes to the server and **the other party is parked** until you detach: on the actor path it hears digital silence on its own stream (keys and latch untouched; a plain-RTP ICE relay is promoted into the actor, so its parties get the engine's own stream, a new SSRC, at the takeover), on the plain-relay path it receives nothing. A plain relay is taken over by unwiring A↔B, and the other party is then sent nothing at all; a call whose media runs in the decoding actor (SDES or DTLS crypto bridge, ICE, transcoding) is taken over **inside the actor**, with no re-INVITE, no new handshake and the legs where they were, and a DTLS leg whose handshake has not completed is waited for up to five seconds, then refused `ws-takeover-dtls-pending`. Refused with their own token: `ws-takeover-seated`, `ws-takeover-answer-local` (the engine answered the call itself and it has since gained a far party), `ws-takeover-already-bridged` (also what a second `attach_ws_bridge` on a takeover of the actor gets: **there is no re-point on the actor path**, detach and attach again, and the parties reconnect in between), `ws-takeover-not-answered`, `ws-takeover-bundled-video`, `ws-takeover-text` (an RFC 4103 text stream), `ws-takeover-fax-passthrough` (a T.38 stream or a `fax_passthrough` call), `ws-takeover-undecodable`, `ws-takeover-sample-rate`, `ws-takeover-secondary-source` (a later source of a multi-source tee), `ws-takeover-multi-source-tee` (its first source), `ws-takeover-multi-source-recording` (a source of a multi-source recording), `ws-takeover-prompt-playing` (a prompt, overlay or fetch in flight: `stop_media` or wait for `play_finished`; a prompt started after the attach is not defined, and a prompt that finished earlier does not refuse), `ws-takeover-payload-type-map` (the parties number a format differently) and `ws-takeover-echo` (echo-test mode). The refusal of a multi-source source is symmetric: a call a bot has taken over cannot become a source of a multi-source tee or recording either. A call that carries taps (WS tees, a decoded recording, SIPREC, a pcap capture, a DTMF block, an X3 interception) is **not** refused: it is taken over with the taps running, no restart, no second tee `start`, one recording file and one capture file. During the takeover the "what the taken party hears" channel of a recording (second channel of `both`) and of **every** tee (the callee channel for the offerer, the caller channel for the answerer, and the mono mix) carries the bot, the taken party's own voice stays its ingress (its own channel), the parked party's voice is not on the channel that carries what the taken party hears (a recording with `direction: ingress` and the per-party files of `record_call` are each party's own ingress and do carry it; an egress-only recording under an answerer takeover records the taken answerer's voice toward the parked offerer, which is sent silence), SIPREC keeps each party's ingress, pcap and X3 record the wire (the bot toward the taken party, silence toward the parked one), and **the taken party's DTMF goes to the bot** while the parked party's DTMF-hold or forwarding policy is unchanged. A tee or recording started during a takeover gets the takeover view from its first frame and switches back at the detach (a tee whose view cannot be confirmed is refused, never left on the parked party). **After the detach**, a plain relay a tap still holds goes back to a relay-only actor (verbatim forward, the peer's own SSRC, RTCP end to end) when nothing that needs a decode holds it, and to the kernel relay when the last tap goes; a crypto bridge (SDES, DTLS) whose remaining holds are ones the bridge serves itself (an interception, a pcap capture) goes back to its bridge and they follow it, while any other remaining hold keeps it on the decoding actor; a call that was a transcoding call stays on the decoding actor; a plain relay with no tap still takes the registry path. A DTLS re-handshake while a takeover holds the call is refused `ws-takeover-renegotiation`; a re-offer at the same rate carries on, and one that changes the taken party's rate ends the stream with `ws_bridge_ended` (`transport_error`, not `detached`: the direct path is **not** back) and leaves both parties isolated until `detach_ws_bridge`. A call held by a takeover is refused by `checkpoint`. Check `node_info` `features` for `ws_takeover_actor` before sending this verb for a secure, ICE or transcoding call: an engine without it refuses one. An intercepted call is taken over and its interception follows the leg onto the bridge. On a call the engine answered itself (`answer_local` without `ws_uri`) the bot takes the leg from the engine's pipeline instead, and a detach gives it back; refused (`ws-takeover-anchor-busy`) while a pcap recording, tee, SIPREC subscription, DTMF block or echo runs on it; an interception is carried onto the bot. A decoded (`wav` / `ogg_opus`) recording is not a refusal: it moves with the leg onto the bot, across a re-point to another bot, and back on a detach, as one file and one `recording_finished` (only the frames in flight during each swap are missing). The optional `profile` sets the bridge's wire rate and uplink processing, read exactly as `answer_local` reads it with `ws_uri` (`ws_sample_rate`, `noise_suppression`, `echo_*`, `ws_vad*`, `ws_barge_in`; nothing else, so the gate is never widened) and refused as it would refuse it. **Without a profile a takeover runs at the leg's own codec rate with uplink processing off** (no VAD, barge-in, echo cancellation or noise suppression); a re-point without one keeps what the bridge had, and one with a profile replaces it. The optional `metadata` is an opaque JSON **object** the engine sends unread as `metadata` in the `start` frame the bot's socket opens with, so a bot handed a caller back can be told why. It belongs to this attach alone: a re-point sends the new attach's value on the new socket, and an attach without one sends none (never the replaced bridge's); a bridge does not reconnect, so there is no resend. Bounded at 4096 bytes of compact JSON (`MAX_WS_METADATA_BYTES` in `siphon-rtp-proto`; a frame nests at most 128 levels, the `serde_json` parse limit) and refused before anything is dialled or stopped with `ws-metadata-not-an-object` (an array, string, number or boolean; a JSON `null` reads as absent) or `ws-metadata-too-large`. Only this verb carries it: a bridge negotiated with `ws_uri` on `offer` / `answer` / `answer_local`, and `attach_ws_split` (whose `start` frame is the split's own), send none. It is not checkpointed (a WebSocket bridge is not restored) and the engine logs at most its size and key count. Relayed as parsed JSON (keys normalised, not byte for byte). Omitted from the wire when absent, so an older controller or engine is unaffected; but an engine without the feature **accepts the verb, ignores the field silently** and sends a `start` frame without it, so check `node_info` `features` for `ws_bridge_metadata` before relying on it. Native extension; not over NG. **`party`** picks which party of an answered two-party call the bot takes: `offerer` (the call's `from_tag`, leg A; the default when absent) or `answerer` (the `to_tag` leg, leg B), and the other party is parked exactly as described above. Naming `answerer` always takes the media-actor path, on a plain unheld relay too: the registry relay path moves leg A only and never silently takes the offerer for it. The bot hears only the taken party and is played only to it, a tee's or recording's channels stay on the leg they come from (first = A, second = B) and **the channel that carried the other party's voice, which the taken party would have heard, carries the bot**: the second channel for the offerer, the first for the answerer (the taken party's own voice stays its channel throughout, and the parked party's voice is not on the channel that carries the bot). SIPREC keeps each party's own ingress, pcap and X3 record the wire. Refused: `ws-takeover-no-answerer` (`party: answerer` on an unanswered or single-leg call, an `answer_local` anchor included) and `ws-takeover-party-mismatch` (the call's running takeover is of the other party; a request naming the same party gets `ws-takeover-already-bridged`). An unknown `party` value fails the frame rather than taking the offerer. An engine without `ws_takeover_party` in `node_info` `features` ignores the field and **takes the offerer**: gate sending `answerer` on it. **`mode`** is `takeover` (the default, everything above), `join` or `whisper`; an unknown mode fails the frame. `whisper_to` (`offerer` / `answerer`) names the only party that hears a whispering bot and goes with `mode: whisper` alone: `ws-takeover-whisper-to-missing` and `ws-takeover-whisper-to-unexpected` refuse the other combinations. `join` makes the bot a third participant of an answered two-party call: both parties keep hearing each other and also hear the bot, the bot hears a **mono mix of both**, and the call is held by the decoding actor (`hold_in_userspace`, no re-INVITE, keys, source gate and latch untouched; a plain relay is promoted to decode and re-encode, so its parties get the engine's own stream). `whisper` is the same with only `whisper_to` hearing the bot: the other party **never receives bot audio** (what it receives is the other party's voice, decoded and re-encoded by the actor like any held call, not a verbatim copy). `ws_bridge_started` and `ws_bridge_ended` carry `mode` and `whisper_to`. The bot's own audio is mono L16 at the profile's `ws_sample_rate`, else the higher of the two parties' rates; of the `profile` only `ws_sample_rate` applies and `echo_*`, `noise_suppression`, `ws_vad*` and `ws_barge_in` are refused `ws-takeover-join-profile`. A wire rate the join cannot convert to is refused `ws-takeover-sample-rate` before the bot is dialled; if the actor itself then refuses to mix the bot (a leg's rate or frame length is not what the join was built for) the attach is unwound fully (forks off, hold released, nothing announced) and answered with the same token. `party` is refused `ws-takeover-join-party`; a join on a call with a takeover, or a takeover on a joined call, is `ws-takeover-mode-mismatch`, and a second attach or a split on a joined call (or a join on a split call) is `ws-takeover-already-bridged` / `ws-split-already-bridged`; the takeover's refusals for seated, answer-local, video, text, fax, payload-type map, multi-source and a pending DTLS handshake apply with the same tokens, all before the bot is dialled. An attach that finds the call's previous join still being torn down waits for it (bounded) and then goes ahead. **The control frames a joined bot may send** are binary audio (mono L16 little endian at the wire rate), `clear` (drop what is queued to play) and `stop` (end the stream); `play_*`, `mark` and every other frame are ignored in join mode. A message larger than 256 KiB ends the stream (`transport_error`). That cap is on the dial, so it applies to **every** bot stream (takeover, `attach_ws_tee`, `attach_ws_split`, `answer_local` with `ws_uri`, join and whisper): a larger message ends the stream with a transport error rather than being truncated or ignored, and one under it is taken. A party's key press is forwarded to the bot as a `dtmf` frame. `detach_ws_bridge` ends it (`ws_bridge_ended` `detached`) and gives the call back as it was; the bot is sent `stop` and a WebSocket Close first. A detach that arrives while the same join is already being ended (by the bot's close, say) waits for that to finish and answers `ok`; one the media actor does not confirm answers an error and leaves the join on the call to be detached again, but the **third** unconfirmed detach in a row (the actor is wedged) answers `ok` and ends the join from the engine side: the forks are retired, the hold is released, the bot is sent `stop` with reason `transport_error`, and one `ws_bridge_ended` with `transport_error` follows. A bot that closes or errors ends the join too (`server_closed` / `transport_error`), the engine restores the call itself, and a later detach answers ok. A re-offer at the same rates carries on; one that changes a party's rate, one that resolves a transcoding secure call to a crypto bridge, and a DTLS re-handshake end the join (`transport_error`, the relay restored). Deleting the call ends it (`call_ended`). An interception never changes any of this and delivers what the target hears, the bot included. **ICE and hold.** A call with an ICE leg (ice-lite or full agent) is joined like any other: nomination, consent freshness (a peer that stops answering ends the call and the join, `call_ended`) and an ICE restart re-offer (the bot stays; the new credentials validate as they would with no bot) are the call's own and a join does not delay them. A party that declared `sendonly` or `inactive` (RFC 3264 §8.4) is sent no bot, in its direction only: the other party still hears it, the bot still hears both, what the bot said meanwhile is dropped and does not play on resume, and a `sendrecv` re-offer gives the bot back; the join is not ended by a hold. **HA.** `checkpoint` of a joined call is not refused: the record is the call as it was held on the decoding actor plus an optional `ws_join` marker (none while the attach is still dialling) (`mode`, `whisper_to`; the snapshot version is unchanged, an older standby ignores the key and an older snapshot restores as it always did). The bot's connection is not replicable, so `restore` on the standby brings the call back on its decoding actor **without a bot** and the standby emits one `ws_bridge_ended` with reason `restored`, `mode` and `whisper_to`, to the client that sent `restore`; a later `detach_ws_bridge` finds none and answers ok, and the controller attaches a bot again if it wants one. The node that took the checkpoint is not told anything: its bot keeps running on the call until that node goes away (its connection ends with the process) or the controller detaches it. **Events and tokens of a join, in full:** `ws_bridge_started` and `ws_bridge_ended` carry `mode` and `whisper_to`; the end reasons are `detached`, `server_closed`, `server_stopped`, `call_ended`, `transport_error` and `restored`; the refusals are `ws-takeover-whisper-to-missing`, `-whisper-to-unexpected`, `-join-party`, `-mode-mismatch`, `-already-bridged`, `-join-profile`, `-sample-rate` and the takeover's own tokens listed above. Check `node_info` `features` for `ws_bridge_join` before sending a mode other than `takeover`. `join` and `whisper` never fall back to a takeover. An engine at 1.11.0 or older does not know the field: it ignores `mode` and `whisper_to` and **silently takes over the offerer**, so a client sends `mode` other than `takeover` only when `node_info` lists `ws_bridge_join` (the same gate as `party` and `ws_takeover_party`). |
| `detach_ws_bridge` | `call_id`, `from_tag` | Detach the takeover bridge and reinstall the relay it displaced. Idempotent on a call with no bridge. On a bridge negotiated with `ws_uri` on a single-leg call (`answer_local`, or an unanswered offer), the caller is handed to the engine's own pipeline — the anchor `answer_local` builds without `ws_uri` — so prompts, recording and a later `attach_ws_bridge` work on it. An ICE leg keeps its agent and selected pair, and a DTLS-SRTP leg keeps its association (no new handshake). **Refused** on a two-leg negotiated takeover (`ws-bridge-negotiated-two-leg`) and on a DTLS-SRTP leg whose handshake has not completed (`ws-bridge-detach-dtls-pending`). On a takeover of the actor, every prompt, tone, DTMF burst and overlay playing toward the parked party (and every URL fetch still in flight for one) is **stopped before the parties are reconnected**, in the same actor step that lifts the isolation: each reports `play_finished` with reason `stopped`, ahead of the `ws_bridge_ended` (`detached`), and none leaks into the reconnected call (from the controlling connection's point of view: a prompt another connection starts in the instant of the detach is not covered). A detach the actor does not confirm leaves the takeover on the call, and the fetches it already cancelled are not restored: they ended `stopped`. The bot ending on its own does not stop them: the parties stay isolated until this verb. |
| `attach_ws_split` | `call_id`, `from_tag`, `ws_uri`, `sample_rate?`, `offerer_profile?`, `answerer_profile?` | Stream **both legs** of a live, answered two-party call to one duplex stereo WebSocket and **isolate the parties from each other**: while it is attached nothing crosses between them, each hears only what the bot sends for it. One socket per call. The `start` frame announces `direction: "duplex"`, `channels: 2`, `tracks: ["inbound", "outbound"]` and `streamId: "split-<call_id>"`; channel 0 is the offerer, channel 1 the answerer, both ways: what the bot sends on channel 0 is played to the offerer, channel 1 to the answerer. `sample_rate` is the L16 wire rate, `8000`, `16000` (default), `24000` or `48000`, each leg's codec rate converted to and from it; anything else is refused before the call is touched. The downlink is clock driven: each party's chunk is taken off its own bounded queue (one second, the oldest dropped past it) every 20 ms and a party whose queue is empty is played silence, so a channel the bot leaves quiet is silence rather than a stall and the two directions never wait on each other. Audio is encoded in each leg's own negotiated codec, on the egress stream the leg already runs. A `clear` control frame from the bot flushes the queues; `stop` ends the split. `offerer_profile` / `answerer_profile` set the uplink processing of that party, read like the `attach_ws_bridge` profile, of which only `noise_suppression` applies to a split: echo cancellation, `ws_vad*`, `ws_barge_in`, `ws_uri` and `ws_sample_rate` are refused (`ws-split-profile`) rather than ignored, and so is noise suppression on a leg whose rate cannot run it. Works on a plain relay, on a transcoding call and on every crypto bridge: SDES-SRTP, SDES to SDES, and DTLS-SRTP with or without ICE, whichever leg is secure. A plain relay is promoted to the decoding media actor for the split and demoted on detach; a crypto bridge hands its legs to the actor with the same SRTP contexts (keys, rollover counters, replay windows, SRTCP index) and the DTLS association, and each egress stream carries on under its SSRC with the next sequence number, so a receiver's SRTP estimate never slips (RFC 3711 §3.3.1) and there is no re-INVITE. A plain relay cannot renumber a stream, so its legs get a fresh SSRC for the split and the carrier's own again after it (RFC 3550 §8.2). On a DTLS-SRTP leg whose handshake is still running the attach waits for it, up to 5 s (the actor is built from the handshake's keys, RFC 5764), and fails with `the DTLS handshake has not completed` only if the keys have not arrived by then. Refused with a token first in the reason, before the bot is dialled and with the call untouched: `ws-split-not-answered`, `ws-split-answer-local`, `conference-seated` / `ws-split-seated` (a leg seated in a room), `ws-split-already-bridged` (a split, a takeover; also a split that ended on its own and has not been detached yet), `ws-split-secondary-source` (a source of a multi-source tee), `ws-split-sample-rate`, `ws-split-profile`; a bot that cannot be dialled fails the verb with the call as it was. **A re-offer is followed**: hold, resume and session refresh re-INVITEs keep the split, its socket and its queues, and the isolation never lapses on the replacement actor; a DTLS re-handshake (a new certificate) cannot be followed and cannot be allowed to reconnect the parties, so its answer is refused (`ws-split-renegotiation`) and the call keeps its association and its isolation until you detach. **The invariant: once `attach_ws_split` has succeeded (its ok, and `ws_split_started`), the call's parties never hear each other again until a `detach_ws_split` you sent has succeeded.** Before that, an attach that is refused or fails puts the previous path back: the call is as it was (if the media actor does not answer the undo, the call is left isolated and the error says to detach). The bot going away, a re-offer, a failure, a failover and a delete do not lift it. A recording keeps the parties' own voices, never the bot's (a `both` recording's second channel follows what the other party said, not what the party is played); a WebSocket tee and SIPREC keep their ingress taps, which are each party's own voice. **An X3 interception is not refused and delivers what is on each wire**: `from_target` is the target's own voice and `to_target` is what the target's leg is sent (the bot's audio, or the silence it is played when the bot is quiet or gone), not the other party's own voice, which the target no longer hears; after a detach `to_target` is the other party again (see [Lawful interception](../lawful-interception.md#split-calls)). **After any `ws_split_ended`, whatever its reason, the call is still isolated and silent in both directions** (except `detached` and `call_deleted`, where there is nothing left): the engine reports the end once and waits for you; send `detach_ws_split` to get direct audio back, or detach and attach again to reconnect. A call checkpointed while split restores isolated and silent too, with one `ws_split_ended` (`restored`) from the restoring engine. Check `node_info` `features` for `ws_split`. Native extension; not over NG. |
| `detach_ws_split` | `call_id`, `from_tag` | End the split and restore the direct path: the socket is closed, the isolation ends, and a held bridge gets its legs back where the actor left each stream (same SSRC, next sequence number, same keys), a promoted relay goes back to the in-kernel fast path. No re-INVITE. Emits `ws_split_ended` with `detached` unless the split had already ended; this is the only thing that lifts the isolation. Idempotent on a call with no split. The detach is answered only once the media actor has confirmed it applied the removal; if it cannot (its mailbox stayed full, or it is gone) the verb fails, nothing changes and the split stays isolated, so send it again. A detach that failed is never applied late: the engine moves the split's generation on first, so the actor ignores it if it finds it later. The actor lifts the isolation and answers in one step, so a detach whose answer was lost is reconciled by sending it again: it finds the parties already connected, finishes the engine's side and succeeds. |
| `attach_x3` | `call_id`, `from_tag`, `delivery`, `xid`, `correlation_id`, `target_leg` | Begin lawful-interception content delivery (ETSI TS 103 221-2 X3) on a live call: every RTP packet the engine **accepted** on either leg is framed and shipped to the Mediation Function at `delivery` (`host:port`) over its own mutual-TLS connection, while the call keeps relaying. `xid` is the 16-byte X1 task identifier as a UUID string and `correlation_id` the 8-byte session correlation (must be non-zero, and must match this session's X2 records); both are carried opaquely. `target_leg` (`caller` / `callee`) names the leg the warrant covers — PDU direction is target-relative, so the engine cannot infer it. **Refused when the node has no `x3_*` configuration**, and refused on an echo call. Accepted on an engine-answered call (`answer_local`, also while `offer_far` grows it), where the engine stands in for the callee: with `target_leg: caller` what the caller sent is `from_target` and what the engine sent it (prompt, comfort noise, in the clear, as sent) is `to_target`, and with `callee` the two mirror; the interception carries across `offer_far` and a re-answer of the same dialog on the same connection, Correlation ID and sequence, and `echo` is refused while it is attached (`node_info` lists `x3_single_leg` on a node provisioned for X3; see [Lawful interception](../lawful-interception.md#engine-answered-calls)). Accepted on a WebSocket-takeover call (`ws_uri`, or a call taken over with `attach_ws_bridge`) with the same directions, the server standing in for the callee; it follows the leg across a re-point, a detach and a re-answer into `ws_uri` (`node_info` lists `x3_ws_takeover`; see [Lawful interception](../lawful-interception.md#websocket-takeover-calls)). Accepted on a call split with `attach_ws_split`, whether the warrant arrives before or after the split: `from_target` stays the target's own voice and `to_target` is what the target's leg is sent while the split lasts (the bot's audio, silence when it is quiet or gone), switched back to the other party's audio by the detach (see [Lawful interception](../lawful-interception.md#split-calls)). Accepted on an offered call before the callee answers: delivery opens at once and content flows from the first answer, early media included (`node_info` lists `x3_attach_at_offer` on a node provisioned for X3). Accepted on a call whose leg is **seated** in a conference room (`conference_seat`), where directions stay relative to `target_leg`: when the seated leg is the target's, what it sent is `from_target` and what the room sent it (its own mixed-minus-self stream, never another seat's raw stream) is `to_target`; when the seated leg is the target's peer (the far party adopted into a room) the two swap. The engine remembers which party was seated across `conference_leave` and a later seat. Not accepted on a call whose leg has left its room. A seat that joined with `conference_join` has no call and is always the target: name the room as `call_id` and the seat's tag as `from_tag`; only the client that seated it may attach, and its events carry the room id and the tag. An interception on a call survives `conference_seat` and `conference_leave` (same connection, Correlation ID and sequence; the call can be seated in another room) and ends with the call; a joined seat's ends with `call_ended` when the seat leaves or its room stops (`node_info` lists `x3_conference_seat` on a node provisioned for X3). See [Lawful interception](../lawful-interception.md#conference-rooms). Native extension; not over NG. |
| `detach_x3` | `call_id`, `from_tag`, optional `xid`, optional `delivery`, optional `correlation_id` | Stop lawful-interception content delivery, draining whatever is buffered first. A call can carry several deliveries (one `attach_x3` per `xid`, `delivery` and `correlation_id`): with no selector every delivery of the call ends, with `xid` that warrant's deliveries, and `delivery` and `correlation_id` narrow that further (all three: exactly one); either without `xid` is refused; each ended delivery reports one `x3_ended`, and the others carry on uninterrupted. Idempotent (`node_info` lists `x3_multi_delivery`; see [Lawful interception](../lawful-interception.md#several-deliveries-on-one-call)). |

Media-control honesty, in one place:

- `play_media`, `play_dtmf`, `silence_media`, and `echo` require a media-processing
  (transcoding) call. A plain relay forwards opaque payloads and cannot synthesize into
  them; the error says so. An offer-only single-leg call (and a plain relay) is *promoted*
  into one by `play_media` itself.
- `play_media` with `{"source": "db_id"}` is rejected (`db-id media source is not
  supported`). Use `file`, `blob`, `tone` or `http`.
- `block_dtmf` is rejected on a plain SRTP bridge or a WebSocket-bridged call, whose DTMF
  is not carried as clear telephone-events. A secure *transcode* call is fine (the actor
  sees clear RTP).
- `block_media` / `unblock_media` are rejected on a WebSocket-takeover call. Its wire bytes
  are not the two-party media, and a call taken over with `attach_ws_bridge` still holds the
  displaced relay's forward rules for its detach — an unblock would walk that list and quietly
  pull leg A back off the bridge. Detach or re-point the bridge instead.
- `block_media` on an SRTP bridge (non-transcoding) is rejected: the call is not answered
  as a plain relay and has no media actor to gate.
- `block_media` also silences overlays: it drops the direction's egress entirely, and an
  overlay is not a way around that.

#### Playback sources

`source` is internally tagged on `"source"`:

| Tag | Fields | What it plays |
|---|---|---|
| `file` | `path` | A WAV on the engine host. |
| `blob` | `data_base64` | WAV bytes carried inline in the control frame, as base64 (RFC 4648 §4, padded). At most 783,360 bytes of audio (`MAX_PLAY_BLOB_LEN`), about 49 s of 8 kHz 16-bit mono; play anything longer by `file` or `http`. The earlier `data` array of byte values is still accepted but costs about 3.5 characters per byte, capping a blob near 300 KB. |
| `tone` | `tone` | A synthesised call-progress tone — see [Tones](#tones). |
| `http` | `url` | A WAV fetched over `http://` / `https://` by the engine — see [Playback from a URL](#playback-from-a-url). |
| `db_id` | `id` | Rejected; there is no media database. |

Recorded audio (`file`, `blob`, `http`) is 16-bit linear PCM WAV, any sample rate, any
channel count — it is downmixed to mono and resampled onto the leg's codec rate. A `tone`
is synthesised **at** the leg's rate and never resampled.

#### Overlay playback

`"overlay": true` mixes the playback **under** whatever the leg's egress is already
carrying instead of replacing it: ringback beneath a leg that has not answered, hold music
beneath silence, a background bed beneath a live conversation.

- **Four slots per direction.** Each is addressed by its own `play_id` and ends with its
  own `play_finished`. Starting a fifth is rejected with an error naming the cap (`no free
  overlay slot (limit 4)`) — the four already running are untouched. A cap rather than a
  displacement, because a controller that loses a playback it believes is running has no
  way to notice.
- **An overlay supersedes nothing**, including another overlay. Only a non-overlay
  `play_media` supersedes, and it supersedes only the previous non-overlay playback.
- **It rides the live stream when there is one** (one overlay frame per emitted egress
  frame, so it plays at real time and adds no packets), and **carries the stream itself
  when there is not** — which is what makes ringback toward a leg receiving no media work
  at all.
- Mixing accumulates in 32 bits and saturates to 16, so a loud overlay over loud speech
  clips rather than wrapping.

#### Gain

`gain_decibels` sets a playback's level, in **whole decibels** relative to the source's own
level. Range **−60 … +12 dB**, clamped (a request outside it lands on the nearer bound, it
is not an error); omitted means 0 dB. It applies to overlay and superseding playback alike,
and `set_play_gain` changes it on a playback that is already running.

Attenuation is exact to better than 0.1 dB across the whole range (a Q16 fixed-point
multiplier), and the result saturates, so `+12` on already-loud audio clips rather than
wrapping. −60 dB is the floor rather than a mute: it is 1/1000 of the source's amplitude,
inaudible under anything.

#### Tones

`{"source": "tone", "tone": "..."}` synthesises call-progress audio, so ringback and busy
need no audio files provisioned. The string is a **preset name** or a **cadence spec**; the
two are told apart by the `/` — no preset name contains one, and no cadence spec is valid
without one.

Every component is generated at −13 dBm0, so a two-frequency tone sums to the −10 dBm0
nominal of ITU-T E.180/Q.35 §2. Every preset repeats forever (a call-progress tone plays
until the call progresses): bound it with `duration_ms`, or `stop_media` it.

| Preset | Frequencies | Cadence | Source |
|---|---|---|---|
| `ringback_eu` | 425 Hz | 1 s on / 4 s off | ETSI ETR 187 (1995-04) §4.2; 425 Hz per ITU-T E.180/Q.35 (03/98) §5.3 |
| `busy_eu` | 425 Hz | 0.5 s on / 0.5 s off | ETSI ETR 187 §4.3; ITU-T E.180/Q.35 §6.4 |
| `congestion_eu` | 425 Hz | 0.2 s on / 0.2 s off | ETSI ETR 187 §4.4; ITU-T E.180/Q.35 §6.4 |
| `dial_eu` | 425 Hz | continuous | ETSI ETR 187 §4.1; ITU-T E.180/Q.35 §4.1, §4.3 |
| `call_waiting_eu` | 425 Hz | 0.2 on / 0.6 off / 0.2 on / 3 s off | ETSI ETR 187 §4.6 |
| `ringback_na` | 440 + 480 Hz | 2 s on / 4 s off | Telcordia GR-506-CORE §17.2.5; ITU-T E.180 Suppl. 2 (2003), United States |
| `busy_na` | 480 + 620 Hz | 0.5 s on / 0.5 s off | Telcordia GR-506-CORE §17.2.6 |
| `congestion_na` | 480 + 620 Hz | 0.25 s on / 0.25 s off | Telcordia GR-506-CORE §17.2.7 |
| `dial_na` | 350 + 440 Hz | continuous | Telcordia GR-506-CORE §17.2.1 |
| `call_waiting_na` | 440 Hz | 0.3 s on / 10 s off | Telcordia GR-506-CORE §14.2 / GR-571-CORE; ITU-T E.180 Suppl. 2, United States |
| `ringback_uk` | 400 + 450 Hz | 0.4 on / 0.2 off / 0.4 on / 2 s off | ITU-T E.180 Suppl. 2 (2003), United Kingdom |
| `busy_uk` | 400 Hz | 0.375 s on / 0.375 s off | ITU-T E.180 Suppl. 2, United Kingdom |
| `congestion_uk` | 400 Hz | 0.4 on / 0.35 off / 0.225 on / 0.525 off | ITU-T E.180 Suppl. 2, United Kingdom |
| `dial_uk` | 350 + 440 Hz | continuous | ITU-T E.180 Suppl. 2, United Kingdom |

Three notes so the citations stay honest. ITU-T E.180/Q.35 specifies tone/silence as
*envelopes* (ringing: tone 0.67–1.5 s, silence 3–5 s) and recommends 425 Hz, but never
states one cadence — so the concrete European set cites **ETSI ETR 187**, whose values all
sit inside those envelopes. The Telcordia clause numbers are quoted second-hand from
CableLabs PacketCable NCS `PKT-SP-EC-MGCP-I10-040402` Appendix A, which reproduces them
per-frequency; GR-506-CORE itself is paywalled. And two national tones fall outside E.180's
*recommended* envelope (the NA 2 s ring tone, the UK 2 s silence) — that is the
administration's choice, faithfully reproduced.

**Cadence spec** — for anything the table does not cover:

```text
spec        = segment *( "," segment ) [ "*" repeat ]
segment     = components "/" duration
components  = component *( "+" component )
component   = 1*DIGIT           ; frequency in Hz, 1..=4000; a single "0" means silence
duration    = 1*DIGIT           ; segment length in ms, 1..=60000
repeat      = 1*DIGIT / "inf"   ; whole-spec cycles, default 1; "inf" plays until stopped
```

At most 3 simultaneous components per segment and 8 segments per spec. Whitespace around
any token is ignored. Examples:

- `425/1000,0/4000*inf` — the European ringing cadence, forever.
- `440+480/2000,0/4000*3` — a dual-frequency burst, three cycles.
- `425/1000*inf` — continuous 425 Hz (back-to-back 1 s segments, no gap).

A malformed spec is a control error naming the offending segment; it never starts a
playback and never panics.

#### Playback from a URL

`{"source": "http", "url": "https://…/prompt.wav"}` has the engine fetch the WAV itself.
The accept returns a `play_id` **immediately, with no `duration_ms`** — the length is not
known until the body arrives — and the fetch runs on its own task, so a slow server never
touches the media path or the control connection. Any failure resolves the playback with
`play_finished` reason `error` under that `play_id`; `stop_media` in the window between the
accept and the body cancels the fetch instead of letting it start playing later.

Every bound is a hard stop, configurable on the daemon:

| Bound | Flag / config key | Default |
|---|---|---|
| DNS + TCP + TLS, per hop | `--media-fetch-connect-timeout-ms` | 2000 ms |
| Wait for response headers | `--media-fetch-first-byte-timeout-ms` | 5000 ms |
| Whole fetch (redirects + body) | `--media-fetch-timeout-ms` | 15000 ms |
| Response body size | `--media-fetch-max-bytes` | 8388608 (8 MiB) |
| Redirect hops | `--media-fetch-max-redirects` | 3 |
| Host allow-list | `--media-fetch-allow-host` (repeatable) | *empty = unrestricted* |

The size cap is checked against `Content-Length` before a byte is buffered **and** enforced
while reading, so a chunked response that declares nothing is cut off too.

!!! warning "The URL is fetched from the engine's own network position"
    This is an SSRF surface by construction, in the same way rtpengine's `file` source is a
    local-filesystem surface. What bounds it: only `http` and `https` are accepted (no
    `file:`, `ftp:`, `gopher:`), and **every redirect hop is re-validated** against that
    rule and against the allow-list, so an open redirect cannot walk the fetch onto another
    scheme or another host.

    With no `--media-fetch-allow-host` the engine will fetch **any host it can route to**.
    That is the right default only because the control plane is authenticated and owns the
    call. If you do not fully trust it, set the allow-list (exact, case-insensitive host
    match — no wildcards, no suffix matching), put the engine behind an egress policy, or
    leave the URL source unused.

### Recording and forking

| Verb | Fields | Purpose |
|---|---|---|
| `start_recording` | `call_id`, `from_tag`, `format?`, `recording_dir?`, `path?`, `direction?`, `channels?`, `max_duration_ms?`, `silence_ms?`, `bitrate_bps?`, `additional_sources?` | Begin recording a live call. `additional_sources` (`[{call_id, from_tag}]`) makes ONE recording of several calls, for a SIPREC recorder whose recorded streams are `answer_local` calls of their own: `call_id` / `from_tag` are source 0 (channel 0, and the call the `recording_id`, `stop_recording` and the events name), each entry adds the next channel, 2 to 8 sources in all. `stereo` needs exactly 2 (left source 0, right source 1), `mono` sums them all (saturating). Each source contributes what its call received, so only `direction: ingress` (or absent) is accepted, and `format` must be `wav` or `ogg_opus`, not `pcap`. A source another client owns is as unknown as one that does not exist, and a call listed twice is refused; a source is identified by its `call_id` alone, so every stream may share one `from_tag`. The sources share one 20 ms clock: a source that starts late or goes quiet is silence in its channel, so the channels stay aligned, and the clock starts at the first audio. `recording_finished` is emitted once, after the file is closed, naming source 0, and the recording ends when **any** source call ends (`call_ended`) or on `stop_recording` (`stopped`; any source's `call_id` addresses it, and every source must be the client's). A source call cannot be seated or taken over by a bot while it feeds a recording. Check `node_info` `features` for `record_multi_source`. `format` is `pcap` (default — raw RTP/RTCP datagrams verbatim, any codec, to `{recording_dir}/{call_id}.pcap`; refused on a secure or WebSocket-bridged call), `wav` (**decoded** audio, streamed to disk, which a secure call supports: after the decode on a transcoded one, and on a crypto bridge by decoding the plaintext the bridge holds between its transforms, with the bridge left relaying and not rebuilt) or `ogg_opus` (the same decoded audio, Opus-encoded into an Ogg file, RFC 7845; a generated name ends `.opus`). `bitrate_bps` is for `ogg_opus` only: 6000 to 510000, default 16000 per channel; given with another format, or out of range, the verb fails. An `ogg_opus` recording at a rate Opus cannot take (anything but 8/12/16/24/48 kHz) fails too, with the call untouched. Check `node_info` `features` for `record_ogg_opus` first: an engine without it cannot parse the format and fails the whole frame. A decoded (`wav` or `ogg_opus`) recording accepts with a `recording_id` and completes with a `recording_finished` event carrying the same id, emitted only once the file is closed. `direction` is `ingress` (default — what the parties sent, i.e. a voicemail message), `egress` (what the engine sent them: prompts, announcements) or `both`; `channels` is `mono` (default) or `stereo` (caller left, the other side right; on a single-leg call the right channel is what the caller heard, the engine's prompts or a voice bot; one source records mono whatever is asked). `max_duration_ms` and `silence_ms` are evaluated in the engine. A decoded recording on a plain relay, like a tee, decodes a copy beside the relay, which keeps forwarding every packet as it arrived. Works on a single-leg `answer_local` call, which is what a voicemail box is, and on a call a voice bot has taken over (`ws_uri` at answer, or `attach_ws_bridge` on an engine-answered call): the caller is tapped as decoded, before the bot-facing noise suppression, echo cancellation and turn-taking, and the bot as rendered toward the caller, so audio a barge-in flushed is not in the file. A bot that displaced one party of a relayed two-party call refuses it (`recording-needs-an-anchored-takeover`), because handing that leg back restores a relay with no decoded audio to carry the recording on. |
| `stop_recording` | `call_id`, `from_tag`, `recording_id?` | Stop a recording. With a `recording_id`, stops exactly that one and leaves anything else on the call running; without one, stops every recording on the call (what rtpengine's `stop recording` means). A decoded recording's `recording_finished` event is emitted after its file is closed, so a controller that stops and then reads the file never sees a partial one. |
| `start_capture` | `call_id`, `from_tag`, `capture` | Start the `capture` (the profile flag's object) of a live, answered call, from now on. `from_tag` names the party whose leg is captured (`coverage: leg`; `call` covers both). Both hops (the party's packets in and the engine's packets to it) as the engine sees them decrypted, wall-clock timestamps, written as `<name>.<node_id>.media.pcap.part` and renamed on close; `pcap_finalized` reports it. The call is held off the in-kernel relay while it runs, and given back when it ends. The same `name` again is a no-op; another name or an overlapping coverage on a party already captured, a name whose final file already exists, a node without a spool and `audio: full` above the node's `pcap_audio_max` are refused. Refused on a data-only call, a conference seat and a WebSocket takeover. A call on a crypto bridge (SDES or DTLS-SRTP relayed without decoding) is captured as the plaintext the bridge holds between its transforms, RTP and RTCP (mux and separate port) both hops, each stamped with the address the datagram really came from or went to (a NATed peer's latched address, not its signalled one), and never the ciphertext. Native extension; not over NG. On a call joined by `join_leg` it is answered on the host's relay and writes that call's own leg only (see `join_leg`). |
| `stop_capture` | `call_id`, `from_tag`, `coverage?` | End a capture: with `coverage: leg` (default) the one that covers `from_tag`'s party (its leg file or the whole-call file), with `call` every capture on the call. For each file: the file is flushed, fsynced and renamed, then `pcap_finalized` is emitted with reason `stopped`. Idempotent: a call with no capture answers `ok`. A deleted call ends its capture the same way, reason `call_deleted`; a failed write ends it with `write_error` (the file keeps what was written before, and the call is released within a second like after a stop). Native extension; not over NG. |
| `add_recording_source` | `call_id`, `from_tag`, `recording_id`, `source`, `ingress?`, `egress?`, `owner_egress?`, `label?` | Sum another call into a running recording, from now on. `source` is `{call_id, from_tag}`, a call of the same client. `ingress` (what the source's party sent) and `egress` (what it was sent) each name the channel it is summed into, `left`, `right` or `none` (the default); at least one must be on a channel, and on a mono recording `left` and `right` are both the one channel. It is summed over what the channel already carries, the whole frame added wide and clamped once. While the recorded call's own parties send audio, the source lands in the frame it arrives during; while they are quiet (a hold), the engine runs the file on a wall clock, one frame per frame period however many directions are added, and a source that stops sending (DTX) is silence for that long. A gap in the source is silence, never a jump. A stretch in which no party of either call sends anything for longer than the frame queue (16 frames) is shortened to it. `owner_egress: "mute"` records silence in place of what the recording's own call is sent for as long as the source is on (a ringback or hold prompt under a consult); it needs a recording that keeps that audio on a channel of its own (`direction: both`, `channels: stereo`), and it changes the file, never the call. `label` is opaque and echoed on `recording_source_removed`. Refused: an unknown call or recording, a `pcap`, room or multi-source recording, the recording's own call, a source already on it, more than 8 sources in all, and a source that is seated in a conference, crypto-bridged, a relayed call a bot took over, or a WebSocket call whose bridge is not running. |
| `remove_recording_source` | `call_id`, `from_tag`, `recording_id`, `source` | Take an added source off. The recording goes on, `recording_source_removed` reports `requested`, and an `owner_egress: "mute"` is lifted. A call that is not an added source of the recording is refused. |
| `subscribe_request` | `call_id`, `from_tags[]`, `sdp?`, `profile` | SIPREC fork (RFC 7866): the engine *offers* the named legs' media to a recording server, `a=sendonly`. Send `sdp: null`; an SDP-bearing request (SRS offering first) is rejected. One send-only endpoint per `from_tags` entry: the offer has one `m=` line per tag, in `from_tags` order, each on its own port with that leg's negotiated codec (RFC 7866 §7.1.1), so the recorder gets every party as its own stream. Returns the offer SDP and a `to_tag`. |
| `subscribe_answer` | `call_id`, `from_tag`, `to_tag`, `sdp` | Complete the subscription with the SRS's answer; the tees start. The answer must have as many `m=` lines as the offer, in the same order: `m=` i is the SRS address for `from_tags[i]`, and leg i's RTP leaves endpoint i toward it. A port-0 `m=` declines that stream (RFC 3264 §6) and that leg is not tee'd. A different `m=` count is an error and nothing is installed (the subscription can still be answered). Repeating the same answer is a no-op; a different answer on an answered subscription is refused. |
| `unsubscribe` | `call_id`, `from_tag`, `to_tag` | Tear down the subscription: every endpoint and tee. |

A source named at start (`additional_sources`) and one added later follow different rules.
A start-time source is part of the recording: when its call ends, the recording ends
(`recording_finished`). An added source is only ever taken off: its call ending
(`source_ended`), its media moving where the recording cannot follow, such as a bot
takeover, a conference seat or a released far leg (`source_released`), or
`remove_recording_source` (`requested`) each send `recording_source_removed`, and the
recording goes on. A re-offer on the source call keeps it on. When the recording itself
ends, its added sources go with it and `recording_finished` is the only event.

Both recording and SIPREC copy the source leg's original ingress RTP byte-for-byte (its
negotiated codec, no re-encode), so they work on any codec the engine can relay,
including ones it cannot transcode. Both are rejected on SRTP-bridged and
WebSocket-bridged calls, whose on-the-wire bytes are ciphertext or diverted; decrypting
before recording is a follow-up.

#### What each tap carries while a bot is joined

`attach_ws_bridge` with `mode: join` or `mode: whisper` mixes the bot into what a party hears.
Recordings and interceptions mirror what each party actually heard, so the bot is recorded
**once, on the heard channel of its hearer**: the offerer for a join and for a whisper to the
offerer, the answerer for a whisper to the answerer. Every end of the join (a detach, the bot
closing, an engine-side end, a delete) gives the channels back.

| Tap | Offerer's side | Answerer's side |
|---|---|---|
| Decoded recording, `both` (channel 0 the offerer, channel 1 what the offerer hears) | channel 1 carries the bot on a join and on a whisper to the offerer (channel 0 never carries it when the offerer is the hearer) | channel 0 is swapped for what the answerer hears (the offerer's voice and the bot) during a whisper to the answerer, never on a join or a whisper to the offerer |
| Decoded recording of an SDES or DTLS call, and a WebSocket tee (caller and callee channels) | the callee channel is what the offerer hears (the other party and the bot) | the caller channel is what the answerer hears, during a whisper to the answerer only. A caller-only tee carries the offerer plus the bot during a whisper to the answerer |
| SIPREC (`subscribe_request`) | each party's own ingress, byte for byte: never the bot | the same |
| pcap capture | the wire: the mix toward every party that hears the bot | the same |
| Lawful interception (X3) | what the target hears | what the target hears |

A recording or tee started while the bot is joined gets the same view from its first frame,
also while the bot is still being dialled (the tap waits for the join to settle, bounded). A
tap that cannot be given its view is refused, never left on the wrong channel.

### Fax

The engine is the fax receiver of a single-leg call it answers itself (`answer_local`, or an
answered `offer_local`), over T.38 (ITU-T T.38, UDPTL). Pages are written to a TIFF Class F file
(RFC 2306). Every refusal is `<verb>: fax-<token>: <detail>`.

| Verb | Fields | Purpose |
|---|---|---|
| `fax_receive` | `call_id`, `from_tag`, `path`, `local_station_id?`, `ecm?`, `max_rate_bps?`, `sip_call_id?` | Arm the call as a fax receiver; the result carries `fax_id`, which every fax event names. `sip_call_id` is the SIP `Call-ID` of the dialog carrying the fax, echoed on every fax event; absent, the events carry the call's own profile `sip_call_id`, if it has one (visible ASCII, at most 256 bytes, else `fax-bad-sip-call-id`). The audio goes on until the peer switches the call to T.38. `path` is the absolute path of the file to write; its directory must exist, and `<path>.partial` is created at once, so a bad path fails the verb (`fax-bad-path`). `local_station_id` is the CSI sent to the sender (digits, `+` and space, at most 20; `fax-bad-station-id`). `ecm` (default `true`) offers error correction mode (T.30 Annex A). `max_rate_bps` caps the rate: the fastest T.30 rate at or below it is the fastest allowed, below 2400 is refused (`fax-bad-rate`). Arming ends prompts and decoded recordings on the call (`play_finished` / `recording_finished` reason `fax`), and while a fax is armed or running `play_media`, `stop_media`, `set_play_gain`, `play_dtmf`, `start_recording`, `join_leg`, `conference_seat`, `attach_ws_bridge` and `attach_ws_split` are refused `fax-active`. Refused `fax-not-single-leg` (a relay, a seat, a WebSocket takeover or a secure call), `fax-not-answered` (an `offer_local` offer not answered yet), `fax-already-armed`, `fax-call-joined`. |
| `fax_send` | `call_id`, `from_tag`, `path`, `local_station_id?`, `ecm?`, `max_rate_bps?`, `sip_call_id?` | Arm the call as a fax sender, on an `answer_local` call or an `offer_local` call once answered; the result carries `fax_id`. The call stays on audio until the peer switches it to T.38, exactly as for `fax_receive`; meanwhile the engine calls with CNG toward the far end (T.30 §4.2: 1100 Hz, on 0.5 s, off 3 s), the tone a gateway listens for before it re-offers T.38. CNG ends at the switch, at `fax_stop` or with the call; it is the engine's own, so no `play_finished` is sent for it and the playback verbs are refused `fax-active` rather than reaching it. `path` is the absolute path of a TIFF Class F file (at most 16 MiB), read and checked when the verb arrives: a file that cannot be read is refused `fax-bad-path`, one outside the profile the engine sends `fax-bad-tiff` (one strip per page, bilevel, `ImageWidth` 1728, 204 by 98 or 196 dpi, `FillOrder` 1 or 2, Compression 3 or 4). Each page is coded the way the receiver's DIS allows (MMR, MR or MH; a fine page reduced to standard by sending every second line when the receiver lacks fine). `local_station_id` is the TSI sent to the receiver; `ecm`, `max_rate_bps` and `sip_call_id` and the other refusals as for `fax_receive`, and one fax at a time: a call armed either way refuses both verbs `fax-already-armed`. The file is only read, never moved or removed. |
| `fax_stop` | `call_id`, `from_tag`, `fax_id` | Stop the armed or running fax: a running session ends with DCN (T.30 Phase E), and `fax_failed` reason `stopped` follows with the pages kept. Refused `fax-unknown-id` when `fax_id` is not the call's armed fax. |
| `fax_t38_offer` | `call_id`, `from_tag` | Switch an armed call to T.38 from the engine's side, for a gateway that never re-offers itself. The reply's `sdp` is the re-INVITE's offer: every stream of the call's last description kept in place at port 0 (RFC 3264 §8.2), then `m=image … udptl t38` on a new image endpoint with the engine's T.38 parameters (`T38FaxVersion:3`, `T38MaxBitRate` 14400 or the fax's cap, `transferredTCF`, `T38FaxMaxBuffer:1800`, `T38FaxMaxDatagram:400`, `t38UDPRedundancy`), its `o=` one version above the last description. Nothing else changes until the answer: the audio, and an armed sender's CNG, go on. The offer belongs to the armed fax: `fax_stop` withdraws it and frees its endpoint. An image stream the peer refused earlier keeps its slot at port 0, and the new one takes it (RFC 3264 §8.1). Refused `fax-not-armed`, `fax-t38-offer-pending` (one offer at a time), `fax-t38-switched` (already on T.38) and `fax-t38-busy` (a switch is being made: retry). |
| `fax_t38_answer` | `call_id`, `from_tag`, `sdp`, `profile?` | The peer's answer to `fax_t38_offer`: the call switches to T.38 as on the peer's own switch (the audio pipeline stops, the terminal starts on the offered endpoint, `fax_transport_changed` follows) and the result carries no `sdp`. The answer's values settle the session (T.38 Annex D §D.2.3.5): its `T38FaxVersion` (above the offer's 3 is refused), its `T38FaxMaxDatagram` and its error correction (`t38UDPFEC` is refused, only redundancy was offered). `profile` carries `received_from` and the source flags, as on `answer_local`. Refused `fax-t38-no-offer` with no offer out, `fax-t38-no-image` for an answer that accepts no `m=image … udptl t38` stream (the offer stays out for `fax_t38_cancel`), `fax-t38-unsupported` for parameters that do not fit the offer, `fax-t38-busy` while another switch is being made. An answer that refuses the image stream at port 0 leaves that m-line in the session, so the audio `fax_t38_cancel` hands back keeps it at port 0 (RFC 3264 §8). |
| `fax_t38_cancel` | `call_id`, `from_tag` | Withdraw the engine's T.38 offer after the peer refused it (488, 606) or the re-INVITE failed: the offer's image endpoint is freed. The reply's `sdp` is always the call's current audio restated as an offer (the engine's last audio description, a DTLS role back at `actpass` as RFC 8842 §5.5 asks of a later offer), its `o=` one version up. With no offer out it changes nothing, so it can be repeated, and `fax_t38_offer` may follow again. A peer's own switch while the engine's offer is out voids the offer the same way. Refused `fax-t38-switched` once the call is on T.38, `fax-not-answered` before the call has audio, `fax-t38-busy` while a switch is being made. A peer switch (`answer_local` or `reoffer`) that arrives while the engine is making one is refused `fax-t38-busy` too. Refused `fax-not-answered` too while the engine's own `offer_local` waits for its answer. The offer lists only the audio format the call runs on, with its telephone-event and comfort noise (RFC 3264 §8). The peer's answer to it comes back as `answer` (below). |
| `answer` after `fax_t38_cancel` | `call_id`, `from_tag`, `to_tag`, `sdp`, `profile` | The peer's answer to the audio offer `fax_t38_cancel` returned. It is needed after a 2xx to `fax_t38_offer` that took no image stream: that answer left the audio at port 0, so the controller re-offers the audio with the cancel's `sdp`. It is not needed after a 488 or 606, which changed nothing (RFC 3261 §14.1). `from_tag` is the caller's; `to_tag` selects nothing. The call's audio moves to the answered address in place, on its own ports: the engine sends there, gates the caller's source around it and latches afresh, barring the transport the caller left (a new `received_from` in `profile` counts as a new address), since a re-enabled stream may come back on another port and SSRC (RFC 3264 §8.3.1). The result carries no `sdp`. It is taken once, while that offer is out: a later `fax_t38_offer` or a peer switch voids it, and `fax_stop` does not. Refused `fax-audio-refused` (the audio kept at port 0: the call has no media), `fax-audio-codec` (the offered format not taken, mapped to another codec, or under another number than the engine sends on), `fax-audio-transport` (keying or an address the offer did not state: plain for secure or secure for plain, another `a=crypto` line than the offered one, another DTLS association, a DTLS leg moved to another address, or another address family; a new SDES key under the offered line is taken on the leg, RFC 4568 §7.1.4), `fax-audio-ice` (changed ICE credentials, or a move on a call that runs ICE), `fax-audio-undelivered` (the media pipeline did not take it), `fax-audio-no-offer` (the offer was voided while the answer was checked), `fax-t38-busy` while a switch is being made. A refused answer changes nothing. |

`fax_detection` tells the controller that the far end is a fax machine before anything is armed: `fax_detected` `cng` on a call it answered means a fax is calling (arm `fax_receive`), `ced` on a call it placed means a fax answered. CNG is reported on its first burst that lasts 390 to 610 ms at 1100 Hz ± 45 Hz (T.30 §4.2 allows 0.5 s ± 15 % and ± 38 Hz), CED once 2100 Hz ± 22 Hz has lasted 400 ms (T.30 §4.1.1 allows ± 15 Hz for 2.6 to 4 s), so it is reported while still sounding. The same detector does not hear DTMF, dual-tone progress tones or speech.

The switch to T.38 is the peer's re-INVITE, handed to the engine as another `answer_local` on the
call (or a `reoffer` from the call's own party) with an SDP whose only stream is `m=image … udptl
t38` (or whose audio is declined beside one). On an armed call this keeps the call, its CDR and its
`fax_id`: the audio pipeline stops (its ports stay bound), one image endpoint is bound, the terminal
armed (receiver or sender) starts on it, and the answer states the engine's own T.38 parameters (T.38 Annex D §D.2.3.5): `T38FaxVersion` the offer's
or 3 if lower, `T38MaxBitRate` 14400 or the cap, `transferredTCF`, `T38FaxMaxBuffer:1800`,
`T38FaxMaxDatagram:400`, and `T38FaxUdpEC` redundancy, or none when the offer has none (a FEC offer
is answered with redundancy). `fax_transport_changed` follows. A later re-offer of the same session
(a refresh) is answered on the same endpoint; one that moves it to another address or changes its
T.38 parameters is refused `fax-t38-unsupported`, since the running terminal cannot follow it. On a call with no fax armed the switch is refused
`fax-not-armed`; `localTCF`, or a transport other than UDPTL, is refused `fax-t38-unsupported`.

A received file is written once the session ends: to `<path>.partial`, synced, then renamed to
`path`, and only then is `fax_completed` sent. A session that fails after keeping pages leaves them, whole pages
only, at `path` (named as `partial_path`); one with no page leaves no file. A page refused for its
copy quality (RTN) is sent again by the sender and is not kept. When the engine sends, `fax_page`
(`direction: send`) follows the receiver's answer to each page: `confirmed` for MCF or PIP,
`degraded` for RTP, `rejected` for RTN or PIN (the page goes again); `fax_completed` follows the
receiver's confirmation of the last page and DCN, with `path` the file sent and `remote_station_id`
the receiver's CSI, and `fax_failed` counts the pages the receiver confirmed (`page_rejected` when
DCN went out with a page never confirmed; `file_error` when a page of the file does not decode,
which the verb's check cannot see). `query` carries `fax` (`fax_id`,
`direction`, `transport` once switched, `pages`) while a fax is armed or running. Fax state is not
checkpointed: a call restored on a standby has no fax.

### Conferencing

| Verb | Fields | Purpose |
|---|---|---|
| `conference_join` | `conference_id`, `from_tag`, `sdp`, `role`, `profile`, `dtmf?` | Join (or lazily create) a mixing conference. `dtmf` is `events` (the default) or `forward`; see [Forwarding digits](../cookbook/conferencing.md#forwarding-digits-to-the-other-seats). The answer never echoes the participant's own `a=ssrc`, `a=msid` or `a=extmap` lines; it names the SSRC the room sends the participant (`a=ssrc:<ssrc> cname:<cname>`), so a WebRTC participant binds the stream it actually receives. The engine answers the SDP in one codec, the first offered one it can decode, encode and hold in the room after the profile's codec flags (as `answer_local` chooses); the participant hears the room mixed-minus-self. `ok` means the room seated the participant: a refused seat (no codec qualifies, a from-tag already seated, a full room) is an error naming the reason, see [Conferencing](../cookbook/conferencing.md#which-codec-a-seat-gets). Beside the audio stream and a text stream the room anchors, every other stream in the offer is declined with port 0 (RFC 3264 §6). |
| `conference_offer` | `conference_id`, `from_tag`, `role?`, `profile?`, `dtmf?` | Offer a **new seat** for a participant the room calls out to (RFC 4579 §5.5 dial-out). Answers `ok` with an SDP **offer** (RFC 3264 §5) and `to_tag` = `from_tag`: one engine endpoint, plain `RTP/AVP`, `a=sendrecv`, `a=rtcp-mux`, listing every codec this build can mix (Opus, AMR-WB with `amr`, G.722, AMR with `amr`, PCMU, PCMA, G.729 with `g729`, G.726-32, GSM) edited by the profile's codec flags, plus telephone-event per clock rate. The seat is pending, outside the room, until `conference_answer`. IPv4 unless `profile.address_family` is `IP6`; the near `direction` interface. A profile asking for SDES/DTLS (`transport_protocol` other than `RTP/AVP`, `dtls` other than `off`) or `ice: force` is refused. A from-tag already pending or seated is refused. |
| `conference_answer` | `conference_id`, `from_tag`, `sdp`, `received_from?` | The participant's answer to a `conference_offer`; seats it exactly as `conference_join` would (same source gate and latch, `a=recvonly`/`a=inactive` seats it held). The seat's codec is the answer's first audio format, which must be a payload type the offer listed. `received_from` is the real post-NAT source IP of the participant's answer, exactly as on `conference_join` (below); it is the answer's, not the offer's, so `conference_offer` takes none. Answers `ok` with no SDP. No pending offer, an un-offered codec, a rejected stream (port 0), a secure answer or a seat the room refuses is an error, and the offered seat's endpoint is freed. |
| `conference_seat` | `call_id`, `from_tag`, `conference_id`, `role?`, `dtmf?` | Move one leg of a **live, answered two-party call** into a room **in place** — the merge step of a three-way call. `from_tag` is the leg's tag in the call (its `from_tag` or `to_tag`) and becomes its tag in the room. The leg keeps its engine endpoint, latched peer, codec and payload types, SDES-SRTP contexts or DTLS association, and ICE pair, so nothing is signalled to the far party; answers `ok` with no SDP. A leg on the in-kernel relay is moved onto the decoding path by the same command. The room originates its own stream toward the party (new SSRC, sequence and timestamp base, RFC 3550 §8), marks its first packet, and an RTCP `BYE` for the stream the party had been receiving goes first where the engine knows its SSRC. The leg's former peer is released (endpoint freed) **only once the seat is in**: a refusal — no encoder for the leg's codec in this build, decoder and encoder disagreeing on rate, interval or channels, an interval over 120 ms, a full room, a tag already seated, a draining node — leaves the call relaying exactly as it was. Also refused: an unanswered or single-leg call, a WebSocket-takeover call, `fax_passthrough`, a call carrying text or fax beside its audio, SRTP the engine relays end to end without a key, a DTLS leg whose handshake does not complete within 5 s, and a call with a pcap recording, WebSocket tee or bridge, media subscription, DTMF block or echo mode attached (the reason names which; stop it first). A **lawful interception** does not block the seat: it follows the leg into the room (see `attach_x3`). A decoded (`wav` / `ogg_opus`) recording running on the call **carries over**: same `recording_id`, same file, no second one, the party's voice kept on its own channel and what the room sends it on the other. A DTLS-SRTP leg whose handshake is still running when the seat arrives is waited for (RFC 5764: the keys come out of the handshake), up to 5 s, then the seat proceeds; a call deleted during the wait answers `unknown call`. Honours `scope`. See [Seating a live call's leg](../cookbook/conferencing.md#seating-a-live-calls-leg). |
| `conference_leave` | `conference_id`, `from_tag` | Leave; the room tears down when the last participant leaves. On a seat offered and not yet answered it frees the seat. On a leg seated with `conference_seat` it frees nothing: the leg returns to its call as a one-legged call on the same endpoint (relaying nothing), which you `delete` or seat again. |
| `conference_route` | `conference_id`, `from_tag`, `role`, `dtmf?` | Live-update a participant's routing role and, when `dtmf` is given, its digit forwarding (`events` or `forward`); absent, the forwarding is left as it is. An error when the room or the participant does not exist. |
| `conference_bridge` | `conference_id_a`, `conference_id_b`, `direction` | Bridge two rooms (`both`, `a_to_b`, `b_to_a`). |
| `conference_unbridge` | `conference_id_a`, `conference_id_b` | Undo a bridge between two rooms, in both directions whichever way it was made. An error when either room does not exist or the two are not bridged. |
| `conference_play` | `conference_id`, `source`, `repeat_times?`, `start_pos_ms?`, `duration_ms?`, `gain_decibels?` | Play audio **into a room** — an entry tone, a "this conference is being recorded" announcement, music for a lone participant. Mixed as a non-participant source: everyone hears it and nobody is mixed-minus-self against it. Up to four at once, each with its own `play_id`, accepting with that id and ending with a `play_finished` carrying `conference_id` (and an empty `call_id`). `play_media` cannot do this — it resolves through the call registry, which a conference never enters. |
| `conference_stop_play` | `conference_id`, `play_id?` | Stop one room playback, or all of them when no `play_id` is given. An id that is not running is an error, not a hollow success. |
| `conference_set_play_gain` | `conference_id`, `play_id`, `gain_decibels` | Retune a running room playback's gain, −60…+12 dB — how an announcement ducks under a conversation rather than burying it. |
| `conference_start_recording` | `conference_id`, `path?`, `recording_dir?`, `max_duration_ms?`, `silence_ms?` | Record the room's **listener mix** (what a listener hears, including any bridged room and any room playback) to a decoded WAV, streamed to disk. Accepts with a `recording_id` and completes with a `recording_finished` carrying `conference_id`. Pinned to 16 kHz for its lifetime, so a room that goes wideband mid-recording does not change sample rate inside one file. |
| `conference_stop_recording` | `conference_id`, `recording_id?` | Stop one room recording, or all of them. |
| `join_leg` | `call_id`, `from_tag`, `leg: {call_id, from_tag}` | Join a browser's DTLS-SRTP leg into another call's relay, **in place**, with no SDP and no re-INVITE: the **lender** `leg` is a single-leg call (`answer_local` or `offer_local`) whose leg is a keyed DTLS-SRTP one (a browser's); the **host** (`call_id`, `from_tag`) is a plain RTP, SDES or DTLS-SRTP call, either single-leg (a browser on `answer_local` or `offer_local`) or relayed two-leg (the kept leg of any keying). For a two-leg host `from_tag` names the leg that stays, and the other leg is released **only once the join is in** (as for `conference_seat`). **DTLS on both sides.** A DTLS host and a DTLS lender run in one relay that is keyed by each party's own association (the relay waits for both keys before it opens); neither association is touched, so neither browser handshakes again and each keeps its own certificate fingerprint, `a=setup`, `a=tls-id`, ICE credentials, replay window and gate, and its reply latch (a host that ran on a crypto bridge restarts its latch inside the bridge flow's unchanged accepted source; the relay never presents one call's identity on the other). Each DTLS flow is pointed at the relay as its own party at the join and back at its own call, keyed, at an unjoin, a delete, a reap or a failed join. A DTLS handshake the join depends on and that is still running is waited for, every leg within one shared 5 s budget (the lent leg, a DTLS host's kept leg, and for a host bridged between two DTLS associations the leg it releases: 5 s in all, as for a single-leg command), then refused `join-leg-dtls-pending`. The lent leg keeps its DTLS association (RFC 8842 section 5.5: the browser never handshakes again), its SRTP replay window and rollover, its source gate, its reply latch and its ICE pair, so nothing is re-derived from the signalled address (see [Security and NAT](../security-and-nat.md#layer-5d-vi--a-leg-lent-to-another-calls-relay)); the host keeps its gate too, and its latch (a host that ran on a crypto bridge restarts it inside the unchanged gate). The relay decodes and re-encodes between the two codecs, starts a fresh SSRC toward each party after an RTCP `BYE` for the stream it was receiving (RFC 3550 section 6.3.7), and a host call's lawful interception and the lender call's both follow their legs (never refused, and never visible in an answer). A warrant whose target is the leg a two-leg host's join releases ends there with `x3_ended` reason `target_left` (once, with its counts, and only once the join is recorded), and the released leg's audio is never delivered as the kept leg's: the call carries on and the browser is not the target; a warrant on the kept leg keeps its directions relative to that leg. `attach_x3` and `detach_x3` on a joined or lent call work as on any call, with one rule for a host that was a two-leg call: `target_leg` names the call's original legs, so a warrant naming the leg the join released is refused `x3-target-not-on-call` (a plain attach error that says nothing of other warrants), and one naming the kept leg reads as the target being that leg. A warrant on the lender or a single-leg host keeps its meaning. The warrants of the released leg end only once the join is recorded: a join that fails ends nothing. **What a join carries.** A decoded recording of a single-leg call (`start_recording` of `wav` or `ogg_opus`, on the lender or on a host with one leg) goes on into the **same file** across the join and across the unjoin: the call's own party stays on the channel that carried its voice and what the party hears (the other call's audio while joined) on the channel that carried what it heard, the file has no second header and ends once, and a failed join or a refused one leaves it writing as before. The same recording can be started and stopped while joined, on either call (it is written for that call's own party, as for any single-leg call), and goes on after the unjoin. A decoded recording of a two-party host goes on into the same file too, by one layout rule: the join keeps one of the host's two legs, the kept party stays on the channel that carried it (its voice, and what it hears), the channel that carried the released party carries the lender while joined (the lender is what the kept party now hears, and what the released party said is what the lender says), and after `unjoin_leg` the host has the kept leg alone, so nothing of the released party is on its channel any more. Not quite silent in every case: a recording that kept the caller keeps the tap of what the caller is sent, so after the unjoin whatever the engine sends the caller (comfort noise, a prompt) lands on that channel, while one that kept the callee has nothing on the caller's channel. A recording whose every source was the released party ends `call_ended` shortly after the unjoin with its file complete. A mono file takes the same sources by the same rule. A stereo file or tee pairs its two channels by arrival, so while one party sends nothing the other's channel can run ahead by up to 8 frames (160 ms at 20 ms ptime); that holds with or without a join. **WebSocket tees** (`attach_ws_tee`) go on over the **same connection** across the join, the unjoin and a failed or refused join, on the host and on the lender: no reconnect, no second `start` frame and no new stream metadata (the stream's parameters are unchanged; only the audio source moves with the call's party), each tee fed with its own party's audio and, in a stereo tee of a two-party host, by the layout rule above. `attach_ws_tee` and `detach_ws_tee` work while joined, on either call, and a tee started while joined goes on after the unjoin. Deleting a call ends that call's tees (`ws_tee_ended`) and none of the other's. **Media subscriptions** (`subscribe_request`, `subscribe_answer`, `unsubscribe`) are carried the same way: the subscription's raw ingress copy of each party (taken after the source gate, the latch and any decrypt, RFC 7866 section 6) goes on to the same recorder, and all three verbs work while joined. A two-party host's subscription follows the kept leg; the stream of the released leg stops (the lender's media is never copied onto it, and no RTCP `BYE` is sent to the recorder for it) and its endpoint is freed at `unsubscribe`. A `subscribe_request` of a host a join left with one leg that names any other tag than the kept leg's is refused (`the named leg is not on this call`). A recording on a secure bridge, a tee on a secure bridge, a tee with `additional_sources` (answered `call-joined` while joined), a multi-source recording, a WebSocket bridge or split (detach it first), a pcap recording (`start_recording` with `format: pcap`), echo mode and text stay `attachment` at the join and `call-joined` while joined. **pcap captures** (`start_capture`, the offer's `capture` flag) go on into the **same file** across the join, the unjoin and a failed or refused join, on the host and on the lender: each call's file holds exactly its own leg's packets, both ways, as the relay saw them (the datagrams it accepted from the party after the source gate and any decryption, RTP and RTCP, and what it sent the party as plaintext RTP before SRTP protection, stamped with the engine address that party reaches), so before, during and after the join are one file, and the other call's packets are never in it (while joined, what the engine sends a party is the other call's audio re-encoded for it, under the relay's own SSRC). `start_capture` and `stop_capture` work while joined, on either call: a stop ends exactly that call's file and the other call's keeps writing, and a capture started while joined goes on after the unjoin. Deleting a call ends its own capture (`call_deleted`) and not the other's. A two-party host's whole-call capture keeps the leg the join keeps (its packets only, before, during and after); a per-leg capture of the kept leg is stopped by that leg's `from_tag` while joined, and a per-leg capture of the released leg is finalized at the join, exactly as if that leg's call had ended (`pcap_finalized` with reason `call_deleted`, the file complete and readable, nothing written after), so it no longer counts as a capture of the call and does not block a `call`-coverage `start_capture` on the collapsed call. After the unjoin, the engine's own packets toward the kept party (a prompt, comfort noise) are in the kept leg's file with the party's packets. A two-party host with a capture whose join fails after its commit point is restored with its capture (the same files, on the actor that takes it back, before its flows redirect to it); if the capture cannot be put back it is reported stopped, every flow drops and its capture ends with it when the call is deleted. A capture of a call carried by a secure bridge taps the bridge, which the join replaces, so it is refused `attachment` (`a pcap capture on a secure bridge`). A `block_dtmf` of either call's party stands in the relay from its first packet and goes back with the call at the unjoin; `block_dtmf` and `unblock_dtmf` work while joined, on either call (like `reoffer`, each holds both calls while it runs, so a second one meanwhile, or an `unjoin_leg`, answers `join-leg-busy`: retry) (a two-party host's block of the leg the join releases ends with that leg). A lawful interception was never refused and keeps its Correlation ID and delivery on one session through the join and the unjoin. The join also releases what either call was added to as a recording source (removed with `recording_source_removed`, reason `source_released`) and stops a prompt playing or fetching on either call, since the relay owns the media from then on. Answers `ok` with no SDP. While joined, the host reports `pipeline` `joined` and the lender `lent`; every verb except `delete`, `query`, `ice_candidate`, `attach_x3`, `detach_x3`, `checkpoint` (refused by name), `reoffer` (restricted form, below), a decoded `start_recording` (`wav` or `ogg_opus`, one call), `stop_recording`, `block_dtmf` and `unblock_dtmf`, `attach_ws_tee` (one source), `detach_ws_tee`, `subscribe_request`, `subscribe_answer`, `unsubscribe`, `start_capture` and `stop_capture` (carried, above and below) and the join verbs answers `<verb>: call-joined: ... (joined with <peer call id>)`, `answer_local` included (a re-answer would free the endpoint the join uses). **`reoffer` of either call** (host or lender) is answered as that call's own: it keeps the call's `o=` session and raises its version (RFC 3264 section 8), re-presents the call's own ICE credentials and, on the lender and on a DTLS host, the engine's DTLS fingerprint, `a=setup` and `a=tls-id` of the association the leg is keyed under, carries the negotiated codec alone, and answers a direction with its complement (`sendonly` is answered `recvonly`, RFC 3264 section 6.1); the join stays and no handshake happens. A direction change or hold of one party stops the egress toward that party only. An ICE restart of the lender is answered with fresh credentials; media stays on the pair in force until the new session nominates one, and the relay then follows the new pair alone. An SDES host's re-keyed `a=crypto` is taken in place, and its audio continues under the new key. A video section a re-offer adds is declined with port 0 (RFC 3264 section 6), carries none of the offerer's transport attributes back and leaves the `a=group:BUNDLE` line (RFC 8843 section 7.3.3), and the audio is answered as usual. An address of all zeros holds the party as `sendonly` does (RFC 3264 section 8.4). While a `reoffer` is in flight it holds both calls, so an `unjoin_leg` or a delete waits for it (up to about 1 s; `unjoin_leg` then answers `join-leg-busy`, while the end of a deleted call ends the join regardless, and the `reoffer`, which checks the join still stands right before it writes anything, answers `reoffer: join-leg-ended` having changed nothing), and a second `reoffer` meanwhile answers `join-leg-busy`. A `reoffer` is refused, before anything changes (both calls and the relay stay exactly as they were), as `reoffer: join-leg-codec-changed` (it no longer lists the codec the relay runs), `reoffer: join-leg-dtls-changed` (another fingerprint, swapped DTLS roles or another `a=tls-id` on the lender or on a DTLS host: a new association, RFC 8842 section 3.1, as `association-dtls-changed`), `reoffer: join-leg-media-kinds` (it adds a text or image stream), `reoffer: join-leg-address-changed` (a leg that runs no ICE names another media address, or another RTCP address of its own, or drops its separate RTCP port for `a=rtcp-mux`; the relay keeps the one the join was made with, a hold's `0.0.0.0` or port 0 is not a move), `reoffer: join-leg-keying-changed` (the host leg moves between `RTP/AVP` and `RTP/SAVP`, a DTLS host stops offering DTLS-SRTP, or an SDES host loses its keyable `a=crypto`; an unused `a=crypto` on a plain host's `RTP/AVP` is ignored and not answered) or `reoffer: join-leg-gate-undelivered` (the relay did not take the new direction in time). Honours `scope` on both call ids. Refusals leave both calls relaying exactly as they were; see the table below. A DTLS handshake still running on a leg the join depends on is waited for, every leg within one shared 5 s budget (see `dtls-pending`). |
| `unjoin_leg` | `call_id`, `from_tag` | End a join on the host's request. Both calls go back to a media pipeline of their own with their association, gate and latch intact (a two-leg host does not get its released peer back, and a host that was two-leg has no `local_answer` afterwards: it can only be deleted, or joined again). If a call cannot be put back on a media path of its own, the answer is an error naming the call to delete, that call reports `pipeline` `passthrough` and relays nothing, its interceptions end (`transport_error`), and its `join_ended` carries `error`. Each owner gets `join_ended` (`unjoined`). `join-leg-not-joined` when the call is not the host of a join. |

**`join_leg` refusals** (`join_leg: join-leg-<token>: <reason>`, answered before anything changes; a call that does not exist or is not yours is the usual `unknown call`, never one of these):

| Token | When |
|---|---|
| `same-call` | Host and lender are one call. |
| `busy` | Either call is already joined, lent, seated in a room, or another `join_leg` is working on it. It also means a verb is in flight on either call (an answer, a re-offer, a recording, and the verbs that finish off the loop such as `stop_recording` or `detach_ws_bridge`): await its reply and retry. `unjoin_leg` answers it too when another operation holds one of the calls. |
| `leg-unknown` | `from_tag` names no leg of the call. |
| `not-single-leg` | The lender is a relayed two-leg call, or a call with an offer still waiting for its answer. |
| `lender-not-dtls` | The lent leg is not a keyed DTLS-SRTP leg: a plain RTP or SDES-SRTP lender is refused whatever the host's keying (a DTLS host joins a DTLS lender, see above). |
| `dtls-both` | Historical: a DTLS host was refused with this token before DTLS on both sides was joined. It is no longer answered. |
| `dtls-pending` | A DTLS leg the join depends on did not key within 5 s: the lent leg, a DTLS host's kept leg, or the leg a host bridged between two DTLS associations releases (which the host's move into the decoding relay needs too). Also a bridged host's leg with no peer address yet. Decided before the lender is surrendered, so both calls keep relaying. |
| `ws-takeover` | A WebSocket bridge, split, takeover or joined bot (`attach_ws_bridge` of any mode) holds the call (detach it first). The other way round, `attach_ws_bridge` of any mode on a joined or lent call answers `call-joined`. |
| `data-only`, `association-call` | A data-only call, or a phone call riding a data-only association. |
| `fax`, `media-kinds` | `fax_passthrough` or T.38, or text, video, floor or data channels beside the audio. |
| `attachment` | A pcap recording, WebSocket tee, media subscription (SIPREC), echo, a capture, a decoded recording of a two-party host or one that taps a secure bridge, a multi-source recording, or SRTP the engine holds no key for is attached to the call (stop it first). A lawful interception, a DTMF block and a decoded recording of a single-leg call (the lender, or a host with one leg) are **not** one: they are carried. |
| `rtcp-not-muxed` | The **lent** leg keeps a separate RTCP port: a browser multiplexes RTCP onto its RTP port (RFC 8834 section 5.1.1, RFC 5761). Never answered for the host: a host whose kept leg has no `a=rtcp-mux` (plain or SDES) is joined, and its RTCP port is carried by the relay (the host's reports reach the browser as SRTCP, the browser's reach the host's RTCP port). |
| `dtls-rtcp-not-muxed` | The **host** is a DTLS-SRTP leg that keeps a separate RTCP port: a DTLS association carries RTCP multiplexed (RFC 5764, RFC 8842). |
| `no-transcode` | The leg has no negotiated codec, or this build cannot convert between the two. |
| `ice-pending` | The leg runs ICE and no pair has been validated yet. |
| `no-peer-address` | A leg has no known peer address. |
| `call-replaced` | A call was deleted and created again while the join waited. |
| `not-joined`, (`unjoin_leg`) | The call is not the host of a join. |

A failure after the commit point (an internal error) puts both calls back on their own pipelines and says so; on a two-leg host, whose relay cannot be rebuilt from one leg, it answers that the host call must be deleted.

### Forwarding rooms

Push-to-talk group calls (3GPP TS 24.379): one chosen seat's audio is forwarded to every other seat,
payload unchanged, with no mixing. Like the conference verbs they take no `scope`; the room id is the
`conference_id`, and it names either a forwarding room or a mixing conference, never both. See the
[forwarding recipe](../cookbook/forwarding.md).

| Verb | Fields | Purpose |
|---|---|---|
| `forward_join` | `conference_id`, `from_tag`, `sdp`, `profile`, `media?` | Seat a member in a forwarding room, creating the room on the first join. The first seat fixes the room's codec (its first offered codec the room can carry, in offer order). A later seat that offers that codec in the same payload format (for AMR and AMR-WB the same `octet-align`, RFC 4867 §4.4) is answered with its own payload type for it and the room's `mode-set`, and is forwarded to untouched. A seat that does not is **transcoded for** when the engine has a decoder and an encoder for both its codec and the room's and its packetization interval is the room's (a PCMU or Opus member in an AMR-WB room needs a build with the `amr` feature; the reason says so when it lacks it): the room decodes the source once per packet and encodes once per codec group. A seat it can neither forward to nor transcode for is refused with the room's codec and each offered codec's reason. A room codec needs no encoder or decoder in this build to be forwarded. Honours `received-from`, ICE, SDES-SRTP and DTLS-SRTP as `conference_join` does. The answer never echoes the member's own `a=ssrc`, `a=msid` or `a=extmap` lines, in any section (the data channel section's `a=mid` and the `a=group:BUNDLE` stay); it names the SSRC the room forwards to the member (`a=ssrc:<ssrc> cname:<cname>`). An offered `m=application <port> udp MCPTT` floor stream is anchored on its own engine port and answered with `a=fmtp:MCPTT <profile.floor_fmtp>` verbatim (none when `floor_fmtp` is absent; a CR or LF in it refuses the join); its RTCP APP packets arrive as `rtcp_app`. A DTLS-SRTP seat that bundles an `m=application <port> UDP/DTLS/SCTP webrtc-datachannel` section with its audio (a browser) has that section answered on the audio's own port, and its floor control runs over a data channel instead ([see below](#floor-control-over-a-webrtc-data-channel)). Every other stream in the offer is declined with port 0. A seat is never freed for silence, see `forward_seat_inactive`. **Video:** with `profile.video` the first live `m=video` of the offer is answered on an engine port of its own (like the floor stream), carrying only the seat's payload type for the room's format, the room's `a=fmtp`, the complement direction (RFC 3264 §6.1: `sendrecv` stays, `recvonly` is answered `sendonly` and the seat is never a video source, `sendonly` is answered `recvonly` and the seat is sent no video, `inactive` stays), our own `a=ssrc`, no `a=extmap` and `b=AS` when `bandwidth_kbps` is set. Video follows the audio source: `forward_set_source` moves both, a source without video sends receivers none. The answer's `ok` carries `streams` (the streams answered live, any of `audio`, `video`, `floor`) and, when the offer had video that was declined, `video_declined` with the reason, so the controller never parses the answer to find out. |
| `forward_offer` | `conference_id`, `from_tag`, `profile?`, `media?` | Offer a **new seat** for a member the room calls out to (a group call's fan-out), as `conference_offer` does for a mixing room. Answers `ok` with an SDP **offer** (RFC 3264 §5) and `to_tag` = `from_tag`: plain `RTP/AVP`, `a=sendrecv`, `a=rtcp-mux`. When the room exists the offer lists its codec first, with its format parameters (AMR `octet-align` and `mode-set`, G.729 `annexb`), then every codec the engine can transcode to and from it; when it does not, every codec a room could carry, widest band first, edited by the profile's codec flags (AMR and G.729 are listed on any build, because forwarding needs no codec). Telephone-event per clock rate. With `profile.floor_fmtp` set the offer carries an anchored `m=application <port> udp MCPTT` section with `a=fmtp:MCPTT <floor_fmtp>` verbatim. **A browser member:** with `profile.transport_protocol` `UDP/TLS/RTP/SAVPF` the offer is a WebRTC offer instead: `UDP/TLS/RTP/SAVPF` with `a=fingerprint` of the engine's certificate and `a=setup:actpass` (RFC 5763 §5), `a=ice-lite` (omitted under `--ice-full`, where the engine is the full agent and controls) with `a=ice-ufrag`/`a=ice-pwd`, the gathered candidates and `a=end-of-candidates`, `a=rtcp-mux`, and an `a=mid` per section in one `a=group:BUNDLE`. With `floor_fmtp` set the floor stream is the bundled `m=application <audio port> UDP/DTLS/SCTP webrtc-datachannel` section (`a=sctp-port:5000`, `a=max-message-size:65536`, RFC 8841) instead of the UDP `MCPTT` one, and the browser opens the `mcptt-floor` channel ([below](#floor-control-over-a-webrtc-data-channel)). It is refused on a `media: preserve` room, with `ice: remove`, and with a `dtls` other than `actpass`; `node_info` lists `forward_offer_webrtc`. The seat is pending, outside the room, until `forward_answer`; `forward_leave`, a refused answer or the setup-timeout sweep (`--setup-timeout-secs`, else `--media-timeout-secs`) frees it. IPv4 unless `profile.address_family` is `IP6`; a profile asking for SDES, `dtls` or `ice: force` is refused unless it asks for a WebRTC offer (below), as is a draining node, a mixing-conference id, and a from-tag already pending or seated. **Video:** with `profile.video` on a translate room the offer carries `m=video <port> RTP/AVP 126` with `a=rtpmap:126 H264/90000`, the room's `a=fmtp` (else `video.fmtp`), `a=sendrecv` and `a=rtcp-mux`, after the audio section; the `forward_answer` result reports `streams` and `video_declined` as `forward_join` does, and a video stream the member declines (port 0) or that does not fit the room frees its endpoint and seats the member audio-only. On a `media: preserve` room the offer carries `m=video <port> RTP/AVPF <pt>` (`RTP/SAVPF` with `key_mgmt`), under the number the room's video seat already sends (126 for the first), and `a=key-mgmt` on the video section as on the audio one; the answer must keep the transport and the number. |
| `forward_answer` | `conference_id`, `from_tag`, `sdp`, `received_from?` | The member's answer to a `forward_offer`; seats it as `forward_join` would (the room's own codec is forwarded to untouched, another is transcoded for, and the first seat fixes the codec). The seat's codec is the answer's first audio format, which must be a payload type the offer listed. `received_from` is the post-NAT source IP of the answer, as on `conference_answer`. An answer that accepts the floor section (a port) wires the seat's floor stream; port 0 leaves an audio-only seat. Answers `ok` with no SDP. No pending offer, an un-offered codec, a rejected stream (port 0), a secure answer to a plain offer, a mixing-conference id or a seat the room refuses is an error, and the offered seat's endpoints are freed. The answer to a WebRTC offer must be `UDP/TLS/RTP/SAVPF` with an `a=fingerprint` and `a=setup:active` or `passive` (the engine takes the complement as its DTLS role; `actpass` is refused, RFC 5763 §5) and no `a=crypto`; a plain answer is refused. The seat is taken pending its DTLS handshake and, when the answer carries ICE, its ICE selection, as a `forward_join` browser seat is: nothing is forwarded until both complete. An answer that keeps the `m=application` section wires the seat's floor data channel; port 0 leaves an audio-only seat. |
| `forward_leave` | `conference_id`, `from_tag` | Unseat a member and free its endpoint, flows and DTLS and ICE state. The room ends with its last member. If the member was the source, nothing is forwarded until the next `forward_set_source`. |
| `forward_set_source` | `conference_id`, `from_tag?` | Choose whose audio the room forwards: the seat `from_tag`, or nobody when absent. An unknown tag is an error. Takes effect on the next packet received. The asking client receives `forward_source_started` when the new source's first packet is forwarded. Packets from any other seat are counted (`packets_dropped` of the seat's endpoint) and dropped. With video, the source's video moves with its audio: one choice, one `forward_source_started`. |
| `forward_set_reception` | `conference_id`, `from_tag`, `audio`, `video` | Switch what one seat is sent, per stream: `audio` and `video` are both required booleans, `true` receives. A seat joins receiving both. Takes effect on the next packet and is idempotent. An unknown room or seat is an error. Only what is sent *to* the seat is gated: its own media is still taken in, so an off seat may be the source, and its control stream (the floor stream and the floor data channel, `send_rtcp_app`, its RTCP reports) is never gated, which is how a manual-reception client is told it was granted or ended (3GPP TS 24.581 §6.3.7). Switching a stream back on rebases the seat's stream as at a source switch (its own SSRC, sequence number and timestamp carry on), and for video starts the seat on the source's next keyframe, which the room asks the source for. Packets withheld are counted per seat and stream as `reception_off_dropped` and shown in the seat's leave log. Example: `{"command":"forward_set_reception","conference_id":"group-1","from_tag":"a7c31f","audio":true,"video":false}`. Check `node_info` `features` for `forward_seat_reception`. |
| `forward_list` | none | The forwarding rooms the calling controller identity has seats in: `{"result": "forward_list", "rooms": [{"conference_id", "seats": [{"from_tag", "pending", "idle_secs"}]}]}`. Scoped like `list`: only the seats this identity seated with `forward_join` or `forward_offer`, so a peer controller's seats in the same room are not listed and two controllers that reconcile never tear down each other's seats. The scope follows the `controller_id`, so the list is the same after a reconnect under it and empty under another. `pending` is an offer not yet answered. `idle_secs` is whole seconds since the seat last received anything (RTP, RTCP or floor control), the quantity `forward_seat_inactive` measures, or since the offer for a pending seat. A controller that restarted knows none of the seats it left behind: list them after `authenticate` and `forward_leave` each one it does not hold. Advertised as `forward_list` in `node_info.features`. |

| `send_rtcp_app` | `conference_id`, `from_tag?`, `except_from_tags?`, `stream`, `ssrc?`, `name`, `subtype`, `payload` | Send one RTCP APP packet (RFC 3550 §6.7, such as a TS 24.380 floor message) to one seat (`from_tag`) or to every seat that has the stream but those in `except_from_tags`. `stream` is `floor` (the seat's MCPTT floor stream) or `audio` (its audio endpoint, SRTCP-protected on a secure seat). `name` is four ASCII characters, `subtype` at most 31, `payload` base64 of a multiple of four bytes. `ssrc` absent: the engine's own SSRC toward that seat. `ok` only after the datapath took the datagram for every addressed seat; otherwise an error naming each seat not sent to as `tag (reason)`. Naming both or neither of `call_id` and `conference_id`, an unknown room or seat, or `except_from_tags` with a `from_tag` is an error. With `call_id` (`scope` applies) and the `from_tag` of one leg the packet goes to that party of a two-party call: `floor` through the call's floor stream (the engine's own per-leg SSRC when `ssrc` is absent, the same for the call's life), `audio` out of the leg's RTCP endpoint (its RTP endpoint under rtcp-mux) to its signalled RTCP address, which needs an explicit `ssrc` and is refused on a secure leg. A seat or leg with a WebRTC floor data channel and no UDP floor stream takes `floor` as one binary message on that channel; `ok` comes back once the SCTP association took the message and the DTLS records it became were handed to the datapath, within 1 s (an error naming the reason otherwise, never a hang); a full driver mailbox (64) is an error too, and so is a send before the browser has opened the `mcptt-floor` channel (`floor data channel not open yet`). |
| `send_data_channel` | `call_id`, `from_tag`, `label?`, `stream_id?`, `binary?`, `payload` | Send one message on a WebRTC data channel (RFC 8831) of leg `from_tag` of a two-party call (`scope` applies); only the controller that owns the call may, any other gets `unknown call`. Name the channel by `label` or by `stream_id`, **exactly one** of them (a label shared by several channels picks the lowest stream). `binary` (default `false`) picks the SCTP payload protocol identifier (RFC 8831 §8): `false` sends `payload` as a UTF-8 string message, `true` reads `payload` as strict base64 (RFC 4648 §4, padding required) and sends the bytes as a binary message. `ok` comes back once the message is on the wire (the SCTP association took it and the DTLS records it became were handed to the datapath), within 1 s. A refusal carries one of three `reason` tokens, each the whole reason and relayable verbatim: `not_open` (no such open channel on that leg: never opened, closed, still awaiting the peer's ACK, the association down, the leg gone, or the channel is the floor channel), `too_large` (over the leg's message size limit, 65536 unless `data_channel_max_message_size` changed it, RFC 8841 §5, or over the peer's own `a=max-message-size`, §6.1), `congested` (the engine's send queue toward that leg, 64, is full: retry later). Any other refusal (a bad selector, a payload that is not base64) is an ordinary error naming the cause. The floor channel (`mcptt-floor`, or the profile's `floor_channel_label`) is not reachable here: it keeps `send_rtcp_app`. |
| `open_data_channel` | `call_id`, `from_tag`, `label`, `protocol?` | Open a data channel (RFC 8832 §5: reliable and ordered) on leg `from_tag` of a two-party call, and answer `{"result":"ok","stream_id":N}` with its SCTP stream. The identifier follows RFC 8832 §6 for the engine's DTLS role: even when the engine is the DTLS client, odd when it is the server. The channel is usable once the peer acknowledges it, which raises `data_channel_open`; a `send_data_channel` before that is `not_open`. Owner-only. Refused: the floor channel's label, an empty label, a leg that already carries 64 channels, an association that is not up yet (`not_open`: retry shortly), a leg with no data channel (`not_open`), `congested` as above. |
| `set_floor_keys` | `call_id?` / `conference_id?`, `from_tag`, `keys`, `stream?` | Replace the SRTCP floor-control keys of one seat (3GPP TS 33.180 §9.4.6, §9.4.8: AEAD_AES_128_GCM, key derivation rate 0). Each key is `{mki, key, salt}`: `mki` the 32-bit KFC-ID carried as the SRTCP MKI, `key` base64 of exactly 16 octets, `salt` base64 of exactly 12 octets (RFC 7714 §12) or 14 (RFC 3711, 112 bits; MIKEY can negotiate either). A 12-octet salt is zero-extended on the right to 112 bits before the RFC 3711 AES-CM PRF, as libsrtp does. `keys` REPLACES the seat's whole set; more than two keeps the newest two (the last ones) and outbound floor control uses the last. Address a room seat with `conference_id` or a call leg with `call_id` (`scope` applies); both or neither is refused. The seat or leg must have a floor stream (a floor data channel is protected by DTLS and takes no keys); an unknown seat or leg is an error, a call owned by another client is `unknown call`. A seat that had no keys becomes protected from the next datagram; an empty `keys` removes the protection. `ok` is answered only after the room or call-floor actor applied the keys, so the very next floor packet in either direction is under the new set: a rekey `[k1]` then `[k1, k2]` sends under `k2` and still accepts `k1`; `[k2, k3]` stops accepting `k1`. `stream` is `floor` (the default, and what a frame without it means) or `audio`: with `audio` the keys are the seat's media SRTCP keys (`media_srtcp_keys`) and the seat must be in a `media: preserve` room (a translate room, a call leg or a seat of any other room is refused); the seat needs no floor stream, replace semantics are the same, and an empty `keys` unkeys the seat so its audio RTCP is forwarded as it came again. |

**`media` on `forward_join` / `forward_offer`** is `translate` (default: an RTP translator, own SSRC per seat, may transcode) or `preserve`: the talker's RTP and audio SRTCP are forwarded byte for byte, with no SSRC, sequence or timestamp rewrite, no transcoding and no engine reports, and the receivers' RTCP is dropped, because end-to-end SRTP (TS 33.180 §7.5.2 NOTE 3) needs the sender's SSRC kept. The first seat fixes the room's mode; WebRTC / DTLS-SRTP seats are refused in a preserve room. The first seat fixes the room's mode (a later seat in the other mode is refused). In a preserve room a seat is `RTP/SAVP` or `RTP/AVP` without `a=crypto` (the engine holds no key; a seat offering `a=crypto` is refused), every seat uses one codec and payload type, the engine sends no SR, RR or BYE, the talker's audio SRTCP is forwarded with its RTP, receivers' audio RTCP is dropped, and RTCP APP is surfaced from the floor stream only, unless the seat has `media_srtcp_keys`: its audio RTCP is then opened under its key, a talker's resealed for each receiver under the receiver's own key, a receiver's read and not forwarded, and its APP parts surface as `rtcp_app` with stream `audio`. `key_mgmt` is refused in a translate room. A `forward_offer` into a preserve room with `key_mgmt` offers `RTP/SAVP` (and `RTP/SAVPF` video, with `profile.video`: see `video`). `node_info` lists `forward_preserve` and, for the media SRTCP keys, `forward_preserve_media_srtcp`.

A forwarding room whose **every** seat has received nothing at all (no RTP, RTCP or floor packet) for
`--forward-room-idle-secs` (default 3600, `0` disables) is freed: each seat is reported to the client that
seated it as a `media_timeout` (`no_media`, an empty `call_id`, the room as `conference_id`), then the room and
its endpoints are freed. A live group cannot trip it, since each receiver sends RTCP receiver reports
(RFC 3550 §6.2). A seat on its own is never reaped; seats pending their answer are not counted.

`role` is tagged: `{"role": "talker"}` (default), `"listener"`, `"muted"`,
`{"role": "whisper", "target": "..."}` (supervisor coaching, excluded from the room mix),
or `{"role": "monitor", "target": "...", "whisper_target": "..."}` (listen to one
participant, optionally whispering to another). Rooms are capped at 64 participants.

An offered seat (`conference_offer`) that is never answered expires on the media-timeout sweep
after `--setup-timeout-secs` (the ceiling an offered call awaiting its answer gets), or after
`--media-timeout-secs` when the setup timeout is disabled, so it never holds its port forever.

A NATed participant advertises a private `c=` (RFC 1918) and sends from its NAT's public address.
`conference_join`'s `profile.received_from` and `conference_answer`'s `received_from` carry the
public address the proxy saw its signalling arrive from, and the seat honours it as a two-party
`answer` does: it admits media only from that IP (the SDP's port is kept), and sends the mix there
until the participant's own stream latches, instead of gating on and aiming at the private address.
Without the hint the seat is gated on the `c=` as before. `symmetric` still opens the gate to any
source, and an ICE seat keeps the signalled address (ICE decides its transport). A controller gates
sending the hint on the `conference_received_from` entry of `node_info` `features`.

Conference legs accept plain `RTP/AVP` and SDES `RTP/SAVP` offers. An ICE or DTLS-SRTP
(WebRTC) conference leg is accepted and seated *pending*: the seat opens only once the DTLS
handshake keys it / ICE selects a pair, and until then the room drops its ingress and sends it
nothing. A participant whose codec the engine can decode but not encode is also refused a seat (the
room mix could not be sent back).

A call whose leg is seated stays in the call registry with that leg as its one leg. On it,
`delete` (the usual `call_summary`, packet counts spanning the move), `query`, `silence_media` /
`unsilence_media` (the seat hears encoded silence instead of the mix), `block_media` /
`unblock_media` (the room sends the seat nothing), `play_media` / `stop_media` / `set_play_gain`
(a prompt to that seat alone, superseding the mix or as an overlay, ending with a `play_finished`
for the call) and decoded `start_recording` / `stop_recording` (the party's voice and what the room
sends it) work; every other call verb is refused with a reason naming the room. A recording keeps
running across `conference_leave`, and `recording_finished` fires once, when it is stopped or the
call deleted. Room-wide playback and recording stay on the `conference_*` verbs.

## Results

Every response is one of:

| `result` | Payload |
|---|---|
| `ok` | Optional `sdp` (offer/answer/subscribe), `play_id` + `duration_ms` (play_media accept — `duration_ms` is absent when the length is not yet knowable: an endless tone with no cap, or a URL whose body has not arrived), `to_tag` (subscribe_request), `stats` (query), and on `forward_join` / `forward_answer` `streams` (the streams answered live: `audio`, `video`, `floor`) and `video_declined` (why an offered video stream was not answered, absent otherwise; also on a two-party `offer`, `answer` and `reoffer` that asked for `video_relay: anchor` and was refused). |
| `pong` | none |
| `list` | `call_ids` |
| `forward_list` | `rooms` (each `conference_id` and its `seats`: `from_tag`, `pending`, `idle_secs`) |
| `statistics` | `statistics` counter object |
| `load` | `load` snapshot object |
| `node_info` | `node` identity object |
| `checkpoint` | `snapshot` blob |
| `srtcp_indices` | `snapshot` blob (the SRTCP index ledger) |
| `error` | `reason` string |

## Asynchronous events

Events are pushed down the same TCP connection, tagged on `"event"`, with no `id`. An event
about a call anchored under a [scope](#call-scope) carries that `scope` as one more top-level
key; the table lists the rest:

| Event | Fields | When |
|---|---|---|
| `dtmf` | `call_id`, `from_tag`, `to_tag?`, `conference_id?`, `digit`, `duration_ms`, `volume`, `source?` | An RFC 4733 telephone-event completed on a leg of a media-processing call or a conference participant. Fires even while that leg's DTMF relay is blocked. `duration_ms` is counted in the clock of the seat's own telephone-event stream. A conference participant's digit carries `conference_id`; for a leg seated with `conference_seat`, `call_id` and `from_tag` are its call's own, for a joined participant `call_id` is the room's id. |
| `media_timeout` | `call_id`, `from_tag`, `conference_id?`, `reason` | The call went silent past its idle ceiling and the engine reaped it. Release your own per-call state. `reason` is `no_media` (a party that was expected to be sending stopped — `--media-timeout-secs`, and also what an ICE or consent failure reports), `held_too_long` (nobody was expected to send at all, and the call stayed held past `--held-media-timeout-secs`), or `setup_timeout` (the call never carried a packet at all and stayed that way past `--setup-timeout-secs`). A call is *held* when either party signalled `a=sendonly` / `a=recvonly` / `a=inactive` (RFC 3264 §8.4), which is why hold, park and queue do not reap at 30 s. `setup_timeout` is the one reason that is **not** a fault on a live call: media is anchored when you build the offer, before you dial, so a call still ringing has no media by definition — treat it as a call that never connected and take the same path as your own ring timeout, not your media-failure path. With `conference_id` present the silent leg is in that room: a non-empty `call_id` is a leg seated with `conference_seat`, which the engine **keeps allocated** — end the dialog, then `delete` the call (reported once per silence); an empty `call_id` is a seat made by `conference_join` / `conference_answer`, which the engine has already removed and freed, `from_tag` naming the seat. An empty `call_id` with a forwarding room as `conference_id` is the room itself freed because every seat in it had received nothing for `--forward-room-idle-secs` (one event per seat, always `no_media`); a single forwarding seat is never reaped, see `forward_seat_inactive`. |
| `join_ended` | `call_id`, `from_tag`, `peer_call_id`, `reason` | A join made by `join_leg` ended. `reason` is `unjoined` (an `unjoin_leg`; both owners are told), `peer_deleted` (the peer was deleted; the survivor is told, the deleted call is not), `peer_media_timeout` (the peer's media path was reaped: idle, ICE or consent failure) or `error` (the call could not be put back on a pipeline of its own: it carries no media until deleted). Each call is back on its own local pipeline, with its association, gate and latch, unless `reason` is `error`. A call's `call_summary` reports its own leg (the lent call's quality is read from the host's relay while joined; the survivor's figures restart at the join). |
| `play_finished` | `call_id`, `from_tag`, `to_tag?`, `play_id`, `reason`, `played_ms?` | A `play_media` playback ended. `play_id` matches the accept; `reason` is `completed` (drained in full, all repeats / the `duration_ms` cap), `stopped` (`stop_media`, by `play_id` or call-wide), `superseded` (a newer non-overlay `play_media` on the same leg — an overlay supersedes nothing), `fax` (a fax was armed on the call, see [Fax](#fax)), or `error` (decode / source / URL-fetch failure, or the leg was torn down mid-play). Only `completed` means the playback finished on its own. **One event per playback**: four overlays ending give four events, each under its own `play_id`. |
| `recording_finished` | `call_id`, `from_tag`, `to_tag?`, `recording_id`, `path?`, `duration_ms`, `reason` | A decoded (`wav` or `ogg_opus`) recording ended and **its file is closed** — emitted after the file is closed and synced to disk, so a consumer that acts on this event never reads a half-written file. `reason` is `stopped` (`stop_recording`), `max_duration`, `silence`, `call_ended` (the call ended under it — the normal way a voicemail message ends), `fax` (a fax was armed on the call), `error`, or `no_audio` (a `record_call` party that never sent audio: no file, no `path`, `duration_ms` 0). A room recording carries `conference_id` and empty `call_id` / `from_tag`. |
| `pcap_finalized` | `call_id`, `from_tag`, `coverage?`, `name`, `path`, `packets`, `dropped`, `reason` | A capture closed (one event per file; `from_tag` is the captured party's tag, `coverage` is `call` for a whole-call file and absent for a leg) and its file is at its final `path` (sent only after the rename). `packets` were written; `dropped` were lost to a full writer queue (`pcap_buffer_packets`) and are not in the file. `reason` is `stopped`, `call_deleted` or `write_error`. |
| `fax_detected` | `call_id`, `from_tag`, `to_tag?`, `sip_call_id?`, `signal`, `frequency_hz`, `offset_ms` | A fax tone was heard on a call armed with `fax_detection`. `signal` is `cng` (a calling fax machine) or `ced` (an answering one); treat an unknown one as a fax tone. `frequency_hz` is what was measured; `offset_ms` is how far into the far party's decoded audio the tone started. Once per tone per call. |
| `fax_transport_changed` | `call_id`, `from_tag`, `fax_id`, `sip_call_id?`, `transport` | The armed fax moved to `transport` (`t38`): the peer's switch was answered and the terminal runs on the image endpoint. |
| `fax_page` | `call_id`, `from_tag`, `fax_id`, `sip_call_id?`, `direction`, `page`, `width_px`, `x_resolution`, `y_resolution`, `compression`, `lines`, `bad_lines`, `result` | A page was received and answered. `page` counts kept pages from 1; resolutions are in dpi (204 by 98 or 196); `compression` is `mh`, `mr` or `mmr` as received; `bad_lines` were repaired from the line above (always 0 under ECM); `result` is `confirmed` (MCF), `degraded` (RTP: kept, the sender retrains) or `rejected` (RTN: not kept, the sender sends it again). |
| `fax_completed` | `call_id`, `from_tag`, `fax_id`, `sip_call_id?`, `direction`, `path`, `pages[]`, `remote_station_id?`, `transport`, `rate_bps`, `ecm` | The document is complete and **its file is in place**: written, synced and renamed. `pages` repeats each kept `fax_page`'s fields; `remote_station_id` is the sender's TSI. |
| `fax_failed` | `call_id`, `from_tag`, `fax_id`, `sip_call_id?`, `direction`, `reason`, `detail?`, `pages_transferred`, `partial_path?` | The fax ended without a complete document. `reason` is `stopped`, `call_ended`, `t1_expired`, `timeout`, `remote_disconnect`, `incompatible`, `unexpected`, `training_failed`, `page_rejected` or `file_error`; treat an unknown one as a failure. `partial_path` names the file holding the `pages_transferred` pages kept, when there are any. |
| `recording_source_removed` | `call_id`, `from_tag`, `recording_id`, `source`, `label?`, `reason` | A source added with `add_recording_source` came off its recording, which goes on. `call_id` is the recording's call. `reason` is `requested`, `source_ended` (the source call was deleted or timed out) or `source_released` (its media moved where the recording cannot follow); treat an unknown reason as removed. Not sent when the recording itself ends. Sent to the client that added the source. |
| `forward_source_started` | `conference_id`, `from_tag` | The first packet from a forwarding room's new source, after `forward_set_source`, was forwarded. Once per source change; sent to the client that issued the `forward_set_source`. |
| `srtcp_checkpoint_due` | `entries` | Some SRTCP send-index counters have used half of the lease window of the last `checkpoint_srtcp_indices`: checkpoint again. Once per crossing, to the client that took the last checkpoint; it names only how many keys are due. |
| `forward_keyframe` | `conference_id`, `from_tag`, `latency_ms`, `timed_out` | A video room asked its new source (`from_tag`) for a keyframe after `forward_set_source` and has the outcome. `timed_out: false`: the source's first IDR picture arrived, `latency_ms` after the change, and every receiver was started on it. `true`: the room waited 2000 ms with none and forwarded anyway (a source that accepted no `a=rtcp-fb` is never asked, so it always ends this way unless it sends an IDR by itself in time). Once per source change, sent to the client that issued the `forward_set_source`; raised only when the new source sends video. `{"event":"forward_keyframe","conference_id":"group-1","from_tag":"a7c31f","latency_ms":240,"timed_out":false}`. |
| `forward_seat_inactive` | `conference_id`, `from_tag` | A forwarding-room seat has received nothing (no RTP or RTCP) for `--media-timeout-secs`. The seat stays seated. Raised once, and again only after the seat has been heard from in between, or when a connection claims the `controller_id` that seated it again (`forward_seat_inactive_reattach` in `node_info.features`): a seat still quiet is then reported to the new connection on the next scan, once. Sent to the client that seated it. |
| `rtcp_app` | `conference_id`, `from_tag`, `stream`, `ssrc`, `name`, `subtype`, `payload` | One RTCP APP packet (RFC 3550 §6.7) read from a forwarding-room seat (`conference_id`) or from a party of a two-party call (`call_id`, `from_tag` naming the leg), such as a TS 24.380 floor request: from its MCPTT floor stream (`stream: "floor"`) or from its audio RTCP (`"audio"`). On a two-party call the audio stream is read where the userspace media pipeline terminates it (transcoding, recording and the like); a call on the plain in-kernel relay that carries an MCPTT floor stream hands its audio RTCP to the engine too (RTP stays in the kernel), and the compound is relayed to the other party unchanged, so its audio-stream APP is reported. A plain-relay call without a floor stream still never shows its RTCP to the engine, so its audio-stream APP is not reported. One event per APP packet, in arrival order per seat; a datagram with two APP packets is two events. `name` is the four-octet name (non-ASCII octets as `?`), `payload` the data after it, padding removed, base64. Reports in an audio compound stay with the engine. Sent to the client that seated the seat, through a queue of its own (4096) that drops its **oldest** event on overflow, logged at `error` and counted in `statistics.rtcp_app_dropped_total`. A datagram that cannot be read is counted and raises no event. A browser's floor message arrives the same way from its data channel, with `stream: "floor"`. |
| `data_channel_open` | `call_id`, `from_tag`, `label`, `stream_id`, `protocol` | A WebRTC data channel (RFC 8831) opened on a two-party call's DTLS leg: the peer opened it and the engine acknowledged (RFC 8832 §6), or the peer acknowledged one `open_data_channel` opened. `protocol` is the channel's sub-protocol (RFC 8832 §5.1), `""` when none. Never raised for the floor channel, which surfaces as `rtcp_app`. See [Data channels](#data-channels) for the delivery guarantee. |
| `data_channel_message` | `call_id`, `from_tag`, `label`, `stream_id`, `binary`, `payload` | One message on an open data channel, in arrival order. `binary` follows the SCTP payload protocol identifier (RFC 8831 §8); `payload` is the UTF-8 text when it is `false` (an invalid sequence reads as U+FFFD, as a browser reads it) and base64 (RFC 4648 §4) when it is `true`. An empty message is `""`. |
| `data_channel_closed` | `call_id`, `from_tag`, `label`, `stream_id`, `reason` | A channel that was reported open is closed: **exactly once per channel**, whatever the cause. `reason`: `peer` (it reset the stream, RFC 8831 §6.7), `overflow` (the controller's data channel queue was full, see below), `rate` (the peer sent faster than the leg's message rate limit, 10 000 a second with bursts of 2 000 unless configured otherwise), `too_large` (a message over the leg's size limit), `association_lost` (the SCTP or DTLS association failed or was closed, the peer stopped sending consent checks, or the call or leg was deleted: one event per channel, see [Liveness](#liveness-association_lost)), `local` (the engine closed it at its own initiative). The stream is reusable once both directions have reset. |
| `active_speaker` | `conference_id`, `from_tag?` | The dominant speaker in a conference changed; `from_tag` absent means the floor went silent. |
| `call_quality` | `conference_id?`, `call_id?`, `from_tag`, `jitter_ms`, `loss_percent`, `mos` | Periodic reception quality: RFC 3550 §6.4.1 interarrival jitter, residual loss, and an ITU-T G.107 E-model MOS estimate (1.0..=4.5). Fires every few seconds per conference participant (keyed by `conference_id`) and per 2-party relay or transcode leg (keyed by `call_id`). A leg seated with `conference_seat` carries both, its own `call_id` and `from_tag` beside the room's `conference_id`; otherwise exactly one identifier is present. |
| `text` | `call_id`, `from_tag`, `to_tag?`, `text`, `direction?` | Newly-recovered RFC 4103 real-time text (T.140) on a call's `m=text` stream. `text` is the UTF-8 increment this packet delivered (U+FFFD markers preserved where loss occurred, RFC 4103 §5.3); `from_tag` is the sending leg; `direction` is `a_to_b` / `b_to_a`. Requires `text_events`. |
| `beep_detected` | `call_id`, `from_tag`, `to_tag?`, `frequency_hz`, `duration_ms`, `offset_ms` | An answering-machine record tone was heard on a leg armed with `beep_detection`. `from_tag` is the leg that played it; `frequency_hz` / `duration_ms` are what was measured (duration accurate to ≈ ±32 ms); `offset_ms` is how far into that leg's decoded audio the tone *started* — the event itself arrives `beep_cadence_guard_ms` later. Emitted at most once per leg per call. |
| `media_started` | `call_id`, `from_tag`, `to_tag?`, `leg`, `conference_id?`, `source?`, `signalled?` | The first packet on one of the call's legs cleared the source gate: media is reaching the engine on that leg. Once per leg (`near` faces the offerer, `far` the answerer), detected within 20 ms. `leg` names the engine leg, not a party, because before an answer the far leg carries the callee's early media on a relayed call but the caller's own media on an offer-only one. `source` is where the packet came from when the engine latched it; if it differs from `signalled`, there is a NAT between the party and the engine. No event means nothing ever passed the gate, and the leg's `media_started_at_unix_ms` stays absent in `call_summary`. A leg seated with `conference_seat` before its first packet names the room in `conference_id`. |
| `call_summary` | `call_id`, `reason`, `duration_ms`, `started_at_unix_ms?`, `ended_at_unix_ms?`, `legs[]` | End-of-call CDR, emitted once at teardown (`delete` or media-timeout). Carries per-party byte/packet counters and, for a userspace media call, RFC 3550 loss/jitter + ITU-T G.107 MOS. One `legs` entry per party (a single-leg call has one). Each leg also carries `local_address?`, `remote_address?`, `egress_ssrc?`, `payload_type?` and `media_started_at_unix_ms?` (absent when the leg never carried media), which with the wall-clock times are what an RFC 6035 voice-quality report needs (`siphon_rtp_proto::vq_rtcpxr`; see [observability](../observability.md#rfc-6035-voice-quality-reports)). |
| `ws_tee_started` | `call_id`, `from_tag`, `stream_id`, `ws_uri`, `direction`, `channels`, `sample_rate` | A WebSocket tee started streaming (`attach_ws_tee` or `ws_tee`): carries the negotiated wire shape (channels, and the L16 `sample_rate` actually negotiated — the requested one when `sample_rate` / `ws_tee_sample_rate` was set, otherwise the tapped leg's codec rate) and the `stream_id` matching the WS `start` frame (the caller's `stream_id`, or `tee-<call_id>` for the default tee), which is how a controller tells a call's tees apart. |
| `ws_tee_ended` | `call_id`, `from_tag`, `stream_id`, `reason`, `frames_sent?`, `frames_dropped?` | One WebSocket tee stopped (detach, replacement, call teardown, or the server ended it); `stream_id` says which of the call's tees. Emitted exactly once per started tee. `frames_dropped` counts wire frames a slow consumer missed plus leg frames the engine could not decode for the tee. |
| `ws_bridge_started` | `call_id`, `from_tag`, `stream_id`, `ws_uri`, `sample_rate`, `party?`, `mode?`, `whisper_to?` | A WebSocket **takeover** bridge started: the engine dialled the server, sent `start`, and the taken party's audio is flowing both ways. Emitted for a bridge negotiated with `ws_uri` as well as one attached or re-pointed with `attach_ws_bridge`. `sample_rate` is the negotiated L16 wire rate. `party` (`offerer` or `answerer`) names the party the bot took over; this engine sends it on every takeover, and a reader that finds it absent reads the offerer. `mode` and `whisper_to` are present for `join` and `whisper` only. |
| `ws_bridge_ended` | `call_id`, `from_tag`, `stream_id`, `reason`, `party?`, `mode?`, `whisper_to?` | The takeover bridge stopped. `reason` is `detached` (a detach or a re-point — the only orderly end), `server_closed`, `server_stopped`, `call_ended` or `transport_error`. Emitted exactly once per started bridge. Always follows its own `ws_bridge_started`, so per-stream state can be keyed on the start and cleared on the end. **Anything but `detached` means a live call has no far side**: a takeover bridge is the taken party's only peer, so unlike a dead tee this is silence on the call, not a lost copy of it. Re-point the bridge, detach it, or tear the call down. `party` is the one on the start. `reason` `restored` (join and whisper only, emitted once join ships): a standby restored the call from a checkpoint, which holds the plain two-party call without the bot, and emits it for the bridge it lost. A consumer that does not know a reason reads it as `unknown`. |
| `ws_split_started` | `call_id`, `from_tag`, `stream_id`, `ws_uri`, `sample_rate` | A split started (`attach_ws_split`): the bot was dialled, `start` was sent and the two parties are isolated from each other. `stream_id` matches the `start` frame. |
| `ws_split_ended` | `call_id`, `from_tag`, `stream_id`, `reason` | The split stopped, once per started split and always after its own `ws_split_started` (a call restored on a standby gets its `restored` without one: it is the first the restoring engine says of it). `reason` is `detached`, `ws_closed`, `ws_stopped` (the bot sent `stop`), `ws_error`, `call_deleted`, `renegotiated` (a re-offer the engine could not re-attach the split to) or `restored` (the call came back from a checkpoint). **Except `detached` and `call_deleted`, the call is still isolated and silent when you see this: send `detach_ws_split` to get direct audio back, whatever the reason.** |
| `x3_started` | `call_id`, `from_tag`, `delivery`, `xid`, `correlation_id`, `target_leg` | Lawful-interception content delivery is attached and content is flowing; echoes the task identifiers so the controller can tie it to its warrant. |
| `x3_loss` | `call_id`, `from_tag`, `xid`, `delivery`, `correlation_id`, `dropped`, `delivered`, `dropped_since_ms` | **Warranted content was dropped** because the delivery buffer filled (the Mediation Function was unreachable or too slow for longer than the buffer covers). A reportable failure, not a degraded recording: raise the corresponding destination-level report toward the Administration Function. Delivered content stays a contiguous prefix, so the gap is one range. Rate-limited during a long outage. |
| `x3_ended` | `call_id`, `from_tag`, `xid`, `delivery`, `correlation_id`, `reason`, `delivered`, `dropped` | One delivery stopped (detach, call teardown, the delivery connection failed, or `target_left`: the warrant's target is the leg a two-leg host's `join_leg` released), with lifetime counts; `xid`, `delivery` and `correlation_id` name which. A non-zero `dropped` means content did not reach the agency. Emitted exactly once per started delivery. |

`active_speaker` is conference-scoped. `call_quality` now also fires for ordinary 2-party relay and
transcode calls (keyed by `call_id`), so per-call quality is on the control channel as well as in the
[HEP/Homer export](../observability.md).

## Answering-machine (beep) detection

`beep_detection` turns on a media-only detector for the short single tone an answering machine plays
before it starts recording, so a controller can abort an attended transfer instead of bridging a live
caller into a voicemail box. It is opt-in per call, arms both legs, and reports through the
`beep_detected` event above.

### What it looks for

A record tone is a *lone, sustained, narrow-band tone of stable frequency and stable amplitude, of a
plausible duration, that is not speech*. The one standardised anchor point is ITU-T E.180 / Q.35's
recording warning tone (1400 Hz, 500 ms); deployed voicemail tones sit in the same neighbourhood. Per
16 ms analysis hop the detector requires **all** of:

| Rule | Default | Why this value |
|---|---|---|
| Frequency window | 400 Hz … 2000 Hz | Below 400 Hz lie mains hum harmonics and the 350/425 Hz dial-tone family; above 2 kHz lie the fax answer tone (2100 Hz) and modem signalling. |
| Narrow-band concentration | ≥ 0.60 of the 200–3400 Hz band power in the three bins around the peak | A clean tone scores ≈ 0.99 and the ratio degrades as `SNR/(SNR+1)`; 0.60 holds a tone to ≈ 2 dB in-band SNR while sitting far above anything speech reaches. |
| No second tone | strongest out-of-lobe bin ≥ 12 dB below the peak | DTMF is dual-frequency with at most 8 dB of twist (ITU-T Q.24), so 12 dB rejects every valid DTMF pair with margin; a lone tone's own spectral leakage is ≥ 23 dB down. |
| Frequency stability | peak-to-peak excursion ≤ 30 Hz across the tone | Just under one 31.25 Hz analysis bin — inside a clean tone's measurement error even at low SNR, but well below a formant glide or an instrument vibrato. |
| Amplitude stability | peak-to-peak level swing ≤ 5 dB (ignoring the onset hop) | A tone's envelope is flat to well under a dB; a syllable swings by tens, and two close tones (440+480 Hz ringback) beat. |
| Duration | 120 ms … 1000 ms | Deployed record tones are 200–600 ms with a tail to 1 s. The *upper* bound is what stops a continuous dial or hold tone ever qualifying. |
| Not cadenced | no other qualifying burst within `beep_cadence_guard_ms` (default 4500 ms) either side | Ringback, busy, congestion and the three-segment special-information tone all repeat, and the repeat is the discriminator. 4500 ms clears the 4 s silent interval of the slowest widely deployed ringback cadence. |

Silence and comfort noise never reach the spectral tests: an energy gate (mean-square ≥ 20 000,
≈ −44 dBFS RMS) screens them out first.

### Latency

Because the cadence rule has to see what *follows* the tone, the event is emitted
`beep_cadence_guard_ms` after the tone ends — **≈ 4.5 s with the default**. That is the price of not
reporting a ringback burst as a beep. Lower it if the flow cannot wait; ≈ 1200 ms still covers busy,
congestion, the special-information tone and the UK double-ring inter-burst gap, but a slow-cadence
in-band ringback (1 s on / 4 s off) will then be reported as a beep on its first burst.

### What it cannot do

This is a media-only detector, and it errs toward **missing a beep rather than inventing one** — a
spurious "you reached a machine" tears down a live call, while a missed one just leaves the flow
where it would have been without the feature.

- It detects a *record tone*, not "an answering machine". A machine whose greeting ends without a
  tone, or whose tone is outside the frequency or duration window, is not detected. There is no
  greeting-length or silence-pattern heuristic and no speech recognition.
- Measured operating floor: the tone is still found down to **2 dB** in-band SNR at 8 kHz and
  **0 dB** at 16 kHz (`tone_detect_corpus`'s SNR sweep). Below that it is missed.
- A lone, harmonic-free, perfectly steady instrument note of 120–1000 ms surrounded by several
  seconds of silence is indistinguishable from a record tone by these rules. Real music on hold is
  neither harmonic-free nor surrounded by silence, and is rejected by the second-tone and cadence
  rules — but a synthetic one would fire.
- Duration is quantised to the 16 ms analysis hop and is accurate to about one analysis window
  (±32 ms). The reported frequency is sub-bin accurate (typically within a few Hz).
- Only the 8 kHz and 16 kHz telephony rates are supported. A leg at another native rate (a 48 kHz
  Opus leg) is left unwatched, logged at `warn` — it does not fail the call.
- Not restored by `restore`: a checkpoint does not carry the profile, so re-arm by re-issuing it.

It *is* wired on secure legs, unlike `echo_cancellation`: an SDES-SRTP or DTLS-SRTP call with the
flag set takes the secure media slow path (decrypt → detect → re-encrypt) rather than the cheaper
crypto-only bridge.

### Cost

One forward real FFT per 16 ms hop plus a bin scan. Criterion (`beep_8k_20ms` / `beep_16k_20ms`)
measures **≈ 2.1 µs per 20 ms frame at 8 kHz** and **≈ 4.0 µs at 16 kHz**; the noise suppressor
measured 6.0 µs / 12.3 µs on the same run, so beep detection costs about **a third of what noise
suppression does** on the same path — roughly 0.02 % of the 20 ms budget either way. Zero heap
allocation per frame.

## Floor control over a WebRTC data channel

A browser cannot send RTCP APP, so the MCPTT floor control (3GPP TS 24.380) of a browser seat runs over a
WebRTC data channel. **TS 24.380 defines no WebRTC binding; this is siphon-rtp's own convention**, kept
as small as it can be:

- The seat offers the channel in its SDP: `m=application <port> UDP/DTLS/SCTP webrtc-datachannel`
  (RFC 8841) in the same `a=group:BUNDLE` as its DTLS-SRTP audio. (When the room calls the browser
  instead, `forward_offer` with `transport_protocol: "UDP/TLS/RTP/SAVPF"` writes that section itself,
  on the audio's port, whenever `floor_fmtp` is set; the browser answers it and opens the channel as
  below.) `forward_join` and `answer_local` answer
  it on the audio's own port, ICE credentials, fingerprint and `a=setup` (RFC 8843), with
  `a=sctp-port:5000` and `a=max-message-size` (65536 unless configured, see [Limits](#limits-and-counters)). An offer that keeps the channel on a transport of
  its own, or on a leg that is not DTLS-SRTP, gets the section declined with port 0 (RFC 3264 §6). The
  two-party `offer` / `answer` pair answers it too, when the caller's DTLS-SRTP is terminated by the
  engine (a plain callee, `transport_protocol: RTP/AVP` or `dtls: off`): the callee is offered the
  section declined with port 0 and no bundle, so it never sees the browser's address, and `answer`
  gives the browser the section on its audio port with `a=group:BUNDLE`, the audio's `a=mid` and the
  channel's. `rtcp_app` then carries the call's `call_id` and the caller's `from_tag`, and
  `send_rtcp_app` with that `from_tag` writes to the channel; the callee has none. A browser leg
  relayed DTLS to DTLS is not terminated here and is not covered, nor is a re-offer.
- The SCTP association (RFC 9260) rides the **same DTLS association** as the SRTP keys (RFC 8261, RFC 8831
  §5), so the channel needs no port of its own and nothing is accepted before the DTLS handshake has
  verified the browser's certificate against its SDP fingerprint. The engine accepts the browser's SCTP INIT
  and also sends its own once the DTLS handshake completes; if both cross, the DTLS client's wins.
- **The browser opens a channel labelled `mcptt-floor`**, or the `profile.floor_channel_label` the seat
  was joined with (the engine opens none). Any other label is a general [data channel](#data-channels) on
  a two-party call's leg and is ignored on a forwarding room's seat. MCVideo transmission control (3GPP TS 24.581) rides the same channel: pick
  its label with `floor_channel_label`.
- One complete floor message is one **binary** message, encoded exactly as the RTCP APP packet would be on
  the wire: the 12-byte header (RFC 3550 §6.7) then the data. For example a TS 24.380 Floor Request is the
  16 bytes `80 CC 00 03 11 22 33 44 4D 43 50 54 00 02 05 00`.

### Floor parameters on a data channel seat (`webrtc_floor_dcsa`)

TS 24.380 §14 defines `mc_queueing`, `mc_priority` and the other floor parameters only as `a=fmtp:MCPTT` on
an `m=application <port> udp MCPTT` section, which a browser seat does not have. RFC 8864 carries a
subprotocol's SDP attributes for one data channel without DCEP: `a=dcmap` maps a SCTP stream to a channel
and `a=dcsa:<stream-id> <attribute>` carries an attribute for it. siphon-rtp's convention (the
subprotocol `MCPTT` / `MCVideo` is an unregistered local value, RFC 8864 §5.1.4, §9.1) is, for a client
that maps the floor channel in its offer:

```
a=dcmap:0 label="mcptt-floor";subprotocol="MCPTT";ordered=true
a=dcsa:0 fmtp:MCPTT mc_queueing;mc_priority=8;mc_implicit_request
```

- **`forward_join`** answers a `a=dcmap` whose label is the floor label (`mcptt-floor`, or
  `floor_channel_label`) when the profile has a `floor_fmtp`: the same stream id, label, subprotocol
  and ordering (RFC 8864 §6.4), and `a=dcsa:<id> fmtp:<token> <floor_fmtp>` with the profile's
  `floor_fmtp` verbatim (the controller derives it per TS 24.380 §14.3; an empty one writes no
  `a=dcsa`). The token is the mapping's subprotocol when it names one of the profile's
  `transmission_control_formats`, else the first of them. Every other `a=dcmap` / `a=dcsa` of the offer is
  left out of the answer, which declines it (§6.5), and a floor mapping with `max-retr` or `max-time`
  is not answered either (floor control needs an ordered reliable channel). A line break in
  `floor_fmtp` refuses the command as before. An offer with no `a=dcmap`, or a profile with no
  `floor_fmtp`, is answered exactly as without the feature and the browser opens the channel by DCEP.
- **`forward_offer`** with a `floor_fmtp` writes the pair on its data channel section:
  `a=dcmap:1 label="<floor label>";subprotocol="<token>";ordered=true` and `a=dcsa:1 fmtp:<token>
  <floor_fmtp>`. The engine offers `a=setup:actpass` and a browser answers `active`, which makes the
  engine the DTLS server and gives it the odd stream ids (§6.1). If the browser answers `passive` the
  offered id is kept and the engine logs it. `forward_answer` treats an answer that repeats the
  `a=dcmap` with the same id as negotiated; an answer with no mapping (or another id) declines it, and
  the browser may still open the channel by DCEP (§6.5). The controller reads the answer's `a=dcsa` itself.
- A mapped stream is open as soon as the SCTP association is up: no DATA_CHANNEL_OPEN is sent or
  expected, user messages are delivered and floor control runs on it exactly as above. A
  DATA_CHANNEL_OPEN on a negotiated stream is ignored, counted and logged, never a reopen.
- Applies to the room paths, `forward_join` and `forward_offer` / `forward_answer`. `answer_local` and the
  two-party `offer` / `answer` keep opening the channel by DCEP and decline a browser's `a=dcmap`. A
  forward seat has no re-offer command: the answer is a function of the offer's mapping and the profile's
  current `floor_fmtp`, so answering the same offer again repeats the same stream id (§6.6), and the SCTP
  stream is never reset. Not covered: other subprotocols, `max-retr` / `max-time` channels, closing or
  reusing a negotiated stream mid-call (§6.6.1).

Inbound, that message is read with the parser the UDP floor stream uses and raised as `rtcp_app` with
`stream: "floor"` and the room's `conference_id` (or the call's `call_id`), so a controller has one
interface for both. A string message, or a binary one that is not an APP packet, is counted and dropped
with no event. Outbound, `send_rtcp_app` with `stream: "floor"` to such a seat writes the packet with
the same writer as the UDP stream and sends it as one binary message on the channel; it is an error
until the browser has opened the channel. A leg with both a UDP floor stream and a channel uses the UDP
stream. Room-wide floor sends (no `from_tag`) include every seat that has a channel and name the ones
whose channel is not open yet.

The audio of such a seat is whatever it negotiated, usually Opus, carried across codecs by the room's
cross-codec path (an Opus seat in an AMR-WB room needs a build with the `amr` feature).

The engine's unit tests drive the channel with an in-process DTLS, SCTP and DCEP peer over UDP
loopback, and `scripts/check-floor-channel-chrome.sh` drives it from headless Chrome (a CI job).
Acceptance in your own browser and controller is still yours to run.

## Data channels

Any WebRTC data channel (RFC 8831) on a two-party call's DTLS leg that is **not** the floor channel is a
general data channel, for application signalling. It rides the same SCTP association as the floor channel
(the same SDP, the same DTLS association, no new port), so the leg must have negotiated
`m=application ... UDP/DTLS/SCTP webrtc-datachannel` as described above; a leg with a floor channel and
general channels carries both. The floor label keeps its `rtcp_app` path exactly and never appears as a
`data_channel_*` event. The leg's other label-bearing channels are reported by `data_channel_open`,
`data_channel_message` and `data_channel_closed`, and the controller writes to them with
`send_data_channel` and opens more with `open_data_channel`. A forwarding room's seat has no such
events or verbs: generic data-channel events and verbs apply to call legs, not conference seats, where only the floor label is surfaced (as `rtcp_app`); its other channels are still accepted at the DCEP level and ignored.

**Delivery.** A message must never vanish, so these events do not use the ordinary event queue (64, shed
under backpressure) or the `rtcp_app` queue (4096, sheds its oldest). Each controller has a queue of its
own for them, drained by the same connection, with these properties:

- **One FIFO.** Every channel's `data_channel_open`, `data_channel_message` and `data_channel_closed`
  go through it, so a channel's events arrive in the order the engine read them. Their order relative to
  other events (`media_timeout`, `rtcp_app`) is not defined.
- **Bounded at 512 events per controller**, counted across all its legs. A healthy controller sits near
  empty, so the bound only sets how long a stall may last. It is not larger because a message may be up
  to 64 KiB: 512 events bound a stuck controller's backlog to a few tens of MiB in the worst case.
- **Never shed.** When the queue is full the engine does not drop the message: it resets that channel's
  stream (RFC 8831 §6.7), reports `data_channel_closed` with `reason: "overflow"`, and logs at `error`.
  Every message queued before that is still delivered, in order, ahead of the close, and none after it.
  The close always fits: a channel's close slot is set aside when its `data_channel_open` is queued. A
  channel the queue cannot hold open *and* closed is refused when it opens: the peer's channel is reset,
  no event is raised for it, and the refusal is logged at `error`. The peer is then free to open the
  channel again.
- **Held until written.** An event keeps its slot until the connection has written it, including
  while it waits behind a pending dial on its call. If the connection ends, or a write fails, with
  events for a channel taken off the queue and not written, that channel is reset and reported
  `data_channel_closed` with `overflow` rather than resumed with a gap.
- **At most 64 channels per leg**, so a peer cannot grow the channel table or the queue by opening
  channels without end.

A controller that reconnects with the same `controller_id` keeps its queue, as for `rtcp_app`. Deleting a
call, or the loss of its association, reports every channel still open as `association_lost`.

Check `node_info` `features` for `data_channels`.

### Limits and counters

Every leg's SCTP association runs under four settings, each a config key, a CLI flag and an
environment variable (the flag or key wins over the variable, which wins over the default). A zero or
out-of-range value is a fatal start naming the option.

| Config key / flag | Environment variable | Default | Range | What it bounds |
|---|---|---|---|---|
| `data_channel_max_message_size` / `--data-channel-max-message-size` | `SIPHON_RTP_DATA_CHANNEL_MAX_MESSAGE_SIZE` | 65536 | 1024 to 16777216 | The largest message accepted. It is the `a=max-message-size` every SDP the engine writes for a data channel leg carries (RFC 8841 §6.1): the `answer_local` and `offer_local` data-only SDP, a session re-offer, the data channel of a bundled audio answer or a forwarding seat's offer. A message over it closes its channel with `too_large`. |
| `data_channel_max_messages_per_second` / `--data-channel-max-messages-per-second` | `SIPHON_RTP_DATA_CHANNEL_MAX_MESSAGES_PER_SECOND` | 10000 | at least 1 | Sustained inbound messages per second on one channel. Past it and the burst, the channel closes with `rate`. |
| `data_channel_burst` / `--data-channel-burst` | `SIPHON_RTP_DATA_CHANNEL_BURST` | 2000 | at least 1 | Messages one channel may receive back to back before the rate applies. |
| `data_channel_liveness_timeout_secs` / `--data-channel-liveness-timeout-secs` | `SIPHON_RTP_DATA_CHANNEL_LIVENESS_TIMEOUT_SECS` | 30 | 10 to 3600 | How long an ICE-lite or `--ice-full` peer may send no consent check before the association is lost ([Liveness](#liveness-association_lost)). |

The metrics endpoint counts what the channels do, with every label always present:
`siphon_rtp_data_channel_closed_total{reason}` (`peer`, `local`, `overflow`, `rate`, `too_large`,
`association_lost`; each channel reported closed once), `siphon_rtp_data_channel_messages_total{direction}`
and `siphon_rtp_data_channel_bytes_total{direction}` (`in` from a peer, `out` toward one; every message the
association carries, the floor channel's included, counted when the association accepts it).

### Liveness (`association_lost`)

The SCTP stack sends no heartbeats, so the association has no liveness signal of its own. The engine
uses the transport's, and ends the **data-only call** when one says the peer is gone: every channel on
it is reported `data_channel_closed` with `association_lost` (once each), a phone call riding its
association ends (CDR reason `association_lost`, `media_timeout` to its controller), the call itself ends
(CDR reason `association_lost`, `media_timeout` `no_media` to its controller), and its port, DTLS
association and registry entries are freed. A call whose peer cannot be reached holds a DTLS driver for
nothing, so it is ended rather than kept as an empty call; the app re-offers (`answer_local` again) when
it is back, as it does after any `media_timeout`.

| Signal | Applies to | Detection bound |
|---|---|---|
| The peer's DTLS `close_notify` (RFC 5246 §7.2.1), a fatal alert, a record DTLS cannot read past, or a handshake that exhausts its retransmissions (RFC 6347 §4.1, §4.2.4) | every data channel leg | at once on the leg; the call ends at the next sweep, within 1 s |
| No valid Binding request (its RFC 7675 §5.1 consent check, MESSAGE-INTEGRITY verified) from the **validated** source for `data_channel_liveness_timeout_secs` | an ICE-lite leg (the default) | the timeout (30 s) plus the 1 s sweep |
| No valid Binding request from the **selected** pair for the timeout, or every pair failing (RFC 8445 §8.1.2) | an `--ice-full` leg | the timeout (30 s) on the ICE driver's 20 ms clock; a pair that failed at once |

A browser sends a consent check about every 5 s (RFC 7675 §5.1), so the default 30 s is six missed
checks. An ICE restart (new credentials) starts a fresh window, and a check validated under the previous session's credentials is not consent in the new one. Only the validated (lite) or selected (full) source counts: a valid check from any other source
is answered but proves nothing about the pair the engine sends on, so a stranger cannot keep a dead
association alive. A leg that never ran ICE has no consent to wait for and is judged by DTLS alone. The
XDP backend counts consent for an ICE-lite leg the same way, in its AF_XDP loop.

## Data-only calls

A call whose only media is a WebRTC data channel (RFC 8841), for an application that signals over data
channels and adds audio later. The SDP has one section, `m=application <port> UDP/DTLS/SCTP
webrtc-datachannel`, in a bundle of its one `a=mid` (RFC 8843), with its own ICE and DTLS. Check
`node_info` `features` for `data_only_calls`.

**`answer_local`** takes such an offer (and only `answer_local`, `offer_local` and `reoffer` do: `offer`,
`answer`, `conference_join`, `forward_join` and the other verbs that relay or mix audio refuse it,
before anything is allocated, with `data-only-offer-not-relayable`, and a `reoffer` that hands it to a
call relaying audio is refused the same way). The answer is written by the engine, line by line:

```
v=0
o=- <session id> <version> IN IP4 <address>
s=-
t=0 0
a=ice-lite                         (omitted under --ice-full, RFC 8445 section 5.1.1)
a=group:BUNDLE <mid>
m=application <port> UDP/DTLS/SCTP webrtc-datachannel
c=IN IP4 <address>
a=mid:<mid>
a=ice-ufrag:<engine's>             (only when the offer ran ICE)
a=ice-pwd:<engine's>
a=ice-options:ice2
a=candidate:...                    (the engine's, gathered to completion)
a=end-of-candidates
a=fingerprint:sha-256 <engine's>
a=setup:active | passive           (RFC 8842 section 5.3: the complement of the offer's role)
a=sctp-port:5000
a=max-message-size:65536           (RFC 8841 section 6: what the engine accepts; the configured limit)
```

The call is an ordinary single-leg call with **no media pipeline**: its leg owns a transport endpoint,
the lite responder or the full agent, and the DTLS association SCTP rides on, whose channels are the
general ones of [Data channels](#data-channels) (a channel the peer opens raises `data_channel_open`,
`open_data_channel` opens one, `send_data_channel` writes to it). An offer with no `a=fingerprint` is
refused (`data-only-fingerprint-missing`), as is a profile that asks it for media (`ws_uri`,
`fax_passthrough`, `video_relay: anchor`: `data-only-no-media`). Re-answering the call replaces it, as
for every single-leg call.

**`use_srtp` is optional here** (RFC 5764 section 4.1.1). The association is built to complete without
it, and the engine logs `dtls-association-unkeyed` when the peer negotiated none. The SRTP keys only
ever come from the first handshake's exporter (RFC 5764 section 4.2), so audio added later can ride a
keyed association and cannot ride an unkeyed one. A browser that negotiates `use_srtp` on a data-only
connection gets a keyed one.

**`offer_local`** with a profile of `transport_protocol: "UDP/DTLS/SCTP"` offers the same single section:
`a=setup:actpass`, an `a=tls-id` (RFC 8842 section 5.1), the engine's fingerprint, `a=mid:0`, the
`sctp-port` and `max-message-size` lines and no ICE, or ICE as the full agent (`ice: force`, which needs
`--ice-full`, as for an audio `offer_local`). The engine always offers `use_srtp` in its own DTLS. The
call is pending until `answer` with the peer's data-only answer (`a=setup` `active` or `passive`,
`answer-sdp-invalid`, `dtls-fingerprint-missing`, `dtls-setup-invalid`, `answer-rejected` for a refused
one) completes it and starts the handshake.

**`reoffer`** on the call, from the app, answers with the engine's description of the session as it now
stands:

- **The same ICE credentials and DTLS identity** change nothing: the association, the SCTP association
  and every channel carry on.
- **New `a=ice-ufrag` / `a=ice-pwd`** is an ICE restart (RFC 8445 section 9): the answer carries fresh
  local credentials and the engine's candidates again, the lite responder or the agent runs the new
  session, and the association is kept when the fingerprint and `a=tls-id` are unchanged (RFC 8842
  section 5.5). Checks signed with the previous session's password are refused. ICE cannot be added to a
  call that ran without it or taken off one that ran with it (`reoffer-ice-added`, `reoffer-ice-removed`).
- **A changed fingerprint or `a=tls-id`** is a new association (RFC 8842 section 3.1): the old one is
  retired, every open channel is reported `data_channel_closed` with `association_lost`, and the new
  handshake runs in its place under the role the answer settles.
- **A re-offer that adds an `m=audio`** is the app's session re-offer when a phone call rides the
  association and is served as such (see [A phone call on a data-only
  association](#a-phone-call-on-a-data-only-association)); with no phone call it is refused with
  `data-only-audio-needs-association`, unless the audio is `a=inactive` (the late re-offer described there).
- **`a=sctp-port`** (RFC 8841 §5.1, §9.3): an offer without one is refused (`data-only-sctp-port-missing`),
  as is one on a port other than 5000 (`data-only-sctp-port-unsupported`; the SCTP stack fixes both ports
  of an association it initiates). A re-offer with port `0` closes the SCTP association, answered
  `a=sctp-port:0` (every channel reports `association_lost`, the DTLS association stays); a later one with
  5000 starts another.
- **`a=max-message-size`** (RFC 8841 §6.1) is the peer's bound on what the engine sends: 64 KiB when absent,
  none when `0`; `send_data_channel` over it answers `too_large`. A re-offer on the kept association
  changes it. The engine's own, in every SDP it writes, is the configured limit (see
  [Limits and counters](#limits-and-counters)).
- **`a=group:BUNDLE`** is answered only when the offer bundled the section (RFC 8843 §7.3).

With the lite responder a later nomination of another pair (the `renomination` ice-option, RFC 8445
section 8.1.1) moves where the association sends. A data-only call has no RTP, so the media timeout
(`--media-timeout-secs`) judges it by the packets that do arrive: ICE checks, DTLS records and SCTP.
A lost association ends it sooner, see [Liveness](#liveness-association_lost).

What a data-only call refuses: every verb that acts on media (`play_media`, `start_recording`, `silence_media`,
`offer_far`, `conference_seat`, `attach_x3` and the rest) is answered `data-only-call`, and `checkpoint`
is refused (an established association cannot move to a standby). Only `reoffer`, `answer_local`,
`send_data_channel`, `open_data_channel`, `ice_candidate`, `delete` and `query` act on it.

### A phone call on a data-only association

The app's data-only call is one ICE session and one DTLS association (RFC 8842 section 5.5). A phone
call adds a bundled `m=audio` section to that session by re-offer (RFC 8843 section 7), and its SRTP
keys come out of the association's first handshake (RFC 5764 section 4.2). So the phone call is a
normal call, keyed by its own `call_id` and dialog, whose WebRTC side **borrows the data-only call's
transport**: no second endpoint, no second handshake. `offer` and `answer` take an optional
`association`:

```json
{"id": 7, "command": "offer", "call_id": "phone-1", "from_tag": "app-leg", "sdp": "<the session re-offer>",
 "profile": {"transport_protocol": "RTP/AVP", "ice": "remove"},
 "association": {"call_id": "app-session", "from_tag": "app-dc", "side": "near"}}
```

`call_id` and `from_tag` name the data-only call (made by `answer_local` or `offer_local`), `side` says
which side of the phone call is the app: `near` (the offerer, the app calls out) or `far` (the app is
rung by the desk). The data-only call keeps the session: its `m=application` answer, its ICE state, its
channels and the one outstanding offer. The phone call keeps the audio.

**The app calls out.** `offer` with `side: near` and the app's session re-offer returns the offer for the
far party (an ordinary one: plain RTP, SDES or a DTLS-terminated far leg per the profile, transcoded
when the codecs differ). The far party's `answer`, with the same `association`, returns the **session
answer** for the app: the sections in the order it offered them (RFC 3264 section 6), the data channel
exactly as the data-only call answers it (same port, ICE credentials, fingerprint and `a=setup`), the
audio on the same port and mid. The audio carries the codec the far party answered when the app offered
it (RFC 3264 section 6.1).

The far party's leg runs **without ICE**, whatever the profile's `ice` says: the association's ICE
password keys every check toward the app's transport, so it is never shown to another party (RFC 8445
section 7.2.2), and the offer and every re-offer toward the far party carry no ICE lines. The app's half
keeps the association's own session.

```
v=0
o=- <the data-only call's session id> <next version> IN IP4 <address>
s=-
t=0 0
a=ice-lite                         (only when the association runs the lite responder)
a=group:BUNDLE 0 1                 (as the app bundled them)
m=application <port> UDP/DTLS/SCTP webrtc-datachannel
c=IN IP4 <address>
a=mid:0
...                                (the data-only call's own lines)
m=audio <port> UDP/TLS/RTP/SAVPF 0
c=IN IP4 <address>
a=mid:1
a=ice-ufrag:<the same>             (RFC 8843 section 7.3: one transport, identical attributes)
a=fingerprint:sha-256 <the same>
a=setup:active | passive
a=rtcp-mux
a=rtpmap:0 PCMU/8000
```

**Refusals, each named and relayable verbatim** (`offer: <token>: <reason>`):

| Token | When |
|---|---|
| `association-not-found` | The call is not live, is not this controller's, or `from_tag` is not the one it was made with. |
| `association-not-data-only` | The call exists and is this controller's, and is not a data-only call. |
| `dtls-association-unkeyed` | The association's first handshake negotiated no `use_srtp` (RFC 5764 section 4.1.1), so there are no SRTP keys to give audio (section 4.2). The app has to restart ICE and DTLS. |
| `dtls-association-pending` | The association's handshake has not completed. |
| `association-busy` | A phone call already rides the association: one at a time. |
| `association-offer-pending` | An offer on this session waits for its answer (RFC 3264 section 4). |
| `association-sdp-invalid` | The session offer (or the app's answer, with the sections in another order than offered) is not one `m=application` and one `m=audio`; on `side: far`, the desk's offer is not one audio section. |
| `association-dtls-changed` | The offer (or, on `side: far`, the app's answer) names another certificate, `a=tls-id` or DTLS role than the association's: a new association (RFC 8842 section 3.1) cannot be ridden. |
| `association-profile` | The profile asks for a media endpoint of its own. On `side: near` (the app calls out) the profile describes the far party, whose half follows the rules of any call (`rtcp-mux` directives, SDES, codec flags); only `ws_uri` and `fax_passthrough`, which act on both halves, are refused. On `side: far` (the app is rung) the offer faces the app, so `ws_uri`, an `rtcp-mux` directive and `fax_passthrough` are refused; the caller's own leg is the answer's half. The app's half always takes its transport from the association (one port, multiplexed RTCP, RFC 8843 section 7.3). Known limit: when a plain far party does not multiplex RTCP, its separate RTCP port is not yet relayed. |
| `secure-offerer-unsupported` | A DTLS-SRTP party on the other side of the app's borrowed leg needs a second association beside the data-only call's, which is not supported yet. `side: near`: the far party is DTLS-SRTP (a WebRTC browser). `side: far`: the caller ringing the app is DTLS-SRTP. An SDES (`RTP/SAVP`) or a plain far party or caller is supported. |
| `association-audio-not-bundled` | The offer's live audio is not in the same `a=group:BUNDLE` as the data channel (RFC 8843 section 7.3): it would have a transport of its own. A disabled audio section (port 0) needs no group. |
| `association-audio-changed` | (on a `reoffer` of the data-only call's key) The session re-offer holds the audio, changes its direction or drops the codec the call negotiated, which is the phone call's to renegotiate with `offer` and the association. Refused before anything on the shared transport changes. |
| `association-side-changed` | The phone call rides the association on the other side than the offer names (a call that rings the app is not re-offered as `near`): `delete` it first. |
| `association-no-offer-pending` | (`side: far`, on `answer`) No session offer toward the app is waiting for this answer. |
| `association-audio-rejected` | (`side: far`, on `answer`) The app declined the audio section (port 0, RFC 3264 section 6): the phone call has ended and its m-line is free. |
| `association-call` | `checkpoint` or `conference_seat` of a phone call that rides an association: its leg is the data-only call's transport, which cannot move to a standby or a room. |
| `association-lost` | (on a `reoffer` of the data-only call) The session re-offer replaced the association the phone call rode (a new certificate or `a=tls-id`, RFC 8842 section 3.1): the phone call has ended (`call_summary` reason `association_lost`) and every channel reports `association_lost`. |

**Offers are atomic.** An offer on the session (the phone call's, the data-only call's own re-offer, a session re-offer) holds it until it is answered or refused (`association-offer-pending`). The phone call takes its half of an offer first, so one it refuses leaves the data-only call's ICE session, credentials and channels exactly as they were.

**Mid-session.** `offer` on the phone call with the same association is a re-offer of that side
(direction honoured, RFC 3264 section 8.4: `sendonly`, `recvonly` and `inactive` reach the far party and
come back in the answer). An ICE restart in the session re-offer (new `a=ice-ufrag` / `a=ice-pwd`) is
answered with fresh local credentials in both sections, keeps the association and the audio, and the
audio follows the new pair, under the lite responder and under `--ice-full`; a later nomination of
another pair (RFC 8445 section 8.1.1) moves the audio too. The re-offer of the **data-only call's own
key** with its audio section while the phone call rides it (the app restarting ICE through the session
it knows) is answered the same way. A `reoffer` addressed to the phone call is refused:
`association-reoffer-via-offer` from the call's own party (the app when it called out, the desk when it
rings the app: use `offer` with the association) and `association-reoffer-unsupported` from the other
one.

**The app is rung (`side: far`).** The desk is the phone call's offerer, an ordinary leg (plain RTP, SDES
or a DTLS-terminated one); the app is its far leg, which borrows the data-only call's transport.

1. `offer` with the desk's SDP (one audio section) and `association {..., "side": "far"}` returns the
   **session re-offer** for the app: the data-only call's `m=application` section unchanged (same mid,
   port, ICE credentials and candidates, no restart; its `a=setup` names the role the association
   keeps; the offer carries `a=setup:actpass`, the unchanged fingerprint and the association's `a=tls-id`, RFC 8842 section 5.5, and the app's answer must name the role that keeps the association) plus a bundled `m=audio`, all live mids in one
   `a=group:BUNDLE` (RFC 8843 section 7.1), `a=ice-lite` when the association runs the lite responder.
   The audio section recycles the m-line and the mid an earlier phone call freed, in its place in
   the session (RFC 3264 section 8.2); with none freed it is appended with the smallest decimal mid the
   session does not use. Its transport attributes are the data-only call's, identical across the
   bundle (RFC 8843 section 7.3), with the `a=tls-id` the association has (RFC 8842 section 5.2).
   The codecs offered are the desk's, in its order, as the profile's `codec-transcode-X`,
   `codec-offer-X`, ... directives change them: the engine adds none of its own, so the offer is the
   same for the same inputs. The profile's `transport_protocol`, `dtls` and `ice` describe the desk
   leg only; the app's leg is the association.

```
v=0
o=- <the data-only call's session id> <next version> IN IP4 <address>
s=-
t=0 0
a=group:BUNDLE 0 1
m=application <port> UDP/DTLS/SCTP webrtc-datachannel
c=IN IP4 <address>
a=mid:0
a=fingerprint:sha-256 <the engine's>
a=setup:actpass                    (RFC 8842 section 5.5: a subsequent offer on a kept association)
a=sctp-port:5000
a=max-message-size:65536
m=audio <port> UDP/TLS/RTP/SAVPF 0 8
c=IN IP4 <address>
a=mid:1
a=rtpmap:0 PCMU/8000
a=rtcp-mux
a=fingerprint:sha-256 <the same>
a=setup:actpass
```

2. `answer` with the app's SDP on the phone call's key (`from_tag` the desk's, `to_tag` the app's) and
   the same `association` completes the call and returns the answer for the desk. The sections must
   be the offered ones in the offered order (RFC 3264 section 6); the `m=application` section must be
   on the association (same fingerprint and `a=tls-id`, the role complementary to the engine's,
   RFC 8842 section 5.5, else `association-dtls-changed` and nothing on the shared transport moves).
   The app answering with **new ICE credentials** (its edge restarted ICE server-side, RFC 8445
   section 9) is accepted: they become the association's peer credentials, under the lite responder and
   under `--ice-full`, and the association and its channels carry on. The app declining the audio
   (port 0) ends the phone call with `association-audio-rejected` and frees the m-line.
3. **Glare.** The session offer is outstanding until the app answers it. An app re-offer of its session
   (on the data-only call's key) arriving meanwhile is refused `association-offer-pending`, as is the
   second of two offers racing for the session (RFC 3264 section 4).
4. **Server-side hang-up.** `offer` again on the phone call with the same association and the desk's SDP
   `a=inactive` returns the session re-offer with that `m=audio` `a=inactive` (port, mid and bundle
   kept, RFC 3264 section 8.4); the app's answer goes to `answer`, then `delete` the phone call. The
   app's late `reoffer` of the session with the audio `a=inactive` is then answered as above.

**Directions are enforced.** On a phone call that rides an association, whichever side rang, the media
path sends nothing toward a party that declared `sendonly` or `inactive`, and relays nothing from one
that declared `recvonly` or `inactive` (RFC 3264 sections 5.1, 8.4), as the offers and answers negotiated them;
RTCP is not held back in any direction (RFC 3264 section 5.1: it is still sent and received for `sendonly`, `recvonly` and `inactive` streams). A later exchange that changes the direction back resumes the media. The engine's answer to the app's own
session re-offer is the complement of the app's direction (RFC 3264 section 6.1). A ring whose data-only
call ended while it was being made fails `association-lost` and leaves no phone call behind. A phone
call whose answer could not be installed stays in the table and keeps its reservation: answer
again or `delete` it.

The app's own ICE restart or renomination while the phone call is up is the session's, whichever side
rung: it arrives as a `reoffer` of the data-only call's key and the audio follows it.

**Ending.** `delete` of the phone call stops its audio and frees the m-line: the association is the
data-only call's again and its channels carried on throughout. The next phone call recycles the m-line
(same mid and port; RFC 8843, RFC 3264 section 8.2). The app's late `reoffer` of the data-only call's
key with the audio `a=inactive`, sent after the phone call is gone, is answered `m=application` unchanged
and the audio `a=inactive` on the same port, mid and bundle (RFC 3264 section 6.1), with no pipeline
behind it; with the audio disabled (port 0) it is answered port 0 and out of the bundle (RFC 3264
section 8.2), and the next call makes the line live again. `delete` of the **data-only call** while a phone call rides it ends the phone call's media (it
reports a `call_summary` with reason `association_lost`) and closes every channel with `association_lost`.

**Counters.** The phone call's WebRTC leg owns no endpoint, so the datapath's per-endpoint counters
are not its own: they are the association's, with the DTLS handshake, the channels' SCTP and the ICE
checks in them. The media actor that carries the phone call counts the leg's media itself, and the
leg's `call_summary` entry (`packets_in`, `bytes_in`, `packets_out`, `bytes_out`, `packets_dropped`),
`query` and `media_started` read that count, on both sides. The figures are the datagrams that
reached the actor on the borrowed endpoint (counted before its gates, `packets_dropped` those it
dropped) and the datagrams it sent from it, in bytes as they cross the wire (SRTP tag included), so a
datagram the bridge refused before it reached the actor is not in them. They span renegotiations of
the phone call, start at zero with each phone call, and are still reported when the association is
lost mid-call. `media_started` fires once for the leg, at its first datagram that cleared the gates.
The **data-only call's own** `call_summary` and `query` keep the endpoint's counters, so they **include
the phone call's media** (and the handshake and SCTP): they are the whole transport's. Do not add a
phone call's figures to its data-only call's.

**Security.** The phone call's WebRTC leg is gated as the data-only call's transport is: only the source
ICE validated under ICE, the exact signalled address otherwise, whatever the far party's profile asks of
its own leg (`symmetric`, `subnet-source`). See
[docs/security-and-nat.md](../security-and-nat.md) (a phone call on a data-only association).

Check `node_info` `features` for `data_only_association`, and for `data_only_association_ring` before ringing the app (`side: far`).

## Worked examples

An offer that bridges a secure access leg to a plaintext core, stripping ICE:

```json
{
  "id": 12,
  "command": "offer",
  "call_id": "7f9a2b1c@198.51.100.20",
  "from_tag": "a7c31f",
  "sdp": "v=0\r\no=- 1 1 IN IP4 198.51.100.20\r\ns=-\r\nc=IN IP4 198.51.100.20\r\nt=0 0\r\nm=audio 30000 RTP/SAVP 96 101\r\na=rtpmap:96 AMR-WB/16000\r\na=rtpmap:101 telephone-event/8000\r\na=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:...\r\n",
  "profile": {
    "transport_protocol": "RTP/AVP",
    "ice": "remove",
    "replace": ["origin"],
    "flags": ["codec-transcode-PCMA", "codec-mask-AMR-WB"]
  }
}
```

```json
{
  "id": 12,
  "result": "ok",
  "sdp": "v=0\r\no=- 1 1 IN IP4 203.0.113.10\r\ns=-\r\nc=IN IP4 203.0.113.10\r\nt=0 0\r\nm=audio 40002 RTP/AVP 8 101\r\na=rtpmap:8 PCMA/8000\r\na=rtpmap:101 telephone-event/8000\r\n"
}
```

Query the same call mid-flight:

```json
{"id": 13, "command": "query", "call_id": "7f9a2b1c@198.51.100.20", "from_tag": "a7c31f"}
```

```json
{
  "id": 13,
  "result": "ok",
  "stats": {
    "packets_in": 4812,
    "packets_out": 4808,
    "bytes_in": 826464,
    "bytes_out": 812552,
    "packets_lost": 4
  }
}
```

Block a leg's DTMF relay, then observe the digit still arriving as an event:

```json
{"id": 14, "command": "block_dtmf", "call_id": "7f9a2b1c@198.51.100.20", "from_tag": "a7c31f"}
```

```json
{"id": 14, "result": "ok"}
```

```json
{
  "event": "dtmf",
  "call_id": "7f9a2b1c@198.51.100.20",
  "from_tag": "a7c31f",
  "digit": "5",
  "duration_ms": 120,
  "volume": -8
}
```

Ringback under a leg that has not answered, ducked when the announcement starts, then
stopped on its own without touching the announcement:

```json
{
  "id": 20,
  "command": "play_media",
  "call_id": "7f9a2b1c@198.51.100.20",
  "from_tag": "a7c31f",
  "source": {"source": "tone", "tone": "ringback_eu"},
  "overlay": true,
  "gain_decibels": -6
}
```

```json
{"id": 20, "result": "ok", "play_id": 41}
```

No `duration_ms` in the accept: the preset repeats forever, so there is no finite length to
report. Start the announcement over the top of it (a normal, superseding play) and duck the
ringback while it runs:

```json
{
  "id": 21,
  "command": "play_media",
  "call_id": "7f9a2b1c@198.51.100.20",
  "from_tag": "a7c31f",
  "source": {"source": "http", "url": "https://prompts.internal.example/please-hold.wav"}
}
```

```json
{"id": 21, "result": "ok", "play_id": 42}
```

```json
{"id": 22, "command": "set_play_gain", "call_id": "7f9a2b1c@198.51.100.20", "from_tag": "a7c31f", "play_id": 41, "gain_decibels": -20}
```

When the announcement drains it reports itself, under its own id, leaving the ringback
running:

```json
{
  "event": "play_finished",
  "call_id": "7f9a2b1c@198.51.100.20",
  "from_tag": "a7c31f",
  "play_id": 42,
  "reason": "completed",
  "played_ms": 3400
}
```

```json
{"id": 23, "command": "stop_media", "call_id": "7f9a2b1c@198.51.100.20", "from_tag": "a7c31f", "play_id": 41}
```

## See also

- [NG/bencode front-end](ng.md) for existing rtpengine deployments.
- [Security and NAT](../security-and-nat.md) for control-plane auth, ownership, and the
  media source gate.
- [Codec support](../codecs.md) for what `codec-transcode-X` can actually target.
