# WebRTC legs: DTLS-SRTP, ICE, TURN

A WebRTC endpoint keys SRTP with a DTLS handshake (RFC 5764) instead of SDES,
runs ICE connectivity checks (RFC 8445) before media, and often needs a TURN
relay (RFC 5766) to get through NAT at all. siphon-rtp covers all three in pure
Rust, at different levels of maturity. This page says exactly which level.

**Shipped today:**

- DTLS-SRTP termination on a call leg: the offer advertises `a=fingerprint` +
  `a=setup:actpass`, the handshake keys the leg (webrtc-dtls, pure RustCrypto).
- ICE-lite server posture (the default; under `--ice-full` the engine is a full agent and says no
  `a=ice-lite`): per-call credentials, `a=ice-lite` plus a gathered
  candidate list in the rewritten SDP (host per component, and a server-reflexive
  candidate per `--stun-server` that answers), and a STUN Binding responder on the
  media port (MESSAGE-INTEGRITY + FINGERPRINT validated and returned).
- A full built-in TURN server, `turn:` and `turns:`, with coturn REST
  credentials. A coturn replacement, not a shim.
- RFC 7675 consent freshness, opt-in with `--ice-consent`: the engine probes the
  validated pair and tears the call down when the peer stops answering.
- The full ICE state machine, opt-in with `--ice-full`: candidate gathering,
  candidate pairs and checklists, connectivity checks in both roles with 487
  role-conflict resolution, peer-reflexive discovery, nomination, ICE restart
  (RFC 8445 §9) and trickle-receive (RFC 8838). Media is gated on the selected
  pair, and a DTLS leg keys that pair rather than the signalled address.
- DTLS-SRTP **and** full-ICE legs into a conference. Both are seated *pending*
  and open only once the handshake keys them / ICE selects a pair; a full-ICE
  seat's egress and source gate follow the selected pair.
- DTLS-SRTP (and SDES-SRTP) legs into a **WebSocket takeover** — the voice-AI
  shape, where the WS media server is the caller's far side. The engine answers
  with its own keying, decrypts the caller's ingress for the server and encrypts
  the server's downlink back, fail-closed while the handshake is still running.
  `answer_local` only, with ICE served (the full agent under `--ice-full`, the ICE-lite responder otherwise) when the caller offers it; the
  two-leg `offer`/`answer` refuses it rather than answering a call it cannot
  bridge. See [Voice-AI](voice-ai.md#which-callers-a-takeover-supports).
- A DTLS-SRTP caller answered by the **engine itself** (`answer_local` with no
  `ws_uri`: IVR, announcement, echo, voicemail). The handshake keys the local
  pipeline. A browser's ICE is served on the leg: with `--ice-full` the agent
  runs and the pipeline sends only to the selected pair; by default the
  ICE-lite responder answers the browser's checks (`a=ice-lite` in the answer),
  the pipeline sends nothing until a nominating check validates a source, and
  then sends there, following a later nomination. Records and media never go to
  the browser's signalled `c=`.
- A DTLS-SRTP caller bridged to a **plain callee** on the two-party
  `offer`/`answer` relay. Ask for a plaintext far leg and the engine terminates
  the caller's DTLS, answers it with its own fingerprint, and relays plaintext
  to the callee. See
  [A WebRTC caller toward a plain callee](#a-webrtc-caller-toward-a-plain-callee).

- Relayed (TURN) candidates: the engine can act as a TURN *client* as well as a
  server, allocating a relayed candidate and ChannelData-framing media through it (and Send/Data indications until a channel is bound).
  Configured with `--turn-client`; see [Relayed candidates through a TURN
  server](#relayed-candidates-through-a-turn-server).

**Planned, not shipped:** HA checkpoint/restore of a DTLS leg (the handshake-derived
keys cannot be recovered from a snapshot).

## One port, three protocols: the RFC 7983 demux

A WebRTC peer sends STUN checks, DTLS records, and SRTP on the *same* address
pair. The datapath tells them apart by the first byte, exactly the RFC 7983 §7
table:

| First byte | Class | Handled by |
|---|---|---|
| 0 to 3 | STUN | the ICE Binding responder |
| 20 to 63 | DTLS | the handshake task for the leg |
| 128 to 191 | RTP/RTCP | the secure leg (SRTP unprotect) |
| anything else | dropped | |

So a single engine endpoint per WebRTC leg carries the whole stack, and RTCP is
expected muxed on it too (`a=rtcp-mux`, RFC 5761, as WebRTC requires). The plain
side of a DTLS bridge does not have to mux: when it keeps RTCP on its own port
(RFC 5761 §5.1.1), the bridge relays RTCP to and from that port and carries it as
SRTCP on the muxed DTLS leg.

## DTLS-SRTP: offer, answer, handshake

Ask for a DTLS-secured far leg the same way you ask for SDES, just with the
WebRTC transport profile:

```json
{"id": 1, "command": "offer",
 "call_id": "web-7f3a@203.0.113.40", "from_tag": "as8c1f",
 "sdp": "v=0\r\no=- 1 1 IN IP4 198.51.100.10\r\ns=-\r\nc=IN IP4 198.51.100.10\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n",
 "profile": {"transport_protocol": "UDP/TLS/RTP/SAVPF"}}
```

The rewritten offer toward the WebRTC side forces the transport and advertises
the engine's identity (no keys in the SDP, that is the point of DTLS-SRTP):

```
m=audio 40002 UDP/TLS/RTP/SAVPF 8
a=fingerprint:sha-256 3E:91:0C:2A:7D:55:18:C4:60:B2:8F:04:D1:73:AA:26:5B:E8:39:C7:12:4F:9D:81:06:EE:57:A3:B0:1C:64:F2
a=setup:actpass
```

The fingerprint is the SHA-256 hash of the engine's self-signed certificate
(ECDSA P-256, minted once at daemon start and reused for every leg, RFC 8122).
The offerer is `actpass`; the answerer picks the role (RFC 5763 §5). When the
answer comes back with the peer's `a=fingerprint` and `a=setup`, the engine
takes the complementary role: a `passive` peer makes the engine the DTLS client,
otherwise the engine is the server and waits for the browser's ClientHello.

What the handshake enforces, per spec:

- The peer's certificate must hash to the fingerprint it signalled (RFC 5763
  §5). No CA chain is consulted; a mismatch aborts the leg before any key is
  derived. As server, the engine requires a client certificate for the same
  reason.
- The negotiated protection profile must be `SRTP_AES128_CM_HMAC_SHA1_80`
  (RFC 5764 §4.1.2); anything else is rejected.
- Keys come from the RFC 5764 §4.2 exporter (`EXTRACTOR-dtls_srtp`), split into
  client/server write keys by role. The result is the same secure-leg type the
  SDES path produces, so replay protection and rollover handling behave
  identically (see [Secure media with SRTP](secure-srtp.md)).
- Until the handshake completes there is no key, so media arriving early is
  dropped. Never forwarded, never buffered.

An answer missing `a=fingerprint` is an error. If certificate generation failed
at startup (it is logged), DTLS offers are rejected rather than served unkeyed.

## A WebRTC caller toward a plain callee

The mirror of the section above: the browser offers DTLS-SRTP and the callee (a
SIP trunk, a PBX) speaks plain RTP. Ask for a plaintext far leg on the offer,
with a `transport_protocol` that has no `SAVP`, or with `dtls: off`:

```json
{"id": 1, "command": "offer",
 "call_id": "web-9b2e@203.0.113.40", "from_tag": "as3d7a",
 "sdp": "<the browser's UDP/TLS/RTP/SAVPF offer>",
 "profile": {"transport_protocol": "RTP/AVP"}}
```

The callee is offered `RTP/AVP` with none of the caller's `a=fingerprint`,
`a=setup` or `a=tls-id`. The answer delivered to the caller is rewritten from
the callee's, and presents the engine as the caller's DTLS peer:

```
m=audio 40000 UDP/TLS/RTP/SAVPF 0
a=rtcp-mux
a=fingerprint:sha-256 3E:91:0C:2A:7D:55:18:C4:60:B2:8F:04:D1:73:AA:26:5B:E8:39:C7:12:4F:9D:81:06:EE:57:A3:B0:1C:64:F2
a=setup:active
```

- **Role.** The engine answers by the RFC 4145 §4.1 table: `actpass` gets
  `active` (RFC 5763 §5 recommends it, so the handshake does not wait on the
  answer's delivery), `passive` gets `active`, and `active` or no `a=setup` at
  all gets `passive`. `dtls: passive` on the `answer` profile makes the engine
  `passive` where the offer left the choice open.
- **`a=tls-id`.** A new value when the offer carried one, none when it did not
  (RFC 8842 §5.3).
- **RTCP.** The caller must offer `a=rtcp-mux`: the bridge runs one DTLS
  association, on the RTP port. The callee may keep RTCP on its own port.
- **ICE.** A caller that offers ICE is answered with the engine's ICE
  credentials and candidates as on any ICE leg. The handshake waits for ICE:
  under `--ice-full` for the selected pair, and on the default ICE-lite
  responder for the connectivity check that nominates a pair (`USE-CANDIDATE`,
  RFC 8445 §7.3.1.5; the highest `PRIORITY` wins if several do). Records and media
  then go to that address, not to the caller's `c=` (RFC 8445 §12.1.1), which
  is what a browser behind NAT needs.
- **No directive.** Without a plaintext far leg asked for, the caller's keying
  passes through to the callee untouched, for a callee that is itself a DTLS
  peer.

A callee that must stay on SDES-SRTP (`transport_protocol: "RTP/SAVP"`) is
carried too: the engine terminates the browser's DTLS and keys the callee with its
own `a=crypto`, so neither side sees the other's keying (see
[Secure media with SRTP](secure-srtp.md)). Video, a hold or split and a
conference seat are not carried on such a call yet.

The mirror is carried as well: a desk phone offering `RTP/SAVP` toward a browser
callee (`transport_protocol: "UDP/TLS/RTP/SAVPF"`, `ice: force` behind ICE). The
engine answers the phone with its own `a=crypto`, offers the browser DTLS-SRTP
with its own fingerprint (`a=setup:actpass`; the browser's answer picks the
role) and bridges the two, so a desk phone and a WebRTC client can call each
other through one call. Video is not carried on such a call.

Refused with `secure-offerer-unsupported`: a DTLS far leg (`UDP/TLS` without
`dtls: off`), a caller without `a=rtcp-mux`, and an `answer`
that needs the decoded audio (a codec change, recording, noise suppression, echo
cancellation or beep detection). An offer without `a=fingerprint` is refused
with `secure-offerer-unkeyable`, and its ports are freed.

## A data-only leg (a data channel and no audio)

An app that signals over WebRTC data channels and adds audio only for a call offers a session whose
one section is `m=application <port> UDP/DTLS/SCTP webrtc-datachannel` (RFC 8841). Hand it to
`answer_local`: the engine answers with its own ICE, fingerprint and the `a=setup` that completes the
offerer's, `a=sctp-port:5000`, `a=max-message-size` and a bundle of the one mid. The call has no media
actor; the channels the app opens are `data_channel_*` events, and `send_data_channel` and
`open_data_channel` write to them (see [Data channels](../control/json.md#data-channels)).

```json
{"id": 1, "command": "answer_local", "call_id": "app-1", "from_tag": "a7c31f", "sdp": "v=0\r\n...m=application 54321 UDP/DTLS/SCTP webrtc-datachannel\r\n...", "profile": {}}
```

```text
# the log shows how the handshake ended:
# INFO DTLS-SRTP handshake complete; leg keyed          (the peer negotiated use_srtp)
# INFO dtls-association-unkeyed: the peer negotiated no use_srtp; ...
```

A browser negotiates `use_srtp` on a data-only connection (headless Chrome 158 does, with
`SRTP_AES128_CM_HMAC_SHA1_80`), so its association is keyed and audio can join it later. An endpoint
that offers none gets an unkeyed association, which carries data channels exactly the same and cannot
have audio added.

The app's ICE restart (`restartIce()`, new `a=ice-ufrag` / `a=ice-pwd`) is a `reoffer` on the call: the
answer carries fresh credentials and the same fingerprint, and the association and its channels carry
on. A new certificate is a new association and closes every channel (`association_lost`). To have the
engine make the offer instead, `offer_local` with `transport_protocol: "UDP/DTLS/SCTP"`, then `answer`.
The exact lines and refusals are in [Data-only calls](../control/json.md#data-only-calls).

### Adding a phone call to the app's session

Once the app's data-only session is up, a phone call rides its transport: no second connection and no
second handshake, and the channels carry on. The app adds audio by re-offering the session
(`m=application` first, then a bundled `m=audio`). Hand that re-offer to `offer` with an `association`
naming the data-only call, and the far party's answer to `answer` with the same one:

```json
{"id": 2, "command": "offer", "call_id": "phone-1", "from_tag": "app-leg",
 "sdp": "v=0\r\n...m=application ...\r\n...m=audio ...\r\n",
 "profile": {"transport_protocol": "RTP/AVP", "ice": "remove"},
 "association": {"call_id": "app-1", "from_tag": "a7c31f", "side": "near"}}
```

The result is the offer for the far party; its answer goes to `answer` (`association` again) and the
result is the session answer for the app. The audio is the codec the far party answered, transcoded
when the two sides differ; the far leg may be plain RTP, SDES or a DTLS-terminated one. `delete` the
phone call to end the audio: the session and its channels stay, and the next call reuses the m-line.
An association whose first handshake negotiated no `use_srtp` is refused `dtls-association-unkeyed`,
which a controller can relay to the app verbatim: it has to restart ICE and DTLS. The lines, the other
refusals (`association-not-found`, `association-busy`, ...) and the mid-session rules are in
[A phone call on a data-only association](../control/json.md#a-phone-call-on-a-data-only-association).

To ring the app instead, hand the desk's offer to `offer` with `"side": "far"`: the result is the
session re-offer for the app (its data channel unchanged plus a bundled audio line, which recycles the
line an earlier call freed), the app's answer goes to `answer` with the same `association`, and the
result is the answer for the desk. An app that answers with new ICE credentials keeps its association;
one that declines the audio ends the call with `association-audio-rejected`. To hang up from the
server, `offer` again with the desk's SDP `a=inactive`, give the app's answer to `answer`, then
`delete` the phone call.

### Limits, and when the peer goes away

Every data channel leg runs under the limits in [Limits and
counters](../control/json.md#limits-and-counters): the largest message (`data_channel_max_message_size`,
default 64 KiB, advertised as `a=max-message-size` in every SDP the engine writes for the leg, RFC 8841
section 6.1), the message rate and the burst. A message over the size closes its channel with
`too_large`, a flood with `rate`; `siphon_rtp_data_channel_closed_total{reason}` counts them.

The association has no heartbeat of its own, so the engine watches the transport. When the app's DTLS
association closes or fails, or its browser stops sending ICE consent checks (a browser sends one about
every 5 s, RFC 7675 section 5.1) for `data_channel_liveness_timeout_secs` (30 s), every channel is
reported `data_channel_closed` with `association_lost`, a phone call on the association ends, and the
data-only call ends with a `media_timeout`. A tab that was merely backgrounded keeps sending checks and
is not affected; a closed laptop or a dead network is noticed within the timeout. After a
`media_timeout` the app re-offers with `answer_local`. The detection bounds, per transport, are in
[Liveness](../control/json.md#liveness-association_lost).

## ICE: what ICE-lite means here

If the peer's SDP carries ICE (`a=ice-ufrag`), the engine mints fresh short-term
credentials for the call (8-char ufrag, 24-char password, within the RFC 8445
§5.4 bounds), strips the peer's ICE attributes, and re-originates:

```
a=ice-lite
a=ice-ufrag:mJq2X9dK
a=ice-pwd:H7f2kQ91bXcR3sT8wLpZv0Ay
a=candidate:1 1 UDP 2130706431 203.0.113.10 40002 typ host
```

Under `--ice-full` the engine runs the full RFC 8445 agent instead, and the same SDP is written
**without** `a=ice-lite`: the attribute is a statement about the implementation on the leg
(RFC 8445 §5.1.1, RFC 8839 §5.3), and a peer that reads it takes the controlling role against a
"lite" engine (§6.1.1), which would leave both ends controlling. The offerer controls: when the engine
offers (a call that rings a browser, a dial-out seat) it is controlling, and when the browser offers the
engine is controlled.

An ICE-lite engine answers every valid connectivity check but selects only the
pair a check nominates with `USE-CANDIDATE` (RFC 8445 §7.3.1.5). A browser with
several interfaces checks from each of its addresses and nominates one; media and
the DTLS handshake follow that pair, not the last address that checked. A peer
that never nominates gets no media path.

The candidate list is **gathered** (RFC 8445 §5.1.1), not hardcoded: a host
candidate per component — RTP, plus RTCP when the leg is not muxed — carrying the
leg's advertised address, so a 1:1-NAT deployment offers its routable IP rather
than the bound private one.

Point `--stun-server` at a STUN server and the engine also probes it from each
media endpoint for a **server-reflexive** candidate:

```
siphon-rtp --stun-server 198.51.100.1:3478
```

The built-in TURN server answers plain Binding requests (RFC 8656 §12), so its
own address works there and you do not need a second service.

Most deployments should leave it unset. On a routable media address the probe
comes back reporting the address already advertised, which is pruned as redundant
(RFC 8445 §5.1.3) — so you would pay a round trip on every call setup to learn
nothing. It earns its keep only when the engine itself sits behind a NAT it cannot
be addressed through.

Gathering runs on the offer/answer path and is bounded: probes retransmit per RFC
8489 §6.2.1, the plan gives up at a deadline, and whatever was gathered is
advertised. A STUN server that is down costs one bounded delay and a host-only
candidate list, logged as a warning. It never fails the call. Both components
gather concurrently, so that delay is paid once per leg.

## Trickle (RFC 8838)

Browsers trickle: they send the offer immediately and stream candidates as they
are gathered. The engine **accepts** those — it advertises `a=ice-options:trickle ice2`
(`ice2` marks an RFC 8445 agent, RFC 8839 §4.2.1.5) and takes late candidates
through the control plane:

```json
{"id": 7, "command": "ice_candidate",
 "call_id": "web-7f3a@203.0.113.40", "from_tag": "as8c1f",
 "candidates": ["a=candidate:3 1 UDP 1694498815 198.51.100.7 45000 typ srflx raddr 10.0.0.5 rport 45000"],
 "end_of_candidates": false}
```

Each one is paired against our local candidates and queued as a *triggered* check,
so it is probed promptly rather than waiting its turn — including a candidate that
arrives after every earlier pair has already failed, which reopens the session
instead of arriving too late to matter. Omit `to_tag` for the offerer's leg,
include it for the answerer's. Requires `--ice-full`: an ICE-lite responder has no
checklist to add a pair to, so the engine refuses rather than accepting and
discarding. Candidates it cannot use (mDNS, another family, another component) are
skipped individually — a browser mixes those in with usable ones.

The engine does **not** trickle candidates of its own. It gathers to completion
before it answers, which is why its SDP also carries `a=end-of-candidates`
(RFC 8838 §14) — a complete set plus a willingness to receive more, which is the
half of trickle that matters against a browser.

Incoming Binding requests on the media port are
answered per RFC 8445 §7.3: the USERNAME must address our ufrag and the
MESSAGE-INTEGRITY must verify against our password, then the response carries
XOR-MAPPED-ADDRESS, MESSAGE-INTEGRITY, and FINGERPRINT. An invalid check is
dropped silently.

A *validated* check does one more thing: it adopts the check's source address as
the peer's media path. That is deliberate. An ICE check is cryptographically
bound to the SDP exchange, so it is a stronger latch signal than "first packet
wins" ever could be (see [Security & NAT](../security-and-nat.md), layer 4).

## Full ICE (`--ice-full`)

The default above is the responder half of ICE. Turn on the full agent and the
engine runs the other half too:

```
siphon-rtp --ice-full
```

It forms a checklist from both candidate sets (RFC 8445 §6.1.2), sends
connectivity checks paced at `Ta`, resolves a role conflict by tie-breaker with a
487 response (§7.3.1.1), discovers peer-reflexive candidates in both directions
(§7.3.1.3, §7.2.5.3.1), and nominates a pair with USE-CANDIDATE (§8.1.1).

The behaviour change worth planning for: **media does not flow until ICE selects a
pair.** On a full-agent leg the datapath answers nothing and adopts nothing; the
agent adopts the selected pair, and only then does the layer-4 gate let media
through. That is the correct posture — the path is the one ICE chose, not the one
that sent first — but on a leg whose peer never completes ICE, media never starts
and the call is torn down with CDR reason `ice_failed` instead of relaying.

Off by default because ICE-lite is a valid, simpler posture for a server on a
routable address, and it is what the engine advertises in its SDP.

On a DTLS-SRTP leg the handshake waits for ICE too (RFC 8445 §12): it starts
against the address ICE selected, not the signalled one. That matters for a NATed
browser, where the signalled address cannot answer — handshaking against it would
burn the DTLS retransmissions and fail a call ICE would have completed. Without
`--ice-full` the handshake starts immediately at the signalled address, exactly as
before.

Still the responder half in one respect: the engine performs an ICE restart and
trickle-receive as the *answerer* (a `reoffer` with fresh credentials restarts ICE;
`ice_candidate` feeds trickled remote candidates), but it does not yet drive the agent
from the *offerer* side. If you need the engine to be an ICE client for outbound WebRTC
trunking, that is a follow-up.

## Relayed candidates through a TURN server

For an engine that WebRTC peers cannot reach directly (behind a NAT or a firewall that
only passes traffic to a relay), allocate a relayed candidate from an external TURN
server such as coturn:

```
siphon-rtp --ice-full \
  --turn-client turn:turn.example.com:3478 \
  --turn-client-secret-file /run/secrets/siphon-rtp-turn-secret
```

`--turn-client` is repeatable. Servers are raced inside one bounded window and the first to
allocate wins for each endpoint; the others are deleted (a dead one costs nothing, never a
failed call). Hostnames are resolved once at startup. It also requires `--ice-full`, and the daemon
refuses to start without it: a relayed candidate is only usable once every remote
candidate has a permission on the allocation, which only the full agent's checklist
knows, and an ICE-lite agent advertises host candidates only (RFC 8445 §2.5).

The client reaches a server over UDP (`turn:host`), TCP (`turn:host?transport=tcp`) or TLS
(`turns:host`, port 5349), for a network that blocks UDP. The leg from the server to the
peers is UDP whichever you choose (RFC 8656 §3.1). A `turns:` certificate is verified against
the hostname in the URI, using the public web roots; for a TURN server with a private CA, add
`--turn-client-ca-file /path/to/ca.pem`, which then replaces the web roots. `turns:` with
`?transport=udp` (TURN over DTLS) is refused. If the stream drops, the allocation fails, the
relayed candidate stops being used and the leg falls back to its other candidates. A relay
reached over a stream gets a lower candidate priority than one reached over UDP.

Credentials follow the coturn `use-auth-secret` (TURN REST) scheme. The file holds the
server's `static-auth-secret`; every allocation mints the username
`<unix expiry>:<node id>` and the password `base64(HMAC-SHA1(secret, username))`.
Matching coturn configuration:

```
use-auth-secret
static-auth-secret=<the same secret as in the file>
realm=turn.example.com
```

`--turn-client-ttl` (seconds, default 86400) is how far past the allocation the username
stays valid. A TURN allocation cannot change its username (RFC 8656 §7.2, `441 Wrong
Credentials`), and the allocation is refreshed with that same username for as long as
the call lives, so the TTL has to outlive your longest call. Each new allocation mints a
fresh username, so it only needs to cover one call, not the process.

What the client does per leg: allocates while gathering and advertises the relayed
candidate with its related address (RFC 8839 §5.1), refreshes the allocation before it
lapses, creates a permission and binds a channel for every remote candidate, and deletes
the allocation (Refresh with lifetime 0) when the call or seat is released. `node_info`
lists the `turn_client` feature on a node configured this way.

## Consent freshness (RFC 7675)

A validated pair can go stale: the peer walks out of coverage, its NAT binding
dies, or it simply stops caring. Consent freshness is the ICE-native answer, and
it is opt-in:

```
siphon-rtp --ice-consent --consent-interval-secs 5 --consent-timeout-secs 30
```

With it on, every ICE leg is promoted to the datapath's full-agent seam (the
responder plus forwarding of the Binding *responses* the responder would drop)
and probed once per sweep tick. Checks go to the address the peer proved it can
receive on, never to its signalled `c=` — for a NATed peer that is a private
address, and probing it would kill healthy calls. Each leg is addressed
`<peer-ufrag>:<our-ufrag>` and signed with that peer's password (RFC 8445
§7.1.2), so the two legs of one call use different credentials. After the timeout
with no verified response the call is torn down: CDR reason `consent_failed`, and
the controller gets the same `Event::MediaTimeout` it already handles for a dead
path.

Why off by default: RFC 7675 §4 says an ICE-lite agent responds to consent checks
and does not generate them, and `a=ice-lite` is what the engine advertises without
`--ice-full`. So initiating them there is a deliberate deviation you opt into, not
something we do behind your back. Under `--ice-full` the legs no longer claim lite.

Two limits worth knowing. A datapath backend without the full-agent seam (the XDP
fast path) logs a warning per endpoint and stays responder-only — no silent
downgrade. And an HA-restored ICE call runs without consent, because the snapshot
carries the engine's own credentials but not the peer's, so no check can be
addressed; it also says so in the log.

Even with consent off, an ICE path that stops receiving checks is still reaped —
a valid inbound check stamps the endpoint's activity, so the media-timeout sweep
catches it. Consent shortens the detection window and makes it active rather than
passive.

## TURN: the built-in relay

WebRTC clients behind symmetric NAT or UDP-blocking firewalls need TURN. The
engine ships a TURN server so you do not have to run coturn next to it. It is
independent of the control plane (clients talk to it directly), but shares the
media port pool and the session clock, so relay allocations are bounded and
firewallable together with everything else.

Enable it with the two environment variables and at least one listener flag:

```bash
SIPHON_RTP_TURN_REALM=example.org \
SIPHON_RTP_TURN_SECRET=change-me-static-auth-secret \
siphon-rtp \
  --control 127.0.0.1:8080 \
  --relay-bind-ip 203.0.113.10 \
  --port-min 30000 --port-max 39998 \
  --turn-udp 0.0.0.0:3478 \
  --turn-tcp 0.0.0.0:3478 \
  --turn-tls 0.0.0.0:5349 \
  --turn-tls-cert /etc/siphon-rtp/turn-cert.pem \
  --turn-tls-key  /etc/siphon-rtp/turn-key.pem \
  --turn-relay-ip 203.0.113.10
```

- `--turn-udp` / `--turn-tcp` serve `turn:` over UDP and TCP; `--turn-tls`
  serves `turns:` and requires the PEM pair (rustls, TLS only, no C).
- `--turn-relay-ip` is what gets advertised in XOR-RELAYED-ADDRESS when the
  bound IP is not the reachable one (wildcard bind, NAT'd host).
- Allocations, permissions, channels, and nonces expire on the engine's clock
  and are reaped by the same sweeper that reaps idle calls (RFC 5766 lifetimes).

The message set is RFC 5766 (RFC 8656 is the current TURN spec; its
MESSAGE-INTEGRITY-SHA256 is not implemented yet, matching what browsers send in
practice). Credentials are the coturn REST profile (`static-auth-secret`) on
the long-term-credential mechanism, so anything that can mint coturn
credentials can mint these. Your API server generates a time-limited
username/password pair per client:

```bash
EXPIRY=$(( $(date +%s) + 3600 ))          # credential valid 1 h
USERNAME="$EXPIRY:alice"
PASSWORD=$(printf %s "$USERNAME" \
  | openssl dgst -sha1 -hmac "$SIPHON_RTP_TURN_SECRET" -binary | base64)
```

and hands them to the browser:

```js
new RTCPeerConnection({
  iceServers: [{
    urls: ["turn:203.0.113.10:3478?transport=udp",
           "turns:turn.example.org:5349?transport=tcp"],
    username: "1767225600:alice",
    credential: "<the computed password>",
  }],
});
```

The server recomputes the password from the username it receives, enforces the
embedded expiry, and verifies MESSAGE-INTEGRITY, so it stores no per-user
secrets and no nonce table (nonces are stateless HMACs, and 438 Stale Nonce
falls out of an age check).

## How to verify

DTLS leg up:

```bash
RUST_LOG=info siphon-rtp --control 127.0.0.1:8080 ...
# after the answer:
# INFO DTLS-SRTP handshake complete; secure leg installed
```

A `chrome://webrtc-internals` (or `about:webrtc`) dump on the browser side must
show the ICE pair to the engine's advertised candidate as `succeeded` and the
DTLS state `connected`. On the wire, `tcpdump -n udp port 40002` shows the RFC
7983 mix on the one port: STUN (first byte `0x00`/`0x01`), then DTLS records
(`0x16` handshake), then SRTP (`0x80`).

TURN up:

```bash
turnutils_uclient -y -u "$USERNAME" -w "$PASSWORD" 203.0.113.10   # coturn's test client works against it
```

or watch the log for `TURN server enabled (coturn replacement)` and the
listener lines. A misconfigured `--turn-tls` without cert/key fails at startup,
loudly, and TURN configured without any listener logs a warning.

If media never flows after a successful handshake, check the source gate first:
the engine only accepts media consistent with the signalled/validated source
(RTPBleed defence), and a peer whose ICE checks came from a different interface
than its media will be gated. The [Security & NAT](../security-and-nat.md) doc
walks the accept path packet by packet.

## Warm transfer: hand a browser to a caller already on the line

A bot (a voice-AI takeover) talks to a browser on one call while a phone caller waits on
another. To put the two through to each other without a new handshake for the browser,
join the browser's leg into the caller's relay, then drop the bot's call:

1. `attach_ws_bridge` is detached first (`detach_ws_bridge`); a call held by a bot is refused
   `join-leg-ws-takeover`.
2. `join_leg` with the caller's call as the host (`call_id`, `from_tag`) and the browser's call as
   `leg`. The browser keeps its DTLS association, ICE pair and SRTP state, so it never handshakes
   again (RFC 8842 section 5.5); the relay transcodes between its codec and the caller's.
3. `delete` the bot's call if it has one of its own. Deleting either joined call ends the join and
   leaves the other on its own pipeline (`join_ended`).

Recordings, DTMF blocks, WebSocket tees, SIPREC subscriptions, lawful interception and pcap
captures of either call keep running through the join (the same file, the same connection), and
`start_capture`, `stop_capture` and the other carried verbs work while joined. Echo mode, a
WebSocket bridge, a secure-bridge tap and a multi-source tee are refused by name; see `join_leg` in
[the control reference](../control/json.md).

The same works browser to browser. When the caller's call is itself a browser on DTLS-SRTP (an
`answer_local` or `offer_local` call, or the kept leg of a relayed call whose other leg is released
by the join), both associations stay as they are: neither browser handshakes again, each keeps its
own fingerprint, ICE session and SRTP state, and the relay decrypts under one association and
encrypts under the other. `unjoin_leg` hands each browser back to its own call without a handshake.
A plain or SDES leg cannot be lent: only a DTLS-SRTP leg, the one a browser keeps, is
(`join-leg-lender-not-dtls`).

## See also

- [Forwarding rooms](forwarding.md#a-browser-dispatcher): MCPTT floor control over a WebRTC data
  channel, which rides the DTLS association this page sets up, and
  [inviting a browser into the group](forwarding.md#inviting-a-browser-into-the-group), where the
  room (`forward_offer`) writes the WebRTC offer instead of answering one.
- [Secure media with SRTP](secure-srtp.md), the SDES-keyed sibling; the secure
  leg the DTLS handshake installs is the same machinery.
- [Recording & forking](recording.md); recording and SIPREC are not available
  on a DTLS-bridged call, as on any secure bridge (the verbs return errors, the
  engine never records or forks ciphertext).
- [Security & NAT](../security-and-nat.md), layers 4 and 11: ICE as a latch
  signal, and the TURN server's threat model.
