# Lawful interception — X3 content delivery (ETSI TS 103 221-2)

siphon-rtp can deliver intercepted media straight from the media plane to a Mediation/Delivery
Function, framed as ETSI TS 103 221-2 **X3** (Content of Communication) PDUs.

Scope here is the media plane only. **X1** provisioning (the Administration Function creating and
activating an interception task) and **X2** Interception Related Information (the signalling
records) live in the signalling process and are configured separately.

## Why the engine delivers it, not the signalling plane

The alternative is to fork the media to the signalling process over SIPREC and have it wrap and
forward. That works, but it routes every intercepted call's media through the process whose whole
purpose is *not* to carry media. At 500 concurrent intercepted channels it is the wrong shape.

The engine already holds the packets, so it frames them and ships them.

## What is delivered

Every RTP packet the engine **accepted** on either leg, on its own mutually-authenticated TLS
connection to the Mediation Function.

"Accepted" is precise and it is the security property that matters:

- **after decryption.** On an SRTP or DTLS-SRTP leg the delivered payload is the plaintext RTP, not
  the wire ciphertext. (The pcap recorder deliberately does the opposite — it captures the wire —
  which is right for debugging and useless to an agency that has no key.)
- **after authentication.** A packet that fails SRTP authentication, is a replay, or arrives before a
  DTLS handshake has keyed the leg, is dropped by the engine and is never delivered. Forged traffic
  is not presented to an agency as the target's media.
- **after the source gate.** A packet from an address the call never signalled is dropped by the
  RTPBleed defence before it reaches the tap (see [Security & NAT](security-and-nat.md)).

RTCP is not delivered: an X3 PDU declares payload format 8, "RTP packet".

## Direction is relative to the target, not to a leg

TS 103 221-2 §5.2.6 defines direction against the intercept **target**: `2` is *sent to the target*,
`3` is *sent from the target*. The engine knows which leg is the caller and which the callee, but
only the warrant knows which one the target is — so `target_leg` is a required parameter.

With the target on the caller leg:

| Leg's ingress | Meaning | Direction |
|---|---|---|
| Caller (A) | what the target sent | 3 (from target) |
| Callee (B) | what the far end sent | 2 (to target) |

Both ingress taps together cover both directions of the call, so there is no egress tap: what leg B
sends *is* what leg A receives.

**On a transcoding call, direction 2 carries the far end's media in its original encoding** — the
media as it appears at the point of interception, not the bytes re-encoded toward the target. For a
plain relay the two are identical. This is a deliberate decision; confirm it with your Mediation
Function partner if their reading differs.

## Configuration

Node-level, because the PKI and the network-element identity belong to the deployment rather than to
any one warrant. Set them in the config file or as CLI flags:

```toml
x3_client_cert          = "/etc/siphon-rtp/li/client.pem"
x3_client_key           = "/etc/siphon-rtp/li/client.key"
x3_ca                   = "/etc/siphon-rtp/li/mdf-ca.pem"
x3_network_function_id  = "siphon-rtp-sbc-01"   # conditional attribute 6
x3_interception_point_id = "media-relay-a"      # conditional attribute 7
x3_buffer_packets       = 20000
x3_keepalive_secs       = 30
```

The three PEM paths are what enable the feature. All three must be present: a node with a client
certificate but no CA is treated as **unprovisioned**, not half-provisioned.

> **Without this configuration, `attach_x3` is refused.** It is not accepted-and-inert. An
> interception that returns success and delivers nothing reads as a served warrant, and that is the
> failure a compliance audit finds long after the warrant expired.

The delivery connection is mutual TLS on the pure-Rust ring/rustls stack, TLS 1.3 preferred and 1.2
accepted. The Mediation Function authenticates the engine by client certificate; the engine verifies
the Mediation Function against the configured private CA (the public Mozilla bundle will not contain
it).

## Control

```json
{"command":"attach_x3","call_id":"…","from_tag":"…",
 "delivery":"mdf.example.net:8090",
 "xid":"8c292fa1-5831-46ec-86be-bd85f2083299",
 "correlation_id":72623859790382856,
 "target_leg":"caller"}
```

```json
{"command":"detach_x3","call_id":"…","from_tag":"…"}
{"command":"detach_x3","call_id":"…","from_tag":"…","xid":"8c292fa1-5831-46ec-86be-bd85f2083299"}
{"command":"detach_x3","call_id":"…","from_tag":"…","xid":"8c292fa1-5831-46ec-86be-bd85f2083299",
 "delivery":"mdf.example.net:8090"}
{"command":"detach_x3","call_id":"…","from_tag":"…","xid":"8c292fa1-5831-46ec-86be-bd85f2083299",
 "delivery":"mdf.example.net:8090","correlation_id":72623859790382856}
```

`xid` and `correlation_id` come from X1 provisioning and are copied into every PDU header without
interpretation — the engine stays lawful-interception-agnostic apart from framing.

`correlation_id` must be **non-zero** and must match the value the signalling plane puts on this
session's X2 records (TS 103 221-2 clause 6); a zero correlation is refused. `detach_x3` is
idempotent, and interception ends automatically with the call.

### Several deliveries on one call

A call can be intercepted under several warrants, or by one warrant toward several Mediation
Functions, at once. One warrant can also cover the same engine call twice: when two calls of the
target are bridged onto one engine call, each keeps its own LI session and Correlation ID, and X3 has
to be delivered under both (the CID ties X3 to the X2 records of its own session, TS 103 221-2
clause 6). Each `attach_x3` therefore names a delivery by its (`xid`, `delivery`, `correlation_id`)
triple:

- a triple the call does not carry **adds** a delivery, with its own mutual-TLS connection, its own
  PDU sequence counter and its own `target_leg`. Two warrants naming different legs on one call each
  get directions relative to their own target (mirrored);
- the **same** triple again replaces only that delivery (its connection is closed with `detached`, a
  new one opens with a fresh sequence counter) and leaves every other delivery untouched.

`detach_x3` ends what its selectors name: no `xid` ends every delivery of the call (the meaning it
always had), an `xid` ends that warrant's deliveries, and `delivery` and `correlation_id` each narrow
that further; all three end exactly one. A `delivery` or `correlation_id` without an `xid` is
refused, since two warrants can share one Mediation Function and Correlation IDs are provisioned per
warrant. Each ended delivery reports exactly one `x3_ended`, and `x3_loss` / `x3_ended` carry the
`xid`, `delivery` and `correlation_id` they concern (the engine always fills them), so a controller
can attribute an event from the moment it sends the attach, before its reply arrives. The survivors are not interrupted: the taps of the remaining
deliveries are installed again as a whole, so their connections, Correlation IDs and sequence counters
carry straight on.

`detach_x3` answers only after the call's media actor has **applied** the removal of the withdrawn
delivery's taps (the control is confirmed through the actor's mailbox, not just queued). Nothing the
actor puts on the wire after the reply reaches a withdrawn warrant, on any pipeline shape, split
included. The delivery task is aborted and awaited before the reply, so content captured before the
withdrawal but still in its buffer is discarded, not sent. If the actor cannot confirm in time the engine logs an `error!` on the
`siphon_rtp::li` target and still ends the delivery.

The deliveries of a call move together. Whatever rebuilds the call's media path (a re-offer and its
answer, `conference_seat`, `offer_far`, a re-answer of the same dialog) installs the taps of **all**
of them in one step, so a carry can never move some deliveries and drop others; if the taps cannot be
put back, every delivery of the call ends with `transport_error`, loudly. The userspace hold an
interception keeps on a plain relay is released only when the last delivery goes. During the hand-over
of a re-answer a `detach_x3` ends the deliveries it names only, at once. A joined conference seat
carries several deliveries in the same way. The call ending ends every delivery (`call_ended`), one
`x3_ended` each. `node_info` lists `x3_multi_delivery` on a node provisioned for X3.

Attaching is **additive**: the call keeps relaying, recording, teeing and transcoding exactly as it
was. A plain in-kernel relay is promoted to the userspace path for the interception's lifetime and
demoted afterwards — relay-only, so an intercepted call is not forced into a transcode it did not
otherwise need.

The interception belongs to the **call**, not to one negotiation of it. A re-offer and its answer (a
hold, a resume, a session refresh carrying SDP) rebuild the call's media path, and the taps are put
back on the new one: same delivery connection, same Correlation ID, sequence counter unbroken, no
`x3_ended`. `x3_ended` with `call_ended` is emitted only when the call is deleted; a controller's
`detach_x3` or a second `attach_x3` of the same delivery ends that delivery with `detached`. Should the taps ever fail
to be re-installed, the interception ends with `transport_error` rather than staying attached and
silent. A re-offer that changes the negotiated codec is refused by the engine, so that case does not
arise.

`attach_x3` is accepted as soon as the call has been offered, before the callee answers: a warrant can
match at the INVITE. The delivery connection opens at once, and the taps go onto the media path the
first answer installs, so early media from a `183` with SDP and the final answer share one connection,
one Correlation ID and one sequence. `target_leg: callee` is resolved then too. A call deleted before
any answer ends the interception with `call_ended` and nothing delivered. A call the engine answered
itself is intercepted too, see [Engine-answered calls](#engine-answered-calls).

### Conference rooms

A target is not lost when its call is merged into a conference room: the same `conference_seat` works
with a warrant attached (the merge must not tell the target it is intercepted), and the interception
carries on from the room on the **same delivery connection, Correlation ID and PDU sequence**. The
room's own taps are put on the seat while it is still pending, before the leg moves, so no packet the
room handles goes undelivered. If the room cannot take them, `conference_seat` is refused and the call
is left exactly as it was, still relaying and still intercepted.

Directions stay relative to the warrant's **target** (TS 103 221-2 §5.2.6), not to the seat. The
engine records which party of the call was seated (the caller or the callee, kept across
`conference_leave` and a later seat), and compares it with each delivery's `target_leg`:

| Room tap | Seat is the target's leg | Seat is the target's peer |
|---|---|---|
| The seat's ingress, after the source gate and the SRTP unprotect | 3 (from target): what the target sent | 2 (to target): the peer's voice toward the target |
| What the room sends the seat, in the clear, built and protected successfully | 2 (to target): the room's mixed-minus-self stream for the target | 3 (from target): the room's stream toward the peer, which carries the target's side |

The peer case is the far party of the target's call adopted into a room (a REFER with Replaces into
a conference factory): the call stays intercepted, and the warrant's `target_leg` still names the
target. A seat that joined with `conference_join` has no call, so it is always the target.

The room's stream toward the seat is exactly what the seat receives: the room's own SSRC, sequence
and timestamp for that seat, including a telephone-event the room forwards to it, and nothing when the room sends
the seat nothing (a pending, blocked or discontinuous-transmission frame). It is never another seat's
raw stream. Its PDU source is the engine address the seat talks to and its destination is where the
packet was sent, read per packet because a seat's reply address can latch after the attach.

`attach_x3` and `detach_x3` are accepted on a call whose leg is **seated** (not on one that has left
its room: it relays nothing until it is seated again). A seat that **joined** a room with
`conference_join` has no call, so it is intercepted by naming the room as `call_id` and the seat's
tag as `from_tag`; only the control client that seated it can attach to it. That ownership is the
client's identity, not its connection: a controller that presents a `controller_id` and reconnects
resolves to the same client, so it can still `detach_x3` its seat and receives the seat's `x3_loss`
and `x3_ended` on the new connection. The identity is kept while it owns a joined seat (even one
that is only intercepted, with no call under it) and released once the last one is gone. Its
`x3_started`, `x3_loss` and `x3_ended` events carry the room id and the tag. It ends with `call_ended` when the seat
leaves (a `conference_leave`, an idle reap or a failed ICE check) and so when its room stops, and
with `detached` on `detach_x3`.

`conference_leave` on a seated **call** does not end its interception: the call lives on, and a move
from one room to another must not break the warrant. The room's taps leave with the seat and a seat in
any room puts them back on the same connection; the interception ends with the call (`call_ended`) or
on `detach_x3`. If the seat fails after the call's old media path was already stopped (a room that
closed mid-move), the call's media is gone and the interception ends loudly with `transport_error`.

Not covered in a room: RFC 4103 real-time text on a seat's `m=text` stream, which is not audio RTP.
`node_info` lists `x3_conference_seat` on a node provisioned for X3.

### Engine-answered calls

A call the engine answered itself (`answer_local`: an IVR, an announcement, a pre-call prompt) has one
RTP party, the caller, and the engine is its far side. `attach_x3` is accepted on it. The engine
answering stands in for the callee, so `target_leg` applies as it does on two parties (TS 103 221-2
§5.2.6, one mapping for both): with the caller as the target its ingress is `from_target` and the
engine's egress `to_target`; with the callee as the target the two mirror. The directions stay the same
when `offer_far`'s party answers and takes the callee side over.

| Tap | Meaning | Direction (`target_leg: caller` / `callee`) |
|---|---|---|
| The caller's ingress in the media pipeline, after the source gate and the SRTP unprotect | what the caller sent | 3 (from target) / 2 (to target) |
| Every datagram the pipeline sends the caller (prompt, comfort noise, telephone-event), in the clear, only once it is really being sent | exactly the RTP that left the engine | 2 (to target) / 3 (from target) |

The egress tap sits in the one place every egress datagram passes, after the leg is keyed, past ICE and
receiving, and after a secure leg's protect succeeded: an unkeyed or `sendonly`-withheld leg delivers
nothing, a secure leg delivers plaintext and never ciphertext, and nothing is delivered that was not
sent. Its PDU source is the engine address the caller talks to and its destination is where the packet
went. Only a call with one party gets an egress tap: a call with two parties keeps its two ingress taps,
so no packet is delivered twice.

The interception survives what changes the call's shape, on the same delivery connection, Correlation
ID and PDU sequence:

- **`offer_far`.** While the far leg is only offered the single-party taps stay on the caller. When the
  far party answers, the call is a two-party relay and the two ingress taps go on it, with the same
  directions as before for the caller. A refused far answer, or a `delete` of
  the far leg, puts the caller back on the local pipeline with its single-party taps.
- **A re-answer of the same dialog** (`answer_local` again with the same `call_id`, `from_tag` and owner)
  replaces the call's pipeline and endpoints. The caller is the same party in the same dialog and the X2
  records the Correlation ID ties the delivery to do not change, so ending the interception there would
  leave the target's content flowing undelivered. The replacement inherits it. A re-answer under another
  `from_tag` or from another client is a different call and ends the interception with `call_ended`.
  A re-answer into a WebSocket takeover (`ws_uri`) carries it onto the bridge
  ([WebSocket takeover calls](#websocket-takeover-calls)). The hand-over is atomic as far as `detach_x3` can tell: the session stays registered while the old call is
  torn down and the new one is registered, a `detach_x3` that lands meanwhile ends only the withdrawn delivery before it answers (transport
  aborted and awaited, so its delivery channel closes and nothing captured afterwards can reach it;
  `detached`, one `x3_ended`). The old call is already gone, so the other deliveries are not
  re-tapped there: they stay marked and are carried to the replacement, which never inherits the
  withdrawn one, and `attach_x3` in that window is refused
  with a retry reason. The first comfort-noise frame a rebuilt pipeline sends can precede its taps by a
  moment; the caller's own media is never missed, because it only arrives after the answer.

Refused, with the reason unchanged: an echo call. While an interception is attached, `echo` is refused
on the call (it bypasses the tap), so the call is never left attached and deaf (a behaviour change for
two-party calls too: `echo` was accepted on an intercepted call and silenced its delivery).
`node_info` lists `x3_single_leg` on a node provisioned for X3.

### WebSocket takeover calls

A call whose audio goes to a WebSocket media server (`ws_uri` on `answer_local`, `offer` or `answer`, or
a bridge attached with `attach_ws_bridge`) is intercepted on its one party, the server standing in for
the callee, so the directions are the engine-answered ones: with `target_leg: caller` what the caller
sent is `from_target` and what the engine sent it (the bot's audio and the idle comfort noise, in the
clear, as sent) is `to_target`, and with `callee` the two mirror (§5.2.6).

- **Ingress** is delivered in `WsRegistry::dispatch` after the source gate, the SRTP (or DTLS-SRTP)
  authentication and the symmetric-RTP latch accepted the packet: plaintext, never a refused packet.
- **Egress** is delivered by the bridge's drain task on the plaintext packet it sent, after the packet
  was encrypted successfully on a secure leg and right before it goes on the socket. A frame an unkeyed
  or failing secure leg dropped is not delivered, since it was never sent.
- The taps belong to the leg, not to the connection. They ride the leg's state across a re-point
  (`attach_ws_bridge` on a call that has a bridge), so a re-point never misses a packet.

The interception carries across every change of shape, on one delivery connection, Correlation ID and
PDU sequence: attached at the offer on a call whose answer names `ws_uri`; an intercepted two-party
relay or an intercepted engine-answered call taken over by `attach_ws_bridge` (it is no longer refused,
which the target could notice); `detach_ws_bridge` back to the relay or the engine's pipeline; and a
re-answer of the same dialog into a `ws_uri`.

Packets that arrive while a call switches over are warranted content, so the switch is ordered to
leave no gap: the new path is registered and tapped **before** the old one lets go of the leg, and a
packet takes exactly one of the two (the redirect dispatcher offers it to the pipeline or relay actor
before the bridge), so it is delivered once, never twice.

- A takeover of a relay that only the interception held in the userspace pipeline keeps leg A on the
  relay actor until the bridge is registered and tapped, then stops the actor (awaited, so what it had
  queued is delivered first). Leg B and the companion RTCP endpoints are displaced first; B's media is
  not relayed during a takeover, as without a warrant.
- A plain engine-answered caller handed to a bot, and a plain bridge handed back to the engine's
  pipeline, are done the same way (new path first, old path stopped after).
- A detach back to a relay promotes the relay-only actor, tapped before it takes its first packet,
  while the bridge still holds the leg, then stops the bridge. An actor that takes a leg is built
  already tapped; a tap installed by message afterwards could queue behind the packets already sent.
- **Not invertible: a secure (SDES or DTLS-SRTP) leg handed to a bot or back.** The leg's one SRTP
  context has exactly one owner at a time (RFC 3711 section 9.1), so it must leave the old owner before
  the new one can decrypt anything. Packets that arrive in between cannot be decrypted by either and
  are not accepted. The window runs from the old owner releasing the leg to the new one being keyed:
  on the way to the bot, the actor's teardown plus the bridge build (decoders, resamplers and the
  optional uplink VAD, so the neural detector is the long pole); on the way back, the bridge's task
  join plus the pipeline build. Both are short synchronous work, about a packet or less at 20 ms
  ptime; the length was not measured. An interception never sees these packets, and neither does
  anything else.
- During the overlap of the plain cases the old and new path may both send on the leg for the few
  milliseconds the stop takes (comfort noise from the bridge beside the pipeline's).

The server ending the bridge (`ws_bridge_ended`) does not end the interception: the call stays up, the
session stays attached and nothing flows meanwhile. It ends with `call_ended` when the call is deleted.
If the taps cannot be put onto a rebuilt path (a failed re-anchor, a relay that cannot be restored), the
deliveries end loudly with `transport_error` and an `error!` on `siphon_rtp::li`. Still refused while a
recording, SIPREC subscription, WebSocket tee or DTMF block is attached, as before. `node_info` lists
`x3_ws_takeover` on a node provisioned for X3.

### Split calls

A call split with `attach_ws_split` is intercepted like any other, with the warrant before or after the
split, and X3 carries what is on each wire (§5.3). On an ordinary two-party call what the target hears
*is* the other party's ingress, which is why two ingress taps are enough. A split ends that identity: the
parties are isolated and the target hears what the bot plays its leg. So while the split lasts, per delivery:

| Direction | Source while split | Source otherwise |
|---|---|---|
| `from_target` (3) | the target's own ingress, as always | the same |
| `to_target` (2) | the **egress** of the target's leg: the plaintext RTP sent to it, the bot's audio or the silence the playout clock sends when the bot is quiet or gone, in the leg's own codec | the other party's ingress |

The other party's original voice is not delivered as audio the target heard; it is still on the
recordings, the tee and SIPREC, which carry the parties' own voices. The two sources are chosen by the one
state that isolates the direction, in the same step, so a detach switches `to_target` back to the other
party's ingress with no packet delivered twice and none skipped, and an isolation that outlives the bot
(the call is silent until a `detach_ws_split`) delivers the silence the wire carries. Each warrant takes
its own side: a second warrant on the other party gets the other leg's egress. The delivery's PDU sequence
runs on unbroken, the interception follows a re-offer like any other, and a restored split call is
intercepted again by attaching the warrant on it (a checkpoint carries the isolation, not a delivery
connection). A packet is delivered only after the engine sent it: nothing is delivered toward a leg that
is unkeyed, awaiting ICE or not receiving.

### Events

| Event | Meaning |
|---|---|
| `x3_started` | Delivery is attached and content is flowing. |
| `x3_loss` | **Warranted content was dropped.** See below. Names the `xid`, `delivery` and `correlation_id` that lost it. |
| `x3_ended` | One delivery stopped, with its lifetime `delivered` / `dropped` counts. Names its `xid`, `delivery` and `correlation_id`. |

### What cannot be intercepted

| Call shape | Behaviour |
|---|---|
| Plain relay, transcoding, SRTP transcode, DTLS transcode | Delivered (media pipeline tap) |
| Same-codec SDES or DTLS-SRTP bridge | Delivered (crypto-bridge tap) |
| WebSocket takeover (`ws_uri`, `attach_ws_bridge`) | Delivered (ingress in the bridge's dispatch, egress in its drain), see [WebSocket takeover calls](#websocket-takeover-calls) |
| Echo test | **Refused** — no second party, and the echo path bypasses the tap |
| Conference seat (`conference_seat`, or joined with `conference_join`) | Delivered (room tap), see [Conference rooms](#conference-rooms) |
| Actor takeover (`attach_ws_bridge` on an SDES, DTLS, ICE or transcoding call) | Delivered: the interception follows the taken leg onto the bridge, see [WebSocket takeover calls](#websocket-takeover-calls) |
| Split call (`attach_ws_split`) | Delivered: `to_target` is what the target's leg is sent while split, see [Split calls](#split-calls) |
| Engine-answered call (`answer_local`), also while `offer_far` grows it | Delivered (ingress and egress taps, the caller is the target), see [Engine-answered calls](#engine-answered-calls) |

Each unsupported shape is refused at the command with a reason, never accepted silently.

## Loss policy, and why it is not the recorder's

The pcap recorder is best-effort and drops on a full queue, because a recording must never
backpressure the media path. **X3 does not inherit that.** Silently discarding warranted content is a
reportable failure, not a degraded recording.

- The buffer is deep (`x3_buffer_packets`, default 20000 — roughly 400 seconds of one direction at a
  20 ms ptime) and **survives a Mediation Function outage** rather than discarding through it. The
  delivery task reconnects with backoff and drains what accumulated.
- When the buffer is genuinely full the engine discards the **arriving** packet, not a buffered one.
  What has been delivered therefore stays a contiguous prefix, so the gap is a single contiguous
  range rather than interleaved holes.
- Every drop is counted and surfaced: a `warn!` on the `siphon_rtp::li` target, and an `x3_loss`
  event so the controller can raise the corresponding destination-level report toward the
  Administration Function. `x3_ended` carries the lifetime totals.
- The media path is never blocked. If the choice is forced, other calls' audio wins — but the loss is
  loud, never silent.

## Operational notes

- The delivery connection is per interception. If your Mediation Function requires X2 and X3 to share
  one connection, that is not possible here by construction: X2 originates in a different process.
- Sequence numbers (conditional attribute 8) are per **connection** and reset on reconnect, as the
  specification defines them.
- Timestamps (attribute 9) are the wall-clock time the tap saw the packet (TS 103 221-2 §5.3), read
  per packet on every datapath backend. The datapath's own receive clock is not used: on the
  UDP-loopback backend it is logical and does not track time. A wall-clock step backwards repeats a
  timestamp rather than reordering the stream.
- Nothing about the intercepted media is ever logged. Log lines carry the call id, the delivery
  address and the task id, which are what an audit needs.

## Conformance

The framing lives in the `siphon-rtp-li` crate, written against **ETSI TS 103 221-2 V1.4.1
(2021-04)**, with every constant carrying its clause citation. It is validated three ways: byte-exact
fixtures built from the specification, a known-answer test against a PDU captured from an unrelated
implementation, and an independent third-party Wireshark dissector driven through `tshark`. See
`reference/x2x3-dissector/`.
