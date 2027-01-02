# siphon-rtp — Security & NAT design

> Design + threat model for the media plane. Status: **implemented and wired.** The gated latch, the
> source-consistency checks, symmetric-RTP NAT traversal, SDP address rewrite, ICE-lite + STUN, the
> built-in TURN server, SRTP-SDES (RFC 3711 / 4568), and DTLS-SRTP (RFC 5764) all ship today, as does
> RFC 7675 consent freshness (opt-in, `--ice-consent` — §4.4). Candidate gathering, the full RFC 8445
> agent (`--ice-full`), ICE restart (the `reoffer` verb, RFC 8445 §9), trickle-receive (RFC 8838), and
> a TURN **client** (`--turn-client`, which requires `--ice-full`) all ship
> too; ICE-lite is the **default** responder posture, not the only one. Crypto posture: secure legs
> stay secure end to end, and a plaintext leg can
> still run behind network-layer security (IPsec / SBC / private bearer) where a deployment prefers
> that. Order as built: **latch hardening, then SRTP/DTLS keying, then ICE/TURN, then DoS /
> control-plane hygiene.**
>
> This document is the source of truth for *why* the relay accepts, latches, and forwards a packet.
> Every enforcement point below cites the spec it implements; any deviation must say so and why.

---

## 1. Why security and NAT are one problem here

A relay learns where to send a party's media by **latching**: it forwards toward the source address
of the packets it actually receives, because the SDP-advertised address is often unusable for a UA
behind NAT (RFC 4961 symmetric RTP; rtpengine "latching"). That single mechanism is:

- the **NAT-traversal feature** — follow the peer to wherever its packets really come from; and
- the **primary attack surface** — whoever the relay latches to *is* the call.

So "do NAT correctly" and "don't get hijacked" are the same state machine seen from two sides. NAT
wants latching **flexible** (re-learn on a NAT rebind); security wants it **strict** (never follow an
attacker). This document defines the one policy that satisfies both.

---

## 2. RTPBleed: the original hole, and the fix

> **Status — M-S1 (landed):** layers 2–3 below are implemented. The blind first-source `or_insert`
> latch is gone; ingress is now **source-gated** and the latch is **SSRC-consistent** (`update_latch`
> in [`udp.rs`](https://github.com/siphon-project/siphon-rtp/blob/main/crates/siphon-rtp-datapath/src/udp.rs); rules built by `ingress_rule` in
> [`engine/answer.rs`](https://github.com/siphon-project/siphon-rtp/blob/main/crates/siphon-rtp-engine/src/engine/answer.rs) from the parsed SDP + `ProfileFlags`).
> Layer 1 (RFC 7983 demux) is in too; only layer 6 (media-timeout) remains — see §8. The original
> hole, for the record:

[`crates/siphon-rtp-datapath/src/udp.rs`](https://github.com/siphon-project/siphon-rtp/blob/main/crates/siphon-rtp-datapath/src/udp.rs), `recv_loop`:

```rust
inner.latched.entry(endpoint).or_insert(source);
```

This latches the forward target to **the first source that sends any datagram to the port**, with:

- **no source check** against the SDP-signalled address (which the engine *does* know —
  `remote_near` / `remote_far`);
- **no packet classification** — it latches on STUN, DTLS, garbage, anything;
- **no gating on call state** — the per-endpoint receive loop starts at `alloc_endpoint`, i.e. from
  `offer`, *before* `answer` installs a flow, and it latches even on `Redirect` / `Drop` / no-flow
  endpoints.

This is the **RTPBleed** primitive (Enable Security / Sandro Gauci, 2017; the class rtpengine then
hardened against):

1. The engine's media UDP port range is scannable.
2. An attacker sprays RTP across it. On any live port, if their packet beats the real peer, the relay
   latches to **them**.
3. Result: the victim's media is forwarded to the attacker (**eavesdrop**) and the attacker's media
   is forwarded to the victim (**injection**).

`or_insert` (latch-once) blocks mid-call *re*-latch — but it is wrong on **both** ends:

- the **first-packet race is wide open** (security hole); and
- the latch **never expires or re-learns**, so a genuine **NAT rebind** mid-call is never followed
  (NAT correctness hole).

Today's logic is simultaneously too loose for security and too rigid for NAT. The fix is one
redesign of the latch lifecycle, below.

---

## 3. Threat model

### 3.1 Assets
- **Confidentiality** of in-progress call media (no eavesdrop).
- **Integrity** of call media (no injection / no stream takeover).
- **Availability** of the relay (no port/FD/CPU exhaustion; no wedged sessions).
- **Isolation** between calls and between control clients (one client cannot read/kill another's
  call).

### 3.2 Adversaries
- **A1 — Off-path blind attacker.** Can send UDP to the engine's public media ports; cannot see
  call media; does not know `call_id`/tags. The RTPBleed actor. *Primary threat.*
- **A2 — On-path observer.** Can see media (shared L2, mirror, compromised transit). Plaintext RTP
  is readable to A2 by definition — out of scope for the media plane in this posture; mitigated at
  the network layer (IPsec / private bearer). Documented, not solved here.
- **A3 — Malicious/compromised control client.** Speaks the JSON control protocol. Can it exhaust
  ports, or tear down / inspect calls it does not own?
- **A4 — Hostile peer / bitstream.** A legitimately-signalled peer that sends malformed RTP/RTCP or a
  hostile codec bitstream to crash or wedge the engine.

### 3.3 Trust boundaries
- **Media plane (untrusted):** every byte on a media socket is hostile until classified, source-
  gated, and (where applicable) ICE/SRTP-validated. §4.
- **Control plane (semi-trusted):** the SIPhon ↔ engine JSON-over-TCP channel. Authenticated,
  private-bound, per-client quota'd. §6.
- **Network layer (trusted by deployment):** IPsec / SBC / private bearer carries the confidentiality
  guarantee in this posture. The media plane must not *rely* on it for integrity/availability — those
  are enforced here regardless.

---

## 4. The media-plane design: layered secure symmetric RTP

Six layers, applied in order to every received datagram. Each names its spec and its enforcement
point. Layers 1–3 are the RTPBleed fix and the correct NAT latch; layer 4 (ICE) supersedes blind
latching where offered; layers 5–6 round out the surface.

### Layer 1 — Demultiplex before anything else
Classify each datagram by its first byte and route it; **only RTP/RTCP may touch the media latch.**

| First byte | Protocol | Action |
|---|---|---|
| 0–3 | STUN | ICE / consent path (§4.4) |
| 16–19 | ZRTP | drop (not supported) |
| 20–63 | DTLS | DTLS-SRTP handshake (§5) |
| 64–79 | TURN channel | drop |
| 128–191 | RTP / RTCP | media path (layers 2–3) |
| else | unknown | drop, count |

- **Spec:** RFC 7983 (multiplexing demux ranges), updating RFC 5764 §5.1.2.
- **Enforcement:** one `siphon_rtp_datapath::classify` → `PacketClass` table backs the whole demux —
  the datapath receive path (STUN answered in-datapath on an ICE endpoint, RTP/RTCP gated to the media
  latch, everything else dropped on the `Forward` path before any latch write) *and* the userspace
  split of a secure WebRTC leg's `Redirect` stream into its DTLS-handshake and SRTP-media sub-streams.
- **This table is the `Forward` path's, and is deliberately *not* replayed on `Redirect`.** A
  redirected endpoint is entitled to non-RTP: a DTLS-SRTP leg's handshake records must reach the
  bridge (RFC 5764), and a TURN allocation's own STUN must reach its client (RFC 5766 §11, §11.1).
  Dropping everything outside 128–191 there would deadlock both. The demux therefore stays where the
  consumer is — the DTLS bridge splits its own stream, the TURN client reads its own responses — and
  what the datapath applies on the redirected path instead is the **source** gate (layer 4 for an ICE
  endpoint; see the `Redirect` bullet there).
- **Effect on A1:** garbage and STUN sprays can no longer poison the media latch.

### Layer 2 — Signalled-source gate
Only **accept** (and only latch from) media whose source matches the address learned from SDP.

- Default policy `SignalledOnly`: source IP must equal the SDP `c=`/`m=` address (the engine already
  parses this into `remote_near` / `remote_far`). A `/24`-tolerant mode covers carriers that split
  RTP/RTCP across nearby addresses or re-NAT within a block.
- **`received-from` (the NAT-aware signalled source, rtpengine parity).** When a UA sits behind NAT
  it advertises its *private* `c=` address, which its media never actually comes from — the raw
  `SignalledOnly` gate would then be `Exact(private-ip)`, which never matches the real (public) media
  source, forcing the leg onto `Symmetric`/`Any` (a strictly weaker gate). The SIP proxy already knows
  the real post-NAT source: the address it saw the request *arrive* from. It passes that to the engine
  as rtpengine's `received-from` list (`["IP4"|"IP6", "<address>"]` → `ProfileFlags.received_from`).
  When present, the engine **overrides the gated source IP** with it — the offer's `received-from`
  tightens the near (A) leg, the answer's the far (B) leg — keeping the signalled media port and the
  chosen gate *policy* (`Exact`/`Subnet`/`Any`) untouched. This is a **tightening**, not a relaxation:
  a NATed UA is gated precisely to its NAT's public IP (`Exact(public-ip)`) instead of falling back to
  an open latch. Only the IP is carried (the media port differs from the signalling port, so the port
  is never gated — consistent with `SourceFilter` gating on IP only). Threaded into **every** gate
  path — the datapath Forward relay, the redirect-dispatched media/transcode actor's `accepted_source`,
  the SRTP bridge (`bridge_source_filter`), and the WS bridge — so no path silently keeps the private
  address.
- **The hint belongs to a party, and moves with it on a renegotiation.** Each leg keeps its own
  stored hint: A's from its offer, B's from its answer. A later SDP from that party that carries a
  `received-from` replaces it — a re-offer from A or B (an app that switched from Wi-Fi to mobile data
  re-INVITEs from a new public address), or A's answer to a re-offer from B — and one that carries none
  keeps it, so a renegotiation that omits the hint keeps gating a NATed party on its public address
  instead of falling back to the private `c=` it signalled. Without the refresh the re-wired gate would
  be *(old public IP, new port)* and drop every packet from the new address; without the keep, a
  re-answer from B with no hint gated B on its RFC 1918 `c=`. Neither case widens what the engine
  accepts: one proxy-observed address replaces another, and the latch still governs from the first
  accepted packet.
- **A single-leg re-offer is answered by the engine as itself.** A call with no far leg (answered
  with `answer_local`, not joined) has its caller's re-offer answered with the engine's own
  certificate fingerprint and the `a=setup` of the role the association runs (RFC 8842 §5.5, RFC 5763
  §5: the association and its keys are kept, no new handshake), never the caller's own keying echoed
  back, and with the complement of the offered direction (RFC 3264 §6.1). A re-offer that would need
  another association is refused `reoffer-dtls-changed` first: another certificate fingerprint (RFC
  8842 §3.1), swapped roles (RFC 4145 §4.1 allows no active/active or passive/passive) or a plain RTP
  or SDES offer on the DTLS leg. On a call served by the media pipeline the direction (or a zero
  address on a leg without ICE, RFC 3264 §8.4) also gates the egress toward a held caller; a seat in a
  room has no such gate yet.
- **A re-offer presents the leg facing its recipient, never the offerer's.** A re-offer from A is
  delivered to B, so it carries the far leg's endpoints, candidates and keying exactly as the original
  offer did; one from B is delivered to A and carries the near leg (RFC 3264 §8 — a subsequent offer
  modifies the SDP its recipient last received). Presenting the offerer's own leg tells the recipient to
  send into the offerer's socket, from an address the gate there correctly refuses — so the call goes
  one-way while every counter looks healthy. The gate dropping that media is this layer doing its job;
  the fix is in what the SDP says, never in loosening the gate. For the same reason a secure text
  stream re-presents the recipient's own engine key: the other leg's key protects the engine's stream
  toward the *other* party.
- **The hint also aims the relay, not just the gate.** The same `(hint IP, signalled port)` pair is
  the destination each direction transmits to **until that peer's own first accepted packet moves the
  latch**. Gating on the hint while still *sending* to the private `c=` left the whole pre-latch
  window — every packet the other party speaks before this one does, ~400 ms on a NATed call at 20 ms
  ptime — addressed to an unroutable RFC 1918 destination, so the audio was lost and the node emitted
  bogons. It applies wherever a peer's initial destination is derived from its signalled address: the
  in-kernel Forward relay (RTP and companion RTCP), the SDES and DTLS bridges, all three transcoding
  pipelines, the RFC 4103 text relay in both its plaintext and secure forms, and the
  WebSocket-takeover leg (§5e).

  This is an **opening guess, and only that**. Behind a symmetric NAT the public media port need not
  be the signalled one, so the seeded destination can still be wrong — never *more* wrong than an
  unroutable address, but it does mean aiming at a port on the NAT that may belong to another device
  behind it. Two properties keep that bounded, and both are load-bearing:
  - it is confined to the pre-latch window and is **never a latch substitute** — the latch still
    governs from the first accepted packet onward, and it is fed only by packets that passed the
    gate, so nothing here widens what the engine accepts (§4.7 is untouched). That bound is only
    real where a latch actually exists, which is why the WebSocket-takeover leg had to grow one of
    its own (§5e): it has no reverse relay direction, so no `ForwardRule` faces it and the datapath
    latch never runs. On that path a wrong seed was not a 400 ms window, it was the whole call;
  - it uses **control-plane** data — an address the SIP proxy observed the signalling arrive from —
    not anything asserted by an unauthenticated media packet, which is the distinction between this
    and the RTPBleed class of blind adoption.
- Relax to `Symmetric` (accept any source, latch the first) **only** when the control plane sets it —
  for UAs behind symmetric NAT where the signalled address is genuinely unusable. This is opt-in per
  leg, never a global default.
- **Spec:** RFC 3264 (the offer/answer address *is* the contract); mirrors rtpengine
  `trust-address` / `strict-source` / `received-from`.
- **Enforcement:** new accepted-source constraint on the forward rule (§4.7); engine fills it from
  parsed SDP + `ProfileFlags.received_from` + `ProfileFlags.flags` (`trust-address`, `strict-source`,
  `port-latching`, `symmetric`).
- **The single-leg anchor honours the same flags.** A leg the engine answers itself (`answer_local`,
  or an offer nobody answered) is carried by a pipeline `promote_to_processing` builds from the call
  after the command has returned, so the posture the flags asked for (`negotiate::SourcePosture`) is
  stored on the call and applied there. It used to gate on the exact signalled IP whatever the
  flags said, which made `symmetric` and `subnet-source` inert on exactly the leg shape a NATed
  caller reaching an IVR or a mailbox uses: every packet refused, a recording with no audio, and
  nothing the controller could set to fix it but `received_from`.
- **An ICE leg is the exception, on exactly these flows.** The signalled address is not what gates a
  leg whose transport a connectivity check owns (RFC 8445 §7.3.1.3): the datapath's layer-4 gate admits
  only the validated pair, and the bridge's own gate runs open (`SourcePosture::Ice`) so it does not
  drop that pair for not being the `c=` address. That applies to (1) the SDES bridge's RTP and RTCP
  flows, per endpoint and only where the datapath says the endpoint carries ICE
  (`Engine::bridge_gate`), and (2) the DTLS bridges' **secure** endpoint (`ice_bridge_source`). It
  does **not** apply to the plain side of a DTLS bridge, nor to its plain RTCP flow, which keep
  `bridge_source_filter` (`install/dtls.rs`): an ICE party on that side is gated by the datapath's
  layer 4 and by that signalled-source filter both. Layer 4, "The SDES bridge gates on and sends to
  the validated pair", has the rest.
- **Effect on A1:** with `SignalledOnly`, a blind attacker must *also* spoof the signalled source IP
  to land a packet — collapses the off-path attack for non-NAT and full-cone-NAT peers.

- **An engine offer has no signalled source until its answer (`offer_local`).** The engine binds the
  leg and writes the offer (RFC 3264 §5) before the caller has said where it sends from, so there is
  nothing to gate on. Until the answer the call is *pending* and holds its endpoints and nothing
  else: the endpoints carry the `Drop` flow, and no pipeline, bridge, DTLS driver or ICE agent is
  registered. A datagram from anywhere is dropped (never forwarded into the void, never latched),
  and nothing is sent. Gathering against a STUN server leaves the datapath's ICE-lite responder on
  the endpoint, which would latch the source of an authenticated nominating check and stamp the call
  alive; the engine therefore clears the endpoint's datapath ICE state as soon as gathering ends, so
  a holder of the offered credentials can neither latch before the answer nor keep the call out of
  the setup reap. The full agent is armed from the answer's credentials, and an answer without ICE
  (RFC 8839 §5.1) leaves no ICE state behind to gate the legitimate caller. The answer is validated
  against the offer first (the RFC 3264 §6.1 codec, the offered transport, the SDES line by tag and suite, the DTLS fingerprint and `a=setup`
  role, ICE credentials with candidates) and a refused answer leaves the call pending, so a spoofed
  or malformed answer cannot open a path, and an answer consumes only the exact offer it was
  validated against (`offer-local-superseded` otherwise), so a call-id deleted and offered again
  meanwhile is never completed with the old validation. Only then is the gate drawn: on the address the answer
  signalled, with the same `received-from`, `subnet-source` and `symmetric` postures as every other
  leg, or on the pair ICE selects (Layer 4) with DTLS or SDES keying the path (Layer 5). The
  answering source is the controller's, so the engine trusts it as it trusts an `answer_local`
  offer. A repeated answer is refused (`offer-local-already-answered`), so a second SDP cannot move
  the gate of a live call; only a re-answer through `answer_local`, which replaces the call on fresh
  ports, can.

### Layer 3 — Sticky, SSRC-consistent latch (the NAT-rebind vs hijack reconciliation)
Replace the permanent `or_insert` with a lifecycle that follows a real rebind but resists a spray.

Latch state machine, per direction:

```
            first accepted+classified RTP
 Unlatched ───────────────────────────────▶ Latched{addr, ssrc, last_seen}
                                                 │
        new source, SAME ssrc (RFC 3550 §8)      │   new source, DIFFERENT ssrc
        = NAT rebind  ──────re-latch────────────▶│◀────────── = hijack attempt: REJECT, count
                                                 │
                       no accepted packet for T  │
                       ──────────────────────────▶ Dead → teardown + Event (§4.6)
```

- First accepted packet (passing layers 1–2) latches `addr` and records the RTP **SSRC**.
- A packet from a **new** source re-latches **only if it carries the same SSRC** — a genuine NAT
  rebind keeps its SSRC; an attacker spraying a fresh stream does not. (With SRTP later, gate re-latch
  on a valid auth tag instead — strictly stronger.)
- **Spec:** RFC 3550 §8 (SSRC identity/collision), RFC 4961 (symmetric RTP/RTCP).
- **Enforcement:** one state machine, `source_latch_verdict` in `siphon-rtp-ebpf-common::rewrite`,
  decides every latch: the UDP backend's `Inner::update_latch`, the `Redirect` consumers'
  `SymmetricLatch` (through the `siphon-rtp-datapath` re-export) and the kernel program through the
  `latch_decision` adapter, so none of them can drift on what counts as a rebind. Two rules belong to
  the state machine rather than to any consumer. A first datagram with no readable SSRC (RTCP) latches
  its source without one, which is what lets a non-muxed RTCP port reply symmetrically behind NAT;
  such a latch is confirmed by its own source but never moved. And an SSRC change on the latched
  source keeps the first SSRC as the rebind key rather than re-pinning, so a transport carrying
  several SSRCs cannot rewrite the latch packet by packet. The kernel's latch map has no room for a
  latch without an SSRC, so the adapter forwards that first SSRC-less datagram without latching and
  learns from the first RTP instead, which only narrows the gate.
- **In-kernel enforcement (XDP_TX fast path) — shipped in the separate `siphon-rtp-xdp-daemon`.** The
  default `siphon-rtp` binary runs the userspace UDP datapath, which enforces layers 1–3 in
  [`udp.rs`](https://github.com/siphon-project/siphon-rtp/blob/main/crates/siphon-rtp-datapath/src/udp.rs). The in-kernel `XDP_TX` fast path, with the same
  layer-1..4 checks, ships in the separate `siphon-rtp-xdp-daemon` binary —
  [`docs/datapath.md`](datapath.md) is the authority on the two-binary split. When attached: for a
  plain `Forward` (`rtp_passthrough`) leg these
  same three layers run **in the kernel** before the relay: the eBPF classifier demuxes (layer 1,
  RFC 7983), re-checks the signalled-source gate (layer 2), and applies this SSRC-consistent latch —
  learning the peer's real source into the flow's kernel latch state and re-latching a new source
  only on a matching SSRC (RFC 3550 §8). It then rewrites L3/L4 with an RFC 1624 incremental checksum
  fixup and `XDP_TX`s. The kernel latch is the **source anchor** (the RTPBleed / strict-source check,
  rtpengine `expected_src`); the forward **destination** stays the userspace-maintained `out_dst`
  (rtpengine `dst_addr`), never a flow's *own* ingress latch (which would echo). To reach a NATed peer
  whose real source differs from the signalled `out_dst`, userspace closes the loop out-of-band: the
  kernel exposes each flow's learned source over the trait (`Datapath::learned_source`), and on its
  1 Hz sweep the engine (`Engine::refresh_latched_destinations`) reads the *peer* leg's kernel latch
  and, when it has learned a new source, reprograms the **sibling** flow's `out_dst` to it (rtpengine's
  "userspace learns → reprograms the kernel rule" model) — so the in-kernel fast path then relays to
  the peer's real post-latch source with no cross-leg reference in the per-flow kernel ABI. The engine
  mirrors **only** a source the kernel *already* validated (its own source-gate + SSRC re-latch), so no
  new trust is introduced. A FIB miss / unresolved neighbour still falls back to `Redirect`.
- **The `Redirect` consumers drop on reject, as the `Forward` path does.** On the `Forward` path a
  latch rejection is a **drop**: `Inner::update_latch` returns `Reject` and `dispatch` discards the
  packet. The userspace consumers (`SrtpBridge::handle`, `MediaCall::process`, `Conference::ingest`
  and its text path, `ForwardRoom::ingest`, the text pipeline, the WebSocket takeover's `WsEgress`,
  the one- and two-association DTLS relays' `DtlsBridge::handle`) do the same through
  `SymmetricLatch::admit`: they decide the latch after SRTP authentication and **before** the packet
  is teed, intercepted, relayed, decoded, mixed or forwarded, and a rejected packet is dropped without
  counting as media activity. They used to only decline to move the reply address and still consume
  the packet, which under the opt-in `symmetric` flag (`SourceFilter::Any`, where the latch is the
  only constraint left) let such a leg accept injected media from any source. The userspace latch
  shares the kernel adapter's one restriction: a datagram with no SSRC (RTCP) never aims the reply
  before a stream is latched, and once one is, such a datagram is accepted only from the latched
  source.
- **A re-answer that moves the peer forgets the replaced peer's latch.** An early answer (183) from
  one transport and a final answer, or a re-offer, that moves the far party to another (early media
  from one media server, the answer from another) reinstalls the call's rules. The latch the first
  peer taught belongs to the party the signalling just replaced: kept, it rejects every packet the new
  peer sends (a new source with a new SSRC is exactly what this layer refuses), and it keeps steering
  the reply to the old transport, so audio dies at the answer. The reinstall drops it, by one rule set
  shared through `signalled_peer_moved` in `siphon-rtp-datapath`: an endpoint's latch goes when the
  new rule's source gate (layer 2) no longer admits it, and a peer endpoint's latch goes when the rule
  toward it moved to a **different** signalled destination, which also catches a move to another port
  on the same address that an address-only gate cannot see. The UDP backend applies it in
  `install_flow` (`Inner::forget_stale_latches`), the SRTP bridge in `SrtpBridge::register`, the
  both-DTLS relay in `DtlsBridge::register_both` (`dtls_bridge/latch.rs`, `latch_for`). This is
  never a blind re-latch: the new peer latches only through the new rule's gate, so the replaced peer
  and an off-path source carrying the new stream's SSRC both stay out. A reinstall that names the same
  destination (a hold or refresh re-INVITE), or a first destination after an unanswered offer, is not a
  move, so a NATed peer's learned source survives it. An ICE endpoint is exempt: its latch is the
  check-validated path, which only a connectivity check moves (layer 4). The XDP backend has no stale
  state to drop: `install_flow` writes a freshly built kernel action whose latch is empty, and the
  kernel re-learns through the new gate.
- **The transport a move superseded cannot take the latch back.** The replaced socket often keeps
  sending its old stream for a while after the move: a B2BUA that re-INVITEs one party and then the
  other tears its old media down only when the second exchange completes, later still when that one is
  challenged. On the same address it passes the source gate, and the latch the move emptied would
  learn it first; the new stream, with its new SSRC, is then refused for the rest of the call and the
  reply keeps going to the old port. So when the UDP backend drops a peer endpoint's latch for a move,
  it remembers the dropped source (`Inner::superseded`) and refuses to learn from exactly that
  transport until the endpoint latches again. One rule picks what a move bars, on every backend:
  the latched source, else the bar still pending from an earlier move (kept with its original
  deadline, never restarted), else the destination signalled before the move, since that is the
  socket still sending when nothing had latched (a re-offer that moves the peer before its first
  packet). A bar that has run out counts as none (`siphon_rtp_datapath::superseded_bar_pending`),
  and a move back onto the transport that would be barred clears it and bars nothing. The loopback
  datapath decides this with `siphon_rtp_datapath::superseded_bar`, the XDP backend with
  `superseded_transport` and the same expiry on the kernel clock and writes the result into the flow
  as `latch_state::SUPERSEDED`, and `SymmetricLatch::after_move` (the SRTP bridge and the userspace
  pipelines) and the both-DTLS relay's `latch_for` (through `SymmetricLatch::pending_bar`) apply the
  same order. A NATed peer still latches its real
  source on the new port, and until something latches the reply goes to the new signalled
  destination. The bar is lifted by the next latch, kept or cleared by the next move as above, and
  removed with the endpoint. A single-leg call on the engine's own media pipeline moves its caller the
  same way when the caller answers the audio offer `fax_t38_cancel` handed back on a new address
  (`MediaControl::AnswerPeer`, `MediaCall::move_peer`): the reply goes to the answered address, the gate
  is drawn around it with the posture the caller's leg was set up with (layer 2), and the latch starts
  from `SymmetricLatch::after_move`. The answer is a signalled address, not a guess, and it is taken
  only while that offer is out (`engine/fax_t38/audio_answer.rs`). The SRTP bridge and the both-DTLS relay build a moved peer's fresh
  reply latch the same way
  (`SymmetricLatch::superseding`), whether the move keeps the party's association or re-keys it;
  the SRTP bridge and the DTLS relays also carry a bar nothing has lifted yet into the next
  registration's latch (`SymmetricLatch::superseded`), so a repeated answer before the new transport
  sends keeps it, until a source latches, the party moves back to the barred address itself, or its
  key changes. The bar holds only while the key the leg opens under does: under a new key (a new
  `a=crypto` master key, or a replaced DTLS association) nothing the old transport sent authenticates
  (RFC 3711 §3.3), so a packet that does is the party itself, from whatever address, and is latched.
  The SRTP bridge tells a key change by `SecureLeg::inbound_key_identity`, recorded per flow. A
  registration that neither moves the peer nor changes its key also carries the stream the previous
  latch learned (source and SSRC) into the fresh one, so a repeated answer does not leave an empty
  latch that adopts whoever sends first; a new key drops it.
  Every bar is also time-bounded, with one window, `SUPERSEDED_BAR_MICROS` (2 s, in
  `siphon-rtp-datapath`): it lifts once that has passed since it was set, even when nothing has
  latched, and the old transport then latches like any source. The bar exists for stragglers, and
  those are short-lived (an in-flight burst, a jitter buffer draining), while a party that re-offers
  a new port and goes on sending from its old one is still the party: barred for good it would be
  mute for the rest of the call, and so would a party whose signalled destination changed under a
  latched source that stays where it was. Each path reads the clock its packets are stamped on, so
  the deadline and the arrival are always in one unit:
  - `SymmetricLatch` (the bridges and every userspace pipeline) compares against the datapath's
    microsecond clock as each `RxPacket::arrival` carries it, so the check reads no clock of its own.
    A bar keeps the deadline it was set with wherever it is carried, by a repeated registration, a
    hold, a release (`IngressLatch::resume` takes a carried bar over unless the bridge's own latch
    is stricter, `SymmetricLatch::stricter`), a seat, a `conference_leave` and a later seat, or a
    further move (`SymmetricLatch::after_move`), so moving a call between pipelines never extends
    the window.
  - The loopback backend's `Forward` path keeps the deadline beside the barred transport
    (`Inner::superseded`) on the same microsecond clock, read only when a datagram comes from that
    transport into an empty latch.
  - The XDP backend stores the bar in the flow's own latch fields, as a third `latch_valid` state
    (`latch_state::SUPERSEDED`), with its deadline in `FlowAction::superseded_until_ns`
    (`CLOCK_MONOTONIC` nanoseconds: the loader's `clock_gettime` and the classifier's
    `bpf_ktime_get_ns` read the same clock, except that inside a time namespace, such as a
    container, the loader's carries the namespace's offset and the kernel's does not
    (time_namespaces(7)). The loader reads that offset once from `/proc/self/timens_offsets`
    (none when the file or its `monotonic` line is missing) and takes it off every deadline it
    writes; a file it cannot parse is logged and arms no deadline, so the bar then lifts only on a
    latch rather than at a guessed time). The loader writes it when a rule toward the endpoint
    moves its signalled destination and carries it, deadline included, across the endpoint's own
    rewrite; the classifier reads the clock only for a superseded flow, refuses that transport while
    the clock is before the deadline (a plain comparison, no arithmetic in the kernel), and learns
    any other (`stored_latch_decision`, shared with the host tests).
- **Effect on A1:** even inside the learning window, a hijack must reproduce the victim's live SSRC,
  which the blind attacker does not know.

- **`asymmetric`: no latch at all (opt-out, per leg).** The `asymmetric` profile flag (rtpengine's
  name, with its meaning: do not learn the peer's address from received media, send to the SDP
  address) gives the leg of the party whose profile carries it `LatchPolicy::Off` on the plain relay (userspace and XDP:
  the kernel flow carries `latch::OFF`), and no learning latch on the SDES bridge, the DTLS bridges
  (including both-DTLS), the decoding actor (also when a hold, split, release or promotion rebuilds
  it), the WebSocket takeover, the fax and floor streams (call floor and forwarding-room floor),
  conference and forwarding seats (a seat taken from an asymmetric call, a reseat and a dial-out
  included) and a seat's video. A checkpoint restores the same. A WebSocket split bridge owns no leg:
  it taps the call's actor, which carries the policy. A subscription (SIPREC, MPTY) is send-only, it
  installs no ingress rule, source gate or latch, so the flag has nothing to change there. Why it is
  safe: nothing is ever learned, so there is nothing for a spray to take. Media goes only to the
  signalled address; a re-offer moves that address at once (no stale latch to forget, no `SSRC` to
  match); the layer 2 gate (the signalled IP, or its subnet under `subnet-source`) and, on a secure
  leg, SRTP authentication still decide what is accepted. With no peer address known yet the gate is
  `SourceFilter::Closed`, which admits no source at all (on XDP the kernel source kind `NONE`, which
  the kernel program drops as an unknown kind; `Exact(0.0.0.0)` would admit a datagram whose source
  address is the unspecified one). One rule holds on every backend: an `asymmetric` leg never learns
  and never moves its reply destination off the signalled address. The source gate is IP-only, so
  datagrams from the signalled IP on any port are relayed, including stragglers from a port a
  re-offer superseded; they are never latched and never steer the reply. (No backend keeps a
  "superseded" bar for such a leg, because the bar belongs to the latch it guards.) The flag is for
  engine-to-engine hops and peers known to send from a port other than the one they signal. A NATed
  peer behind an `asymmetric` leg gets no media, because the reply goes to its private signalled
  address and not where its packets came from (symmetric RTP, RFC 4961; RFC 3550 §8 SSRC identity is
  not consulted).

  The flag is per leg: only the leg of the party whose profile carries it stops learning, the other
  leg of the same call keeps its normal latch (a cluster hop leg between two engines is flagged, the
  NATed caller or trunk leg of the same call is not). Which profile flags which leg: `offer`,
  `offer_local` and `answer_local` the offerer's (near) leg; `answer` the answerer's (far) leg, or
  the near leg when the answering party is the original offerer answering a re-offer; `reoffer` the
  leg of the party that sends it; `offer_far` the far leg. The offerer-side verbs of a conference or
  forwarding seat flag the seat's own leg. A seat takes its own party's bit, never the other party's.
  Every rebuild (hold, split, release, promotion, DTLS plan, SDES flows, floor, takeover, restore)
  carries the per-leg pair. The source gate of a flagged leg is drawn from that leg alone: the other
  party's `symmetric` profile never opens it to any source (exact IP, or the subnet under
  `subnet-source`, or `SourceFilter::Closed` with no address), on the SDES bridge, the DTLS bridges,
  the transcoder, the fax relay, the floor and a seat. `offer_far` flags the far leg when it creates it. A leg is sticky: once Off it stays Off, a later profile of that party
  that omits the flag is treated as carrying it, and `symmetric` on that party's profile is refused.
  A leg is flagged at its creation: the offerer's on the first `offer` (or local verb), the
  answerer's on its first `answer`, the far leg on `offer_far`. Turning an already running learning
  leg Off is refused with `asymmetric-after-setup`, scoped to that leg (the other party may still
  flag its own first profile). `asymmetric` with `symmetric` on one profile is refused on every verb
  (`asymmetric-conflicts-with-symmetric`). The check runs only for a controller the call admits, and
  it never writes the call: a command that is then rejected leaves the policy as it was. An ICE leg
  is `Off` already (layer 4), so the flag changes nothing there.

### Layer 4 — ICE supersedes blind latching where offered
When SDP carries ICE, **connectivity checks replace latching** as the address-learning mechanism.

The STUN parser ignores every attribute after `MESSAGE-INTEGRITY` except `MESSAGE-INTEGRITY-SHA256` and
`FINGERPRINT`, and everything after `FINGERPRINT` (RFC 8489 §14.5, §14.7): the HMAC covers only the
bytes before it, so a spliced `USE-CANDIDATE` or `PRIORITY` on a captured check can never nominate.

> **Status (responder landed):** the **STUN codec** (`siphon-rtp-stun` — pure Rust, hand-rolled
> SHA-1 / HMAC / CRC-32, validated against the SHA-1, HMAC (RFC 2202), and CRC-32 known-answer
> vectors) **plus the datapath connectivity-check responder**: on an ICE endpoint
> (`Datapath::set_ice`), a STUN Binding check whose `USERNAME` addresses us and whose
> `MESSAGE-INTEGRITY` verifies with our local password is answered with a signed Binding success
> response, and the source of a check that carries **USE-CANDIDATE** (a nomination, RFC 8445
> §7.3.1.5) becomes the media path (superseding blind latching); a plain check is answered but
> selects nothing, and a forged check is dropped. **Engine wiring (landed):** `sdp::parse`/`rewrite` carry ICE, `engine::ice`
> mints credentials from the OS CSPRNG, and at offer/answer the engine re-originates ICE as
> **ICE-lite** — advertising `a=ice-lite` + its own ufrag/pwd + a host candidate and calling
> `set_ice` on the ICE legs, which then answer checks and adopt the nominated source; end-to-end
> tested. **`a=ice-lite` is only ever advertised for a leg the lite responder serves**
> (RFC 8445 §5.1.1, RFC 8839 §5.3): under `--ice-full` the engine writes the same credentials and
> candidates without it, because a peer that reads `a=ice-lite` takes the controlling role against a
> "lite" engine (§6.1.1) and the full agent, controlling as the offerer, then contends with it for the
> role. The emitters take the fact as data (`IceAdvertisement::lite`, `WebrtcOffer::lite`) from
> `Engine::advertises_ice_lite`, and a full-agent seat the engine offered to controls
> (`arm_seat_ice`). **Consent freshness (RFC 7675) is now wired and runnable** — see the bullet below.
> **Candidate gathering (RFC 8445 §5.1.1) is wired**: the advertised candidate list is gathered per
> leg and per component rather than being one hardcoded host line — host always, plus a
> server-reflexive candidate per `--stun-server` that answers. **The full RFC 8445 agent is wired too**
> (`--ice-full`, off by default): checklists, connectivity checks, both roles with 487 conflict
> resolution, peer-reflexive discovery, and regular nomination — with media gated on the selected
> pair. **ICE restart (§9) and trickle-receive (RFC 8838) are wired**, and the **XDP kernel datapath
> now enforces the same layer-4 gate** as the userspace one (see the bullet below).
> **Relayed candidates are wired too** (a TURN *client*, `--turn-client`, which requires `--ice-full`
> because only the full agent's checklist knows which remote candidates need a permission, and an
> ICE-lite agent advertises host candidates only, RFC 8445 §2.5): the engine can act as a TURN client
> as well as a server, and a relayed candidate is advertised only when the allocation actually came up
> and the datapath can relay through it. Each allocation is refreshed for the life of the leg, gets a
> permission and channel for every remote candidate, and is deleted (Refresh with lifetime 0) when
> its endpoint is released. RTCP-port ICE under non-mux is wired.

- The peer proves reachability with a STUN Binding request authenticated by the negotiated
  `ice-ufrag`/`ice-pwd` (MESSAGE-INTEGRITY) — a challenge/response A1 cannot forge without the SDP it
  never saw. The **nominated** candidate pair, not "first packet wins" and not "the last check", becomes
  the path.
- **An ice-lite leg selects only the nominated pair** (RFC 8445 §7.3.1.5, §6.1.3.2). A lite agent
  answers every authenticated Binding request (§7.3) but a request moves the path only when it carries
  `USE-CANDIDATE`. A browser with several interfaces checks from every local address and nominates one;
  following each check sent the DTLS handshake and the seat egress to whichever address checked last,
  often one the engine cannot reach. When several pairs are nominated the highest pair priority wins
  (§8.1.1); a lite agent has one host candidate per component, so the request's `PRIORITY` orders them.
  The session's first nomination selects the path. What a later one does depends on how the leg is
  keyed ("a later nomination", below): on a leg on the ICE rule an equal-or-higher one moves the path
  at once, at most once per hold-down, and a lower one never does (RFC 5245 aggressive nomination sets
  `USE-CANDIDATE` on every check, and keeps working), each check at most once; on a plain or keyed leg
  it only proposes a move the leg's media must confirm. **The XDP backend differs:** it still follows
  any equal-or-higher nomination on every leg, with no replay memory, no hold-down and no media or probe
  confirming it (`siphon-rtp-xdp/src/ice_demux.rs`), so on XDP a replayed nominating check of the
  peer's can move a leg's path. The full agent never follows a later nomination on XDP. A peer that never
  nominates gets no path: nothing is forwarded to or accepted from it and the DTLS handshake stays
  held, which is strict per RFC and what every browser's controlling agent does. An ICE restart (new
  local credentials through `set_ice`) clears the stored nomination, so the new session's first
  nomination is taken whatever its priority, while the old path keeps carrying media until then (§9.3).
  **Enforcement:** `datapath::respond_to_stun_check` reads the attribute and returns the priority as
  `StunCheckOutcome::Respond { nomination }`, `datapath::nomination_supersedes` is the one ordering
  rule, `handle_stun` (UDP, through `Inner::commit_nomination`) and `IceDemux::classify` (XDP) are the
  only callers that move the latch or the adopted source on a check, and both keep the per-endpoint
  nominated priority.
- **Candidate gathering** (RFC 8445 §5.1.1) decides what we advertise as reachable, so it is part of
  the same story:
  - **Host** candidates come from the leg's own endpoints — one per component (RTP, plus RTCP when the
    leg is not muxed, RFC 8445 §4.1.1.1) — and carry the leg's *advertised* address, so a 1:1-NAT
    deployment offers the routable IP rather than the bound private one.
  - **Server-reflexive** candidates are gathered by probing each `--stun-server` from the media
    endpoint itself. A reflexive address equal to the base (or to the advertised address) is pruned as
    redundant (RFC 8445 §5.1.3), which is exactly what a directly-addressable engine sees — so the
    default deployment gathers host-only and pays **no** round trip at call setup. The built-in TURN
    server answers plain Binding requests (RFC 8656 §12), so it can be its own STUN server.
  - A gathering response is accepted only when its transaction id matches an outstanding probe **and**
    it came from the server that probe was sent to. Without the source check, anyone able to guess a
    transaction id could plant a reflexive candidate in our offer.
  - Gathering is **bounded**: it runs on the offer/answer control path, retransmits per RFC 8489
    §6.2.1, and gives up at a deadline, advertising what it has and logging which servers went quiet.
    A dead STUN server costs one bounded delay and a host-only list — never a failed call. Components
    gather concurrently, so that delay is paid once per leg, not once per component.
  - We still gather fully before answering and mark the list `a=end-of-candidates` (RFC 8838 §14),
    but we now **accept** trickled remote candidates (`a=ice-options:trickle`) even though we do not
    send our own. The same line carries `ice2`, which RFC 8839 §4.2.1.5 requires of an RFC 8445 agent
    in every offer and answer.
  - **Enforcement:** `siphon-rtp-ice/src/gather.rs` (the pure plan), `Engine::gather_leg_candidates` /
    `run_gatherer` (its I/O), `sdp::IceAdvertisement` (emission).
- **The full agent (`--ice-full`) changes who decides the media path**, which is why it belongs in this
  document rather than only in the cookbook:
  - **The datapath stops answering checks on a full-agent leg** (`IceAgentMode::ForwardOnly`). It
    forwards STUN to the engine and answers nothing, because answering correctly needs state the
    datapath does not have: the role and tie-breaker for the §7.3.1.1 conflict check, the checklist for
    §7.3.1.3 peer-reflexive discovery, and the nomination flag for §7.3.1.5.
  - **The agent becomes the only writer of the latch**, through the new `Datapath::adopt_source`. It
    is called when ICE selects a pair (§8.1.1), and only for a pair whose check the agent
    authenticated with the negotiated credentials — the same authority the responder had, relocated
    to the component that owns the checklist.
  - **Peer-reflexive remotes are capped** at `MAX_PEER_REFLEXIVE_REMOTES` (16) per agent. Each valid
    check from an unknown source would otherwise add a pair (§7.3.1.3), and a party holding the
    credentials could grow the checklist without bound. Checks from further sources are still answered
    (§7.3) but pair with nothing.
  - **After completion a nomination selects nothing by itself.** At selection the agent drops its
    triggered queue and cancels the checks in flight (§8.1.2), keeping the pairs. Before selection,
    a cancelled nominating check of our own (a peer check of the pair landed while it was
    outstanding, §7.3.1.4) is sent again on the same pair rather than lost, never on another. A peer
    that nominates another pair later (§8.1.1 forbids it; browsers do it) gets a fresh check of that
    pair (§7.3.1.4: a check of it in progress is cancelled and queued again, its late answer still
    counting until 16 RTO), and the agent proposes a move (`AgentAction::MoveProposed`) only when
    all of these hold: the pair is built from a signalled candidate, never a peer-reflexive one (a
    trickled candidate that matches one upgrades every pair to it); the nominating request's
    transaction ID is new to the agent; and the success answers a check started after the
    nomination, so a stale Succeeded state is no evidence. A proposal is withdrawn
    (`AgentAction::MoveWithdrawn`) when the peer nominates the selected pair or another pair
    instead, or when a check of the proposed pair fails (or of the pair it was generated from behind
    a port-remapping NAT, §7.2.5.3.2), and `IceAgent::confirm_move` confirms only the standing
    proposal. A proposal moves nothing: the media path stays on the pair first selected.
  - **The replay memories are bounded, and forgetting fails closed.** The full agent remembers the
    last `REMEMBERED_NOMINATIONS` (256) nominating transaction IDs, the peer's nominations of the
    selected pair included, so a captured nomination replayed from a signalled address triggers no
    check. A browser that nominates on every consent check of the selected pair (every ~2.5 s) cycles
    it in about ten minutes; a capture older than that can propose a move again, which the datapath
    still commits only on the leg's proof (the table below), never on the ICE rule.
    The ice-lite responder keeps **one replay memory per ICE session**, keyed by the local
    credentials and shared by every endpoint that carries them (the RTP, RTCP and far endpoints of a
    call answer checks signed with the same password, so a check captured on one verifies on all of
    them). It holds `ICE_REMEMBERED_NOMINATIONS` (2048) 64-bit keyed hashes of nominating transaction
    IDs, the selected pair's included: 16 KiB per session, about 85 minutes of one endpoint's checks
    every ~2.5 s. That is per session, not per endpoint: a session's RTP and RTCP endpoints, or two
    legs offered with one credential set, fill it two to four times faster (about 21 to 42 minutes).
    The hash key is random per session, so a collision is a false "seen" that can only
    refuse a check, never admit one. An ICE restart (new credentials) starts a new, empty memory.
    Once a session's memory is full and has forgotten a check, a replay of that check would look
    fresh: from then on no later nomination in the session moves a path without proof. A plain leg
    still moves on its peer's stream and a keyed leg on its authenticated probe, as always; a leg on
    the ICE rule refuses every later nomination, counted, until an ICE restart, and no check on the
    wire selects an endpoint not nominated yet (only a nomination the engine authenticated itself
    does). Because the memory is the session's, that includes the other leg of a call offered with
    one credential set: a leg the engine adopted no nomination for at that moment (a browser
    caller's leg, whose first nomination only arrives later) gets no path, its peer's checks are
    still answered, and the call stays without media until an ICE restart. The crossing is logged once per session and counted (`ice_sessions_fail_closed_total`). A
    session restored from an HA snapshot starts in that state, since its memory did not travel. The
    nominating checks the engine answered itself before the answer (a browser callee checks before
    its answer arrives) are handed over instead: up to 256 transaction IDs per endpoint are entered
    into the memory at the answer, so a replay of one is refused and the session stays open; only
    when more arrived does it start fail-closed, with the consequence above for the caller's leg.
    The cap is sized for a callee that gathers for seconds before answering and nominates all the
    while in its fast ping phase (a retransmission counts once, only the holder of the engine's
    password adds to the list, and it is 3 KiB per endpoint, dropped at the answer). A check that
    nominates nothing is not kept, since it cannot be replayed as a nomination (USE-CANDIDATE sits
    under MESSAGE-INTEGRITY). Clearing the credentials and installing the same ones again (a local
    offer re-armed) keeps the memory; removing the endpoint drops it.
  - **A later nomination moves the path only on the proof the leg can give** ("a later nomination").
    The engine classifies both legs of a call every time the call's pipeline is set
    (`Engine::set_pipeline`, the one writer, which a test enforces). Only the audio (RTP) endpoint of
    each leg is classified; RTCP, video and text endpoints are not, and stay on the ICE rule. An
    endpoint never classified is on the ICE rule too. On the loopback backend:

    | Leg | Authority | What moves the path |
    |---|---|---|
    | Plain RTP the engine relays or decodes (`Passthrough`, `Media`, the plain party of a media-actor kind) | `Media` | a proposal (the full agent's `MoveProposed`, or a fresh nominating check from any source, signalled or peer-reflexive, whatever its priority), committed by the peer's RTP from the proposed source continuing a stream the path carried (up to 8 streams): the same SSRC, and a sequence number at most 3000 (RFC 3550 §A.1 `MAX_DROPOUT`) ahead of the last one the path carried on it; the check alone never moves the path, and a path that has carried no stream has nothing to continue and follows the `IceRule` row instead (so a peer whose first pair never carried media is not locked out, and every nomination after the session forgot a check is refused); a full agent's proposal is not followed there |
    | A party the engine keys (SDES, RFC 4568, or DTLS-SRTP, RFC 5764) in the media actor or in a single-leg call it answers or offers itself (`answer_local`, `offer_local`), a DTLS party of a crypto bridge, or an SDES party of the SDES bridge (`Srtp`, `SrtpOfferer`, `SrtpTranscrypt`), once its first key is installed | `Authenticated` | a proposal (the full agent's, or a fresh nominating check from a signalled or a peer-reflexive candidate), committed by a datagram from the proposed source that the leg's inbound key authenticates |
    | SRTP or DTLS-SRTP relayed end to end (the engine holds no key), the plain party of a crypto bridge, an SDES party the DTLS bridge carries on its plain side (`DtlsOffererTranscrypt`, `DtlsTranscrypt`), a conference seat, a WebSocket takeover, a data-only association, a joined or lent leg, and a keyed leg before its first key is installed (a keyed leg moves on the ICE rule until the tick after its first key lands: one 20 ms tick while it has waited under 30 s, up to one second after that, and again whenever a re-classification finds no key installed at that moment) | `IceRule` | a fresh nominating check of equal or higher priority than the selected one, from any authenticated source (a peer-reflexive one included, for a NAT rebind), at once, while the session's replay memory has forgotten nothing and outside the 5 s hold-down of the last move; a lower one, one inside the hold-down and every one after the memory forgot a check are counted (`IceMoveCounters::refusals`) and logged once per source, and a full agent's proposal is not followed |

    **On XDP none of this holds yet:** the `Authenticated` and `Media` rows are the UDP backend's. XDP
    follows any equal-or-higher nomination on every leg (§4 layer 4, the XDP note above), so there a
    replayed nominating check of the peer's can re-point an SDES bridge party's ingress and, because
    the bridge now sends to the validated pair, its egress too. It closes with the XDP part of the
    later-nomination work.
    On an `Authenticated` leg the gate never commits. It copies a datagram from the proposed source as
    a probe (one in flight, at most 8 per proposal, the excess counted as `probes_capped`; a verdict on
    a probe of an earlier proposal settles nothing) and drops
    it, so no consumer sees it: no latch, egress, activity, consent, SSRC learning, tee, recording or
    X3 delivery. The ICE driver tick hands each probe to the key's owner (the DTLS bridge's flow or
    the key it retained for an actor, or the media actor's leg) and
    checks it read-only (`SecureLeg::authenticates`: the tag and the replay window, nothing recorded),
    then settles it while that key is still locked, so a re-key in place cannot land between the check
    and the commit. Setting a leg's authority starts a new epoch and drops the proposal and its
    probes, and the datapath commits a probe only under the epoch it was taken in, so nothing verified
    under the keys of before ever commits. **A packet the peer already sent on the old path, replayed
    from the proposed source, never commits:** it authenticates only once, and the old path received
    it first, so the replay window refuses it. A probe whose key the engine does not hold (a handshake
    still running) settles as unauthenticated and frees the next datagram to try.
    **A keyed leg before its first key** is on the ICE rule, and moves to `Authenticated` on the first
    ICE driver tick that finds its key installed (`Engine::settle_ice_move_probes`), which starts a new
    epoch. Before keys exist there is no SRTP to steal, and DTLS checks the fingerprint: a handshake
    steered to another path fails against the certificate fingerprint the peer signalled (RFC 5763
    §5). Holding the probe gate there instead would drop the DTLS flights of a browser that switched
    pair before its handshake, and the call would never key.
    **Residual risk on a `Media` leg:** plain RTP carries no proof of origin, so an attacker who can
    see the stream and holds a fresh nominating check (one it can sign, or a capture the session has
    forgotten) can confirm a move with a copied SSRC. That is the trust plain RTP always had on its
    path; the check alone moves nothing, and a replay the session remembers proposes nothing. Once
    the session has forgotten a check, a replay of one can replace a standing proposal on a `Media`
    or `Authenticated` leg; the path still moves only on the stream or the probe. A `Media` leg whose
    path has carried no stream carries the `IceRule` risk below until it carries one. A packet
    spoofed from the current path in a known SSRC moves the sequence the path last carried, so the
    peer's next packet from the proposed source may not continue it and the commit waits for one that
    does (the peer's next packet on the current path resets it): such a packet can delay a move, never
    cause one.
    **Residual risk on an `IceRule` leg:** until its session forgets a check, the move needs a fresh
    nominating check authenticated with the peer's ICE credentials and nothing more, and it happens at
    once, the trust ice-lite gave every leg before; a replay of a check the session saw moves nothing,
    on any endpoint of the session, a lower priority never wins, and a move starts a 5 s hold-down in
    which no rule move follows. After the session's memory forgot a check (about 85 minutes of one
    endpoint's checks, 21 to 42 when RTCP or a second leg shares the session), the leg fails closed: it refuses every later nomination until an ICE restart,
    and a peer that changes network then keeps its old path until it restarts ICE, as RFC 8445 §9
    asks of it anyway. A nomination inside the hold-down is refused, not deferred: a peer that
    nominates only once there keeps its old path until it nominates again. A data-only DTLS association is on it because the
    DTLS stack cannot verify an epoch-1 record without receiving it, and so is every plain party of a
    crypto bridge, which has no key to check a probe with, and an SDES party the DTLS bridge carries
    on its plain side, whose key that bridge does not consult for probes. An SDES party of the SDES
    bridge is not: that bridge gates on and sends to the pair ICE validated, as the DTLS bridge does
    (the SDES bridge bullet below), so its `SecureLeg` is the key of a probe and a move carries ingress
    and egress together.
    **The full agent's endpoint follows its agent.** When the datapath commits a move the agent
    withdrew or replaced while the commit was in flight, `AgentSupervisor::confirm_move` returns
    `CommittedMove::Revert` and the engine puts the datapath back on the pair the agent has selected
    (`Datapath::adopt_source_in_session`); nothing is reported as moved. The revert is the engine's
    write, not a move: the hold-down the committed move started still stands. An agent with no pair
    selected (as after it was rebuilt) has nothing to put back, so the datapath stays on the moved pair,
    which the leg's proof committed, until the agent's own selection replaces it.
    **Cost when nothing is proposed:** a datagram the gate accepts on an ICE leg costs an SSRC parse
    and up to 8 compares against the streams the path carries, plus on a `Media` leg one relaxed
    store of its sequence number, with no allocation (`udp/ice_alloc_tests.rs`;
    `srtp_authenticates_160` and `redirect_ice_validated_pending_probe_capped_160` bench the probe
    path). Enforcement:
    `datapath::ice_move` (`IceMoveState`, `ice_move_confirmed`), `udp/ice.rs` (`ice_verdict`,
    `offer_probe`, `settle_probe`), `engine/sweep/ice_move.rs` (`ice_move_authority`,
    `settle_ice_move_probes`), `dtls_bridge/ice_probe.rs`. Tests: `udp.rs` (the gate), the per-owner
    engine tests in `tests/ice_lite_nat_media.rs` (forged, replayed and genuine probes on each owner, a
    DTLS caller switching pair before its handshake).
  - **Media therefore does not start until ICE has chosen.** Under the layer-4 gate an ICE endpoint
    forwards media only from the adopted source, so with nothing adopted, nothing flows. An early
    media sender cannot pre-empt the choice, and neither can an attacker who simply sends first.
  - **The forward rule follows for free.** The datapath already prefers an endpoint's adopted source
    over the signalled `out_dst`, so adopting both gates ingress and re-points the sibling's egress.
    RFC 7675 consent, which resolves its target from the same adopted source each tick, follows the
    selection without being told.
  - **A DTLS-SRTP leg keys the selected pair, not the signalled address** (RFC 8445 §12). Its
    handshake is held until ICE selects, then released and pointed at the chosen pair; records and
    media follow it. Gated on any ICE leg, full agent or ice-lite: under ice-lite the selection is the
    peer's USE-CANDIDATE check, published through `Datapath::watch_ice_validated`. A leg without ICE
    is not gated, since no selection is coming and waiting would hang a working leg.
  - **The SDES bridge gates on and sends to the validated pair** (`PipelineKind::Srtp`, `SrtpOfferer`,
    `SrtpTranscrypt`; RFC 8445 §7.3.1.5, §12, §12.1.1). A leg whose endpoint carries ICE is drawn with
    `SourcePosture::Ice`: the bridge's own source gate runs open (`Engine::bridge_gate`), because the
    datapath's layer-4 gate already admits only the pair a check validated and refuses everything
    before one is (the address is not the discriminator: a NATed peer's pair is not its `c=`, RFC 8445
    §7.3.1.3), and the SRTP authentication after it is a second, independent gate. Without this, the
    default profile's exact signalled-IP gate dropped every datagram of a NATed ICE caller as
    `UnsignalledSource`, and its replies went to the signalled address, which is nobody. The bridge
    never latches an ICE endpoint to its media (`register_shared` gives it no latch) and sends out of
    it only to the pair `Datapath::watch_ice_validated` reports, read per datagram, so a flow rebuilt
    by a release, a renegotiation or a re-key follows the pair as the first did. With no pair
    validated the datagram is dropped, counted, before any crypto state is spent on it (never sent to
    the signalled address, never to whoever sent first), and a later nomination that the datapath
    commits re-points the egress with the ingress. An endpoint without ICE keeps the exact gate and
    its constrained latch. Enforcement: `SrtpBridge::{register_shared, handle}`, `Engine::bridge_gate`,
    `ice_move_authority`. Tests: `tests/ice_lite_nat_media.rs` (`a_natted_sdes_ice_caller_is_heard_on_the_bridge_both_ways`,
    `an_sdes_bridge_carries_nothing_until_a_pair_is_validated`,
    `an_sdes_bridge_never_admits_or_answers_a_source_no_check_validated`,
    `an_sdes_caller_on_the_bridge_moves_only_on_a_probe_its_key_authenticates`,
    `a_replayed_check_does_not_move_an_sdes_bridge_party`, `a_non_ice_sdes_caller_keeps_the_exact_source_gate`).
  - **A held SDES bridge keeps following the pair.** Holding a call in the decoding actor
    (Layer 5d-ii) builds the actor with each ICE leg's egress held until the pair is delivered (on an
    engine with no full agent), and starts the same follower a `*Media` answer does
    (`Engine::follow_actor_ice`), so media reaches the party at its validated pair while held and a
    later nomination is followed under the authority rules above. A release rebuilds the bridge flows,
    which subscribe to the pair again, and keeps their gate open. Tests: `tests/ice_lite_nat_media.rs`
    (`a_held_sdes_bridge_follows_the_validated_pair_and_a_later_nomination`).
  - **The engine's own pipeline follows the selection too.** A call `answer_local` terminates itself
    (IVR, announcement, echo, voicemail) runs the agent on its one leg when the engine runs agents.
    Its pipeline starts with the layer-2 gate open (the datapath's layer-4 gate admits only the
    validated pair) and its egress **held**: comfort noise, prompts and echo go nowhere until the
    agent selects, then to the selected pair, never to the signalled `c=` (§12). The selection
    narrows the pipeline's own gate to the pair as well. Without `--ice-full` the **ice-lite responder**
    serves the leg: the answer carries `a=ice-lite` with the engine's credentials and host candidates,
    the endpoint is armed with `Datapath::set_ice`, and `answer_local/ice_lite.rs` follows
    `Datapath::watch_ice_validated`, handing each source a nominating check validates (§7.3.1.5) to the
    media actor (or, on a `ws_uri` takeover, to the bridge) as the same `ice_selected` a full agent's
    selection is. The leg is `Redirect`, so the datapath's latch gates nothing on egress: the egress
    follows the published source instead, held until the first one (§12) and re-pointed by a later
    nomination (§12.1.1, an ICE restart included). Ingress stays gated at layer 4 to that same source.
    A DTLS-SRTP caller's handshake follows it through `DtlsCallPlan::ice_validated`. A hand-over of the leg between the pipeline and a bridge (`attach_ws_bridge`, `detach_ws_bridge`) builds the new owner withheld on an ice-lite leg exactly as on a full-agent one (`Engine::runs_ice`), and a fresh follower replays the validated source to it. A re-offer with new credentials is an ICE restart (RFC 8445 §9.1.1.1): the new credentials are installed on the responder, so the old ones validate nothing, the old nomination order is cleared, and the validated source stays in use until the new session nominates one (§9.3); unchanged credentials keep everything. A refused selection (a full mailbox) is retried with a growing wait for as long as the leg lives, only an endpoint with no owner for several seconds ends the follower. An ICE offer with
    no credentials is declined on a local leg (RFC 8839 §5.1) and refused on a takeover leg
    (`ws-takeover-ice-unsupported`); `ICE=remove` strips it. Tests: `tests/ice_lite_local.rs`.
    Enforcement: `MediaCall::{with_egress_awaiting_ice, ice_selected}`, `SourcePosture::Ice`,
    `MediaRegistry::ice_selected` from the sweep's `Selected` arm.
  - **A failed checklist tears the call down** (§8.1.2, CDR reason `ice_failed`): if no pair works,
    there is no path, and holding the call open would only wait for a timeout.
  - **Enforcement:** `siphon-rtp-ice/src/{checklist,agent}.rs` (the pure state machine),
    `ice/driver.rs` `AgentSupervisor` + `Engine::drive_ice_agents` (its I/O), `IceAgentMode` and
    `adopt_source` in `datapath`.
- **Checks before the answer are answered; they neither latch nor keep a call alive (RFC 8445 §7.3).**
  An offer that presents ICE to the far party arms the far endpoints with the credentials it
  advertised, because the party checks as soon as it holds the offer and the check is authenticated
  with the engine's own password, which the engine already has. The phase is respond-only, under
  ice-lite and `--ice-full` alike: the datapath runs the endpoint forward-only (it adopts nothing and
  stamps nothing) and hands the STUN to `AgentSupervisor::arm_early`, driven on the same sub-second
  tick as the agents (`drive_ice_agents`, which the daemon runs without `--ice-full` too). It answers
  an authenticated check (success with XOR-MAPPED-ADDRESS, or 487 to a peer claiming the engine's
  role, §6.1.1) and remembers the source with the peer ufrag the check claimed. It never latches a
  source, never nominates and never counts as activity, so an unanswered call still meets its setup
  timeout, and a holder of the offered credentials gains nothing before the answer (`offer_local`
  clears its ICE state for the same reason). The endpoint keeps the pre-answer `Drop` flow, a Binding
  response installs nothing, and a check that does not authenticate is neither answered nor
  remembered. Memory is one entry per source, at most 16 sources: a later check of the same source
  and session (same claimed peer ufrag, same engine credentials) only refreshes it, keeping a
  nomination and the highest nominating PRIORITY, since a controlling agent keeps checking a
  nominated pair without nominating it again; a check of another session replaces it.
  Each entry is stamped with the engine credentials it was authenticated under. A re-offer before
  the first answer can rotate them: the far endpoints are re-keyed (what the old pair authenticated is
  forgotten) and at the answer only checks stamped with the credentials in force count.
  At the answer only checks that claimed the answer's ufrag count; any other session's are dropped.
  Under `--ice-full` `register` inserts the agent first and then removes the early entry, so a check
  dequeued meanwhile is the agent's, and replays what was held: each source is in the checklist with a
  triggered check queued (§7.3.1.3, §7.3.1.4). Under ice-lite the answer adopts the nominating source
  with the highest priority among them (§7.3.1.5, §8.1.1) through `Datapath::adopt_nominated_source`,
  which records that priority as the responder records a nomination, so a delayed lower-priority one
  from another candidate cannot move the path afterwards. An answer without ICE adopts nothing
  and clears the endpoints, so the answered address, not an earlier port, carries media. Teardown
  removes the state. Not covered: the XDP backend adopts that early nomination without recording its priority (its
  `adopt_nominated_source` is the default, `adopt_source`), so there a delayed lower-priority nomination
  can still move the path; the new credentials of an ICE restart toward the presented party,
  and a WebRTC seat offer, are armed at their answer.
  Enforcement: `engine/early_ice.rs`, `ice/driver.rs`, `arm_answer_ice` in `engine/install.rs`.
- **No blind pre-check latch on a plaintext-RTP + ICE relay leg.** On the `Forward` fast path an ICE
  endpoint's media is gated to the STUN-validated latch: the connectivity-check responder
  (`handle_stun`) is the **only** writer of an ICE endpoint's latch, so media arriving *before* any
  valid check is dropped, media from a source other than the adopted one is dropped, and media never
  itself creates or moves the latch (a genuine rebind comes via a fresh validated check, not a media
  spray). The engine builds the ICE `Forward` rule with `SourceFilter::Any` + `LatchPolicy::Off` (no
  rule-level latch) and calls `set_ice` **before** installing the flow, so an ICE leg is check-gated
  from its first packet — no first-source race. Enforcement: `Inner::dispatch` (the Forward-path ICE
  branch) in [`udp.rs`](https://github.com/siphon-project/siphon-rtp/blob/main/crates/siphon-rtp-datapath/src/udp.rs); the rule + `set_ice` ordering in `engine::answer`.
- **The same gate runs on the `Redirect` path, and it has to.** Every userspace consumer — a
  conference seat, a forwarding-room seat, a promoted transcode/record/echo call, a WebSocket takeover leg, the SRTP and DTLS
  bridges — receives its media as `FlowAction::Redirect`, and each re-enforces the **layer-2**
  signalled-source gate itself (Layers 5a–5d). That is not enough for an ICE endpoint, because an ICE
  leg deliberately runs layer 2 **open** (`SourceFilter::Any`): the signalled address is not the
  discriminator when a peer-reflexive check legitimately arrives from a transport the SDP never
  carried (RFC 8445 §7.3.1.3). On a `Forward` leg layer 4 takes over from layer 2 — so on a
  `Redirect` leg it must too, or an ICE endpoint ends up with *no* source gate at all. The
  `Redirect` arm therefore consults the identical verdict (`Inner::ice_gate`, the one definition both
  arms call, so the two paths cannot drift): an endpoint carrying ICE credentials hands the consumer
  only the source a nominating connectivity check selected — nothing before one has, nothing from another
  source after. Only the source is gated, never the packet class: a redirected endpoint is entitled
  to non-RTP (Layer 1), and STUN never reaches the arm at all because `recv_loop` (`Inner::receive`) routes it to the
  responder or the full agent first, which is what lets a check through and lets the latch form. A
  non-ICE `Redirect` endpoint is untouched — the TURN relay path in particular still receives
  everything raw. Enforcement: `Inner::{ice_gate, dispatch}` in `udp.rs`.
  - **What this closed.** Before it, an **ice-lite** conference seat had no source gate whatsoever:
    `conference_join` opened layer 2 for the ICE case, the room's `ice_pending` gate is only set for a
    *full* agent (an ice-lite seat has no agent that would ever call `ice_selected` to narrow it), and
    the `Redirect` arm applied nothing — so anyone able to reach the seat's port injected audio into
    the mix every other participant heard. The same gap covered every other redirected ICE consumer:
    a promoted ICE call inherits `SourceFilter::Any` from the `Forward` rule `ingress_rule` built for
    it, and neither `MediaCall::process` nor the SRTP/DTLS bridges have an ICE gate of their own.
- **The kernel datapath enforces the same gate** (XDP `Forward` fast path). An ICE endpoint sets the
  flow's `ice` byte, which changes two things in the classifier:
  - **STUN is redirected to userspace instead of dropped.** The layer-1 demux drops everything that
    is not RTP/RTCP on a `Forward` leg, which on an ICE leg would silently swallow every connectivity
    check and leave it unable to connect. The source gate is deliberately *not* applied first: a
    peer-reflexive check legitimately arrives from a transport the SDP never carried (RFC 8445
    §7.3.1.3), and MESSAGE-INTEGRITY — which the agent verifies — is a stronger gate than the address.
  - **Layers 2 and 3 are replaced by the adopted-source gate** (`rewrite::ice_media_allowed`): media
    is forwarded only from the source ICE adopted, and nothing at all before a check has nominated
    one. Without this an ICE leg on XDP would blind-latch the first RTP sender through
    `LatchPolicy::Symmetric` — exactly the RTPbleed hole ICE exists to close. The same-SSRC re-latch
    escape hatch layer 3 grants a plain relay is absent here on purpose: only an authenticated check
    may move an ICE path.
  - The adopted source is written into the kernel flow by `Datapath::adopt_source` (full agent) or by
    the userspace ice-lite responder on the datapath thread, and is **re-stamped on every flow
    install** — a rebuilt rule would otherwise drop the flag mid-call and quietly revert the leg to
    the signalled-source gate. It is also published per endpoint (`Datapath::watch_ice_validated`) to a
    userspace consumer that owns a leg's egress, which is how the DTLS bridge learns where an ice-lite
    peer is.
  - **The classifier's `REDIRECT` arm applies the same gate**, for the same reason the loopback
    backend's does: a redirected ICE endpoint's consumer gates by address, and an ICE leg's address
    gate is open. `apply_ice_posture` already stamped the flag and the adopted source onto a Redirect
    action, so the arm has everything it needs; before it consulted them, an ICE conference seat or
    promoted call on XDP reached userspace ungated. STUN is exempt there too, so a check still
    reaches the datapath thread's `IceDemux`.
  - **Enforcement:** `rewrite::{is_stun, ice_media_allowed}` (the pure, host-tested decisions),
    `forward_in_kernel` **and the `action::REDIRECT` arm of `try_classify`** in the eBPF classifier,
    `IceDemux` + `apply_ice_posture` in `siphon-rtp-xdp`. Both backends share one responder
    (`datapath::respond_to_stun_check`), so what authenticates a check cannot drift between them.
- **Relayed candidates carry traffic, they are not just advertised** (RFC 5766). A relayed candidate's
  transport address lives on the TURN server, so nothing sent from the endpoint reaches the peer
  directly. The datapath therefore wraps egress to a **bound** peer in ChannelData and addresses it to
  the server, and unwraps inbound ChannelData **rewriting the source back to the peer** — so the ICE
  responder, the source gate, the latch and the relay all keep working in terms of the peer's own
  address and never learn a relay is in the path (`Datapath::set_turn_relay`, `TurnRelay`).
  - **Only the allocation's own server is trusted for de-encapsulation.** ChannelData-shaped bytes
    from any other source are left untouched, so the seam cannot be used to forge a peer address; a
    message on a channel this allocation never bound is dropped rather than passed up as if it came
    from the server.
  - **Both egress paths wrap.** `Datapath::send` and the `Forward` relay path share one framing
    decision, so media forwarded toward a peer behind the allocation never leaves unwrapped. A
    permitted peer with no channel yet (bind in flight or failed) is reached with a Send indication
    (RFC 8656 §11.1); the check costs one relaxed atomic load when no allocation is installed.
  - **Data indications are accepted only for a permitted peer** (RFC 8656 §11.4, §9): an indication
    from the server naming a peer the allocation holds no permission for is dropped, never attributed.
  - **A destination with no channel and no permission is sent directly and untouched** — that is
    what keeps the allocation's own requests (addressed to the server) and any peer reached over a
    host or server-reflexive candidate on the direct path.
  - **The candidate is not advertised unless it can be carried.** Gathering consults
    `Datapath::supports_turn_relay` and the allocation's actual state; a backend without the seam, or
    a TURN server that never answers, yields no relayed candidate at all. An advertised relay the peer
    nominates and we then cannot carry is worse than never offering one — it turns a call that would
    have failed over into one that connects and has no audio.
  - **The allocation is kept alive for the life of the leg**, not just long enough to gather: it is
    refreshed before its lifetime lapses, and every remote candidate the checklist may probe (including
    peer-reflexive ones discovered mid-session) gets a permission and a channel, because the server
    drops traffic from a peer it holds no permission for (§9). An allocation that dies is torn out and
    the datapath's relay cleared, so the leg falls back to its direct candidates.
  - **The client-to-server leg can be a TCP or TLS stream** (RFC 8656 §3.1; the leg to peers is UDP
    either way). The engine owns one connection per allocation. Its bytes are framed with the one
    shared `siphon_rtp_stun::turn::stream_frame_len` (ChannelData padded to four bytes, §12.5), and a
    framing desync closes the connection. A `turns:` server is verified against the hostname in its
    URI with the public web roots, or only against `--turn-client-ca-file` when that is set; there is
    no option to skip verification, and `turns:` with `transport=udp` (DTLS) is refused rather than
    downgraded. Inbound ChannelData and Data indications reach the datapath through
    `Datapath::ingest_relayed`, which unwraps them against the installed `TurnRelay` (unbound
    channels and unpermitted peers dropped) and then runs the same ICE gate, source gate, latch and
    flows as a datagram off the socket; egress is queued on a bounded stream queue that sheds on
    full. A losing server's connection never delivers relayed data (the relay is not active for it).
    The end of the stream, or a write error, fails the allocation and clears the relay.
  - **Enforcement:** `siphon-rtp-stun/src/turn_client.rs` (the pure allocation state machine),
    `Engine::gather_relayed_candidate` + `Engine::drive_turn_allocations` (its I/O, in
    `engine/turn_gather.rs` and `engine/turn_stream.rs`), `set_turn_relay` and the relay seam in
    `udp_relay.rs`.
- **Consent freshness** (RFC 7675): periodic STUN checks on the established pair; on consent loss the
  call is torn down. This is also the anti-hijack *and* the dead-path detector.
  - **Responder half (always on).** A valid inbound check stamps the endpoint's activity, so the
    media-timeout sweep (layer 6) already reaps an ICE path whose peer stops checking. Nothing to
    enable; this is what an ICE-lite agent is required to do.
  - **Initiator half (`--ice-consent`, off by default).** With it enabled, every ICE leg is promoted
    to the datapath's **full-agent seam** (`Datapath::set_ice_agent`: the responder plus forwarding of
    every STUN datagram — crucially the Binding *responses* the responder drops) and gets a
    `ConsentChecker` driven once per sweep tick by `Engine::drive_consent`. A check is addressed
    `<peer-ufrag>:<our-ufrag>` and signed with the **peer's** password (RFC 8445 §7.1.2), so each leg
    of a call is probed with the credentials of the peer *it* faces. After
    `--consent-timeout-secs` (30 s per RFC 7675 §5.1) with no correlated, MI-verified response, the
    call is torn down: CDR reason `consent_failed`, `Event::MediaTimeout` to the owner.
  - **Where the check is sent is the security-relevant part.** It goes to
    `Datapath::ice_validated_source` — the address the peer proved it can receive on by answering a
    signed check — **never** the signalled `c=`. For a NATed peer the `c=` address is its private
    address, so probing it would fail consent on healthy calls and reap them. An endpoint on which no
    check has validated a source yet is not probed at all (there is no pair to keep alive, and layer 6
    still covers a leg that never comes up). A *media* latch on a non-ICE endpoint is never reported
    as validated — only an authenticated check moves that source.
  - **Off by default, deliberately.** RFC 7675 §4 states that an ICE-lite agent does not generate
    consent checks, only responds to them, and `a=ice-lite` is what the engine advertises without
    `--ice-full`. Initiating them while claiming lite is a deviation, so it is an operator opt-in;
    under `--ice-full` the legs no longer claim lite.
  - **Backend support.** Both datapaths implement the seam — the UDP one in its `recv_loop` (`Inner::receive`), the XDP
    one in the datapath thread's ICE demux, on STUN the kernel redirects up for exactly this purpose.
    A backend that did not would take the defaulted `set_ice_agent`, which **logs a warning per
    endpoint** and keeps responder-only behaviour — the degradation stays loud, never silent, for any
    future backend. An HA-restored ICE call likewise runs no
    consent and says so: the snapshot carries the engine's own credentials but not the peer's, so a
    check cannot be addressed.
  - **Enforcement:** `ice/driver.rs` (`ConsentSupervisor`), `ice/consent.rs` (`ConsentChecker`),
    `Engine::drive_consent` + the daemon sweeper, `ice_validated_source` in `udp.rs` and
    `siphon-rtp-xdp`.
- **Spec:** RFC 8445 (ICE), RFC 8839 (SDP for ICE), RFC 8489 (STUN), RFC 7675 (consent).
- **Enforcement:** `profile.ice` (`force` / `remove`; `force-relay` degrades to `force`) now
  overrides the SDP-derived ICE posture; STUN served on the media socket via the layer-1 demux.
- **Note:** for non-ICE legacy VoLTE/PSTN UAs (the common case), layers 1–3 are the whole story; ICE
  applies to ICE-capable peers (RCS, WebRTC bridges, modern clients).

- **ICE restart (RFC 8445 §9) rides the `reoffer` verb, and does not interrupt media.** A re-offer
  renegotiates on the *existing* ports (unlike a repeated `offer`, which replaces the call on fresh
  ones), so there is a session to restart in the first place. A re-offer whose `a=ice-ufrag`/`a=ice-pwd`
  differ from the current ones is a restart (§9.1.1.1): the engine mints fresh credentials of its own
  and rebuilds the **re-offering party's** leg agent against the new session — while **leaving the
  adopted source untouched**, so under the layer-4 gate media keeps flowing on the previously selected
  pair until the new session selects one (§9.3). Clearing it instead would silence every call for the
  length of a fresh ICE exchange. Either party may re-offer (resolved by tag: the call's `from_tag` is
  A, its `to_tag` B); the SDP returned presents the *other* party's leg with the candidates that leg
  already advertised (layer 2, "A re-offer presents the leg facing its recipient"). A re-offer from B
  is completed by A's answer, which arrives with the tags reversed and is accepted only while that
  re-offer is outstanding. Owner-only; a re-offer that changes the negotiated codec is *rejected*
  rather than accepted-and-ignored, because rebuilding a live transcode pipeline is not done here —
  and so is a re-offer from B that drops the far leg's SRTP keying (layer 5), which would otherwise
  have to be bridged in the clear. The engine's credentials are one set for both legs, so a restart
  on one leg re-presents the other with the new set too (per-leg credentials are a known follow-up).
- **A repeated `offer` on a live call-id is owner-only, and replaces cleanly.** Another client
  offering an existing call-id gets `unknown_call` and the live call is untouched — it cannot be
  destroyed, and its existence is not disclosed (A3, §5). For the owner the offer *replaces* the call:
  the previous one is torn down through the same path as `delete` (CDR emitted, endpoints, pipelines,
  subscriptions and the quota slot all released) before the replacement is built. Previously the
  registry entry was simply overwritten and the old `Call` dropped unfreed, leaking its media ports
  and its quota slot on every repeat — a client re-offering in a loop could exhaust both. Note this is
  replacement, not re-negotiation: the replacement binds fresh ports, so the peer must be told the new
  address. That in-place re-offer on the existing ports (a SIP re-INVITE, and the trigger an RFC 8445
  §9 ICE restart needs) is the `reoffer` verb (see the ICE-restart bullet above).
- **A repeated `answer_local` on a live call-id is owner-only, and never replaces a two-party
  call.** Another client gets `unknown_call` and the call is untouched (A3, §5). A call with a far leg
  (a relay, or an offer awaiting its answer) is refused with `answer_local: call-has-a-far-leg`: this
  verb writes a single-leg call, so replacing a relay would cut the far party off mid-call. For the
  owner's own single-leg call (the in-dialog re-offer on an IVR or controller-anchored leg) the
  answer replaces it the same way a repeated `offer` does, torn down through the `delete` path, but
  only after the replacement has validated and bound its ports, so a refused re-answer leaves the live
  call alone. The replacement is admitted at a full quota, since it adds no session. Previously the
  registry entry was overwritten whatever it held, orphaning the old call's ports, endpoint index and
  flows and counting its quota slot twice.

### Layer 5 — SRTP / DTLS-SRTP
The cryptographic fix: authenticated media cannot be injected or silently hijacked even if the latch
is wrong, and encryption defeats A2 eavesdrop.

> **Status (landed — SDES bridge):** SRTP over **SDES** (RFC 4568 `a=crypto`) is implemented and
> wired for the `RTP/AVP` ↔ `RTP/SAVP` **bridge** topology (Scenario 1). The crypto core is the
> isolated [`siphon-rtp-srtp`](https://github.com/siphon-project/siphon-rtp/tree/main/crates/siphon-rtp-srtp) crate: AES-CM + HMAC-SHA1 key derivation
> validated bit-exact against the RFC 3711 §4.3.2 vectors, SRTP (§3.3) and SRTCP (§3.4)
> protect/unprotect for `AES_CM_128_HMAC_SHA1_80` with §3.3.2 anti-replay on the receive path, and
> `SecureLeg` (the directional in/out contexts +
> RFC 5761 RTP/RTCP demux). Pure-Rust RustCrypto (`aes`/`ctr`/`hmac`/`sha1`) — **not** ring, which has
> no AES-CM; still zero-C. The engine generates its SDES key on a secure leg, parses the peer's, and
> bridges plaintext ↔ SRTP via the userspace `Redirect` path (`engine/src/srtp_bridge.rs`).
>
> **DTLS-SRTP is implemented** (the WebRTC keying path, RFC 5764) via `siphon-rtp-dtls` +
> `engine/src/dtls_bridge.rs`: the offer advertises `a=fingerprint` + `a=setup:actpass`, and the
> handshake keys the same `SecureLeg` through the same profile flags below.
>
> **A DTLS leg reaches the media pipeline** (`PipelineKind::DtlsMedia`) and can be seated in a
> conference, so a WebRTC leg can be transcoded, recorded, noise-suppressed, WS-teed or mixed rather
> than only relayed — see Layer 5d.
>
> **A DTLS-SRTP offerer is terminated on the two-party relay** (`PipelineKind::DtlsOfferer`) when its
> offer asks for a plaintext far leg (`dtls: off`, or a transport without `SAVP`). It is the same
> `DtlsBridge` with the sides swapped: the secure endpoint faces the caller, the plain one the callee,
> and the callee's separate RTCP port rides the plain side. Because the caller multiplexes, the callee
> is offered `a=rtcp-mux` with a separate RTCP port bound beside it (RFC 5761 §5.1.1): the first answer
> keeps that port when the callee declines multiplexing (`Call.far_rtcp_fallback` marks it until then)
> and frees it when the callee multiplexes. The port is gated like any plain RTCP endpoint, from the
> callee's answered `a=rtcp` or RTP port + 1. The caller's `a=fingerprint`, `a=setup`
> and `a=tls-id` are kept on the call from the offer (`Call.near_dtls`) and never presented to the
> callee; the answer settles the engine's role (RFC 4145 §4.1) and its own `a=tls-id` (RFC 8842 §5.3)
> and records them for a renegotiation. Both bridge endpoints re-enforce `bridge_source_filter` before
> any crypto, exactly as on the far-leg bridge, except that an ICE-gated caller's endpoint runs that
> filter open and leaves the discrimination to the datapath's layer-4 gate (see the source gate below).
> The handshake, and the records and SRTP toward the caller, go to the pair ICE selected (nominated) rather than
> to the caller's `c=`. A DTLS far leg is the both-legs termination below. A caller that does not
> multiplex RTCP, and a call that needs the decoded audio, are refused (`secure-offerer-unsupported`), and a
> caller with no `a=fingerprint` is refused as unkeyable, rather than any of them being relayed in
> the clear. A renegotiation from either party restates the caller's keying on `Call.near_dtls`: the
> same fingerprint and `a=tls-id` keep the running association and its roles (RFC 8842 §5.5), a changed
> one is a new association the bridge handshakes afresh (RFC 8842 §3.1), and a re-offer or answer from
> the caller without a fingerprint is refused. Neither the offer, the answer nor either direction of a
> renegotiation ever presents the caller's keying to the callee.
>
> **Both parties on SDES is a transcrypt bridge** (`PipelineKind::SrtpTranscrypt`), which is what two
> SRTP-only desk phones calling each other negotiate. The engine is the cryptographic far side of
> *each*: it minted its own key toward A and its own toward B, so it holds two `SecureLeg`s — four
> SRTP/SRTCP contexts — and every datagram is `unprotect`ed under the sending party's key and
> `protect`ed under the receiving party's. **Neither party's key is ever presented to the other**,
> which is the same property the one-sided bridge has and the reason passing the offerer's `a=crypto`
> through was a defect rather than a shortcut.
>
> It is a *crypto* bridge, not a transcode: the payload is never decoded, so any codec crosses,
> including ones the engine has no decoder for, and the cost is one decrypt plus one encrypt
> (~507 ns per packet on the reference box, against ~261/~266 ns for a one-sided leg — exactly the
> sum, the intermediate never being copied anywhere else). Each flow names *which party's* leg sits
> on each side (`BridgeFlowPlan::ingress_leg` / `egress_leg`) rather than deriving it from a crypto
> op, because on a transcrypt the direction no longer implies the key. A flow naming a leg its call
> plan does not carry installs **nothing** for the whole call and logs an `error!`: an unkeyed side
> would either relay one party's ciphertext onward verbatim or put the other's plaintext on a wire
> that negotiated encryption, and a partially installed bridge is worse than an absent one.
>
> Two consequences worth stating. **Interception** (Layer 5g / `engine/src/engine/intercept.rs`) taps
> the plaintext *between* the two transforms, which on a transcrypt is the only plaintext the call
> ever has — both sides of the wire are ciphertext under different keys, so without that tap a
> secure-to-secure call would be uninterceptable. And **HA `checkpoint` refuses a transcrypt call**:
> `SecureSnapshot` carries one peer key, one rollover and a one-sided crypto op per flow, all of
> which a two-legged call has two of, so replicating it would restore a far-secure bridge with the
> caller silently demoted to plaintext. The call keeps running; only replication is unavailable.
> A renegotiation reads **both** rollovers (RFC 3711 §3.3.1) from A's RTP endpoint, whose one flow
> faces A on ingress and B on egress and so names both parties — seeding two legs from one snapshot
> would cross-seed one party's counters into the other's, which authenticates for a while and then
> stops.
>
> **An SDES-SRTP offerer toward a *DTLS* far leg is refused on the `offer`, not the `answer`**
> (`engine/src/engine/offer.rs`, `offer_security`), and stays refused: bridging SDES to DTLS is two
> keying *mechanisms* rather than two keys. Where it is decided is part of the posture rather than an
> ergonomic detail. `Call.far_dtls` is settled from the **offer's** own `transport_protocol` and
> merely read back at the answer, so the predicate an answer would test is already true when the
> offer is handled. Deciding it at the answer meant the engine handed out an SDP, the callee rang and
> picked up, and only then was the call torn down — a refusal that arrives after both parties are in
> conversation is worse than the same refusal before either is disturbed, and it tempts a controller
> into passing the media through unanchored to make the symptom go away. The answer's
> `settle_secure_offerer` keeps the cases only the answer can know: the two legs' codecs differing, a
> decode-forcing flag (`record_call`, `noise_suppression`, `echo_cancellation`, `beep_detection`)
> first named on the answer profile, and a renegotiation that changes the posture.
>
> **An SDES caller toward a plain callee is transcoded too** (`PipelineKind::SrtpOffererMedia`):
> `MediaCall::with_near_secure_leg` puts the caller's leg on the A→B ingress and the B→A egress, and
> the callee's side is plaintext — the mirror of `with_far_secure_leg`. The caller never receives a
> packet in the clear, and its key is never presented to the callee, exactly as on the offerer
> bridge. **A DTLS caller in the same position is transcoded as well** (`PipelineKind::
> DtlsOffererMedia`): the bridge keeps A's endpoint for the RFC 7983 demux and the handshake, and
> keys the actor through `KeyedParty::Caller` (`MediaCall::attach_caller_secure_leg`, the same two
> directions). Both directions start pending (`with_caller_secure_pending`), so nothing from A is
> decoded and nothing reaches A in the clear before the handshake completes.
>
> **A secure pair that asks for any of those is transcoded, not refused** (`PipelineKind::
> SrtpTranscryptMedia`). No crypto *bridge* yields decoded audio, but the media pipeline does, and it
> can hold the same two legs: `MediaCall::with_both_secure_legs` puts A's leg on the A→B ingress and
> the B→A egress and B's leg on the mirror image, so each direction decrypts under the party it faces
> and encrypts under the party it forwards to. The security posture is identical to the bridge's —
> the engine is the cryptographic far side of both parties and neither key is ever presented to the
> other — and what changes is only where the intermediate plaintext goes: to the pipeline, which is
> the point, since that is what a recording, a prompt, the DSP and a codec change attach to.
> Consequently **interception taps this shape in the pipeline, not on the bridge** (a tap installed on
> a bridge the call does not have would deliver nothing), and **`checkpoint` refuses it** for the same
> reason it refuses the bridge form: two secure legs, one snapshot record. A renegotiation reads both
> parties' rollovers (`MediaRegistry::rollover_snapshot` and `::near_rollover_snapshot`) for the same
> reason the bridge does — seeding one and restarting the other leaves that party's ROC at 0 on every
> re-INVITE, which its peer cannot verify (RFC 3711 §3.3.1).
>
> **A DTLS-SRTP caller toward an SDES-SRTP callee is a transcrypt between a handshake and a key**
> (`PipelineKind::DtlsOffererTranscrypt`, and `DtlsOffererTranscryptMedia` when the call needs the
> decoded audio). A browser (RFC 5764, `UDP/TLS/RTP/SAVPF`) calling a desk phone that must stay on
> `RTP/SAVP` (RFC 4568) is asked for with `transport_protocol: RTP/SAVP` on the offer. The engine is
> the caller's DTLS peer exactly as for a plain callee, and the callee's SDES peer: it offers the
> callee its **own** `a=crypto` (minted at the offer, never the caller's keying, which has none to
> give) and answers the caller with its own fingerprint, so neither party's keying reaches the other.
> The bridge's plain side carries the callee's `SecureLeg` (`DtlsBridge::set_plain_leg`, installed
> after `register` and before the endpoints are redirected): what the caller sends is unprotected
> under the handshake's keys and protected under the callee's key (RFC 3711 §3.1, §3.4), and the
> reverse, both through the bridge's own scratch buffers, so the second transform allocates nothing.
> The plaintext between the two transforms is the only plaintext the call has, and it is what an X3
> tap, a tee or a recording reads. Every refusal the bridge makes on a plain peer holds here: nothing
> crosses in either direction until the handshake has keyed the caller (never plaintext, and never
> SDES-protected media toward an unkeyed caller), a callee packet that fails SRTP authentication or
> replay (RFC 3711 §3.3.2) is dropped before the DTLS protect and counted as a failed unprotect, and
> both endpoints re-enforce `bridge_source_filter` before any crypto. The callee's separate RTCP
> port, when it declines `a=rtcp-mux`, rides the plain side as SRTCP under the callee's key
> (RFC 5761 §5.1.1). A renegotiation keeps the DTLS association as before (RFC 8842 §5.5), and keeps
> the callee's SDES leg across it: an answer that repeats the callee's keys keeps the live leg and its
> send window, a changed key is replaced in place with the stream's rollover carried over (RFC 3711
> §3.3.1, §9.1), and a changed fingerprint runs a new handshake under the same SDES leg. The transcode
> twin holds the callee's leg in the media actor from the start and the caller's once the handshake
> delivers it; both directions are pending until then, and the callee's separate RTCP port is relayed
> by the actor (callee's SRTCP opened and sealed for the caller, caller's multiplexed RTCP sent to
> the port). **Bundled video is declined** on such a call (audio only), a **hold or split** and a
> **conference seat** move both keyings (Layer 5d-ii: the actor takes the SDES leg and the DTLS leg as
> they are; a seat takes one party's leg and releases the other), and `checkpoint` refuses it like
> every DTLS kind. A re-answer that would move a live call between the bridge and its
> transcode twin (say, `noise_suppression` named on the answer) is refused before anything changes with
> `secure-transcrypt-renegotiation-unsupported`: the kept association's flows and the callee's SDES leg
> cannot yet move together.
>
> **A DTLS-SRTP caller toward a DTLS-SRTP callee is terminated on both legs**
> (`PipelineKind::DtlsBoth`, or `PipelineKind::DtlsBothMedia` where the call needs the decoded
> audio). It is what a DTLS offerer gets by default: an `offer` from a DTLS
> caller with no `transport_protocol` and no `dtls` directive offers the callee DTLS-SRTP under the
> engine's own `a=fingerprint`, as does naming `UDP/TLS/RTP/SAVPF`. The engine is the DTLS peer of
> *each* party (RFC 5764 §3): one certificate, presented on both legs (RFC 8842 §5.1), two
> associations, each authenticated against that party's own `a=fingerprint` (RFC 5763 §5). Neither
> party's fingerprint, `a=setup` or `a=tls-id` is ever presented to the other. The caller's handshake
> runs as on `DtlsOfferer` (engine role from the RFC 4145 §4.1 answer table); the callee's role is the
> complement of its answered `a=setup`, and an `actpass` or `holdconn` answer, which picks no role,
> is refused before anything is installed (`secure-answer-unkeyable`, RFC 5763 §5; the same holds on
> every two-party DTLS leg, and for the caller's answer to a re-offer from the callee, which must also
> keep `a=rtcp-mux`). Both associations are registered on the `DtlsBridge`: on `DtlsBoth` as two
> relaying flows, each re-keying for the other association (`register_both`, Layer 5d); on
> `DtlsBothMedia` against the one `MediaCall` actor (caller as `KeyedParty::Caller`, callee as
> `KeyedParty::Callee`). Each endpoint re-enforces `bridge_source_filter` and the RFC 7983 demux
> before any crypto, and feeds its own handshake even while the other leg has no ICE pair yet.
> The one-association relays (`Dtls`, `DtlsOfferer`, `DtlsTranscrypt`, `DtlsOffererTranscrypt`) run the
> same latch on the DTLS peer's secure flow, installed by `DtlsBridge::register` and re-decided by
> `DtlsBridge::renegotiate` (`relatch`): without it, a second transport whose stream authenticates under
> the peer's association would be relayed to the plain or SDES peer beside the peer's own, and the
> reply would stay on the signalled address for a NATed peer (RFC 3550 §8; RFC 3711 §3.3; RFC 5764).
> The reply, the association's handshake records included, follows the latched source through the
> leg's destination. Every such leg not managed by ICE carries it, gated exactly (the gate checks the
> address, not the port) or on any source. A repeated registration keeps the latched stream with the
> reply (a fresh latch that kept only the address would adopt whoever sends first), and a moved
> peer's old transport is refused until the new one latches, while the association, and so its keys,
> is kept. A replaced association drops the bar: nothing the old transport sent authenticates under the
> new keys (RFC 3711 §3.3), so a packet that does is the party itself, from whatever address. A leg handed to the decoding actor (`hold`) carries its latch
> state into the actor and takes it back on release. The pipeline kinds (`DtlsMedia`,
> `DtlsOffererMedia`, the transcrypt `Media` kinds, `DtlsBothMedia`) are latched by the actor's own
> per-direction latch, decided after the secure ingress unprotect (`Direction::handle`,
> `admit_to_reply_latch`).
>
> On `DtlsBoth` every leg not managed by ICE also runs
> the Layer 3 reply latch, whether gated on any source (signalled `symmetric`) or exactly (the gate
> checks the address, not the port) (`SymmetricLatch`, `dtls_bridge/latch.rs`), decided after its own
> association authenticated the datagram (RFC 3711 §3.3) and before the payload-type retag, the
> re-seal and the taps: the first RTP source is adopted and the reply toward that party (its
> association's DTLS records included) goes there, a NAT rebind keeping the stream's SSRC is
> followed (RFC 3550 §8, RFC 4961), and a second transport sending a stream under a new SSRC is
> dropped (`Refusal::NewSource`) even though it authenticates. Each registration builds a fresh
> latch, keeping the reply on the adopted source while the gate still admits it and the party was
> not moved, and with it the stream that source was learned from (its SSRC), so a second stream that
> sends first after a repeated answer is refused as before rather than adopted; a re-answer that moves the party, with its association kept or re-keyed, refuses the
> superseded transport until the new one latches, and a repeated registration before then carries
> the bar on (Layer 3, "superseded"). The bar and the learned stream hold only while the party's
> association is kept, since only then can the old stream still authenticate: a registration that
> starts a new association (a new fingerprint, role or `a=tls-id`) drops both, because a datagram that
> authenticates under the new keys comes from the party that just handshook, from whichever
> transport it sends on (RFC 5764 §4.2, RFC 3711 §3.3). As everywhere on Layer 3, an SSRC change on
> the latched source keeps the first SSRC as the rebind key, so a later rebind carrying only the
> newer SSRC is refused until the next registration's fresh latch. A registration that starts a
> new association also drops the adopted source: the new handshake is answered at the signalled
> address, never where the replaced association's media was latched. **Known gap:** without ICE
> the bridge answers a DTLS handshake only at that address and does not follow the source of a
> DTLS record, which authenticates nothing, so a NATed party whose handshake comes from elsewhere
> (its first one, or a re-key from a rebound port) never keys; ICE is what carries a NATed WebRTC
> party. A latch belongs to one registration: it publishes its moves
> into the destination it was bound to under its own lock, and the next registration retires it
> under that lock before re-pointing the leg, so a handler still holding the replaced flow cannot
> steer the destination the new registration set (a kept association reuses the same watch). An
> ICE-managed leg moves only on an authenticated check (Layer 4), so it carries no latch.
> The bridge drops media toward an unkeyed leg as pre-key; the actor holds both directions pending
> until **both** handshakes have
> delivered keys: one party keyed opens nothing, so no SRTP is ever sent under a half-keyed call and
> nothing from a keyed party crosses to an unkeyed one. Every datagram is SRTP-`unprotect`ed under
> the sending party's keys and `protect`ed under the receiving party's (RFC 3711). On `DtlsBoth` the
> payload is never decoded, and X3, a tee or a recording tap the plaintext between the two
> transforms; on `DtlsBothMedia` it is decoded on the way, so recording, X3 and transcoding work as
> on any media actor. A re-answer that would move the call between the two is refused
> (`secure-dtls-both-renegotiation-unsupported`): a kept association never handshakes again
> (RFC 8842 §5.5), so its key cannot move from the bridge to the actor or back. The callee is
> offered `a=rtcp-mux` and its separate RTCP port is kept only when it declines. A renegotiation from
> either party touches only that party's association: the same fingerprint, role and `a=tls-id`
> values keep it (RFC 8842 §5.5), a change to any of them is a new association handshaken afresh
> (§3.1; the tls-ids are part of the bridge's association identity, and a replaced association is
> retired before the new actor is built, so a handshake of it still running can never key that actor), and the other association's gate is left as it was. Each leg's
> ICE candidates are gathered in that leg's own address family, so a v4 caller toward a v6 callee
> (and the reverse) is carried, and a `sendonly` re-offer or an ICE restart keeps both associations.
> A **split** (Layer 5d-iii) rides the actor: `DtlsBothMedia` is one already, and `DtlsBoth` is held
> in one first, both legs moved out of the bridge whole (Layer 5d-ii). Each party stays isolated with
> both associations kept, and a re-handshake of either party under it is refused
> (`ws-split-renegotiation`, each party judged against its own association, RFC 8842 §3.1). A
> **conference seat** takes the seated party's leg into the room with its own association, the very
> `SecureLeg` the actor held (RFC 3711 §3.3.1), and the released party's association leaves with its
> leg; a `DtlsBoth` call is moved into the actor first, as for a split.
> Refused by name rather than half-carried: **bundled video** (declined, audio only), and a DTLS far
> leg on a data-only association
> (`secure-offerer-unsupported`); `checkpoint` refuses it like every DTLS kind. This replaces the old
> default, which relayed a DTLS offerer's packets toward a DTLS callee untouched: that never carried
> media, because the datapath drops DTLS on a relayed flow (RFC 7983 demux). The resolver maps a
> call with DTLS on both legs to `DtlsBoth` when nothing needs the decoded audio and to
> `DtlsBothMedia` when something does.
>
> **An SDES-SRTP caller toward a DTLS-SRTP callee is the mirror** (`PipelineKind::DtlsTranscrypt`, and
> `DtlsTranscryptMedia` when the call needs the decoded audio), asked for with `transport_protocol:
> UDP/TLS/RTP/SAVPF` on an `RTP/SAVP` offer. The engine answers the caller's `a=crypto` with its own key
> (it never echoes the caller's) and offers the callee DTLS-SRTP with its own fingerprint and
> `a=setup:actpass`, so neither keying reaches the other party; the callee's association is
> terminated on the bridge's secure side and its role comes from the callee's answer. It is the same
> bridge as above with the sides swapped: the caller's SDES leg sits on the plain side
> (`DtlsBridge::set_plain_leg`) and is shared by the plain RTP flow and the caller's separate RTCP
> flow, so a caller that does not multiplex RTCP is carried (RFC 5761 §5.1.1), in the bridge and in
> the transcode twin alike. Everything above holds unchanged: nothing crosses before the callee's
> handshake has keyed it, a packet that fails SRTP authentication or replay is dropped before the
> DTLS protect, a re-answer repeating the caller's key keeps its leg and rollover (RFC 3711 §3.3.1),
> a changed fingerprint runs a new handshake under the same SDES leg, and the callee behind ICE is
> held until a validated source exists (RFC 8445 §12.1.1). Bundled video is declined, a hold, split or
> seat is carried as for the DTLS caller above (Layer 5d-ii), and a
> re-answer that would move a live call between the bridge and its twin is refused before anything
> changes, on the reversed exchange too (`secure-transcrypt-renegotiation-unsupported`).

- **Source gate on the bridge path (RTPBleed, restated for `Redirect`).** The SRTP bridge runs on the
  `FlowAction::Redirect` slow path, which **bypasses** the datapath's Forward-path layer-2 gate. The
  bridge therefore **re-enforces** the signalled-source gate itself (`bridge_source_filter`, the same
  `Exact`/`Subnet`/`Any` policy as `ingress_rule`) before any crypto — an off-path spray is dropped at
  the bridge, not decrypted. **On an endpoint that carries ICE, the SDES bridge's filter and the DTLS
  bridge's secure-endpoint filter are `SourceFilter::Any`** (`Engine::bridge_gate`,
  `ice_bridge_source`), as on an ICE conference seat (Layer 5c): the peer's checks, records and media
  legitimately come from a transport the SDP never carried (RFC 8445 §7.3.1.3), and the datapath's
  layer-4 gate on the redirected path already admits only the source a MESSAGE-INTEGRITY-authenticated
  check adopted, so an address gate as well would drop a NATed peer's media. The plain side of a DTLS
  bridge keeps `bridge_source_filter`. Which posture applies
  is read from the datapath (`Datapath::watch_ice_validated` is `Some` only for an endpoint carrying ICE
  credentials), never from the SDP, so a leg whose ICE the answer cleared (a non-ICE or
  `a=ice-mismatch` peer, `ice: remove`) keeps its signalled-source gate. **An open gate is never kept
  on an endpoint the datapath does not gate:** a re-answer that takes ICE off an endpoint narrows its
  SDES bridge flow to the address the bridge sends toward that peer (what it signalled at first; after
  a release and a re-hold it is the pair the actor followed, which the parked plan carries as its
  destination) before the install that follows (`SrtpBridge::ice_disarmed`), so a failed install leaves
  no open gate behind. On a held call the parked plans are narrowed the same way and remembered
  (`SecureHold::narrowed`), so neither a release that finds the actor gone nor a held actor rebuilt after
  a failed answer (`restore_held_actor`, RTP and the companion RTCP relays alike) starts from the open
  gate. Whether the narrowing still stands is read from the datapath at each use
  (`Engine::held_narrowing`): if a later answer put ICE back on the endpoint, the release reopens the
  plan and the rebuild keeps the actor's own gate, because the datapath's layer-4 gate admits only the
  validated pair again. An HA restore draws the gate of a call that ran ICE from the signalled address,
  because the standby arms no ICE on a restored endpoint (`restored_gate`): the call is then gated and
  aimed as a non-ICE one until the peer restarts ICE. A plain relay flow carries its latch policy, and
  only an ICE rule (no latch) is narrowed, so a `symmetric` leg that runs no ICE keeps its open gate and
  its latch on the standby. An SDES bridge flow carries no per-flow latch in the record, so every open
  gate of a call that ran ICE is narrowed there, and a symmetric non-ICE leg of such a bridge is gated
  on its signalled address until it is re-answered. A hold carries the open gate to the actor only together
  with the follower that keeps its egress on the validated pair (Layer 5d-ii), and a release keeps it
  open, because the actor narrowed its own to the pair it followed. SRTP auth (HMAC-SHA1-80) is
  the second line: a forged packet from the
  gated address still fails authentication and is dropped (the rollover counter advances only after
  auth succeeds). **Anti-replay is the third line** (RFC 3711 §3.3.2, enforced in
  `SrtpContext::unprotect` / `SrtcpContext::unprotect`): a per-SSRC 64-packet sliding window over the
  SRTP packet index — and over the explicit SRTCP index — rejects a duplicated or too-old packet, so a
  captured but still-valid packet re-injected by an on-path attacker is dropped as a replay rather than
  re-forwarded. The window is recorded only *after* authentication, so a forged packet can never
  advance or poison it; on an HA takeover the standby anchors the window at the checkpointed rollover
  index and keeps rejecting the primary's last-seen packet.
- **An ICE DTLS leg keys the path ICE selected** (RFC 8445 §12, §12.1.1; `DtlsCallPlan::gate_on_ice`).
  The handshake is held until ICE has chosen the peer's transport: a full agent's selection, or on the
  ICE-lite responder the source of the check that nominates a pair (`USE-CANDIDATE`). The datapath publishes that source
  per endpoint (`Datapath::watch_ice_validated`), from the same writes that set the adopted source:
  `handle_stun` and `adopt_source` on UDP, `IceDemux` and `adopt_source` on XDP. The bridge follows it
  for the life of the association, so records and SRTP never go to a NATed peer's unusable `c=`, and a
  later equal-or-higher-priority nomination re-points them. A backend without the seam starts at the signalled address as
  before, since nothing would release the wait. Proven by
  `a_full_ice_dtls_offerer_is_keyed_on_the_pair_ice_selected_not_its_connection_address` and
  `an_ice_lite_dtls_offerer_is_keyed_on_the_source_its_check_validated`.
- **A plain peer's separate RTCP port on the DTLS bridge.** When the plain party does not multiplex
  RTCP (RFC 5761 §5.1.1), its RTCP endpoint is redirected into the DTLS bridge as a third flow and
  gated exactly like its RTP endpoint, to the plain party's signalled RTCP source
  (`bridge_source_filter`). That flow relays RTCP only: anything the RFC 5761 §4 packet-type demux
  does not classify as RTCP is dropped before the crypto, so the port cannot carry RTP toward the DTLS
  peer. SRTCP from the DTLS peer reaches that port only after the same gate, key and authentication as
  SRTP. The DTLS leg itself always multiplexes: RFC 5764 §4.1 keys each component with its own
  association, and WebRTC requires multiplexing.
- **Idle reap.** A packet that clears the gate *and* the crypto stamps the endpoint's activity
  (`Datapath::note_activity`); one that fails either does **not**, so neither an off-path spray nor a
  forged packet can hold a dead call open. This has to be done by the bridge itself, and the reason is
  worth stating because it is easy to assume otherwise: the `Redirect` arm never touches `last_seen`,
  and **both** legs of a bridged call are `Redirect`, so there is no `Forward` rule stamping anywhere
  on the call. Without it the Layer 6 sweep reaps a secure bridge at the media timeout however much
  audio is crossing it. The same applies to the DTLS bridge's two relaying directions; its
  `Pipeline`-mode media is stamped by the per-call actor it is handed to.
- **Key direction (the footgun `SecureLeg` pins down).** Outbound (engine→peer) encrypts with the
  engine's *own* offered key (the `a=crypto` it advertised); inbound (peer→engine) decrypts with the
  *peer's* answered key. The peer's `a=crypto` is always re-originated (dropped and replaced), like
  ICE — a secure leg's key never leaks onto the plaintext leg's rewritten SDP.
- **Which offered line is accepted, and how the answer names it.** An offerer may list several
  `a=crypto` lines. The engine accepts the first one it can key: lines in a suite the SRTP context does
  not run (AEAD, 256-bit, and `_32`, since the context authenticates with the 80-bit tag only) are
  dropped at SDP parse (RFC 4568 §7.1.1), so the inbound context is always keyed from the accepted line.
  The engine's own key is then answered under **that line's tag and suite** (RFC 4568 §5.1.2), at every
  answerer: the offer/answer bridge (audio and text), `answer_local`, and a conference seat (audio and
  text). Numbering the answer from one is a silent one-way-audio bug: an offerer whose first line is a
  suite the engine skipped reads tag 1 as "my first line was accepted", encrypts under that context,
  and every one of its packets fails authentication without appearing as a drop anywhere.
- **A renegotiation keeps the crypto, and keeps it continuous.** Completing an offer/answer on a live
  call re-runs the answer path, which rebuilds the leg's wiring; two things have to survive that, and
  both are enforced rather than left to chance. A **DTLS association** is kept and re-pointed (each
  side's gate, the plain peer's address, and the DTLS peer's: the signalled one on a non-ICE leg, and on
  an ICE leg the validated source of the ICE session the renegotiation settled on, including one it has
  just added, since no handshake runs to move it) whenever the peer's
  fingerprint and the engine's role are unchanged: RFC 8842 §5.5 has the peer keep its own association
  in exactly that case, so tearing ours down leaves the leg waiting for a handshake that never comes.
  A change to either **is** a new association (§3.1) and re-handshakes. The **SRTP rollover** is
  carried into every rebuilt leg (RFC 3711 §3.3.1): the counter is estimated per stream rather than
  derived from the key, so restarting it at 0 while the peer keeps counting fails authentication on
  everything after the first sequence wrap — about 21 minutes of a 20 ms-ptime call. That holds on the
  SDES bridge, the secure transcode actor and both legs of a secure text stream, and across a re-key,
  which does not restart the stream's packet index either. Neither carry-over widens what the engine
  accepts: the gate and SRTP authentication are unchanged, and a kept association is still bound to
  the certificate it authenticated.
- **Seam (present):** `ProfileFlags.transport_protocol` (`RTP/SAVP[F]`, `UDP/TLS/RTP/SAVPF`) selects a
  secure leg; `profile.dtls` (`off`/`passive`/`active`/`actpass`) is now honoured and overrides the
SDP-derived DTLS posture.
- **Spec:** RFC 3711 (SRTP/SRTCP), RFC 4568 (SDES — keys in SDP, so the signalling path must be TLS),
  RFC 5764 (DTLS-SRTP, implemented). Pure-Rust only, per the zero-C hard rule. **SDES key material must
  never transit a plaintext control channel** — keys in `a=crypto` are only as safe as the signalling.

### Layer 5b — The media (transcode / record / DTMF / echo) Redirect path
The transcode/record/DTMF-extraction/echo slow path (`engine/src/media_pipeline.rs`) shares the SRTP
bridge's posture because it runs on the **same `FlowAction::Redirect`** seam, which bypasses the
datapath's Forward-path layer-2 gate.

> **Status (landed — media slow path):** when the two legs' negotiated codecs differ, or recording is
> requested, the call is resolved to `PipelineKind::Media` and both RTP legs are set to `Redirect`.
> The redirect dispatcher (`run_redirect_dispatcher`) routes each datagram by `EndpointId` —
> SRTP-bridge endpoints to the bridge, media endpoints to the owning per-call `MediaCall` actor,
> everything else to TURN. Each `MediaCall` decodes the ingress codec, optionally records/silences,
> re-encodes the peer's codec, and transmits via `Datapath::send`. RFC 4733 telephone-events are
> extracted to `Event::Dtmf` (the control plane) and repacketized onto the egress stream.

- **Source gate (RTPBleed, restated for `Redirect`).** Each direction re-enforces the signalled-source
  gate (`MediaCall::process` checks `SourceFilter::accepts` before any decode, using the same
  `Exact`/`Subnet`/`Any` policy as the relay and the SRTP bridge). An off-path spray is dropped before
  it can be transcoded or latched.
- **Symmetric, SSRC-consistent latch (after auth).** When a party's gated packet is accepted, the
  reverse direction's egress destination is latched to that observed source (RFC 3550 symmetric RTP),
  so a NATed peer is replied to where its media actually originates. This mirrors the Forward-path
  latch (the same SSRC gate, `SymmetricLatch`): the reply follows a genuine NAT rebind (a new source
  keeping the stream's SSRC, RFC 3550 §8) but a spray from a new source with a *different* SSRC cannot
  steal it. Crucially the re-latch runs **only after** the SRTP `unprotect` succeeds on a secure leg —
  a forged, auth-failing packet from the gated address is dropped before it can move the reply
  direction (it never reaches the latch). Enforced in the actor because `Redirect` skips the datapath
  latch (`MediaCall::process` → `Direction::source_latch`).
- **An ICE leg follows the validated pair, on every decoding kind** (RFC 8445 §12.1.1, §7.3.1.5). The
  actor is built from the SDP, so its gate and egress start at the `c=`, which for a NATed ICE party
  is its srflx candidate (or nothing it signalled, §7.3.1.3) while its checks and media come from the
  NAT's mapping. Under `--ice-full` the agent's selection reaches the actor through the sweep. On an
  ice-lite engine the answer arms the same follower the single-leg calls use
  (`Engine::follow_single_leg_ice` over `Datapath::watch_ice_validated`) for each ICE leg of every
  `*Media` kind (`install/lite_ice.rs`), and builds the actor with that leg's egress **held**
  (`with_egress_awaiting_ice`) until the first nominated source arrives. Each source a nominating check
  validates then narrows the direction's gate to it and re-points the egress (`MediaCall::ice_selected`);
  a later, better nomination moves both. Nothing here widens what is accepted: the follower delivers
  only a source a USE-CANDIDATE check authenticated with the engine's credentials, the datapath's
  layer-4 gate still drops every other source first, and a stranger stays dropped at both layers. The
  follower replays the current source on start, so an actor a re-offer rebuilds starts on the
  validated pair, and a crypto bridge held in the actor (Layer 5d-ii) gets one too, so a nomination
  made while held is followed. It ends with the endpoint (`Engine::release_endpoint`), or once no
  owner has taken the source for several seconds. A borrowed association endpoint is left to
  `follow_association_ice`. Under `--ice-full` the sweep reports a selection only when it changes, and
  a re-answer with the same credentials keeps the running agent and its pair (RFC 8445 §9), so an actor
  built after the selection is seeded with it, read back from the datapath where the agent adopted it.
  The actor reads it when it takes the seed (`MediaControl::IceSeed`), not when the seed is sent: the
  sweep adopts a selection before it reports it, so a newer pair selected in between (an ICE restart
  nominating, §9) is either what the seed reads or reported after it, and the seed can never put the
  actor back on the older pair.
  One helper does both, `Engine::follow_actor_ice` (`install/lite_ice.rs`), for every actor that takes
  over an ICE leg: the answer's `*Media` install, a crypto bridge held in the actor, and a plain relay
  promoted into it (`promote_passthrough`, `promote_to_processing`), whose actor is built from the
  relay's rules, which aim at the `c=` and latch nothing on an ICE leg. Before this, a NATed ICE caller
  on any decoding kind of a lite engine was refused as `UnsignalledSource` and heard nothing (tests
  `tests/ice_lite_nat_media.rs`).
- **A lite peer of a lite engine is not an ICE leg** (RFC 8445 §2.5, §8.2.2). Neither side initiates a
  check, so no source is ever validated: arming the responder on that leg made the layer-4 gate drop
  every packet of the peer for the whole call, and holding the actor's egress for a selection would
  send it nothing. Each agent sends to the other's candidate, which for a lite agent is its host
  candidate, the address its `c=` names. So `Engine::checks_run_against` takes that leg off ICE when
  the engine runs no full agent and the peer signalled `a=ice-lite`: no responder on its endpoints
  (`arm_answer_ice`), `near_ice`/`far_ice` false, and the leg runs on the signalled-source gate,
  SSRC-consistent latch and signalled destination of layers 2 and 3, exactly like a non-ICE leg. A
  stranger is dropped there as on any non-ICE leg, and a re-offer that moves the peer to another port
  bars the superseded port from latching again (layer 3, "superseded"). The ICE follower never sees
  that bar, and needs none: it only reads endpoints with ICE credentials, which the bar exempts
  because only a check moves their path. RFC 7675 consent is not run on that leg either, and
  that is correct: consent freshness is a check on a selected ICE pair, and between two lite agents
  there is no ICE session and no pair to keep consent on (RFC 8445 §2.5: a lite agent only answers
  checks, it never sends one). Under `--ice-full` the engine's agent runs the checks against a lite
  peer, so nothing changes.
- **Known gap: non-mux RTCP of a secure decoding kind on an ice-lite leg.** Only the RTP endpoint of
  an ICE leg is followed. Where the actor relays a non-multiplexed companion RTCP port (the SDES
  `*Media` kinds), that relay stays gated to and aimed at the signalled RTCP address, which a NATed
  ICE party's RTCP does not come from. Plain `Media` relays RTCP in the datapath, which follows the
  validated source by itself, and WebRTC always multiplexes (RFC 8834 §4.5), so this only bites an
  SDES ICE peer without `a=rtcp-mux`.
- **RTCP & unknown packets** are relayed verbatim (RFC 5761 demux on the payload-type byte); only audio
  RTP is transcoded. On the plaintext `Media` path, companion (non-mux) RTCP stays on the in-datapath
  Forward fast path. On the **secure** transcode (`SrtpMedia`) path it cannot ride the datapath (it is
  encrypted): non-mux RTCP endpoints are redirected into the same `MediaCall` actor and SRTCP-(de)crypted
  through the call's shared `SecureLeg` — A's RTCP encrypted toward the secure B, B's SRTCP decrypted
  toward plaintext A (RFC 3711) — with the RTPBleed source gate re-enforced on each RTCP endpoint.
  (Muxed RTCP rides the RTP endpoint and is (de)crypted inline in `Direction::handle`.) RTCP is
  forwarded to the peer's signalled RTCP address; dynamic RTCP-follows-RTP latching is a follow-up.
- **Injected media** (PlayMedia prompts, PlayDtmf bursts) is emitted on the engine's *own* egress SSRC
  and sequence space, never echoing an attacker-supplied stream.
- **Echo reflect (self-test).** `echo enabled=true` promotes a plain relay into a **processing**
  `MediaCall` that decodes each party's ingress and re-encodes it back to the sender (on the engine's
  own egress SSRC/sequence, RFC 3550 §5.1 — never the sender's). A **single-leg** echo — an offer-only
  UAS IVR with no answered B leg — reflects on the one caller-facing endpoint the offer's rewritten SDP
  advertised (the socket the UAS put in its 200 OK), gating ingress to the caller's signalled /
  `received-from` source (RTPBleed, layer 2) and looping back to it; the never-advertised sibling socket
  stays idle. Disabling echo demotes the relay — a single-leg promotion returns its lone endpoint to the
  inbound-drop state it had before (an offer-only endpoint has no negotiated peer).
- **Idle reap.** A gated-in packet stamps the endpoint's activity (`Datapath::note_activity` — the
  `Redirect` arm does not stamp `last_seen` itself, so the `MediaCall` actor stamps it on each accepted
  packet, exactly as the conference actor does); a spoofed source that fails the gate does **not**, so
  it cannot keep a dead path alive. The daemon sweep (Layer 6) then reaps a media call idle past the
  media timeout — an actively-transcoding/echoing call is kept alive, a silent one is torn down.

### Layer 5d — A DTLS-SRTP leg on the media Redirect path
A DTLS leg whose media must actually be *decoded* — a different codec per side, recording, noise
suppression, echo cancellation — resolves to `PipelineKind::DtlsMedia`, the DTLS analogue of
`SrtpMedia`. It is the path that makes a WebRTC leg more than a relay.

**Split of responsibility.** The DTLS endpoint stays owned by `dtls_bridge.rs`, because only it can
do the two things that are genuinely DTLS-specific: the RFC 7983 demux (Layer 1) and the handshake.
Everything after that belongs to the per-call `MediaCall` actor:

| Sub-stream (RFC 7983) | Handled by |
|---|---|
| STUN | the ICE responder / agent (Layer 4) |
| DTLS | the leg's **session driver** (`dtls_session.rs`) — one task per leg, not two |
| SRTP / SRTCP media | forwarded **still encrypted** to the `MediaCall` actor, which decrypts on its own `secure_ingress` |

Forwarding media encrypted — rather than decrypting in the bridge and passing plaintext on — keeps a
single owner for the `SecureLeg`. Its SRTP contexts, the decode/re-encode, and the reverse
direction's `protect` all sit behind one actor mailbox, so no crypto state straddles two tasks. This
is the same shape SDES secure-transcode (`SrtpMedia`) already had; DTLS now joins it.

- **Keying is asynchronous, and the gap is closed by dropping, not by trusting.** SDES delivers its
  key in the answer; DTLS produces one only when the handshake finishes, which is after the control
  command has returned. The actor is therefore built **pending** (`with_far_secure_pending`), and
  every direction facing the secure peer drops media until
  `MediaControl::AttachSecureLeg` delivers the key. This is a security property, not a nicety:
  - an unkeyed secure **ingress** must not be decoded as if it were plaintext (SRTP payload decoded
    as G.711 is noise at the far end, and it would put ciphertext-derived audio on the wire);
  - an unkeyed secure **egress** must not emit the other party's cleartext toward a peer that
    negotiated encryption.
  The egress guard sits in `Direction::push_egress`, the single choke point every emitted datagram
  passes through — transcode, injected prompt, comfort noise, relayed telephone-event and echo
  reflect alike — so a new egress caller cannot bypass it by construction. Non-muxed SRTCP relays
  carry the same gate (`RtcpRelay::with_pending_secure`).
- **No unkeyed window.** On handshake success the key is handed to the actor *first* and only then
  published to the bridge. Because the actor's mailbox is FIFO and the bridge releases no media until
  that flag is set, the key is always already queued ahead of the first media packet. A handshake
  that completes after the call is gone leaves the leg unkeyed, so media keeps being dropped.
- **The association outlives its handshake, because RFC 6347 §4.2.4 requires it.** The sender of the
  last flight cannot know it arrived, so when the peer repeats its own final flight, ours has to be
  sent again. The previous stack could not: its handshake future returned at completion and took with
  it the only thing that could have re-sent that flight, so a lost flight 6 left a DTLS **server**
  keyed while the peer retransmitted until it gave up — a call that is up, carries no media, and logs
  nothing. The leg's driver now holds the association for 60 s after keying, restarted whenever a
  repeat is answered, and post-handshake records still reach it. Answers are limited to one flight per
  200 ms per leg. That limit is a CPU guard, **not** an anti-amplification one: the source is already
  gated twice (Layer 4, then the bridge's own `accepted_source`) and our last flight is *smaller* than
  the certificate-bearing flight that triggers it, so the factor is below one. It sits on the response
  side rather than on intake, because throttling intake would starve the retransmission we owe.
- **One association, whatever the source.** The driver addresses its association by a fixed internal
  key rather than by the peer's address, so an ICE re-point moves where records are *sent* without
  starting a second handshake — and a second handshake is exactly what a silent, healthy-looking call
  is made of. Feeding it a moved-but-already-gated source is safe because the record MAC and epoch
  authenticate the records themselves; the corollary is that the source gate and the RFC 7983 demux
  must run **before** the driver sees a datagram, which is where the bridge applies them.
- **Completion keys once.** Answering a retransmitted last flight can report completion a second time.
  Re-deriving would install fresh SRTP contexts and restart their rollover counters mid-call
  (RFC 3711 §3.3.1), so the session keys exactly once and any later completion is ignored.
- **Source gate and latch (RTPBleed, restated).** Unchanged and applied twice: the bridge re-enforces
  the signalled-source gate before the demux (`Redirect` bypasses the datapath's Forward-path gate),
  and the actor re-enforces it again per direction before any decode. The SSRC-consistent latch still
  only ever follows an **authenticated** packet — on this path the SRTP `unprotect` inside the actor
  is what authenticates, so a forged packet cannot move the reply direction (Layer 3).
- **Conference (MCU) seats take the same shape.** A DTLS participant is seated **pending**
  (`ParticipantConfig::secure_pending`) and keyed by `ConferenceControl::AttachSecureLeg` when its
  handshake completes. Until then the room drops its ingress — unkeyed SRTP decoded as plaintext would
  mix noise into the room for *every other* participant — and sends it nothing, because the mix going
  out in the clear would leak every other participant to a peer that negotiated encryption. Both the
  mix egress (`Conference::emit`) and the periodic RTCP SR carry the gate. The room, not the bridge,
  owns the seat's `SecureLeg`, exactly as the 2-party actor does.
- **Full ICE on a conference seat takes the same pending shape.** A seat whose agent has not yet
  selected a pair is seated `ice_pending` and is treated exactly like an unkeyed DTLS one: the room
  drops its ingress and sends it nothing (both `Conference::emit` and the periodic RTCP SR carry the
  gate). The difference from a 2-party leg is *who* must be told when ICE chooses. A relay leg needs
  only `Datapath::adopt_source`, because the datapath's forward rule already prefers an adopted source
  over the signalled `out_dst`. A conference seat has no forward rule — the **room** owns its egress —
  so the selection is additionally routed to the room actor as `ConferenceControl::IceSelected`
  (`ConferenceRegistry::ice_selected`, driven from `Engine::drive_ice_agents`), which re-points
  `egress_dst` at the selected pair and narrows the source gate to it. Without that second half the
  seat would keep sending the mix to the signalled `c=` address, which for a NATed ICE peer is one it
  cannot receive on.
  - **The pre-selection window is not a permissive one.** An ICE seat starts with
    `SourceFilter::Any`, because a peer-reflexive check legitimately arrives from a transport the SDP
    never carried (RFC 8445 §7.3.1.3). Nothing is mixed or transmitted during that window — the
    `ice_pending` gate drops all media — and selection replaces the open gate with
    `SourceFilter::Exact` on the chosen remote. The symmetric latch is re-armed at the same moment, so
    a stale pre-ICE observation cannot move the reply back off the selected pair.
  - **`ice_pending` is the *full-agent* half of that, and only that.** An **ice-lite** seat never sets
    it: the datapath's own responder answers checks and adopts the validated source, no selection is
    coming, and a seat left pending forever would never be mixed at all. What covers an ice-lite seat
    — and, before its selection, a full-agent one — is the **datapath's layer-4 gate on the redirected
    path** (`Inner::ice_gate`, Layer 4): the room is handed only the source a check authenticated with
    the engine's own password. The seat's own `SourceFilter::Any` is therefore not the gate on an ICE
    seat, and must not be read as one; it is deliberately open so the *datapath* gate can be the
    discriminator. Both halves are armed by the credentials `conference_join` installs
    (`set_ice` / `set_ice_agent`) — without them an ICE seat would fall back to that open filter alone.
  - **An ice-lite seat's egress follows the nominated source too** (RFC 8445 §12.1.1: data goes to the
    valid pair's remote candidate; §7.3.1.5: only a `USE-CANDIDATE` check selects it). It has no agent to call `ice_selected`, so the daemon subscribes to
    `Datapath::watch_ice_validated` when it seats the participant and hands the room the same
    `ConferenceControl::IceSelected` a full agent's selection would — re-pointing `egress_dst` and
    narrowing the gate to the validated transport. Before that the room aimed the mix at the signalled
    `c=` until the seat's own first packet moved the reply latch, so a seat that listens before it
    talks (a webinar attendee, a muted participant) heard nothing at all while its mix went to an
    address that never asked for it. The follower is aborted on every path that drops the seat —
    `conference_leave`, a failed checklist, and the idle reap — so it never outlives it. Proven by
    `an_ice_lite_conference_seat_is_sent_the_mix_at_the_source_its_check_validated`.
  - **A live call's leg seated in place (`conference_seat`) keeps the gate it already had.** The
    seat is taken **pending** (`secure_pending`), so the room neither mixes nor sends while the call's
    previous owner — the in-kernel `Forward` rule, the SRTP/DTLS bridge, or the media actor — is still
    carrying it. Once that owner has stopped, `ConferenceControl::Activate` hands the room the gate
    that owner had **in force** (the `Forward` rule's `accepted_source`, the bridge flow's, or the
    actor's per-direction gate as an ICE selection may have narrowed it), the destination it had
    latched, and the leg's own `SecureLeg` with its rollover and replay state (RFC 3711 §3.3.1). Only
    then is the endpoint routed to the room. The gate is never re-derived from the signalling and
    never widened by the move, the room's symmetric latch starts afresh, and two owners never send
    toward the party at once. A DTLS leg's association stays with its bridge, now feeding the room,
    so the handshake is not repeated. A call whose SRTP the engine relays end to end without a key
    is refused rather than mixed as ciphertext.
  - **A seat the room dials out gets the same gate from the answer.** `conference_offer` allocates the
    endpoint but installs no redirect and seats nothing, so a datagram reaching it before the answer
    enters no room. `conference_answer` then seats the participant through the same
    `Engine::seat_participant` a join uses, with the gate built from the **answer's** `c=`/`m=`
    (`SourceFilter::Exact`, or `Any` only for an offer whose profile carried `symmetric`) and the same
    constrained latch. An offered seat is never ICE or SRTP (the verb refuses a profile asking for
    either), so the plain RTPBleed gate is the whole of its layer 2.
  - **A failed checklist removes the seat** (§8.1.2). A participant has no `MediaCall` for the
    2-party `ice_failed` teardown to reap, so `drive_ice_agents` drops it from the room (and tears the
    room down if it was the last member) rather than leaving it seated behind a gate that can never
    open.
  - **A DTLS-SRTP seat holds its handshake for ICE** (RFC 8445 §12, §12.1.1, `gate_on_ice`): a full
    agent's selection, or on an ice-lite seat the source of the check that nominated a pair, both
    published through `Datapath::watch_ice_validated`, and the handshake records follow that source. A
    seat without ICE starts at once, since nothing would release the wait. A secure WS takeover runs
    ICE only under a full agent, so its handshake always waits for the selection. Proven by
    `an_ice_lite_dtls_conference_seat_is_keyed_on_the_source_its_check_validated`.
  - **Dropping a seat retires its bridge registration.** A DTLS seat registers a bridge flow when it
    joins, carrying its association, its destination watch and the tasks driving its handshake. Call
    teardown reaches those through `finish_call`, but a seat can be dropped while the room lives on —
    `conference_leave`, a failed checklist, the idle reap — and those paths freed the datapath endpoint
    and stopped the ICE follower while leaving the bridge registration behind, so a seat's handshake
    and drain tasks outlived the participant and the room accumulated them. Each of those paths now
    also retires the endpoint from the bridge, beside the follower it already stopped. Proven by
    `a_conference_leave_retires_the_seats_dtls_bridge` and
    `reaping_an_idle_conference_seat_retires_its_dtls_bridge`.
- **Two DTLS associations under one call, relayed without decoding (`DtlsBridge::register_both`).**
  A WebRTC caller and a WebRTC callee each get an association of their own with the engine: its own
  handshake, its own peer fingerprint verified per RFC 5763 §5, its own setup role (RFC 8842), and its
  own ICE gate and destination. Neither party ever sees the other's certificate or keys. It is the
  DTLS twin of the SDES transcrypt: both endpoints are relaying secure flows, and each flow's
  other-side slot is the leg the *other* association's driver fills. Per datagram, after the source
  gate (Layer 2, re-enforced because `Redirect` bypasses the datapath's), the RFC 7983 demux hands a
  DTLS record to the endpoint's **own** session, and SRTP/SRTCP is unprotected under the sender's
  association and protected under the receiver's (RFC 3711 on both); the payload is never decoded.
  - **Nothing crosses until both legs are keyed** (RFC 5764 §4.2: no SRTP keys before the handshake).
    A datagram toward a leg that has not keyed is dropped as *pre-key*, counted in `packets_dropped`
    and never logged as a stranger, and it is dropped **before** its own association opens it, so a
    packet that could not be relayed never advances that leg's replay window (RFC 3711 §3.3.2).
    Proven by `nothing_crosses_while_one_association_is_unkeyed` (tests/dtls_bridge_both.rs), which
    replays the held-back datagrams once the other leg keys and sees them cross.
  - **Renegotiation keeps what is unchanged.** Registering the call again keeps a leg whose peer
    fingerprint, engine role and `a=tls-id` values are unchanged (RFC 8842 §3.1, §5.5: the peer starts
    no new handshake), and only its gate and destination follow; a leg whose identity changed (a new
    tls-id included) starts a new handshake on a fresh key slot and the other leg relays toward it
    once it keys. The retired session is aborted and could only ever key its own old slot, so a late
    key from it never reaches the replacement (`a_retired_association_cannot_key_the_one_that_replaced_it`,
    `a_new_tls_id_on_one_leg_restarts_that_leg_only`).
    A party that re-keys may restart its stream at sequence 1 under the same SSRC, while the kept
    context toward the other party has already sent those indices and would refuse them (RFC 3711
    §3.3.1). Each flow's egress track is guarded, and when a leg's association restarts the engine
    knows it, so the track toward the kept party forgets the restarted party's incoming numbering
    (`EgressTrack::forget_incoming`: the next packet of each stream is followed anew) and keeps its own outgoing high-water marks: the next packet is
    placed after what the sealing context sent (RFC 3550 §7.1) wherever the party restarts, a few
    packets behind its old position included, never read as a late packet. It becomes the flow's
    high-water mark only once that context has protected it
    (`a_rekeyed_caller_restarting_within_the_reorder_window_is_still_heard` and its siblings).
    The RTCP of a renumbered stream is translated with it (RFC 3550 §7.1; see "RTCP of a renumbered
    stream" below), so the kept party's sender reports are on the clock of the RTP it receives and the
    re-keyed party's report blocks and feedback are in the numbering it sent
    (`rtcp_follows_the_renumbering_a_rekey_of_one_association_caused`). Taps, interception and
    payload-type maps belong to the call and stay on the rebuilt flows.
  - **Taps sit at the plaintext point between the two transforms**, after the gate, after the leg is
    keyed and after the sender's association authenticated the packet, as on the transcrypt: X3
    (`set_x3_tap`) and a tee or decoded recording (`add_plain_tap`) never see ciphertext of either
    association, and a forged or replayed packet never reaches them.
  - **What only a plain peer can take is refused by name** on such a leg: an SDES plain leg, bundled
    video, a conference seat handover and a hold in the decoding actor. Each would leave the other
    association relaying toward a key that left.

### RTCP of a renumbered stream (RFC 3550 §7.1)

A bridge that renumbers an RTP stream is a translator (RFC 3550 §7.1), and the RTCP describing the
stream is renumbered with it, by exactly the numbers the RTP got. Without it the far peer's view is
inconsistent: a sender report names an SSRC and an RTP timestamp that are not on the stream it
receives, its report blocks describe a stream the sender never sent, and its NACK names the wrong
packets. Every renumbering path is covered, because they all read one record, the flow's
`EgressTrack` (`crates/siphon-rtp-engine/src/egress_track/rtcp.rs`), which keeps **one record per
stream** (`egress_track/streams.rs`, see "One record per stream" below):

- the offset a hold continuation fixed on the first packet of the stream the decoding actor left, the
  fresh SSRC mask of a flow that lost the stream's position (`resolve_lost`), and the per-stream epochs a
  guarded flow moves on at each restart of a peer's numbering, `forget_incoming` after a re-key
  included, on the SDES bridge, the DTLS bridge toward and from a plain peer, and both flows of a call
  whose both legs are DTLS;
- RTCP follows the epoch of the RTP it describes: it is translated by the mapping in force when it is
  relayed, so a restart that moves the RTP moves the RTCP at the same packet.

The translator (`siphon_rtp_media::rtcp_translate`) runs between the SRTCP unprotect and the protect
(RFC 3711 §3.4), in place, without allocating, on the muxed port and on a separate RTCP port
(`rtcp_of` on the flow plan names the RTP endpoint of the same direction). A packet travels from X to
Y with two mappings: the stream X sends (`forward`, the flow's own track) and the streams Y sent that
the packet reports on (`reverse`, the track of the flow going the other way; two tracks on a bundled leg, whose audio and
video flows both are asked, each SSRC being mapped by the flow that relays its stream). Both are
**copied once per compound** under a single lock of the flow's record (`TrackMap`, fixed size, no
allocation) and translated from the copy, so a 31-block report never contends with RTP admission once
per field.

| RTCP field | Rule |
|---|---|
| SR sender SSRC, RR reporter SSRC, SDES chunk SSRC/CSRC, BYE sources | the SSRC the receiver sees the stream under (RFC 3550 §6.4.1, §6.5, §6.6) |
| SR RTP timestamp | plus the stream's timestamp offset; the NTP timestamp is wall-clock time and stays |
| SR packet and octet counts | as sent, except across a restart of the source's numbering: the highest total already relayed is carried over as a base, so the receiver never sees a cumulative count run backwards (RFC 3550 §6.4.1). Reports are ordered by their **NTP timestamp** in serial-number arithmetic (RFC 3550 §4, wrap-safe): only a report **strictly newer** than the last recorded one tells which epoch it is of, and a decrease in one after a restart signal is the new epoch (a few reports of patience, as a restarted source can still send its old total first). A report with a **zero NTP time** (a sender without a wallclock, RFC 3550 §6.4.1) cannot be ordered by it: it is placed by the same RTP-timestamp check against the stream's current epoch, whether or not the stream restarted, and is the next report by arrival; a stream that never restarted has no epoch to confuse it with. Any other report (delayed, repeated, a step of the source's clock, or a zero one that does not fall in the epoch) withholds the compound (see below), moves no state and spends no patience: its counts raw could run the total backwards, under the base they could run it ahead. After a restart of the stream's numbering, reports of the source are withheld until one falls in the new epoch (its RTP timestamp near where the new epoch's RTP now stands, by the wall clock): an old-epoch report can carry a newer NTP time. The counts are part of the stream's one record: a source the flow has no record of takes a free one, and when none is free, or the flow gave that source up, its report withholds the compound (a report never gives a stream up). A compound with more than eight Sender Reports is more than is decided and is withheld, also on a flow that renumbers nothing. The counts move only when the compound has **left**, after SRTCP protect succeeded: a withheld or refused one, and one the leg cannot seal yet (no key), leaves no trace; a report decided under an epoch that was replaced before it left confirms nothing of the new one, but the totals it showed the receiver are kept as the floor, also when it was the stream's first report. Under a base the totals are the flow's own, so a report in order that would still take one below what was relayed (a zero-NTP report that arrives after a newer one, a source that started its counts again with nothing to say so) withholds the compound and moves no state, by serial-number arithmetic so a total that wrapped is ahead; with no base the counts are the source's own words and go on as sent. The totals **go with the stream** when it changes owner under the same SSRC: a hold hands them to the actor with the party's taps and the release hands them back (`SenderTotals`, named by the SSRC the receiver reads), and a registration under a new key takes them from the flow it replaces. Every stream the flow has a record of is named in the hand-over, counted or not and with whether its reports could be placed, beside the streams it had given up (which stay given up to the next owner until their RTP returns) and the fact that it had lost count of what it gave up: a stream that was unplaceable stays so for the next owner, also in a record that owner made before it adopted the hand-over, and after a lost count a record the hand-over does not name is unplaceable too. The actor that holds the call keeps **the same track** for each party's reports (a guarded `EgressTrack` that adopts the hand-over and sees no RTP), so there is one rule: every RTCP compound it sends for the party, on the muxed path and on the companion relay of a party that keeps RTCP on its own port (renamed there to the continued SSRC first), is translated by that track and withheld when it cannot be placed, and the totals move only once the **datapath has taken the datagram**: what the compound records waits beside the track for the outcome of its send, so a compound the leg could not queue (it awaits its ICE check, the SRTCP seal fails) or the datapath refused has moved nothing. The copy the companion relay renames and translates goes into the buffer the direction keeps, so a compound costs the one allocation of its datagram. A held direction that was handed **no track** (the gate lifted with nothing resumed, the moment after the stream was handed back) cannot say what the receiver has read under the SSRC it sends by, and withholds every compound with a Sender Report (RFC 3550 §6.4.1, §7.2); Receiver Reports and other packets go on. What a previous owner knew of a stream is merged into whatever the next owner already holds of it, a record or a tombstone, whether that owner still carried the stream or had given it up. The NTP order places a report only where there is an epoch to mistake: once the counts carry a base, or a restart may be about to give them one. Until then the counts are the source's own, and a report whose clock stepped back (a corrected wallclock) or that repeats is relayed as sent rather than silencing the source until its clock has caught up. A flow that **adopted totals** records and settles Sender Reports whether or not it is guarded (the flow toward a plain party after a release or a new association), and a base alone does not make a flow one that renumbers: it rewrites the Sender Report that shows the counts, and a compound without such a report passes as it is, with its extended reports and feedback. A compound that does carry a Sender Report whose counts are rewritten is translated whole, so an extended report or an unread feedback format in that same compound is still cut. A report of a stream with no epoch (the stream never restarted, or the flow follows no numbering: one toward a plain party, the track of the actor that holds the call) is placed by arrival whether or not it has an NTP time, so a sender without a wallclock keeps its reports after a hold, a new key or a new association, held to what the receiver read. A malformed compound is refused, not passed, also while a source's counts may be about to restart. A **new DTLS association** (RFC 8842 §3.1) gives its flows new tracks that adopt the totals of the flows they replace, as before a restart, as a new SDES key does. A flow that **forwards nothing** of its stream (sealed, or awaiting its position) relays no RTCP of it either, on the muxed port or on the separate RTCP port whose flow reports on it, so no report can leave ahead of the totals the flow is about to be handed. On the companion relay of a held call, a direction without a track withholds a compound with a Sender Report exactly as on the muxed port. What it hands back is the track's own totals, as before a restart, since the flow that takes the stream back (and the flow of a new key) has not watched the source meanwhile. The flow that takes a stream back has the totals **before it forwards anything** (before an awaiting flow is resolved on the SDES bridge, before the key is in place on the DTLS bridge), so no report can leave as its source's first; one that sends under fresh SSRCs takes none |
| report block SSRC_n | back to the SSRC the original sender uses |
| report block extended highest sequence number | minus the **extended** offset (32 bits): a hold continuation that maps 50000 to 1000 is -49000, so the receiver's 1001 returns as 50001 and the cycle count stays right (RFC 3550 §6.4.1, Appendix A.1). A stream position carries its cycle (`StreamPosition::cycles`) through the seal, the hold and the resume, so a receiver that wrapped during a hold (resuming at extended 66536 while the source resumes at 50000) still returns 50001 for its 66537, not 115537; a restart, a re-key and a resync carry on from the sender's own cycle, not cycle 0 |
| fraction/cumulative lost, jitter, LSR, DLSR | the receiver's own measurements, untouched |
| NACK media SSRC, packet ids (RFC 4585 §6.2.1) | back to the sender's SSRC and sequence numbers (16 bits, modulo); the bitmask is relative and stays. The FCI is at least one whole 4-octet entry |
| PLI (RFC 4585 §6.3.1), FIR (RFC 5104 §4.3.1) | sender and media SSRC; FIR's FCI SSRC (the header's media SSRC is 0 and stays). A PLI has no FCI and a FIR at least one whole 8-octet entry (§4.3.1.1) |
| REMB (draft-alvestrand-rmcat-remb) | the sender SSRC and the SSRC list (the streams it estimates for); the bitrate is not a number of the stream's |
| APP (RFC 3550 §6.7) | the sender SSRC/CSRC; the name and data are the application's |
| XR, other feedback formats (TMMBR, transport-wide feedback), unknown types | **cut out whole** from a compound of a flow that renumbers, counted per packet, and the rest goes on translated: a translator may omit what it cannot translate (RFC 3550 §7.2), a packet that is not sent puts no untranslated SSRC or number on the wire, and withholding the whole compound instead would blind a peer that carries an extended report or transport-wide feedback in every compound. The packets that stay keep their order and structure, and their Sender Reports are committed as usual; a compound left with nothing is withheld. A flow that renumbers nothing passes everything unchanged |

Padding is honoured (RFC 3550 §6.4.1): the P bit is allowed on the last packet of a compound only
(§6.1), its count is at least 1, **a multiple of 4**, and fits the packet, and the padding is never read
as content, so a report block cannot hide in it.

**Known limits of the Sender Report totals.** Each needs a narrow sequence of events:

- **A new association on a held leg.** A DTLS association registered while the leg is held (RFC 8842
  §3.1) adopts the totals of the flow it replaces, which were sealed at the hold: it does not see what the
  decoding actor relayed since. The flow that carried the plain peer's stream toward the DTLS peer is
  removed at the hold, so that stream adopts nothing; the flow toward the plain party is kept sealed and
  adopts.
- **An old report after a restart of the numbering alone.** The NTP order looks at the counts, not at
  the epoch. On a guarded flow whose stream restarted its sequence numbering but not its counts, a
  report of the old numbering delayed past the three reports that follow the restart, and past a
  confirmed report of the new numbering, is sent with the new timestamp offset.
- **A late report, then a restart.** While no order is enforced (no base, no restart seen), a delayed
  older report becomes the newest one the record knows. If the source's counts then restart and the new
  count lands between that report's count and the highest total relayed, it is not read as a decrease
  and is relayed as sent, below that total.
- **A sender whose wallclock steps back.** While the order is enforced (the three reports after a
  restart or an adoption on release, new key, new association or re-attach, and for as long as a base
  exists; the hand-over from bridge to actor at a hold arms it only when a base exists), a step back in the sender's NTP
  clock withholds its Sender Reports until the clock passes the newest one relayed (RFC 3550 §7.2). By
  design: a report cannot be told from a delayed one.
- **A zero-NTP report placed by arrival.** On a flow with no epoch a report without an NTP timestamp is
  placed by arrival. Inside the three reports after a restart, a delayed one of the old series with a
  lower count is read as a second restart, so the totals can run ahead once. They never run backwards.

**A compound the translator cannot be sure of is withheld whole.** After a hold release the flow
knows the stream will be renumbered but not by how much until the stream's first packet arrives (the
stream is *pending*), and other streams have a mapping the flow cannot vouch for (below). If any field
of a compound cannot be translated with certainty, **nothing** of the compound is sent and it is counted
once (`EgressTrack::rtcp_withheld`, plus `rtcp_conflicts` when two flows disagreed): no report block is
dropped, no Sender Report is turned into a Receiver Report, no SDES chunk or BYE source is cut out. RFC
3550 §7.2 lets a translator omit what it cannot translate and §6.2 makes RTCP periodic, so the next
compound carries what this one would have; a receiver never reads half a compound (a first packet that
is no report, a report missing the block that made it consistent), and the translator keeps no
partial-compound logic. The translation runs on the datagram between SRTCP unprotect and protect
(RFC 3711 §3.4), without allocating, and **the flow's state moves only after the compound has been
translated and has been sent**: the sender counts and the epoch confirmation of a withheld compound,
or of one whose send failed, are not committed. A packet the translation cuts out (XR, an unknown type) is
cut from the datagram itself, never left in the buffer (the withholding of a whole compound is for
the fields of the packets that are kept), and a stream the flow gave up is given up
whole, so nothing of it is left to translate by. Counts settled for a restart or a withheld Sender Report
take the full path, so what is committed is what went out, and an unsettled cycle settles from both
extended numberings, so a wrap between them cannot add a cycle. A pending stream's fields that are only an SSRC (a BYE, an SDES chunk, a PLI or FIR, a
report of the other party) need no numbering and are translated as usual; its sender info, a block
about it and a NACK naming it withhold the compound. Nothing but the SSRC's own first RTP packet ends
the pending state: it also guards the SRTP index of the stream (RFC 3711 §3.3.1), so it must not lapse
on a timer.

**Streams a flow cannot vouch for withhold the compound.** A flow that renames the SSRCs it carries
(a fresh SSRC after a lost stream position) and meets a reference it has no record of (the stream was
given up for another, or is another flow's) withholds the compound instead of forwarding a name its
sender never used. A flow keeps a record of eight streams; a ninth gives one up, whole
(`EgressTrack::evictions`, also logged; see "One record per stream" below). Where
two flows of a bundled leg both claim an SSRC and disagree (a mapping against a mapping that differs,
against a flow that carries the stream unrenumbered, or against one that has not fixed it yet) it is a
conflict: a flow that renumbers nothing is still asked, so its claim is heard.

A guarded flow (one feeding an SRTP leg) records the sender counts of **every** Sender Report it
relays, renumbering or not, so the totals a source had sent before its first restart are known when the
restart comes and the receiver of the carried-on SSRC never sees them run backwards.

The translator keeps the structure that arrives and does not require a CNAME or a first report: WebRTC peers negotiate reduced-size RTCP (RFC 5506 §3), and send packets of one feedback message (a NACK or a PLI) on their own (RFC 4585 §3.1), so a compound check beyond the structure it reads (below) would drop traffic that is valid there.

A compound that is not well formed (RFC 3550 §6.1: version, lengths, padding, SDES items, feedback
FCI lengths) is **dropped** (logged at `debug`) on a flow that renumbers, not relayed: forwarding it as it came would present the sender's
numbering as the relayed stream's. Flows that renumber nothing never validate or copy; the check is
two uncontended reads. The telemetry tap, X3 and the plaintext taps see the RTCP as the sender sent it.

What is not translated, and why: the decoding media actor re-originates RTP under its own SSRC,
sequence and clock (a mixer in RFC 3550 §7.3, not a constant offset), so its relayed reports keep only
the existing sender-SSRC rewrite; conference and forward rooms generate their own RTCP. A bundled video
stream is not renumbered toward a plain peer, so only the way back of its RTCP is translated. A
stream of a flow that never forwarded it before starts in cycle 0 of the sender's own numbering.

**One record per stream.** Everything a flow knows of a stream is **one record**, keyed by the SSRC
its source sends it under (`egress_track/streams.rs`): the high-water mark of what the flow sent of it,
the epoch a guarded flow numbers it by (offsets, extended offset, whether its cycle is known), the
position it resumes from and the offset a hand-over fixed, and the totals its Sender Reports have shown
the receiver. The records are one fixed table of eight, and a stream is given up **as a unit**: there
is no second table that could still hold an epoch, a forwarded mark or a count of a stream the first
gave up, so two views of one stream cannot disagree, and the translation reads either the whole stream
or nothing. A ninth stream gives up the one whose numbering matters least: never the stream a successor
continues (the one that advanced last) or the one the flow itself continues from a previous owner, a
stream relayed as it is before one the flow renumbered, the least recently seen before the others. A
Sender Report never gives a stream up: a reporting source with no record takes a free one or is
withheld.

A stream given up while its RTCP depended on the record (it was relayed under another SSRC or other
numbers, its cycle or its next numbering was not known, or its counts were being carried) leaves a
**tombstone** in one
bounded ring of eight, keyed by the same SSRC. Whatever names it afterwards, by identity or by
reference, withholds the compound, and its Sender Reports are withheld (their totals went with the
record). The tombstone keeps what the receiver still holds of the stream: the last packet the flow sent
of it and those totals. When its RTP returns it is followed anew, placed against that last packet (so
it carries on in the cycle the receiver counts in, or is withheld when it stands too far from it to
tell), the tombstone is removed and the totals are handed back, read as after a restart, so the
receiver's counts still never run backwards. A stream
relayed exactly as its source sent it, with no counts carried, leaves none: nothing that names it needs
translating, so a flow that renumbers nothing and records no counts (one that does not feed an SRTP
leg) stays on its fast path however many streams it sees. Everything is fixed arrays under the flow's
one lock; nothing allocates.

When the ring of tombstones itself overflows (a ninth overwrites an older one, counted in
`evictions`), a source the flow has no record of may be one it gave up and forgot. From then on, for
the life of the flow: **every reference** (a report block, a feedback target) to a source it has no
record of withholds the compound; on a flow that **masks** its SSRCs so does every **identity** (the
reporter of an RR, an SDES chunk, a BYE source, a feedback sender) it has no record of, since it could
be the original SSRC of a stream the receiver only knows by its relayed name; and a Sender Report of a
source it has no record of is withheld, since totals it once relayed for that source may be lost. On a
flow that does not mask, an identity is its own and passes. Nothing resets this: a new association of
the peer does not bring back what the flow forgot.

A stream whose RTP arrives after that with **no tombstone** gets a record, and its RTP is relayed, but
the flow cannot tell it from one it carried and forgot: the receiver may hold it in a cycle, and have
been shown totals, the flow no longer has. The record is marked, and for the life of the flow whatever
needs the stream's cycle is withheld and so are its Sender Reports. It does **not** settle after eight
packets in order: the record it would settle against began at the return, in a cycle that was a guess
(a stream last sent at extended 65541 that returns five packets on is 65546 to its receiver and 10 to
the flow, however long it then runs). The claim that overwrites the first tombstone is itself not
marked: until that moment a stream with no tombstone was provably never given up. Given up again, the
mark goes into the tombstone and comes back with it.

The mark is read where the flow follows the numbering of what it carries (a guarded flow). A flow that
is not guarded moves no sequence number, timestamp or count: all it can do is rename, by one mask for
every stream, so a returning stream has the name it had and its source's own numbers, and what names
it is translated exactly (a source the flow has **no record** of is still withheld there, above).

**Withhold when unsure.** The translator never forwards a guess and never forwards raw numbers a
receiver would misread; where it cannot be sure it withholds the whole compound and counts it once.
Unsure means: a report that cannot be placed in an epoch (not strictly newer by NTP in serial order,
a clock step, a zero-NTP one that does not fall in the epoch, or of the old epoch after a restart); a
stream whose **cycle** cannot be told (a resync, a rebuild after `forget_incoming`, or a return after
a gap of more than a quarter of the sequence space of the flow's record, or with no record: the low 16
bits are exact but the cycle would be a guess) until the stream has run **eight consecutive packets in
order** (the receiver's own sequence tracking has re-synchronised by then, RFC 3550 Appendix A.1
`MIN_SEQUENTIAL`, and the flow's record of what it sent has followed it) and the record pins the cycle, whatever field names it, even a BYE, since the mapping that
would rename it is not certain either; two flows that disagree on an SSRC; a source that was **given
up** or may have been (above); a stream that **returned with no tombstone after one was
overwritten** (below); a compound with more Sender Reports than are decided (each is decided as the
occurrence it is, in order, never by what an identical report earlier in the compound got); and, on a flow
that masks, a stream the flow follows but has not sent a packet of yet (the receiver knows no name
for it, and its own SSRC is not one a masking flow shows).

After `forget_incoming` (the peer's new association) a stream's record keeps the numbering of **what
was sent**: a receiver's report block, NACK or other reference to it is still translated by it, never
passed through raw. How the source numbers the stream **from here** is not known until its next packet,
which is followed anew, so until then its Sender Report is withheld (its RTP timestamp is in a
numbering no packet has shown, and no report of it can be placed in an epoch); what only names the
source passes on a flow that renames nothing, and is withheld on one that masks. A compound that is
not well formed (RFC 3550 §6.1) is dropped while any stream is in that state, since its Sender Reports
are not read and one could be that stream's.

An epoch counts in the numbering **before** the hand-over offset of the same stream, which is added on
top of it for the RTP and for the RTCP alike. Wherever an epoch is placed against what was sent (a
stream followed anew, a resync from the sender's position, a cycle settling), the forwarded record and
the sender's position are read less that offset, so a continuation and any wrap it crossed are counted
once (RFC 3550 Appendix A.1). A cycle-only continuation (the previous owner's
cycle differs, the low 16 bits do not) is a renumbering, and a re-keyed flow keeps the cycle it had
reached without a rewrite.

### Layer 5d-ii — Holding a crypto-bridged call in the decoding actor, and releasing it

> **Status (landed — `PromotionReason::WsSplit`, no control verb yet):** a call on a crypto bridge
> (`Srtp`, `SrtpOfferer`, `SrtpTranscrypt`, `Dtls`, `DtlsOfferer`, `DtlsOffererTranscrypt`,
> `DtlsTranscrypt`, `DtlsBoth`; `DtlsBothMedia` is split where it is) can be moved at runtime into the
> decoding `MediaCall` actor and moved back, **with no re-INVITE and no rebuilt crypto state**. It is
> the foundation a split bridge (both legs to one stereo stream) stands on; this change adds no wire
> verb, only the engine's `hold_in_userspace(WsSplit, Processing)` and `release_userspace_hold`.
> Code: `engine/promote/secure_hold.rs`, `engine/promote/dtls_both_hold.rs`, `srtp_bridge/hold.rs`,
> `dtls_bridge/hold.rs`, `dtls_bridge/both_hold.rs`, `media_pipeline/secure_hold.rs`,
> `egress_track.rs`.

A bridge relays ciphertext it never decodes, so nothing that needs the audio can attach to such a call.
Holding moves the two legs' media into an actor that decodes it. What changes owner, and what must not:

- **Keying is read per party.** The hold, the release, the rebuild after a failed re-offer and a
  conference seat read how each party is keyed (none, SDES, or a DTLS association on its own leg)
  from one table (`engine/promote/party_keying.rs`), never from "is the DTLS party A?". Each DTLS
  party's leg is handed to the actor for that party alone (`KeyedParty::Caller` for A,
  `KeyedParty::Callee` for B; `engine/promote/held_parties.rs`), a rebuilt actor takes back every
  party's retained leg rather than a new one, and a re-handshake is judged per party against that
  party's own association and the certificate its own peer presents (RFC 8842 §3.1). A call keyed by
  DTLS on both legs (`DtlsBothMedia`) is the actor from the start: a split and a seat take it as it
  is, and both associations stay on their own endpoints.
- **Two associations, held together** (`DtlsBoth`, `held_twin` = `DtlsBothMedia`). The hold checks
  that both legs relay toward each other and both handshakes have keyed, registers the gated actor,
  then seals both relaying flows (their positions are final) and moves each association's
  `SecureLeg` out of its slot into the actor for its own party; both flows become pipeline flows and
  both legs are retained for a renegotiation. Neither association restarts (RFC 8842 §5.5). Release
  stops the actor and turns both pipeline flows back into relaying ones around the same two legs,
  each opening what its own peer sends and sealing it under the other's association, each stream
  continuing from the actor's last packet toward that party under a guarded track (RFC 3711 §3.3.1,
  RFC 3550 §7.1). The reply latch of each leg not managed by ICE (`dtls_bridge/latch.rs`) travels
  with its leg: the hold hands the actor what the bridge's latch learned (`IngressLatch::carry`), so
  a second stream that authenticates and sends first while held is refused as the bridge would
  refuse it, and the release gives the bridge's latch what the actor learned
  (`IngressLatch::resume`), a stream it latched or a rebind it followed (RFC 3550 §8), with its
  source adopted and the reply on it at once, so a repeated answer before the next datagram keeps
  them. A renegotiation answered while held re-decides the held leg's bridge latch as a relaying
  leg's would be (`DtlsBridge::relatch`): a leg that drops ICE gets one, and a leg that moved starts
  barred against the transport it left; a leg whose association the renegotiation replaced is
  registered with a fresh one (`register_for_pipeline`). So no leg without ICE comes back from a
  hold unlatched. A party a
  re-offer moves while held keeps its keys, so the rebuilt actor's latch starts barred against the
  transport it left (`SymmetricLatch::after_move`: the one it had latched, else the address it had
  signalled), for the bar's window from the move (layer 3, "superseded"), a bar carried in from the
  bridge keeping the deadline the bridge set; and a seat takes the party's latch with its leg (`SeatActivation::latch`), kept across
  a `conference_leave` for a later seat of the same leg (`CallSeat::latch`). The actor opens on the second party's key, never the first: each
  direction faces both parties, and each key arrives on its own control after the resume
  (`MediaCall::gated_for_held_keys`, RFC 5764 §4.2). Only live
  taps change hands either way: a recording or tee stopped while held is not handed back
  (`PlainTaps::live`). A re-offer answered while held rebuilds the media twin from the carry with both
  retained legs; a hold is not a renegotiation, so it never trips
  `secure-dtls-both-renegotiation-unsupported`, and a re-offer after the release is answered on the
  bridge again.

| What | On hold | On release |
|---|---|---|
| The `SecureLeg`s (master key, per-SSRC rollover, replay window, SRTCP index) | the **same objects** go to the actor (SDES: the bridge flows' shared handles; DTLS: the leg moves out of the relaying flow, the bridge keeping a retained copy for a renegotiation) | the same objects go back (`surrender` hands them over, the flows are rebuilt around them) |
| The DTLS association (handshake driver, retransmission answers, ICE destination watch) | never leaves the bridge; the secure flow becomes a *pipeline flow*, which keeps the RFC 7983 demux and hands media on still encrypted | the flow turns back into the relaying flow |
| Each party's egress RTP stream | the actor continues the **SSRC** the bridge was sending, with `sequence + 1` and a timestamp advanced by the elapsed clock in whole frames (RFC 3550 §5.1) | the rebuilt flow numbers the peer's stream so it continues the actor's, by a constant sequence/timestamp offset for the rest of the call |
| The taps a flow carried (X3, a tee's or a recording's plaintext tap) | the same senders move to the actor's direction | and back |

**A DTLS party bridged to an SDES one** (`DtlsOffererTranscrypt`, `DtlsTranscrypt`) is held the same
way, with both keyings moving together: the bridge's flows share the SDES party's leg
(`DtlsBridge::set_plain_leg`), and a hold takes it off the secure flow (`DtlsHeld::plain_leg`) and gives
**that object** to the actor as the party's leg, beside the DTLS key (`with_far_secure_leg` for a DTLS
caller, `with_near_secure_leg` for a DTLS callee), so master key, rollover, replay window and SRTCP
index of both parties carry on (RFC 3711 §3.3.1). The SDES party's own RTCP port, when it keeps one,
is relayed by the actor with SRTCP opened under that leg first. Release reads the leg back off the
actor before it stops and registers it on the rebuilt flows, ahead of the redirect like every other
release; a call whose actor holds no SDES leg to give back is refused before anything is registered. A
re-offer answered while held rebuilds the actor from the carried leg (the same object, so a replay is
still a replay), and a DTLS re-handshake releases the hold first, as for any DTLS bridge.
`attach_ws_split` and the prompt verbs ride this hold; the transcode twins (`DtlsOffererTranscryptMedia`,
`DtlsTranscryptMedia`) are actors already, so a split attaches to them directly. A **conference seat**
takes one party: the DTLS party's key moves to the room (the association stays on the bridge) and the
SDES party's leg is read off the bridge before its flows go, and the other party is released with its
keying, as on every other bridge kind.

**Why continuity, and not a new SSRC.** On an SRTP leg the receiver estimates the rollover counter
from the sequence numbers of one SSRC (RFC 3711 §3.3.1). Continuing the SSRC with a contiguous sequence
keeps that estimate right; a restarted sequence under the same SSRC would make every packet past it
fail authentication at the receiver. A *different* SSRC is legitimate (RFC 3550 §8.2) and is what the
plain `Passthrough` relay does, because a kernel `Forward` cannot renumber a stream: its actor sends
under a fresh SSRC and the release returns the carrier's own, verbatim. The bridge flows record the
position of what they forward (`EgressTrack`: one short mutex per packet, no allocation, proven by
`tests/egress_track_zero_alloc.rs`) and are **sealed** when the hold takes them: a packet a flow had
already begun forwarding is either recorded (and so included in the position the actor continues from)
or refused, never sent twice. The offset applies only to the SSRC the actor was sending; any other SSRC
is a new source and numbers itself.

**No handler-less window (§4 layer 2), in either direction.** On hold the actor is registered **first**,
inert (both directions gated until it has the final stream position, so it cannot emit under the
wrong SSRC), and only then do the flows let go. On release it is mirrored: the bridge's flows are
registered **first**, refusing everything (`EgressTrack::awaiting`) until they know where each stream
stands; the dispatcher checks the bridge before the media registry, so the endpoints are never
ownerless. Only then is the actor stopped, its final positions, gates, destinations and taps read, and
the flows told, which starts them. If the actor cannot report (a wedged mailbox), the flows start under a
**fresh random SSRC** per peer stream (peer sequence and timestamp kept) rather than leave the call
without a media path: the actor sends on a clock of its own, so under the old SSRC it may be past the
peer's numbering and resuming that numbering could reuse an SRTP index. A new SSRC is a new SRTP
context at ROC 0 on both ends (RFC 3711 §3.2.1, §3.3.1) and a legitimate change (RFC 3550 §8.2). A DTLS key is taken out of its shared handle by swapping, never by unwrapping the
`Arc`, so a straggling holder cannot make the release fail.

**No index is ever used twice (RFC 3711 §3.3.1, §9.1) — by construction.** The sender context of every
`SecureLeg` (`siphon-rtp-srtp`) keeps, per SSRC, the highest index it sent and a 64-wide bitmap below
it (the §3.3.2 replay list applied outbound), and `protect` refuses with `SrtpError::IndexReused`
anything already sent or older than the window; a reordered packet whose index was never sent still
goes. It also refuses (`SequenceJump`, nothing recorded) a sequence number that a receiver would place
in a rollover that never was: at rollover counter 0 an estimate below 0 would wrap to 2^32-1 and anchor
the window there for good. It is one fixed-size record per SSRC (allocated when the SSRC first
appears), it lives in the one leg every owner shares, and so it survives hold, release and re-offer
without anyone cooperating. A re-offer that changes only the peer's key keeps the leg and its send
window (`SecureLeg::rekey` replaces only the side whose key changed, carrying that side's counters). The
SRTCP index never wraps either: used up (2^31), `protect` refuses (`IndexExhausted`) until a new key
(§3.4, §9.2). Refusals are counted (`SecureLeg::reuse_refusals`) and logged at `error!` with their
context. It is the safety net, never the way a stream is meant to behave: **a refusal must not become
an outage**, so each flow that feeds an SRTP leg also numbers its stream correctly.

- A flow records the **high-water** mark of each of its eight streams in the stream's one record,
  committed only once the packet was protected (a refused packet leaves no mark; a ninth stream gives
  up a whole record, the least recently seen of those whose numbering matters least), keeps the position
  it was to resume until **its own** SSRC shows up, and after a release refuses any packet of the
  continued SSRC from before the first it took over.
- A **discontinuity** in what a plain peer sends (its sequence jumps back beyond reordering, or forward
  by half the space or more, which a receiver reads as a jump back: a restart after a re-INVITE to
  another media server, an SSRC reused after a gap) is renumbered: the flow carries on from its own
  high-water mark + 1 with a timestamp moved on by the quiet in whole frames, for that stream epoch. A
  translator may renumber a stream (RFC 3550 §7.1, §8.2). Normal loss and reordering keep the peer's
  numbering verbatim, and the no-discontinuity path allocates nothing.
- The record and the offset follow the flow across a re-registration for as long as its key is
  unchanged.
- **The SRTP sender is the authority on where a stream stands.** A stream the flow is not following
  (its record given up, a restart renumbered earlier, a leg restored with its window closed) whose first
  packet is at or below what the leg has sent under that SSRC is renumbered from the leg's position at
  once, not from the peer's numbering, so a peer resuming below a restored mark is heard immediately; streams the flow renumbered are the last to be given up; and a packet
  the sender refuses as a reused index or an unplaceable jump, far from where it stands, renumbers the
  stream from the sender's position (a duplicate inside the send window is the window's to refuse).
  The timestamp step is learned only from consecutive packets less than a second apart and may change
  by a few frames at a time, so a suppressed silence is never mistaken for a frame.
- **A renegotiation that repeats a key keeps the live leg** (a key is its master key and salt: an MKI
  that alone changes only changes the MKI emitted; SDES audio, video, text, a decoded
  call's re-answer): only a side whose key changed is re-keyed, in place, so the send window survives.
  A leg that has to be rebuilt (an HA restore, a seat whose leg is still shared) closes every index at
  or below the restored mark, so nothing sent before may be sent again under the same key (RFC 3711
  §9.1).
- A NACK is answered with **the datagram that was sent**, from a bounded, preallocated per-receiver
  history keyed on the packet's extended index (rollover and sequence number, RFC 3711 §3.3.1)
  (RFC 4585 §6.2.1); a packet that has left it is not answered, and the history is emptied when the
  seat's key is replaced. The sender never encrypts a second time at an index it has used.

**The latch is carried, so a stranger does not win a race (RTPBleed).** On a symmetric plain leg
(`SourceFilter::Any`, no ICE) the learned source and SSRC are all that keep a stranger from becoming the
reply destination. The latch of each party's ingress moves with the call, bridge flow to actor on
hold, actor to bridge flow on release and actor to replacement on a re-offer carry. A bridge flow that
is registered awaiting its stream forwards nothing and learns nothing (checked before the latch), and
the actor starts gated, so no first-packet race exists in a hand-over. A latch is carried only while the
address the peer signalled is the same: a re-offer that moves the peer starts from the gate its new SDP
draws, as any re-offer does, so the moved peer is served and nothing is opened. Proven by
`a_stranger_who_sends_first_after_a_hold_or_a_release_meets_the_established_latch`.

**RTPBleed.** The actor re-enforces exactly the gate the flow carried (the signalled source, or open on
an ICE leg whose gate the datapath's layer 4 owns, narrowed to the selected pair by `IceSelected`), and
latches symmetrically only on an authenticated packet. A stranger is dropped while held as it is on the
bridge (`secure_hold::*` tests send a valid-looking packet of another SSRC from another address while
held). Packets that arrive before the actor is keyed are dropped, never decoded as plaintext.

**Re-offer while held.** The answer keeps the actor's kind (`settle_held_pipeline`), so it rebuilds
the *actor* the way every transcoding call's re-answer does, but the old actor is **stopped first**
(`carry_held_actor`, right before the install) and its live `SecureLeg`s, final stream positions,
taps and plain-RTCP route go to the replacement: the same SDES leg objects when the keys did not
change (a new key gets a new leg that carries the old counters), the DTLS leg re-keying the replacement
from the bridge's retained handle. Snapshotting counters off a running actor and rebuilding would let
two contexts under one key number the same SRTCP index, and would restart the replay window. An install
that fails restores the old actor from what it left (`restore_held_actor`). A DTLS re-handshake (a
changed peer certificate, RFC 8842 §3.1) cannot be kept: the hold is released first, back onto the
bridge, and the answer then installs the new association the ordinary way, so there is never a
half-keyed leg. The release returns `HeldAnswer::ReleasedForRekey`, which a later change turns into an
event.

**Refusals.** `ws-split-seated`, `ws-split-answer-local`, `ws-split-already-bridged` (a WebSocket
takeover or a hold already on the call) and `ws-split-not-answered`; a DTLS leg that is not keyed yet,
or that carries bundled video (RFC 8843), is refused with its reason rather than half-moved. A
plain peer's separate RTCP port on a DTLS leg is carried while held: its RTCP goes out as SRTCP on the leg's key, and the DTLS peer's decrypted RTCP goes to that port. A re-offer takes that routing from its new answer, so a plain peer that moved its RTCP port is followed.


### Layer 5d-iii — The split bridge: two parties and a bot, nothing between them

`attach_ws_split` holds a call in the decoding actor (5d-ii) and plays each party a bot instead of
the other party. A call already on the actor (a transcode, `DtlsMedia`, or `DtlsBothMedia` with an
association on each leg) is split where it is; each DTLS association stays on its own leg and keeps
keying its own party. What it adds to the media path is an *isolation*, and the rule is that it fails
closed:

- **Isolation is a property of the direction, set before the direction is fed.** An isolated
  direction still goes through every ingress check (source gate, reply latch, SRTP authentication,
  replay window) and still decodes, which is what feeds the uplink to the bot, the recordings and
  the interception taps, but what it decoded is never encoded toward the other party
  (RFC 3550 §5.1: the party's egress stream is the engine's own, so nothing of the other party's
  audio is in it). DTMF telephone-events are detected and reported and not relayed.
- **A replacement actor starts isolated.** A re-offer, a promotion or a rebuild registers a new
  actor for the call; `MediaRegistry::mark_split` makes `register` begin every actor registered for
  a split call isolated and silent, before it takes a packet, and the split's queues are attached
  afterwards. There is no interval in which one party's audio reaches the other because the
  actor that carried the isolation was replaced.
- **Interception follows the wires.** The target's own voice is still the ingress tap (taken after
  the gate and the SRTP authentication, so a refused packet is never delivered). What the target
  *hears* is no longer the other party's ingress, which is isolated, so the `to_target` stream comes
  from the egress of the direction facing the target, on the plaintext just sent and only once the
  datagram is really going out. The switch rides the same per-direction state as the isolation, read
  by one actor at both tap sites, so a packet reaches the interception from exactly one of the two
  and the other party's original voice is never delivered as what the target heard.
- **The gate does not move.** The bot is not a media source: it has no flow, no endpoint and no
  address on the datapath, only a WebSocket the engine dialled. A stranger is refused by the same
  gate and latch as on a held call (layers 1 to 3; no RTPbleed: a split never latches to whatever
  sends first), and a stranger's packet reaches neither the other party nor the bot.
- **The playout is the engine's own egress.** What the bot sends is rendered on the actor's tick as
  the direction's egress stream, protected by the leg's own SRTP context (the sender refuses an
  `(SSRC, index)` it already sent, RFC 3711 §9.1), so a secure leg stays secure and the receiver
  sees one SSRC with contiguous sequence numbers across attach and detach.
- **Nothing but a detach lifts it, once the attach has succeeded.** Until then a refused or failed
  attach puts the previous path back (and, if the actor does not answer the undo, leaves the call
  isolated for a detach to clean up). After it, a bot that goes away, a re-offer the split cannot be
  re-attached to, a failure, a failover and a delete all leave the parties apart. The end is
  reported once (`ws_split_ended`) and the controller detaches; the engine never reconnects two
  people who were relying on an intermediary. A detach is confirmed by the actor before anything
  changes, and one the engine gave up on is never applied late: the split's generation moves on
  first, and the actor ignores a control issued under an earlier one.
- **A checkpoint carries it.** A snapshot of a split call has its own version and a
  `split_isolated` flag, and restores only onto the decoding actor, registered isolated and silent
  (an actor registered for a marked call always starts so); a standby that does not know splits
  refuses the version rather than reconnect the parties.
- **A delete lifts nothing.** The transport and the registry entry go; the actor keeps the parties
  apart until it stops, however long recordings and interception take to finish, and the mark is
  cleared once it has, so the call-id can be used again.
- **A DTLS re-handshake is refused while split.** A new certificate is a new association the actor
  does not have, and releasing the hold would put it on a bridge that relays one party to the
  other (RFC 8842 §3.1), so the answer fails and the call keeps its association and isolation.

### Layer 5d-iv — A takeover of one party inside the actor

`attach_ws_bridge` on a call whose media runs (or can be held) in the decoding actor, an SDES or DTLS
crypto bridge, an ICE leg or a transcode, takes over **one party**, the offerer by default or the answerer (`party`), with no leg moving. The
rules are the split's (5d-iii) with one party and one bot, and they hold with the parties swapped:
every statement below about "the taken party" and "the parked party" is about whichever the request
named. Naming the answerer takes the actor path on every call (the registry relay path moves leg A
only), so no request that names a party is ever served by taking the other one; a request naming
the other party than a running takeover is `ws-takeover-party-mismatch`, and the answerer of a call
with none is `ws-takeover-no-answerer`. The taken party's own ingress fork and playout are on its
direction, the parked party's direction is isolated and clocked with its own SSRC, sequence and
SRTP context, and a tee's or recording's channel that carried the other party's voice carries the
bot (the second channel for the offerer, the first for the answerer):

- **Same isolation, same fail-closed rule.** The takeover marks the call (`mark_split`), so a
  replacement actor registered by a re-offer, a promotion or a rebuild starts isolated and silent
  before it takes a packet. The taken party's ingress still passes every check (source gate, reply
  latch, SRTP authentication, replay window, RFC 3711 §3.3.2) and is decoded into the bot's uplink,
  and nothing of it is encoded toward the other party.
- **The parked party keeps its stream.** On a call already on a decoding actor or a crypto bridge,
  each tick it is sent digital silence on its own SSRC with contiguous sequence numbers and
  timestamps (RFC 3550 §5.1), sealed under its own SRTP context, so the rollover counter and the
  replay window carry on (RFC 3711 §3.3.1, §9.1) and a detach resumes the same stream with no
  discontinuity. A plain-RTP relay behind ICE has no stream of its own to continue: promoting it
  into the actor starts the engine's own stream toward each party (a new SSRC, RFC 3550 §8.2), and the
  detach hands the relay back. Its source gate, latch and keys are untouched, so a stranger
  that raced the real sender is still dropped (no RTPbleed).
- **The bot gets what the taken party's ingress decoded, and nothing else.** Nothing of the parked
  party's audio is in the uplink; the taken party hears the bot and never the parked party.
- **No new keying.** A DTLS leg keeps its association (RFC 8842 §5.5, RFC 5764 §4.2) and is waited for
  up to five seconds if its handshake has not completed (`ws-takeover-dtls-pending`); an ICE leg keeps
  its selected pair and consent (RFC 8445 §7.3, §9.1.1). A DTLS re-handshake while taken over is
  refused (`ws-takeover-renegotiation`) rather than followed, because following it would have to
  release the hold and reconnect the parties.
- **The bot ending leaves the isolation in place.** A bot that hangs up gives a `ws_bridge_ended`
  and both parties hear silence until the controller detaches; the engine never reconnects them on
  its own. A re-offer that changes the taken party's rate also ends the stream and keeps the
  isolation, reported as `transport_error`: `detached` is the orderly end that says the direct
  path is back, and here it is not.
- **No text, no fax, no video.** A call with an RFC 4103 text stream, a T.38 stream or video is
  refused (`ws-takeover-text`, `ws-takeover-fax-passthrough`, `ws-takeover-bundled-video`): those
  streams are relayed between the parties by their own flows, which a takeover of the audio does not
  touch, so the parties would still reach each other.
- **A re-point is a detach and an attach.** `attach_ws_bridge` on a takeover of the actor is refused
  (`ws-takeover-already-bridged`); to move the call to another bot, detach and attach again, and the
  parties are reconnected between the two.
- **Refused, with nothing changed:** seated, already bridged or split, unanswered, bundled or
  separate video, and a call in echo-test mode (`ws-takeover-echo`: echo reflects each party to
  itself, a view the taken party cannot be given). A call a takeover holds is not checkpointed: a
  standby would reconnect the parties.
- **A plain-RTP ICE relay an interception holds stays in the actor.** Such a relay is promoted for
  the takeover and, after the detach, stays on the processing actor, on the engine's own stream toward
  each party (a new SSRC), exactly as after a split: the interception still needs the decode. The
  relay-only actor it replaces cannot be isolated and is not asked to be; the replacement registers
  already isolated. A non-ICE relay held only by an interception takes the registry path instead and
  returns to relay-only after the detach.
- **Teardown.** `detach_ws_bridge` confirms the isolation is gone on the actor (epoch-checked) before it
  unmarks the call and releases the hold, and `delete` drops the takeover with the call. An attach that a
  delete overtakes drops the bot's side and leaves no entry, shell or mark behind.
- **A held call is taken over, and its taps keep running.** A call a WebSocket tee, a decoded
  recording, a SIPREC fork, a pcap capture, a DTMF block or an interception holds goes the actor path
  (a plain relay among them: its relay-only actor is replaced by a decoding one, carrying every fork,
  tap and capture across). No tap is torn down or rebuilt, so there is no gap beyond a ptime, no second
  start or stop, one recording file, one SIPREC session and one capture file. What each carries while
  the party is taken is decided, not incidental:
  - **The "what the taken party hears" channel of a recording and of every tee** (a recording's
    `direction: both` second channel, a tee's callee channel, and the mono mix of either) carries the
    **bot**, what is played, instead of the parked party; the taken party's own channel stays its
    ingress. The parked party's voice is not on the channel that carries the bot while the party is taken; a recording with `direction: ingress` and the per-party files of `record_call` are each party's own ingress and carry it, and an egress-only recording under an answerer takeover records the taken answerer's voice toward the parked offerer (which is sent silence).
    On a plain relay or an actor a recording's egress tap is fed from the playout tick under the
    takeover's view, and a tee's callee fork is muted for the takeover and replaced by a sink on the
    same tick; on a crypto bridge the channel is a decoder fed from the bridge's plaintext copy,
    and the takeover swaps the parked party's copy for the same sink (`SplitAttach::with_heard`,
    labelled with the tap, the label also muting that tap's fork or plaintext copy). The swap
    happens in the actor, on the tick boundary, under the same epoch as the isolation, so a frame
    never reaches a channel from both views, and a detach swaps it back. Every tee of the call is
    swapped, however many (#667). A tee or recording started during the takeover gets the takeover
    view from its first frame. A tee writes a pending record (its label, mixer and rate) before it
    looks at the call's mark, and the takeover marks the call before it reads the pending records
    and the registered tees: each side writes before it reads, so at least one sees the other, and
    a sink given by both replaces by label instead of doubling. A tee only the takeover saw is
    muted by label from the moment its fork is added, in every isolation mode, so it never carries
    the parked party's voice even before the takeover's own attach lands; a sink adopted before
    that attach is not fed the parked party's voice either. Neither side holds the call's tee gate
    across the other, so a takeover or a re-offer answer never waits behind a tee dial. **Fails
    closed:** a tee whose view cannot be built or confirmed is refused. A recording started
    mid-takeover takes the same handshake as a tee, with its own pending record (its label,
    mixer, rate and layout): the recording writes the record before it looks at the call's mark,
    and the takeover marks the call before it reads the pending records, **pending first and
    then the registered recordings**, because a recording moves from pending to registered and the
    other order can see it in neither. A recording both sides saw is given the sink once (replaced
    by label). After the actor has applied the takeover's attach, every label the takeover gave a sink that the
    tee pass did not already judge, and that is no tee and no recording (pending or registered) any
    more, has its sink and view tag taken off again (the stand-up of a recording failed after the
    read), so a failed recording leaves nothing on the takeover; the same test reads the pending
    records first. One running at the detach keeps
    running with the normal view. A
    recording of `direction: ingress` records the other party's own voice throughout.
  - **Refused by name:** the first source of a multi-source tee carries what each source call
    received, one channel per call, with no "what the party hears" channel to give the bot to:
    `ws-takeover-multi-source-tee` (a later source is `ws-takeover-secondary-source`); a source of
    a multi-source recording is `ws-takeover-multi-source-recording`. The refusal is symmetric:
    a call a bot has taken over is refused as a source of either. A prompt, overlay or fetch in
    flight at the attach is `ws-takeover-prompt-playing` (a playing prompt is ticked before the
    split, so it would override the bot toward the taken party; a prompt started after the attach
    check is not defined). A call whose parties number a format differently is
    `ws-takeover-payload-type-map`. A prompt that finished earlier (the media hold) does not
    refuse.
  - **SIPREC** keeps each party's ingress on its own stream, and the recording session stays up
    (RFC 7866: the session carries one stream per participant, and neither is renegotiated). **pcap** records the wire as it is: the
    bot toward the taken party, the parked party's silence on its own stream toward the other.
    **X3** follows the wires. On a crypto bridge the capture and the plaintext copies are fed by the
    actor (ingress after authentication, egress before the receiver's encryption), so a capture
    does not notice a hold, **except** the RTCP of a bridge with a separate RTCP port (no
    rtcp-mux): the capture's feed of that flow is not carried onto the actor and is not re-armed
    when the bridge has the call back, so reports sent from the first hold on are not in the file
    (the pre-hold ones are, both hops; RTP and muxed RTCP are unaffected).
  - **DTMF:** the taken party's RFC 4733 events go to the bot (`MediaSink::on_dtmf`); the parked
    party's DTMF-hold or forwarding policy is unchanged, and a block is carried as it was.
  - **A re-offer** during the takeover keeps the taps and the takeover (the DTLS, rate and isolation
    rules above). The takeover's view is on the call's mark with the labels that stand for the
    parked party's voice, so the replacement actor registers isolated **with the takeover's
    view** (egress taps fed what is played, those labels muted) and the parked party's voice
    never reaches a tee or recording channel between the registration and the re-sent attach,
    nor after a re-offer that changes the taken party's rate, which ends the stream and leaves
    both parties isolated, the channel silent, until the detach.
  - **The attach is epoch-checked** like the detach: an attach the engine gave up on (it started a
    new generation) and the actor applies late is ignored, so it cannot isolate a call whose
    controller was told it is not.
  - **After the detach**, a plain relay that only relay-only holds still hold (an interception, a
    recording, a tee, a pcap capture, a SIPREC fork, a DTMF block) is rebuilt as a relay-only actor:
    verbatim forward, the peer's own SSRC, RTCP end to end, the taps carried across. An
    interception never changes what a party receives, so the call is what it would be without the
    warrant (ETSI TS 103 221-2 §5.2); it goes back to the kernel relay when the last hold goes. A
    call that was a transcoding call stays on the decoding actor, which is what it was. A
    **crypto-bridged** call (SDES, DTLS) goes back to its bridge: an interception or a pcap
    capture on it is carried by the bridge itself, so those holds do not keep it on the decoding
    actor, and their taps are re-installed on the bridge's endpoints. The bridge relays each peer's
    own stream, so the warrant changes nothing a party receives. Any other hold (a recording a
    takeover started on the actor, say) keeps the call on the actor until it ends.
    **One release at a time.** A release of a held call marks the hold while it awaits the actor
    (cleared on every exit, a dropped future included); a second entry (a `detach_ws_bridge`
    racing a `detach_x3`) does nothing and reports that one is under way, and any answer
    arriving meanwhile (a re-handshake or not) is refused (`secure-release-in-progress`, retry)
    instead of installing over the bridge being handed back. The check narrows the window but does
    not close it: an answer that read the hold just before the release marked it is not refused. **A failed release keeps the holds**: the interception and
    capture holds the release was entered for stay recorded while the call is still held, so a
    later release or a re-offer finds them; once the call is back on its bridge, whatever the
    release reported, the interception and the capture are carried onto it. **Lock order:** the
    interception lock is taken before the capture lock, never the reverse; the capture paths drop
    their reasons under their lock but demote after dropping it (a demotion can carry the
    interceptions), and the demotion re-reads the call's reasons, so a capture begun meanwhile
    keeps the call held. The reasons put back after a failed release are only those still wanted:
    an interception that ended, or a capture that stopped, meanwhile is not put back. A release
    entered from an interception detach can refuse a concurrent answer with the generic
    `secure-release-in-progress` (no interception is named); that happens only while another
    release of the call is under way, which after an earlier failed release a retry can be. An
    answer that would re-key the association while the release fails and leaves the call held is
    refused `secure-release-failed`: the new association is not installed, and nothing more is
    promised, because a release can fail after the actor has surrendered its streams. A
    `start_capture` that races a release can fail loudly with "media actor unavailable" and is
    retried by the controller.
  - **A prompt toward the parked party** (`play_media`, `play_dtmf`) is ticked ahead of the isolation's
    silence on the parked party's own egress, so it rides the same SSRC, sequence and timestamp
    clock and is sealed under the same SRTP context (RFC 3550 §5.1, RFC 3711 §3.3.1, §9.1): no new
    stream, no key or index moved, nothing the gate or latch decide changes (no RTPbleed
    surface). The isolation is untouched, so the prompt reaches only the parked party: not the
    taken party, not the bot, not an uplink or recording channel of the taken party's view. The
    parked direction's decode still runs while a prompt plays, because it feeds the forks (the
    other party's own ingress), so the bot, a tee and a recording keep hearing it. A prompt named
    at the **taken** party is refused (`play-media-party-taken-over`, `play-dtmf-party-taken-over`):
    an injection is ticked before the bot's playout and would replace the bot. **The detach stops
    every prompt first**, in the same actor step, under the same epoch, that lifts the isolation
    (`MediaCall::end_split_ending_plays`): a stale detach stops nothing, an applied one reports each
    prompt `stopped` before the parties hear each other, so a prompt the controlling connection
    started does not leak into the reconnected call. The bot ending keeps the isolation (above) and therefore the prompts, until
    the detach. A re-offer that replaces the actor ends the prompts on the old one (`play_finished`
    `error`); a `delete` ends them with the actor.
  - **The last tap going** during a takeover leaves the call on the actor until the detach, which
    releases the holds once. A `delete` drains the tees, closes and finalises the recorder and
    drops the actor.
  - **SRTP:** a secure call keeps its SSRC, sequence numbers, rollover counter and SRTCP index
    through the attach and the detach (RFC 3711 §3.3.1, §3.3.2), and a tee's `start` frame opens the same stream throughout.

### Layer 5d-v — A bot joined into a call

`attach_ws_bridge` with `mode: join` or `whisper` adds a bot to an answered two-party call without
moving or isolating either party. It reuses the 5d-ii hold (`PromotionReason::WsJoin`): a plain relay
is promoted into the decoding actor, a crypto bridge hands its legs to it, and the source gate, the
secure latch, the SRTP/DTLS keys and ICE selection are the call's own and are not touched (RFC 3711
§3.3.1: the streams carry on; RFC 3550 §8.2 for the new stream a promoted plain relay starts).

- **Hearing.** The bot's audio is added to each hearer's egress (both parties, or only `whisper_to`)
  at that party's own rate. A party that is not a hearer never receives bot audio; its stream is the
  other party's voice decoded and re-encoded by the actor (a plain relay is promoted to decode, so
  it is not a verbatim copy). The bot hears one mono saturating sum of both parties' ingress, taken
  after the gate.
- **Refusals** come before any side effect (no dial, hold or fork): the takeover's own checks plus
  `ws-takeover-join-party`, `-mode-mismatch`, `-already-bridged` and `-join-profile`.
- **End.** A detach, a bot that closes, a transport error, a delete or a re-offer the stream cannot
  follow end the join once (one teardown, decided by the registry entry, which stays until the hold
  is released so a detach or an attach of the same call waits for it); the hold is released with no
  re-INVITE, a running pcap capture and interception are carried across the promotion and back, and
  the bot is sent `stop` (naming why: `detached`, `call_ended` or `transport_error`) and a WebSocket
  Close. An actor that does not confirm the bot off three times in a row is treated as wedged: the
  join ends from the engine's side (forks retired, hold released, one `ws_bridge_ended` with
  `transport_error`) so a stuck call cannot keep a bot and its queues for ever. A teardown of an
  earlier instance of a call id never takes the join of the call that replaced it.
- **Interception (X3)** delivers what the target hears, so the bot is on the intercepted stream like
  any other audio. An interception never changes the path a join takes or any refusal.
- **ICE.** A call with an ICE leg (ice-lite or full agent) is joined like any other: the leg's
  selected pair, nomination and consent freshness (RFC 7675) run on the engine's own endpoints, not on
  the media path the bot sits on, so a join neither delays nor skips them, and a consent failure ends
  the call and the join with it (`call_ended`). An ICE restart (RFC 8445 §9.1.1.1) is a re-offer: the
  answer re-installs the media path, the join is put on it again and the new credentials validate as
  they would with no bot. The gate that a check validates (Layer 4) is the one the join runs behind.
- **Hold (RFC 3264 §5.1, §8.4).** A party that declared `sendonly` or `inactive` is sent no bot: its
  direction gets no bed on the actor, and what the bot says meanwhile is dropped at the writer (the
  hold mutes that party's playout queue, so nothing waits in it and nothing plays, late, when the call
  resumes). The join stays. The parties' own streams are not changed by a join, so what a held call
  carried between them before is what it carries now. A `sendrecv` re-offer gives the bed back and
  unmutes the queue. A direction only changes with an offer and its answer, and the answer re-attaches
  the join, so the bed follows the negotiated direction with nothing polled. The taps follow whoever
  can still hear the bot: with the offerer held, a recording or tee of a join mirrors what the answerer
  hears (the bot on its heard channel); with nobody receiving there is no view and a tap carries plain
  ingress. A hold never ends the join, with or without a tap on the call.
- **HA.** A checkpoint of a joined call is never refused for the bot, and the record carries only a
  marker of the bot's mode (`ws_join`: `mode`, `whisper_to`), because the bot's connection is not
  replicable. The standby restores the parties on the decoding actor the call was held on, with no bot,
  the same source gate, latch and keys it restores any call with, and reports one `ws_bridge_ended`
  with reason `restored` and the mode. The active node's bot is not touched by the checkpoint and runs
  on until that node goes away (its transport ends with the process) or the controller detaches it; the
  controller attaches a bot to the restored call again if it wants one. Known limit: a checkpoint taken
  while the attach is still dialling (the join is `Attaching`, not yet live) carries no marker, so the
  standby restores the call without the bot and without the `restored` event.
- **Closing the bot's stream** (every bot stream: takeover, tee, split, join, standalone bridge,
  `answer_local` with `ws_uri`) follows RFC 6455 §7.1.1: the engine sends Close (§5.5.1) and waits for
  the bot's, at most one second, in a task of the stream's own. The engine never waits for it: a
  detach, a delete, a re-offer, the idle sweep and a consent failure answer and move on as soon as the
  end is reported, and the stream's task finishes (or is aborted at two seconds (the takeover shell) or three (the other streams)) in the background.
  `ws_*_ended` can therefore be out before the bot has answered the Close.

### Layer 5d-vi — A leg lent to another call's relay

`join_leg` puts a browser's keyed DTLS-SRTP leg (the **lender**, a single-leg call) into the relay of
a plain RTP, SDES or DTLS-SRTP call (the **host**), so the two parties talk with no new handshake. The relay's
actor owns both legs afterwards (single owner, as everywhere in this document); what changes is
only who owns them, never what each leg accepts.

- **Nothing is re-derived.** The source gate and the reply latch in force on each leg are taken from
  the actor that enforced them (the surrender) and installed on the relay before its first packet.
  The gate is never rebuilt from the signalled address: an ICE-selected pair stays the only pair
  accepted, and authentic SRTP from an address the browser merely signalled is dropped after the join
  as before it (RFC 8445 section 7.3, RFC 3550 section 8). The join never calls `renegotiate`, which
  would derive the gate again. A stranger racing either leg before, during or after the commit is
  relayed nowhere and latched nowhere; a leg with no destination drops, it never guesses.
- **The association stays.** The lent leg's DTLS flow keeps its association and retained key; only the
  media owner it keys and feeds changes (`retarget`), so the browser sees no handshake (RFC 8842
  section 5.5) and its SRTP replay window and rollover counter continue (RFC 3711 section 3.3.2). The
  ICE pair, selected before the join, is replayed to the relay, whose egress toward an ICE leg waits for
  it (RFC 8445 section 12); consent freshness (RFC 7675) runs on the endpoint as before.
- **A new stream toward each party.** The relay sends its own SSRC, sequence and timestamp base
  (RFC 3550 section 8.2), after an RTCP `BYE` for the stream the party had been receiving (section
  6.3.7). The engine signals no `a=ssrc`, so no signalled SSRC is contradicted.
- **A separate RTCP port is gated by its RTP.** A host that declined `a=rtcp-mux` (RFC 5761 section
  5.1.1) keeps its RTCP on the port it signalled, and the join carries it through the companion RTCP
  relay that a party with a port of its own already has. The relay's checks, in order:
  - **The RTP lock.** Under an open gate (`symmetric`, or an ICE leg before its selection) RTCP is
    admitted only from the IP the party's RTP has locked to, and from nowhere before RTP has locked.
    Every other gate (the signalled `Exact` address, a subnet for a carrier that splits RTP and RTCP
    across nearby addresses, the pair an ICE agent selected) applies to RTCP as to RTP. The RTCP port
    does not latch a source of its own at the RTP latch (RFC 3550 section 8).
  - **The source gate** the RTP port has. A source that fails either gate is refused, which is no
    sign of life (it never holds an idle call open), whatever it sends.
  - **RTCP only.** From a source the gates admit, a datagram whose second byte is not an RTCP packet
    type (RFC 5761 section 4, RFC 7983) is dropped and counted as dropped from the peer: RTP sent to
    the RTCP port is never sealed under the browser's key, which would step round the RTP latch, the
    transcode, the DTMF block and the taps.
  - **Its own RTCP, for a plain party.** A plain party whose RTCP port the relay learns (below) is
    heard before it is learned only when the first report (SR or RR) of the compound carries the SSRC
    its RTP latched on (RFC 3550 section 6.4.1), and after it only from the learned address, as its
    RTP is past the latch. A forged report from another port of the same IP is refused. An SDES or
    DTLS party is heard on the authentication of its SRTCP instead (RFC 3711 section 3.4). A party
    that has sent no RTP yet (it only receives, and its receiver reports are its RTCP) has no SSRC
    to prove: it is heard on the gates alone and cannot teach its port until its RTP has latched,
    and a forger of its IP is not told from it in that window. A party that does not learn
    (`asymmetric`) keeps the gates alone, with nothing to prove its RTCP port.
  - **The sender SSRC** of each report leaves as the relay's egress SSRC, as on the multiplexed port
    (RFC 3550 section 6.4.1), and nothing else of the compound changes: a sender report's RTP
    timestamp and packet and octet counts are left as received there too (section 7.2).

  The port of the party the browser's RTCP goes to is the signalled RTCP address (the last real one
  across a hold's `0.0.0.0`, received-from applied) until it is learned, and then the address the
  party's own RTCP came from (symmetric RTCP, RFC 4961), on the proof above and only for a party that
  learns at all. It is learned once for as long as the party's RTP stays on the address it had then: a
  second source moves nothing, and an RTP latch that follows a same-SSRC rebind to another address (the
  IP, or only the port) frees the port to be learned again under the same proof. With no real address
  the direction drops: nothing is
  guessed, and never to the RTP port. The `BYE` the end of the join sends goes to that same address. A
  DTLS host with a separate RTCP port is refused `join-leg-dtls-rtcp-not-muxed` (RFC 5764, RFC 8842),
  and a re-offer of a joined host that moves its RTCP address, or drops the port for `a=rtcp-mux`, is
  refused `join-leg-address-changed` as an RTP move is. A host that was held (`0.0.0.0`) before it was
  joined, on the far leg of a relayed call, has no last real RTCP address to carry and its RTCP is
  dropped until its own arrives. An ICE selection of the browser moves the relay's destination with
  its media. When the join ends the port is parked (`Drop`) for a leg that returns to a pipeline of its
  own. When a commit fails, a two-party host whose relay is in the kernel gets its rules back; a
  two-leg host whose media is bridged (two actors, or SDES beside a plain peer) is stopped, the
  failure names it, and its RTCP crosses no more.

  The RTCP-only check, the RTP lock and the follow latch sit in the shared companion relay of a
  `MediaCall`, so they are not specific to a join. Which relays have what:
  - Relays built with a party (`from_party`): the RTP lock, the rename and, where the opposite
    direction keeps a port of its own (`rtcp_out`), the follow latch. These are the join's host relay
    and the plain peer of a held or released secure party (`plain_rtcp_relay`), and both relays of a
    transcoding call whose far party is secure (`secure_rtcp_relays`, symmetric SrtpMedia).
  - The DTLS offerer's plain RTCP port (`install/dtls.rs`): no party, so no RTP lock (its RTCP is
    SRTCP-authenticated, RFC 3711 section 3.4), and it does not follow a source; it has the RTCP-only
    check.
  - The capture-owned relays (`capture_session.rs`): no party, no RTP lock and no latch, so on a
    `symmetric` call the port beside the media is gated by the source gate alone. This predates the
    join and is a known gap, tracked apart from this change; they have the RTCP-only check.
  - The floor call's relays (`rtcp_relay.rs`): not a `MediaCall` relay, they have their own RTCP-only
    check and the gate of their kernel rule.

  This changes calls that are not joined: the RTCP of a symmetric SrtpMedia or held-DTLS party is
  dropped until its RTP has locked, a non-RTCP datagram on any companion relay is dropped (counted
  live only from an admitted source), and the plain peer of a held or released secure party learns its
  RTCP port on the proof above instead of staying on the signalled one, and hears only that address
  and, before it is learned, only its own SSRC once it sends RTP (a party that only receives is heard
  on the gates alone meanwhile).
- **Refusals first.** Every refusal (`join-leg-*`) is settled while both calls relay as they did; every
  DTLS handshake the join depends on is waited for within one shared 5 s budget (RFC 5764 section 4.2),
  then `join-leg-dtls-pending`; the
  two calls' media owners are stopped only after the last one. Both calls are read again with the
  interception lock held and nothing changed, so a call deleted or created again while the join waited
  (a DTLS handshake, the lock) refuses it as `join-leg-call-replaced` before anything moves. A failure
  after that stops the relay and puts each call back from the legs already held, and the answer says
  exactly what could not be: a single-leg host and the lender are always put back; a two-leg host whose
  relay is in the kernel datapath is put back by installing the flows it had (its released peer is
  freed only once the join is recorded, so they are still valid); a two-leg host whose media ran in an
  actor with nothing but a DTMF block (`block_dtmf`), an interception, a decoded recording, a tee, a
  SIPREC subscription or a pcap capture (its audio taps alone) on it is put back as a
  relay-only actor built from the flows it had: its RTP endpoints drop first, the actor registers
  with each party's block, the kept leg's gate and learned latch (the kept party, if NATed, keeps
  its reply address; the host's other party latches afresh inside its unchanged gate and is sent to
  its signalled address until its next packet, as on any promotion), the interception taps and the
  capture's taps (the same files, both parties, as before the join) already on it, and only then do the
  endpoints redirect to it, so no `Forward` rule ever relays a blocked RFC 4733 telephone-event, an
  untapped packet or an uncaptured one verbatim; when that cannot be done (the capture cannot be put
  back included) the endpoints stay `Drop` and the answer names the call to delete. A two-leg host whose media ran in an actor with anything else on it, or on a
  crypto bridge, cannot be rebuilt from the one leg held (the bridge flows are gone), so the answer
  names it as the call to delete and its interceptions end `transport_error`. A call that
  ends while the join moves is never recorded as joined: the survivor goes back, and the answer names
  the call that is gone.
- **A re-offer of a joined leg restates it, it never reopens it.** A `reoffer` of the lent or the host
  call is answered as that call's own (RFC 3264 section 8) and is refused, before anything is written,
  when it would move what the relay is keyed for: another codec, another certificate fingerprint,
  swapped DTLS roles or another `a=tls-id` (a new association, RFC 8842 section 3.1, which the relay
  would never be keyed for). The association, replay window, gate and latch carry on untouched; a
  hold changes only the egress gate toward the party that held. An **ICE restart** of the lent leg
  (RFC 8445 section 9) installs the new credentials on the leg's responder or rebuilds its agent;
  the relay follows the selection by endpoint as it did the first: media stays on the pair in force
  (section 9.3) until the restarted session nominates one, and the relay's gate then narrows to that
  validated source alone. A leg that runs no ICE keeps the address the join was made with, so a
  re-offer naming another one is refused (`join-leg-address-changed`) rather than answered while the
  relay sends elsewhere; the host's keying (plain, SDES or DTLS) is likewise fixed. A refusal is decided
  before the first write, and the relay is told the new direction (delivered, not offered) before
  the calls are written, so no refusal leaves a half-applied call.
  The superseded pair and any stranger are dropped; nothing is re-latched and no gate is derived from
  the signalled address. An SDES host's rekey goes through the key the relay shares, in place.
- **A capture follows its leg; it opens nothing.** A pcap capture (the spool, Layer 11) of either call goes on
  into the same file: the relay is built with each call's capture taps on its own party, so a file holds the
  datagrams that party sent after the gate and decryption (RFC 3711 section 3.3) and what the relay sent it
  before protection, and a packet the gate refused is in no file. The other call's packets are never in a
  call's file, and a capture on a secure bridge, which the join replaces, refuses the join. A two-party
  host's join keeps one leg: that leg's file is the call's one leg file, from then on the party's packets
  and the engine's own toward it (on the relay and on the call's own actor after the unjoin), and the
  released leg's file is finalized at the join, as if that leg's call had ended (it holds nothing of
  what happens after the release, and no later single-leg actor can take it as a second party and
  write the kept party's traffic into it; it also holds no capture hold on the collapsed call).
  A failed join puts a captured two-party host back on an actor that already carries its taps, before any
  flow redirects to it.
- **The commit window is closed to verbs.** While a join works on a call (and while the end of a join
  puts it back) both calls are claimed: the dispatcher answers every verb that would rebuild the
  media path `call-joined` (retry when it ends), a second join is `join-leg-busy`, and the verbs that
  commit later than the dispatcher (a conference seat, a bot's takeover, an anchor takeover after its
  dial) check the claim at their own commit point. The end of a call that is claimed waits for the
  join, so its teardown always comes after the pipelines that were put back.
- **A verb that dials a bot holds the call.** `attach_ws_bridge` (takeover, anchor, split, join, tee,
  multi-source) holds the call from before its dial to its end: a join over it is `join-leg-busy`,
  and a call that is joined or claimed is refused `call-joined`, so the dial's long await can never
  end with the verb moving a lent leg's flow off the relay.
  The hold covers every call the verb names: the sources of a multi-source tee or recording and the
  source of `add_recording_source` are held (in sorted order) before the dial or the file opens, and a
  source that is joined or claimed is refused `call-joined`.
- **Who owns a call's pipeline.** A call a join has claimed or joined belongs to the join's relay. Every
  hold (`hold_in_userspace`, except the interception's) takes the same guard and is refused
  `call-joined`; every release (`demote_if_idle`) takes it too and, on a call that is claimed or
  joined, only drops its reason and leaves the media alone. The join settles the call itself when it
  puts it back (every exit that leaves a call un-joined settles it once the interception lock is free
  and after the claim is dropped, through the ordinary guarded demote; a join refused on a verb is
  settled too). An interception's own release runs under the interception lock, which already orders
  it against a join, so it takes no guard and a join arriving meanwhile waits on the
  lock exactly as it would with no interception. Also guarded: the SIPREC promotion, the carry of
  holds across an answer, and the single-call recording (before its file opens). A claim frees only
  the keys it took, and a call that is already joined cannot be claimed.
  Every verb that addresses a call takes the join verb guard in the dispatcher and holds it to its
  last install, so a join and an answer, re-offer, local answer or offer never overlap: a join that
  arrives during one answers `join-leg-busy`, and a verb that arrives on a claimed or joined call is
  refused `call-joined` before it changes anything. The carry of an answer therefore never meets a
  claim. The join settles a call it leaves un-joined after its claim is dropped, through the
  ordinary guarded demote; a call the join reported stopped is not settled. The table at the top of
  `join_leg.rs` states who owns the pipeline in each phase.
- **An interception's hold does not change a failed join.** A kernel-relayed host held in userspace
  only for an interception is restored like an unintercepted one: its flows are installed again and
  its interceptions take their hold again. The released peer's flows drop from the redirect until the
  join is recorded, so it never forwards into the kept party.
- **ICE belongs to a leg.** A leg waits for a validated pair only if it runs ICE itself (RFC 8445
  section 12), not because the call carries credentials: the released leg's ICE does not refuse a join
  of the kept leg (`join-leg-ice-pending`), and the kept call carries ICE credentials afterwards only
  if its kept leg runs ICE.
- **Both ways with a bot.** A call held by a WebSocket takeover, split, joined bot or bridge is refused
  `join-leg-ws-takeover`; `attach_ws_bridge` (any mode) on a joined or lent call is refused
  `call-joined`. The relay and a bot would otherwise both claim the actor.
- **Lawful interception follows the leg.** A warrant on either call is carried into the relay
  (never refused, so a refusal cannot reveal it) and keeps its connection, correlation id and
  sequence; the join changes no answer the target's call gives, and an interception never changes
  the call's behaviour. A warrant attached while the calls are joined (`attach_x3`, `detach_x3`) rides
  the same relay, on either call. A warrant whose target is the leg a two-leg host's join releases is
  ended once the join is recorded (never before, so a failed join ends nothing) with `x3_ended` reason `target_left`: the call goes on with the other leg,
  which the warrant does not name, so the browser's audio is never attributed to the departed target
  (ETSI TS 103 221-2 section 5.2.6 is target-relative). A warrant on the kept leg is restated
  relative to that leg when the join is recorded, so its directions do not change; a join that fails
  does not restate it and ends nothing.
- **Ending.** `unjoin_leg`, a delete or a reap of either call ends the join first: the survivor goes
  back to a local pipeline of its own, with the gate and latch the relay had in force carried back and
  its association untouched.
- **Taps are fed after the gate, never around it.** A decoded recording, a WebSocket tee and a SIPREC
  raw copy ride the relay's parties: each is installed on the pending relay before it registers (never
  by a control after), and is fed from what the party's source gate, latch and decrypt already
  admitted (RFC 7866 section 6 for the copy), so a join opens no path to media the leg would have
  dropped. Nothing is re-derived: the copy and the tee follow the gate and latch the relay carries. A
  two-party host's taps keep the kept leg and put the lender in the released leg's place; the released
  leg's SIPREC stream stops, and the lender's media is never copied onto it. A failed join restores
  the host as it was, recordings, tees and subscriptions included: a two-leg kernel-relayed host
  that must get taps back is never left on the plain forward flows while they must come back, and a
  host that cannot be restored is dropped (never forwarding without them). A tee's connection is
  held by the registry, so swapping its sinks never reconnects it or sends a second start.
- **Both legs DTLS-SRTP: two associations, one owner.** A DTLS host and a DTLS lender run in one
  actor shaped like `DtlsBothMedia`: each party's `SecureLeg` is the one its own association keyed
  (RFC 5764 section 4.2), crossed between the two directions as RFC 3711 asks (each direction opens
  under one party's key and seals under the other's), and the actor opens a direction only once
  **both** keys have landed, so nothing crosses while either association is still waiting for its
  key, and nothing is taken for plaintext. The join never handshakes, never re-keys and never calls
  `renegotiate` for either flow: each flow's owner is changed (`retarget`, the owner change plus a
  re-key of the actor with the key the association already holds) and nothing else. What keeps each
  leg safe is what kept it safe before: the flow's source gate (the ICE-selected pair for a leg that
  runs ICE, never re-derived from the signalled address), its reply latch, the association's
  accepted source and each call's own certificate verdict (each handshake was judged against that
  party's own fingerprint, RFC 5763 section 5; neither fingerprint, `a=setup` or `a=tls-id` is ever
  shown to the other party, RFC 8842 section 3.1). A stranger's datagram on either endpoint is dropped
  by that leg's own gate and, failing that, by the association's authentication. At an unjoin, a
  delete, a reap or a failed join each flow is pointed back at its own call and re-keyed with the
  same key, with the gate and latch the relay had in force. A host whose kept leg ran on a bridge
  (`Dtls` and `DtlsTranscrypt` keeping the DTLS callee, `DtlsOfferer` and `DtlsOffererTranscrypt`
  keeping the DTLS caller, or `DtlsBoth` after it is moved into the actor) has its key taken out of
  the bridge flow for the relay by the same owner-change rule, and a latch the bridge held starts
  again inside the unchanged gate. Everything that host's own take-over can refuse for is decided
  before the lender is surrendered, while both calls still relay: a DTLS leg not yet keyed (the leg a
  `DtlsBoth` host releases among them, which its move into the actor needs), a leg with no peer
  address and a codec pair the actor cannot build refuse the join by name and change nothing. **A re-offer of a DTLS host** restates its association as
  the lender's does (another fingerprint, swapped roles or another `a=tls-id` is a new association,
  refused `join-leg-dtls-changed`).
- **Not carried.** A WebSocket bridge or split, echo
  mode, text, a multi-source recording or tee, a recording or tee on a secure bridge, and a checkpoint
  of a joined call are refused by name. A plain or SDES lender is refused `join-leg-lender-not-dtls`.

### Layer 5c — The conference (MCU) Redirect path
The N-party conference mixer (`engine/src/conference.rs`) is another `FlowAction::Redirect` consumer,
so it carries the **same** RTPBleed posture as Layers 5a/5b — and, unlike the send-only SIPREC tee,
**every participant endpoint is a full inbound surface**, so the gate matters on each one.

> **Status (landed — conference MCU):** `conference_join` allocates one engine endpoint per
> participant, sets it to `Redirect`, and seats the participant in a per-room `Conference` actor; the
> redirect dispatcher gains a `conference.owns(ep)` arm (order: bridge → media → ws → conference →
> TURN). The room is **clock-driven** — a 20 ms tick pops one frame per participant, mixes
> mixed-minus-self (`saturate(Σ others)`), and transmits each participant its mix via `Datapath::send`.

- **Source gate (RTPBleed, restated for `Redirect`).** `Conference::ingest` checks
  `SourceFilter::accepts` for the participant's endpoint **before** the packet enters the jitter buffer
  (same `Exact`/`Subnet`/`Any` policy). A spoofed source never reaches the mix — proven by
  `unsignalled_source_is_dropped_from_the_mix`. **Two seats set that filter to `Any` and are therefore
  gated elsewhere, not here:** an **ICE** seat, which is covered by the datapath's layer-4 gate on the
  redirected path (Layer 4, and the `ice_pending` note in Layer 5d) — proven by
  `an_ice_lite_conference_seat_mixes_only_a_stun_validated_source`; and a **`symmetric`** seat, whose
  only remaining constraint is the reply latch, which drops a rejected source before it reaches the
  mix (Layer 3).
- **Constrained, SSRC-consistent latch (after auth).** An accepted participant's egress destination
  is latched to its observed source (symmetric RTP), so a NATed leg is replied to where its media
  originates — but only for an authenticated, SSRC-consistent stream: the latch is decided **after**
  the SRTP `unprotect` (`SymmetricLatch`, RFC 3550 §8), so a forged/auth-failing packet never reaches
  it, and a wrong-SSRC packet from a new source is dropped before it is mixed or counted as activity
  (`Conference::ingest` → the participant's `reverse_latch`).
- **SDES-SRTP secure legs.** A participant offering `RTP/SAVP` + `a=crypto` gets a per-participant
  `SecureLeg` (the same primitive Layer 5a uses): `conference_join` mints the engine's key, answers
  `RTP/SAVP` + its own `a=crypto`, and the room **decrypts each inbound packet before it enters the
  mix** (the auth tag also proves authenticity — a forged/replayed packet fails and is dropped) and
  **encrypts the mix (and the SR) back out** as SRTP/SRTCP. DTLS-SRTP and full-ICE conference legs are
  wired too — see Layer 5d for the pending-seat shape both use.
- **Never into the void.** A participant whose destination is not yet resolved is **not transmitted
  to** (`destination_usable` gate) — the room drops that egress rather than guessing.
- **Idle reap.** A gated-in packet stamps the endpoint's activity (`Datapath::note_activity` — the
  `Redirect` arm does not stamp `last_seen` itself); a spoofed source that fails the gate does **not**,
  so it cannot keep a dead path alive. The daemon sweep reaps participants idle past the media timeout
  and tears down a room once empty (the conference analogue of Layer 6).
- **RTCP & telephone-events** are split off before the jitter buffer (RFC 5761 demux + RFC 4733 PT
  match) so they cannot corrupt the decoder: the conference path now consumes inbound reception
  reports (RRs) to derive RTT for MOS, and only non-report RTCP is dropped/not consumed; a
  telephone-event is detected and surfaced as `Event::Dtmf` on the control channel.
  Each participant's mix is stamped with the engine's **own** per-leg egress SSRC, and a periodic RTCP
  Sender Report is emitted per participant (lip-sync + liveness) carrying a **reception report** on that
  participant's inbound stream (cumulative loss from its jitter buffer + extended highest sequence).
- **Room bridging** crosses the only actor boundary in the design: a bounded, drop-oldest `flume`
  channel carries one room's *participant-only* mix (never its full mix, so a bridge cannot echo a
  room back to itself) to another room — no shared state between room actors (single-owner rule).
- **RFC 9071 multiparty text (plaintext and secure).** A participant that offers an `m=text` (RFC 4103)
  stream — `RTP/AVP` **or** secure `RTP/SAVP` — gets a **second** redirected engine endpoint (its own,
  distinct from audio), seated in the same room actor. That text endpoint is a full inbound surface and
  carries its **own** copy of Layers 1–3: `Conference::ingest_text` runs the per-stream `SourceFilter`
  gate on the wire source before anything else and moves the text reply address only for an
  SSRC-consistent stream (`ParticipantText::reverse_latch`) — a spoofed text packet neither enters the
  room's text mix nor moves the text latch, and the audio and text gates are wholly independent. The
  room mixes each participant's T.140 across the others **mix-minus-self** (`TextMixer`, a sibling to the
  audio `Mixer` — text is tagged, never summed), labelling every emitted packet with the contributing
  source's identity in the RTP **CSRC** list (RFC 9071 §4.2) so a receiver presents each source
  separately, on a **second, ~300 ms cadence** independent of the 20 ms audio tick.
- **SDES-SRTP secure conference text — per-participant, independently keyed.** A participant offering a
  secure (`RTP/SAVP` + `a=crypto`) `m=text` section gets a per-participant text `SecureLeg`, keyed
  exactly like its secure audio leg: `conference_join` mints the engine's own text SDES key, answers
  `RTP/SAVP` + its own text `a=crypto` (`TextRewrite::AnchorSecure`), and stores the `SecureLeg` on the
  participant's text config. On ingress (`Conference::ingest_text`) the SRTP text packet is **decrypted
  first — fail-closed**: a packet failing SRTP auth/replay is dropped before it is reassembled, mixed,
  observed, or allowed to move the latch (the auth tag proves authenticity, so a forged/replayed packet
  never steers the reply), so the whole reassembly/mix/latch runs on plaintext — the same order the
  secure **audio** leg uses. On egress (`Conference::text_tick`) each distributed increment is
  **re-encrypted with the receiving participant's own key** (a plaintext receiver gets it in the clear);
  the room's text mix itself stays **internal plaintext**, exactly as the audio mix does in a room that
  mixes secure and plaintext legs together. A secure text section the engine cannot key/anchor (no usable
  `t140`, or no usable `a=crypto`) is **declined** (`m=text 0`, RFC 3264 §6), never downgraded. DTLS-SRTP
  conference text (like DTLS conference audio) remains a follow-up. The text endpoint is part of the
  room's endpoint set for the idle reap (text activity keeps the seat) and is freed with the participant
  on leave/teardown.

### Layer 5c-ii: The forwarding room (push-to-talk) Redirect path
A forwarding room (`engine/src/forward/`, verbs `forward_join` / `forward_leave` /
`forward_set_source`) is a `FlowAction::Redirect` consumer with the **same** RTPBleed posture as the
conference seat, because it runs the same code: the per-seat ingress chain lives in
`engine/src/seat_gate.rs` and both `Conference::ingest` and `ForwardRoom::ingest` call it, so the two
cannot drift. The redirect dispatcher reaches it through the conference registry's slot
(`ConferenceRegistry::owns` / `dispatch` / `ice_selected` fall through to the forward registry), so
the routing order is unchanged: bridge → media → text → udptl → ws → conference (and forward) → TURN.

- **Same gates, same order.** Layer-2 signalled-source gate (exact source, or the `received-from`
  hint, or `Any` for an ICE or `symmetric` seat); a DTLS seat not yet keyed and a full-ICE seat not
  yet selected are refused (`secure_pending`, `ice_pending`); SRTP `unprotect` (RFC 3711 §3.3);
  the constrained SSRC-consistent latch (RFC 3550 §8). A refused datagram never reaches the translator
  and is not liveness. `forward_join` opens the seat's transport with the helper `conference_join`
  uses (`Engine::open_seat_transport`), so ICE, DTLS-SRTP and SDES seats are supported identically.
- **Never into the void, never in the clear.** A receiver is sent a packet only when it has a resolved
  destination, is keyed (DTLS) and has had its pair selected (ICE); a secure receiver gets SRTP under
  its own key, one `protect` per receiver. The source never receives its own audio.
- **RTCP is terminated.** A seat's RTCP is read (SR to LSR/DLSR, reception report blocks to RTT) and
  dropped, never relayed to the other seats (RFC 3550 §7.3: a translator rewrites reports, it does not
  echo them). The room sends each reachable seat its own SR every 5 s about the stream it is sent.
- **Liveness, not reaping.** Any accepted RTP or RTCP stamps the seat's endpoint; RTP from a seat that
  is not the source is dropped after the gate and counts in the endpoint's `packets_dropped` while
  still stamping liveness. A seat is never freed for silence (a listener sends nothing while others
  talk): the sweep raises `forward_seat_inactive` once per quiet spell
  (`ForwardRegistry::scan_inactive`) and the controller decides. It is freed by `forward_leave`, by a
  failed ICE checklist, and with its room.
- **Whole-room backstop.** A room in which *every* seat has received nothing at all (RTP, RTCP or floor
  packet, which is what the endpoint's activity stamp reads) for `--forward-room-idle-secs` (default
  3600, `0` off) is freed by `ForwardRegistry::reap_silent_rooms`: each seat's client gets a
  `media_timeout` (`no_media`), then the room and its endpoints go. Receivers send RTCP receiver reports
  (RFC 3550 §6.2), so a live group never trips it; seats pending their answer are not measured.
- **Dial-out seats** (`forward_offer` / `forward_answer`) are plain RTP/AVP with no ICE: the pending seat
  holds its endpoints outside the room, the answer's `c=` (or `received_from`) is the signalled-source
  gate, a `symmetric` profile opens it as on a join, and the Redirect flow is installed only when the
  answer is accepted. Every path out of the pending state frees its endpoints (answer, refusal,
  `forward_leave`, setup-timeout sweep). A dial-out seat whose profile asks for
  `transport_protocol: "UDP/TLS/RTP/SAVPF"` is the engine-offers form of the DTLS-SRTP join: the offer is
  ICE-lite (RFC 8445 §2.5, the browser controls; under `--ice-full` no `a=ice-lite` and the engine controls as the offerer) with `a=setup:actpass` and the engine's fingerprint
  (RFC 5763 §5), and the pending seat keeps the certificate and ICE credentials it advertised. The answer
  is accepted only as `UDP/TLS/RTP/SAVPF` with an `a=fingerprint` (the handshake is trusted against it,
  RFC 5763 §5) and an `active`/`passive` `a=setup` (the engine's DTLS role is its complement); a plain
  answer, a DTLS answer to a plain offer, a missing fingerprint and an `actpass` answer free the seat.
  The seat then takes exactly the join gates: `secure_pending` (nothing forwarded either way until keyed),
  the ICE gate left open on the signalled address and narrowed by the first authenticated check or the
  full agent's selection, and the DTLS handshake held until ICE validates the peer (RFC 8445 §12). A
  preserve room refuses it, because the engine would have to terminate SRTP the room forwards end to end.
- **The video endpoint is gated like the audio.** A seat's `m=video` (3GPP TS 24.281 §6.2) is an
  endpoint of its own, a `Redirect` consumer routed to the same room actor, and `ForwardRoom::ingest_video`
  runs the same `seat_gate::admit` chain on it: the layer-2 signalled-source gate (the video `c=` and
  port, the `received-from` hint, or `Any` for a `symmetric` seat), the pending refusals, and the
  constrained SSRC-consistent latch (RFC 3550 §8) with its own reverse latch per video stream, so a
  hijacker's packet from another address with another SSRC is refused and never moves the reply address.
  Only then is RTCP consumed (never relayed, RFC 3550 §7.3) or RTP armed for the fan-out, and only from the
  chosen source of a seat that offered to send video (`sendrecv`, `sendonly`); a receive-only uplink and a
  non-source are counted and dropped. A receiver is sent video only on its own video endpoint with a
  resolved destination (never into the void), under its own SSRC and payload type. The payload is
  never decoded; only its H.264 framing is read, after the gate and only from the chosen source (and
  the SPS and PPS of any seat, kept to start a receiver on a keyframe), by `siphon-rtp-media::h264`,
  which reads no further than the packet (fuzzed). Video is plain RTP: a seat whose media is SDES or DTLS
  SRTP and a browser video on a transport of its own have their video declined at port 0 with a stated
  reason, because a plain video answer to a secure offer would send the seat video it cannot decrypt. A
  browser seat's video is bundled; a preserve room has its own rules (Layer 5c-iii).
  Leaving, a room's end and the inactivity scan treat the video endpoint as one of the seat's.
- **What the room sends a video seat, and only there.** A source change holds each receiver's video
  until a keyframe (RFC 6184 §5.8), so a seat never receives a stream it cannot start; the packets held
  back are dropped, never queued. The room originates RTCP toward a seat in two cases, both on the seat's
  video endpoint and only to the destination its video gate latched (the signalled address or the
  SSRC-consistent latch above, never an address a datagram merely claims): the Sender Reports above,
  and, to the **source** only, a keyframe request (RFC 4585 PLI, RFC 5104 FIR, in a compound that opens
  with an empty report and the source description, RFC 4585 §3.1) built from the stream the room sends
  that seat. A request goes only to a source that accepted that feedback in its SDP, is bounded (a
  repeat every 500 ms, three repeats, one request a second however many receivers ask), and is never
  sent for a source whose SSRC the room has not yet seen. A receiver's feedback is read only after the
  gate, only about the stream the room sends *that* receiver (a PLI, FIR or NACK naming another SSRC is
  ignored), and a NACK is answered to the receiver that sent it alone, from a fixed history of the
  current source's packets that is emptied at every source change (a retransmission is the packet the
  receiver was already sent, through its own translator, so it can never carry another source's bytes or
  a sequence number outside the receiver's own run). Nothing here allocates per packet.
- **Cross-codec seats put a decoder behind the gate.** A seat whose codec is not the room's has its
  payload decoded (when it is the source) and re-encoded. That is a new consumer of untrusted bytes, but
  it sits strictly after the gate above (signalled source, SRTP, the SSRC latch, source selected by the
  controller), reads only the packet of the one chosen source, and uses the same codec decoders the
  mixing conference and the transcoding relay already run on peer bytes (all fuzzed). A payload the
  decoder refuses, or a frame of an unexpected length, is dropped and counted (`transcode_dropped`); it
  never reaches another seat. Nothing is allocated per packet, so a hostile source cannot grow memory.

#### Bundled video of a browser seat (RFC 8843)

A browser seat's video shares the seat's one endpoint, so it has no gate, latch, key or destination of its
own: every datagram passes the seat's layers 2 to 4 and its `SecureLeg` unprotect (a forged packet never
reaches the demux), then is told from the audio by payload type (RFC 8843 §9.2: a payload type is
unique across the bundle) and, for RTCP, by the streams it speaks of (report blocks or feedback about the
video egress SSRC, or the seat's video sender). The latch is the seat's: it pins the first SSRC the
endpoint saw, audio or video, and a same-source SSRC change is accepted as before; nothing is loosened. Egress goes
to the seat's latched or ICE-selected destination, protected under the seat's key (one SRTP context per
SSRC under one key, RFC 3711 §3.2.3); a bundled video is never sent in the clear and not at all before the
seat is keyed and its ICE pair selected. A video section outside the audio's BUNDLE group is declined,
since the room runs no second transport.

### Layer 5c-iii: Preserve rooms (end-to-end SRTP, hop-by-hop SRTCP)
A forwarding room created with `"media": "preserve"` forwards the talker's media untouched, so it
runs the layer-2 gate, the pending-seat refusals and the constrained SSRC latch of 5c-ii and then
stops short of the translator. Two different things are protected, on two different hops
(3GPP TS 33.180):

- **The media is end to end** (§5.2.1, §7.5.2 NOTE 3). The UEs key their own SRTP and SRTP
  authenticates the SSRC and sequence number (RFC 3711 §3.3), so the engine, which holds no key,
  hands the talker's datagram on byte for byte and cannot verify its tag. What bounds who can feed the
  room is therefore the source gate and the controller's choice of source, nothing cryptographic: a
  seat that offers `a=crypto` or DTLS-SRTP is refused, because the engine would have to terminate
  what the room forwards end to end. Only the cleartext RTP header (RFC 3711 §3.1) is read, to demux
  (RFC 5761 §4) and to check the payload type. The engine writes no SR, RR or BYE toward a seat: a
  report under an SSRC the receivers never saw would describe a stream that does not exist (RFC 3550
  §7.3).
- **The RTCP is hop by hop** (§9.4.1: all RTCP, media RTCP included, is protected between each
  client and the server under that client's own key; §9.4.2 whose key, §9.4.6 how it is derived,
  §9.4.8 the profile: `AEAD_AES_128_GCM` SRTCP, RFC 7714, 32-bit MKI). A seat given
  `profile.media_srtcp_keys` (or `set_floor_keys` with `stream: audio`) is a hop of this kind:
  - **Authenticate first.** Its audio RTCP is opened under a held key before anything is read. A
    plaintext datagram, an unknown MKI, a failed tag and a replay (RFC 3711 §3.3.2, recorded only
    after the tag verified) are dropped, counted per seat (`media_srtcp_refused`) and logged through
    the rate-limited refusal log (a replay at `debug` only). Nothing unauthenticated reaches the
    controller or another seat, and a refused datagram is not liveness.
  - **Then read, as a translating room does.** What authenticated feeds the seat's report
    statistics, and an APP part is surfaced to the controller (`rtcp_app`, stream `audio`).
  - **A keyed talker's RTCP is resealed, never relayed as it came.** It is sealed again for each
    receiver under that receiver's own newest key (E=1, RFC 7714 §9.2), each with its own index, so no
    GCM IV is reused (§9.4). A receiver holding no media key is sent nothing of it, never the
    plaintext (`media_srtcp_unkeyed_receiver`). The plaintext lives in the room's own buffer for the
    duration of one fan-out and is never allocated per packet.
  - **A keyed receiver's RTCP is consumed**, not forwarded (`receiver_rtcp_dropped` still counts it).
  - **An unkeyed seat is unchanged.** An unkeyed talker's audio SRTCP is still forwarded byte for
    byte and never parsed (its body is encrypted, and a receiver's report would describe a stream the
    others never saw); an unkeyed receiver's RTCP is dropped.
  - **Only the preserve room has this.** A translate room, a mixing room and a two-party call write
    their own RTCP, so a key there would silently protect nothing: `media_srtcp_keys` is refused
    with a reason before anything is allocated. `send_rtcp_app` with `stream: audio` to a keyed
    preserve seat is sealed under that seat's media key.
  - **The keys are the controller's.** The engine applies them (newest two accepted, the last
    protects outbound; a rekey keeps an unchanged key's replay state and the send index never moves
    back); the MIKEY exchange (§9.4.6) belongs to the controller. The floor keys of
    `profile.floor_keys` protect the floor stream only and are never used here, and these never
    protect the floor stream.

- **Video in a preserve room is the same two hops.** A seat's `m=video` is an endpoint of its own,
  gated by the same `seat_gate::admit` chain as in 5c-ii (layer 2 signalled source, pending refusals,
  the SSRC-consistent latch), and is accepted as `RTP/SAVP[F]` or plain only with no `a=crypto`, no
  `a=fingerprint` and no BUNDLE with the audio: any of those would make the engine terminate or key
  what the room forwards end to end, so the video is declined with the reason. Never bundled, so the
  room never holds a key for it.
  - **The media is verbatim, from the source only.** Only the cleartext RTP header (RFC 3711 §3.1) is
    read: the direction the seat offered (RFC 3264 §6.1), the payload type (the room's one, RFC 3550
    §7.1) and the SSRC, which is what a request names. The source's datagram is lent to every reachable
    receiver whose video reception is on (`forward_set_reception`, counted
    `reception_off_dropped_video`), unrewritten and never for another seat's packet. The room keeps
    the last 256 datagrams of the source in a fixed ring, emptied at every source change, for NACK.
  - **No keyframe gate.** The payload is encrypted, so an IDR is invisible: nothing is held back, no
    parameter set is replayed and no `forward_keyframe` or timeout is raised. A source change and a
    late joiner are sent one PLI (RFC 4585 §6.3.1; one FIR, RFC 5104 §4.3.1, when only that was
    accepted), at most once a second, and the room then stops: it cannot see whether it was answered.
  - **RTCP is hop by hop (§9.4.1), on the seat's one key.** A keyed seat's video RTCP is opened in
    the same context as its audio RTCP, with a replay window per sender SSRC (RFC 3711 §3.2.3, §3.3.2:
    the index and the replay list belong to the SSRC), so audio and video each count their own index
    and a datagram of one stream replayed onto the other's endpoint is still a replay. The windows sit
    in a fixed table of 8 slots per key, claimed only by a datagram that authenticated; a ninth sender
    SSRC is refused rather than given a shared window. Replay state belongs to the key material, not to
    its MKI (RFC 3711 §3.2.1: the MKI selects a key and is not authenticated), so a key renamed by a
    rekey keeps it, and a key set listing one key and salt under two MKIs is refused. Everything is counted in
    `media_srtcp_refused` (plaintext, an unknown MKI, a failed tag, a replay, a full table). A keyed source's is
    sealed again for each keyed receiver under that receiver's key, on the receiver's one outgoing
    index shared with its audio RTCP (RFC 7714 §9.2: no IV is reused). A keyed receiver's PLI, FIR and
    Generic NACK are read only after authentication and only for the source's stream; a request toward
    the source is sealed under the source's key, and is never made toward a source with no media key,
    because a plaintext request would be refused and TS 33.180 §9.4.1 allows no other kind. A NACK is
    answered to the receiver that sent it with the stored original SRTP bytes, which the receiver
    never saw, so its replay check passes.
  - **An unkeyed seat is outside the hop protection**, as for audio: its RTCP is neither read nor
    answered. An unkeyed source's video RTCP is forwarded as it came (opaque), an unkeyed receiver's is
    dropped and counted, and no request is ever sent to an unkeyed source. A deployment that wants the
    hop protected gives every seat `media_srtcp_keys`.

### Layer 5c-iv: The SRTCP send-index ledger (no GCM IV is ever reused)
`AEAD_AES_128_GCM` SRTCP (3GPP TS 33.180 §9.4.8, RFC 7714) encrypts under the IV `salt XOR (SSRC, index)`
(§9.1). A repeated (key, SSRC, index) breaks both confidentiality and integrity (§8), and the
index is a counter the engine owns on every packet it seals: a keyed forward seat's resealed
talker RTCP (which keeps the talker's SSRC), its video and audio requests, floor control and APP, and
two-party floor legs.

- **The counter belongs to the key.** A counter per seat, leg or room restarts at 0 whenever its owner does,
  and the SSRC cannot be relied on to differ: resealed RTCP carries the talker's own, and a controller may
  name one. So the engine keeps one `SendIndex` per key in an engine-wide ledger
  (`srtcp_ledger.rs`), keyed by `HMAC(master_key, label || master_salt)`: one-way (it names the key
  without revealing it), identical on every node (so a checkpoint is recognised by a standby with no secret
  distributed), and independent of the MKI because the IV is. Every protection sending under a key draws
  from its counter: a seat that rejoins, a client key in two rooms or in a room and a call, one key under both
  the floor and the media keys of a seat (TS 33.180 §9.4.2: one key per client), a key unset and set again.
- **Per packet it is one atomic load and one add**: lock-free, no allocation (the zero-allocation tests cover
  it), never decreasing, and at index 2^31 - 1 it refuses (`IndexExhausted`, logged at `error`, RFC 7714 §9.4:
  never wrap) until the controller replaces the key. A new key starts at its own counter (0): its IV space
  is its own.
- **Retention: never, by default.** An entry is the key's high-water mark, and a key that comes back after
  its entry was dropped restarts at index 0 and repeats nonces (RFC 7714 §8); the engine cannot see a
  controller replace a key. So nothing is dropped unless the operator opts in with
  `srtcp_ledger_retention_secs` (config file) / `--srtcp-ledger-retention-secs`, which drops an entry nothing
  has held for that long. That is only safe at or above the lifetime the controller enforces on a client
  key (TS 33.180 §9.4.2). A held entry and an exhausted one are never dropped. Memory is one small
  entry per distinct key material seen; `siphon_rtp_srtcp_ledger_entries` is the gauge.
- **Entry cap: refuse the new key, never evict.** Without retention nothing bounds the entry count, so
  `srtcp_ledger_max_entries` (config file) / `--srtcp-ledger-max-entries` caps it (default 100000, about 15 MB).
  At the cap the install of a **new** key is refused under the ledger's install mutex (control path only,
  never the per-packet take): the verb that carried it fails with a clear reason, an `error!` is logged on
  `siphon_rtp::media` and `siphon_rtp_srtcp_ledger_install_refused_total` counts it. A key already in the
  ledger adds no entry and still installs. A live or retained entry is never evicted to make room, since
  its counter is the only record of how far the key has sent and evicting it would let the key restart at
  0 (RFC 7714 §8). A key that reaches the counter without having been admitted gets an already-exhausted,
  unstored counter: it can never seal. `restore_srtcp_indices` refuses a blob whose new keys would pass the
  cap whole and imports nothing, since a partial import would leave the rest of its keys with no floor.
- **Failover is fail-closed.** `checkpoint_srtcp_indices` exports every counter (a key that is installed and
  has sent nothing included) and `restore_srtcp_indices` seeds a standby 65536 past each (the floor
  checkpoint margin), never lowering. A margin only holds if the primary never sends that far, so once a
  checkpoint has been taken **each counter has a lease**: the index in the last *confirmed* checkpoint plus
  the margin. The first checkpoint's lease takes effect at export (a standby holds that blob or nothing, and
  nothing is the fresh-keys case). A later export extends no lease: only `confirm_srtcp_indices`, which the
  controller sends after it has durably stored that generation's blob, does, and a confirmation older than
  the last confirmed one is ignored. Otherwise a reply lost on its way to the controller would let the
  primary send past what the standby holds: the standby restores g1 (index 0), the primary was extended by
  an unstored g2 and sent index 65536, the standby sends 65536 again. A standby may restore the last
  confirmed blob or a newer unconfirmed one: a newer blob's indices are at or above the confirmed one's
  (counters only move forward), and the primary is capped at the confirmed one plus the margin, so a
  standby seeded from either starts above anything the primary sent. A key
  installed after the first checkpoint is leased from index 0 plus the margin (no checkpoint knows it). At
  half its window a counter raises the `srtcp_checkpoint_due` event, once per crossing, to the client that
  took the checkpoint (it names only a count); at the lease the seal is refused (`error`, once per
  protection, counted in `siphon_rtp_srtcp_lease_refused_total`) until the next confirmed checkpoint extends the
  lease. Before any checkpoint there is no lease and nothing is refused. A standby that imports a ledger
  leases from the counter it seeded. **Keys the blob does not list** are safe too: the primary leases every
  key installed after its first checkpoint from creation, capping it at index 0 plus the margin, so a
  key absent from a blob has sent below the blob's `unlisted_ceiling` (the margin on a primary; what the
  last standby seeded after a chain of failovers). A standby that restores a blob raises every key it
  already holds that the blob does not list to at least that ceiling, and seeds every key installed later
  at it, so such a key never restarts at 0 under an index the primary used. The
  counter holds the index and the lease in one atomic word and a checkpoint reads the one and sets the
  other in a single compare-and-swap, so a send that raced a checkpoint cannot be handed the standby's
  first index; installing a key and taking or restoring a checkpoint are serialised by one ledger-wide
  `std::sync::Mutex` (control path only, never held across an `.await`, never taken by the per-packet
  take), so a key installed during a checkpoint is in the blob or leased from its first index. A two-party floor
  call restored from `checkpoint` also raises the ledger through its resumed send index.
  **A restore of the engine's own blob is a no-op; any other restore gates every key.** A controller
  restores its stored blob on every connection, a reconnect to an engine that never restarted included, so
  that must not stop the keys the engine serves. Every exported blob carries an origin tag,
  `HMAC-SHA1(secret, canonical bytes)` (SHA-1 because `hmac` and `sha1` are already dependencies, and an HMAC
  does not rest on collision resistance), under a random 32-byte secret generated when the ledger is built
  and never exported. A blob whose tag verifies (constant time) under this ledger's secret was exported by this
  very ledger, whose counters only rise and are already at or above it: the restore changes nothing. The epoch
  in the generation token is not proof, since any blob shows it: a blob that names this epoch without a
  verifying tag (forged, edited, from an earlier process whose epoch collided, or from before the tag existed,
  blob version 1) is another engine's and is gated like any other, with a warning. A blob whose whole bytes
  (tag included) were imported here before is skipped as well: the first import raised everything it could,
  counters never lower, and re-closing the window would stop keys installed since. The last 8 are remembered.
  Any other blob closes the send window of **every** key (the lease is set to the counter, so the per-packet
  take gains no flag) until one of this engine's own exports, taken after the restore, is confirmed: each
  listed key is seeded a margin past its index, each key the engine held that the blob does not list is raised
  to at least the ceiling, and each key installed afterwards starts at the ceiling. An export taken before
  the restore can no longer be confirmed. **Why a held, unlisted key must be gated too (RFC 7714 §8):** A
  exports a checkpoint without K; B holds K and has sent nothing under it. B restores A's blob and raises K to
  the ceiling M. Were K left open, B could seal M and fail before its own checkpoint is durably stored; a
  standby C restoring the still-current A blob installs K at M too and seals M again, one nonce twice. Only a
  confirmed checkpoint of B bounds what B sends after a restore, so until one is, B sends nothing under any
  key. Raising a counter never repeats a nonce; it is the sending that needs a durable bound. The epoch and
  the secret come from the operating system with no fallback: a daemon that cannot get them refuses to start,
  and an embedder that builds an engine without the daemon gets a **poisoned** ledger that refuses every key
  install (counted in `siphon_rtp_srtcp_ledger_install_refused_total`), seals nothing, and refuses export,
  confirm and restore. What no restore can repair is one key live on two engines at once before the failure:
  that is the controller issuing the same key twice. A standby that
  restores no ledger knows nothing of what the primary sent, so the controller must issue **fresh keys**
  (RFC 7714 §8). Forward rooms are not checkpointed; rejoining seats on a seeded ledger is what is safe.
- **The MKI is a label, not a context.** Send counters and replay state are keyed by the key material
  (RFC 3711 §3.2.1: the MKI selects a master key and is not authenticated), so a captured packet re-sent
  under an alias MKI is a replay, and a key set listing one key under two MKIs is refused.
- **The receive side is the SSRC's too.** Replay windows are per sender SSRC under each key (RFC 3711 §3.2.3,
  §3.3.2), in a fixed table of 8 slots claimed only by authenticated packets; a ninth SSRC is refused.

### Layer 5f — The RFC 4103 Real-Time Text (RTT) relay path
A VoLTE/IMS call may carry a second media stream: an `m=text` line (RFC 4103, T.140 over RTP, usually
RFC 2198 RED-wrapped) alongside the audio. The engine parses it (section-aware SDP), anchors it to a
**separate** engine endpoint per leg, and relays it. **RTPBleed is per-stream**, so the text stream is
not a special case of the audio gate — it is a full inbound surface in its own right and gets its own
copy of Layers 1–3.

> **Status (landed — plaintext RTT relay):** `sdp::parse` yields `MediaInfo.text`
> (`TextMediaInfo`: remote RTP/RTCP, `secure`, `t140`/`red` payload types, and the text section's own
> `crypto` for a secure stream); the section-scoped `sdp::rewrite` takes a `TextRewrite` directive
> (`None` / `Anchor` / `AnchorSecure` (SDES text) / `Decline`). `offer`/`answer`
> allocate one text RTP endpoint per leg and install the in-datapath `FlowAction::Forward` flows
> `near.text ↔ far.text` — independent of the audio pipeline kind (the text endpoints are distinct, so
> text relays whether audio is a plain relay, a transcode, or an SRTP bridge). The T.140/RED payload is
> **not parsed** in this iteration — the stream is forwarded byte-for-byte.

- **Per-stream source gate + symmetric latch.** Each text direction is an ordinary `Forward` rule built
  by the same `ingress_rule` the audio relay uses: an `Exact`/`Subnet`/`Symmetric` `accepted_source`
  and the SSRC-consistent `LatchPolicy` (Layers 1–3). A spoofed source on the text port is dropped
  before it can move the text latch, exactly as on the audio port, and the two streams' gates/latches
  are wholly independent (a hijack of one cannot move the other). The `received-from` public-IP hint
  (Layer 2) tightens the text gate too.
- **Secure text (SDES-SRTP) is anchored, never downgraded or mixed.** An `m=text` offered over a
  secure profile (`RTP/SAVP` + `a=crypto`, RFC 4568) is anchored as a **per-leg `SecureLeg` bridge**
  (mirroring the Layer 5a audio SDES bridge): the engine mints its own SDES key for each text leg,
  answers `RTP/SAVP` + its own `a=crypto`, and decrypts each side's ingress / re-encrypts each side's
  egress with that leg's own key — text is re-keyed A↔B, and no plaintext ever crosses to a secure
  peer (RFC 3711). A **secure text stream cannot relay in-kernel** (SRTP must be terminated in
  userspace), so it runs in the text processor from the start — both text endpoints `Redirect`ed, held
  there for the call's life (a permanent `Secure` promotion hold, never demoted). Decrypt is
  **fail-closed**: a text packet that fails SRTP auth/replay is dropped — never forwarded, observed, or
  latched. A secure text stream with no usable `a=crypto`, or a **mixed** secure/plaintext text bridge
  (one side `RTP/SAVP`, the other `RTP/AVP`), is refused (`m=text 0`, RFC 3264 §6) rather than bridged
  or downgraded — the same "never silently bridge secure↔insecure" rule as Layer 5. DTLS-SRTP text
  (like DTLS conference legs) remains a follow-up; only SDES text is anchored here.
- **Section scoping fixes two latent multi-`m=` bugs.** The audio-plane strips (ICE / crypto /
  fingerprint / `rtcp-mux`, Layers 4–5) are scoped to the session region and the audio section only, so
  a secure-audio rewrite can no longer strip a text (or video) section's own keying/ICE, and a text
  section that relies on the session `c=` is anchored to the engine address rather than leaking the
  UE's (often private) one.
- **Idle reap + teardown.** The text endpoints are part of the call's endpoint set (`all_endpoint_ids`)
  for the media-timeout sweep (text activity keeps the call alive) and teardown (their ports are freed
  with the call). HA checkpoint/restore of the text stream is deferred (consistent with the deferred
  `SrtpMedia`/`Ws` restore) — a restored call is audio-only.

> **Status (landed — text observability):** when a text-observability feature is active for a call
> — control-plane `ProfileFlags.text_events`, or a runtime recording — the engine promotes **only** the
> low-rate text endpoints off the in-kernel `Forward` relay onto the userspace text processor
> (`engine/src/text_pipeline.rs`), switching them from `Forward` to `Redirect`. The audio
> relay/transcode/SRTP path is **never** promoted for text observability — it stays byte-for-byte on its
> own fast path. The text processor RED/T.140-reassembles the stream (`siphon-rtp-media::t140`) to
> surface `Event::Text` + per-leg content QoS in the `CallSummary` CDR, then forwards the packet
> **verbatim** (observe, don't transform). When no such feature is active, text stays on the PR-1
> in-kernel relay unchanged — text observation is never always-on.

- **The userspace text path keeps the exact same gate/latch as the in-kernel relay (RTPBleed, restated
  for `Redirect`).** Promotion reconstructs each text direction's `accepted_source` (`Exact`/`Subnet`/
  `Any`) and SSRC-consistent symmetric latch from the *same* stored text `Forward` rules the in-kernel
  relay used (via `relay_layout_from_flows`), so switching to `Redirect` — which **bypasses** the
  datapath's Forward-path layer-2 gate, exactly like Layers 5a–5c — loses no protection: `TextCall::process`
  re-enforces the signalled-source gate before it forwards, records, observes, or moves the latch, and
  only an authentic, SSRC-consistent packet re-points the reverse egress (Layer 3). A spoofed source on
  the promoted text port is dropped with no forward, no `Event::Text`, and no latch movement — identical
  to the in-kernel posture. Demotion (the last feature clears) reinstalls the same `Forward` rules.
- **Secure (SDES-SRTP) text observability rides the same processor.** A secure text stream is already
  running in the text processor (it has to — SRTP is terminated in userspace), so `Event::Text`, the
  per-leg content QoS, and the raw-RTP recording all attach to it exactly as they do for a promoted
  plaintext stream. Everything observed is **decrypted** (observe after decrypt, before encrypt); the
  pcap recording tees the on-the-wire **ciphertext** (matching the audio pcap recorder, which also
  captures pre-decrypt). The one difference from the plaintext path: a secure text stream is never
  demoted back to the kernel (it holds a permanent `Secure` promotion reason).

### Layer 5i: The video stream of a two-party call

With `video_relay: anchor` a two-party call's `m=video` stream is relayed on engine endpoints of its own
(an RTP pair per leg, one endpoint under `a=rtcp-mux`, RFC 5761), beside the audio. It is a stream with its own
inbound surface, so it has its own gate and latch and none is inherited from the audio.

- **Gate.** Each video RTP endpoint's rule is built by the same `ingress_rule` as audio: only the SDP-signalled
  address (RFC 3264) is accepted, tightened to the `received-from` public IP when the proxy supplied one, and
  loosened only by the documented `subnet-source` and `symmetric` flags. The companion RTCP endpoint is gated
  on the signalled RTCP address. A stranger's datagram is dropped and counted, never latched
  (`video_from_an_unexpected_source_is_dropped_not_latched`). Video does not use ICE here.
- **Latch.** `SignalledOnly`, as audio. The 1 Hz latch refresh sweep reprograms the forward destination of
  the video flows from the validated learned source exactly as for audio (RFC 3550 §8); it also walks the
  text flows, which it previously skipped.
- **Direction.** Only the directions the two parties' own attributes allow get a forward rule (RFC 3264 §6.1,
  §8.4); the other ingress is a drop. RTCP flows both ways whenever the stream flows at all, because receiver
  feedback travels against the media. Under `a=rtcp-mux` the RTP direction rule yields to RTCP, since one
  endpoint receives both and a kernel rule cannot split them: a `recvonly` party's stray RTP is then
  forwarded. This is the one place the direction is not enforced, and the reason it is not.
- **Re-offer.** A moved address or changed direction is recorded when the re-offer arrives and the relay is
  re-gated on it by the answer that completes the exchange; the old source is dropped from then on.
- **Never into the void, never a leak.** A section the engine does not anchor is declined with port 0, so the
  other party is never shown a party's own private video address. A stream that cannot be keyed is declined,
  never relayed unkeyed.
- **SDES-SRTP per stream** (RFC 4568, RFC 3711). Each video section carries its own `a=crypto`, parsed like the
  text stream's. The engine mints its own key toward each secure party, the answer echoes the offered tag
  (RFC 4568 §5.1.2), and one party's key is never written into the other's SDP. A secure answer to a plain
  offer, a plain answer to a secure offer and a section with no usable key are declined: there
  is no downgrade and no unkeyed relay. A secure leg cannot ride the kernel relay, so every video endpoint
  that carries media is `Redirect`ed and a second bridge plan, over the video endpoints and video
  `SecureLeg`s only, goes to the SRTP bridge. Plain to SDES, SDES to plain and SDES to SDES (a transcrypt)
  are the audio bridge's one mechanism. The gated latch is the bridge's, unchanged: the signalled-source gate
  runs before any crypto, and the symmetric latch adopts a source only after the packet authenticated under
  the party's key (`a_stranger_is_dropped_by_the_gated_latch_even_with_a_well_formed_packet`). RTCP is SRTCP
  per stream. A re-offer carries each secure leg's rollover into the rebuilt one (RFC 3711 §3.3.1), as audio's
  does, so a stream past a sequence wrap keeps authenticating. The bridge's crypto buffers are reused across
  datagrams, so the secure path allocates nothing per packet (`srtp_bridge_video_zero_alloc`); this holds for
  audio's bridge flows too.
- **DTLS-SRTP per stream** (RFC 5764, RFC 5763, RFC 8843). The engine terminates one party's DTLS; the other is
  plain. A **bundled** video (the group names the video mid and the audio's) shares the leg's endpoint, source
  gate and association: no second handshake, one SRTP context per SSRC under the leg's keys. After unprotect the
  bridge tells it from the audio by payload type (unique across a bundle, RFC 8843 §9.2; a video section that
  shares one with the audio is declined) and, for RTCP, by the streams it speaks of (the shared
  `rtcp_is_about_video`); nothing is decided before the signalled-source gate and the crypto, so a stranger
  or a forged packet is never routed. The far party's video endpoint is its own redirected, gated endpoint,
  and what it sends leaves the leg's audio 5-tuple as SRTP, never in the clear. **Unbundled, no ICE**: a
  second association on the video endpoint, registered like the audio's, with the same certificate and the
  role of its own `a=setup` (the kept association survives a re-offer, RFC 8842 §3.1). Unbundled with ICE,
  without `a=rtcp-mux`, toward an SDES leg, on a passed-through DTLS audio leg, or bundled on an audio leg the
  media pipeline owns, the stream is declined. The latch is the audio's: the DTLS bridge gates on the
  signalled source and has no symmetric latch for either stream. Interception, tees and recordings take the
  audio only. The bridge's crypto buffers are reused, so the DTLS path allocates nothing per packet
  (`dtls_bridge_video_zero_alloc`). A DTLS call is not checkpointed, so neither is its video.
- **Through `answer_local`.** The caller's video is answered on endpoints of its own before any far party
  exists, because its answer is frozen (RFC 3264 §8). Those endpoints carry a `Drop` flow until the far party's
  answer installs the ordinary relay above, built by the same `ingress_rule`: nothing is forwarded, and nothing is
  sent toward the caller (an answerer may send nothing, RFC 3264 §6.1), before a signalled far address exists, and
  a stranger is dropped and never latched in either phase (`the_callers_video_is_dropped_and_nothing_is_sent_before_a_far_party_answers`,
  `a_far_answer_with_the_offered_payload_relays_video_both_ways_and_counts_it`). The caller is answered one video format and the far party offered only it; the far party's answer
  must carry exactly that format, with a meaning and format parameters (H.264 sub-profile and level) both sides can decode, and a stream that does not is declined alone. Only a
  plain RTP caller is accepted: a secure, ICE or WebSocket-bridged caller is refused, since the answer cannot be
  revised once sent. The keyframe request sent when the relay goes live names a media SSRC the party declared in its own SDP or the relay latched from
  its admitted packets, never one the engine guessed, and goes to the address the relay forwards to.
  - **The far party's `sprop-parameter-sets` (RFC 6184 §8.1).** The caller cannot be told them in its frozen
    answer, so a far answer that carries a usable list in packetization mode 0 or 1 arms a first-IDR injector
    (`video_injector`) on the far-to-caller flow. The flow is a plain `SrtpBridge` flow registered **before**
    the far endpoint is redirected, so the first redirected datagram already finds its owner
    (`an_injected_far_video_leg_owns_its_endpoint_before_it_is_redirected`) and the gate below runs first: the
    bridge re-enforces the signalled-source gate and the latch, and a stranger is dropped before the injector
    sees it, so it can neither start the injection nor reach the caller
    (`a_stranger_cannot_drive_the_injector_or_reach_the_caller`). Order inside the bridge: source gate, latch,
    liveness stamp, injector, send; the injector never relaxes a gate, only withholds. Before the first IDR it
    drops every far RTP packet that does not begin one (RTCP, muxed on the port, passes); at the IDR it sends the
    sets that packet lacks under the two sequence numbers before it, so nothing is renumbered. While the flow is
    in userspace every packet at or before the number before the IDR is dropped (wrap-aware), and it stays there
    until the sequence is 64 packets past the IDR (RFC 3550 §A.1 reordering tolerance) or the timeout, so a late
    original cannot reach the caller under a number the sets used. The far endpoint is never given a `Forward`
    rule first: it goes from parked straight to the redirect the bridge owns, so no packet is relayed ahead of
    the injector. A set that cannot be sent holds the whole IDR back and the far party is asked for another.
    Each sweep acts on an injector only while it is still the call's, under the call's map entry, so a
    renegotiation or park that replaced the flow is never overwritten. Where the
    flow forwards to is the signalled caller address, the bridge's own latch for the caller's endpoint, or the
    datapath's latched source for it, in that order, so a NATed caller is still reached (an XDP backend keeps
    no latched source, and the signalled address is used). Once settled (or, when no IDR comes, three sweeps after arming, the stream then
    forwarding unchanged) the sweep returns the endpoint to the recorded
    `Forward` rule and a sweep later removes the bridge flow. The injection is cancelled by a renegotiation,
    by parking the video, by deleting the far leg and by teardown. Not covered: packetization mode 2, and a
    secure caller (refused on this path anyway).
- **HA.** The video sockets re-bind on their ports at restore, with the same gate and latch policy and the
  same directions. A secure stream also records its keys and each secure leg's rollover, so the standby's
  first packet past a wrap authenticates; its snapshot has a version of its own, so an older standby refuses
  it rather than restoring an unencrypted picture on a secure leg. A key that cannot be rebuilt refuses the
  restore.

### Layer 5g — The T.38 fax (UDPTL) relay path
A call may switch to fax: an `m=image <port> udptl t38` section (ITU-T T.38 Annex D, RFC 3362),
either alongside the audio or — the usual T.30 switchover — replacing it, in a re-INVITE that carries
no `m=audio` line at all. The engine anchors it to a **separate** endpoint per leg and relays it.
**RTPBleed is per-stream**, so the fax stream is a full inbound surface in its own right and gets its
own copy of Layers 2–3. Layer 1 is where it differs, and that difference is the whole design.

- **It is not RTP, so it does not ride the `Forward` path — at all.** A UDPTL datagram has no RTP
  header: its first two octets are a 16-bit sequence number, so its leading byte walks the whole
  `0..=255` range as the fax progresses and *aliases every RFC 7983 demux class* (Layer 1). Installed
  as a `FlowAction::Forward` flow it would be dropped in the datapath for roughly three datagrams in
  four, and the quarter landing in `128..=191` would be worse than dropped: `rtp_media_ssrc` reads
  bytes 8..12 and returns `Some(garbage)` rather than `None` for a datagram that merely looks like
  RTP, so the Layer-3 latch would pin a value that changes every packet. The stream is therefore
  installed as `FlowAction::Redirect` on both endpoints and relayed by `udptl_pipeline`. This is the
  arm Layer 1 already sanctions for non-RTP ("a redirected endpoint is entitled to non-RTP") and it
  leaves the `Forward` path's RTP-only rule — the RTPBleed fix — exactly as it was. No eBPF ABI
  change, and the XDP backend's own `Redirect` arm gates Layer 2 in-kernel before handing the
  datagram up.
- **The consumer re-enforces Layer 2 itself,** because on a non-ICE `Redirect` endpoint the UDP
  backend applies no source gate of its own (see the Layer 4 `Redirect` bullet). Each direction is
  gated to its peer's signalled address, tightened to the `received-from` public IP when the proxy
  supplied one, through the same `bridge_source_filter` the audio and text relays use — so the
  `symmetric` and `subnet-source` postures mean the same thing on a fax leg as anywhere else.
- **The latch is address-only and learns exactly once.** There is no SSRC to key a re-latch on, so
  there is no evidence a new source could ever offer that it is the same stream. `OpaqueLatch` runs
  the same `source_latch_verdict` state machine with `ssrc: None`, which already yields precisely
  this: learn the first accepted source, reject every later one. It is the posture Layer 3 already
  describes for an SSRC-less latch — *confirmed by its own source but never moved*. The consequence
  is deliberate and worth stating plainly: a genuine mid-call NAT rebind **kills** a fax rather than
  following it. A fax that stops is retried; a fax that follows an attacker is not a fax.
  - `SymmetricLatch` could **not** be reused. It deliberately does not store an SSRC-less learn (the
    carve-out that stops RTCP-before-RTP from aiming the reply), so on a stream that never carries an
    SSRC it accepts every source forever. Under the opt-in `symmetric` flag, where `SourceFilter::Any`
    makes the latch the only constraint left, that is no gate at all — the same hole Layer 3 records
    as already fixed once for RTP. The two latches share one state machine so they cannot drift.
- **The stream is never parsed.** A relay does not need the sequence number, the primary IFP packet
  or the redundancy — those are a contract between the two fax endpoints. The bytes that arrive are
  the bytes that leave, so this path adds no parser for untrusted input, and therefore no new attack
  surface and no new fuzz target.
- **Never forward into the void.** A direction with no resolved destination drops the datagram rather
  than guessing, exactly as the `Forward` path does.
- **A transport the engine cannot relay is declined, not passed through.** T.38 over TCP (Annex E)
  and over DTLS are legal and unsupported here; both are answered with `m=image 0` (RFC 3264 §6). An
  untouched section would advertise the UE's own address, so passing one through is not a no-op — it
  is a silent topology change that takes the media off the engine.
- **Idle reap + teardown.** The image endpoints are part of the call's endpoint set
  (`all_endpoint_ids`) for the media-timeout sweep and teardown, and the relay stamps datapath
  activity only for a datagram that cleared both gates — so a spoofed spray cannot extend a call's
  life, and a fax-only call (which by then carries no audio at all) is not reaped mid-transmission.

### Layer 5g-ii — The engine as a fax terminal (`fax_receive`, `fax_send`)
When a single-leg call armed with `fax_receive` or `fax_send` switches to T.38, the engine does not
relay the image stream: it **terminates** it. The fax terminal (`fax_terminal.rs`) is the T.30
receiver or transmitter, so unlike the relay it parses every datagram (UDPTL, then the T.38 IFP
packet, then HDLC frames and, when receiving, page data) and answers on the same endpoint. Both roles
sit behind one `StreamGate`, so the layers below are one implementation, not two. The stream is the same inbound surface as Layer 5g, and it gets the same
layers, in the same order, before any of those bytes are parsed:

- **Layer 1:** `FlowAction::Redirect`, installed only after the terminal is registered (the first
  datagram finds it), for the reasons Layer 5g gives. The terminals share the UDPTL relay's routing
  table (`UdptlRegistry`, one endpoint lookup), so the single redirect dispatcher needs nothing new.
- **Layer 2:** the image endpoint is gated to the address the re-offer's `m=image` signalled,
  tightened to `received-from`, through the same `bridge_source_filter`.
- **Layer 3:** the same learn-once `OpaqueLatch` (no SSRC, so never moved); an `asymmetric` caller
  never learns and is answered at its signalled address. The terminal's answers go to the latched
  source once there is one, else to the signalled address, and never anywhere else.
- **Parsing after the gates.** Only a datagram that cleared both reaches the UDPTL and IFP decoders,
  which are the fax crate's own and fuzzed there (`udptl_fuzz`, `t38_ifp_fuzz`); the page data goes to
  the T.4/T.6 decoder (`t4_decode_fuzz`) and out to a TIFF writer whose output the crate checks with
  third-party readers. A datagram that does not decode is dropped and counted, never fatal.
- **Bounded.** The terminal's mailbox is bounded (256) and a full one drops the datagram, like the
  relay's. Page decode and the TIFF append run on the blocking pool, one page at a time; the file is
  written once, at the end, to `<path>.partial`, synced, then renamed, so a reader never sees a half
  file. A sender's pages come from a file the controller named, read once at `fax_send` (at most
  16 MiB, parsed by the fuzzed `tiff_fuzz` reader before it is accepted) and coded on the blocking
  pool; nothing the peer sends reaches that file.
- **Liveness:** `Ingress::record` for every datagram, `Accepted` only past both gates, so a spoofed
  spray neither keeps the call alive nor reaches the parser. The image endpoint joins the call's
  endpoint set for the media-timeout sweep and teardown; teardown stops the terminal (`call_ended`,
  nothing more is sent) and frees the endpoint.

### Layer 5h — The MCPTT floor-control stream of a forwarding-room seat
A forwarding-room seat may offer `m=application <port> udp MCPTT` (3GPP TS 24.380 §14, SDP per
TS 24.379), or the MCVideo transmission control stream, `m=application <port> udp MCVideo` (3GPP TS 24.581
§4.3.3.1), which is the same surface under another token; everything below holds for both. Both tokens
are always *recognised*, and `profile.transmission_control_formats` picks which are *accepted*
(default `MCPTT`). A recognised section that is not accepted is declined with port 0 (RFC 3264 §6), so
neither token is ever passed through to the other party with the offerer's own address. The engine
anchors it on a **separate** `Redirect` endpoint per seat, because RTPBleed is
per-stream and the floor stream is a full inbound surface that reaches the controller. The stream
carries only RTCP APP packets (RFC 3550 §6.7). It is plain unless the controller keyed it (the SRTCP
rule below); SRTP for the media control channel (TS 24.380 §13) is not implemented, so the answer
never offers it.

- **Layer 2, the same source gate as the seat's audio.** The floor endpoint is gated to the address
  the floor m-line signalled (its own `c=`, else the session one), tightened to the `received-from`
  hint exactly as the audio is, or open under the opt-in `symmetric` flag. An ICE seat holds it open
  until its pair is selected and the room then narrows it to the selected address. A datagram from any
  other source never produces an event.
- **The floor opens when the audio path does.** A DTLS seat before its handshake and an ICE seat
  before its pair is selected have their floor datagrams refused, and `send_rtcp_app` to them is an
  error naming the seat, so floor control cannot race the decisions that gate the media.
- **Layer 3 is the learn-once `OpaqueLatch`, not the SSRC latch.** The stream has no RTP, and
  `rtp_media_ssrc` returns nothing for RTCP, so there is no SSRC to prove a new source is the same
  stream. The first gated source is learned as the reply address and every later source is refused,
  the posture Layer 5g describes for UDPTL. A NAT rebind therefore stops floor control rather than
  following it; the controller sees `forward_seat_inactive` for a seat that has gone quiet. An SSRC
  inside an APP packet is the sender's claim and is never used to move the latch.
- **Keyed floor is SRTCP, and nothing else is accepted.** A stream keyed by `profile.floor_keys` or
  `set_floor_keys` is `AEAD_AES_128_GCM` SRTCP (RFC 7714 §9; 3GPP TS 33.180 §9.4.1 requires RTCP
  protection between the UE and the server, §9.4.8 fixes the profile, §9.4.7 the 4-octet MKI that
  is the KFC-ID). A datagram is first checked by layer 2, then **authenticated**, then latched, then
  parsed. A plaintext packet, an unknown MKI, a failed tag and a replay (RFC 3711 §3.3.2, recorded
  only after the tag verified) are dropped, counted per seat or leg (`floor_refused`) and logged
  through the rate-limited refusal log (a replay at `debug` only). No APP packet from an
  unauthenticated datagram reaches the controller. The reply latch is committed only from an
  authenticated packet, and a datagram from a source other than the pinned one is refused before it
  is opened, so a forged datagram from the signalled host can neither pin the stream's destination
  nor spend an anti-replay slot. Outbound floor control on a keyed stream is always protected
  (E=1) under the newest key, never in the clear. The newest two keys are accepted
  (`set_floor_keys` replaces the set; an unchanged key keeps its replay state and the send index
  never moves back, because a reused (key, index) pair reuses the GCM IV, RFC 7714 §9.4). An
  unkeyed stream behaves exactly as before. The floor keys are never used on the audio stream's
  RTCP (a preserve seat's audio RTCP has keys of its own, `media_srtcp_keys`, Layer 5c-iii), and a
  floor data channel is protected by its DTLS association instead. The engine applies keys; the MIKEY-SAKKE exchange (§9.4.6) belongs to the
  controller.
- **Never forward into the void.** `send_rtcp_app` to a seat whose floor destination is not yet known
  (no address, or the seat not open yet) is refused for that seat, never guessed.
- **Floor messages are terminated, never relayed.** An APP packet from a seat becomes a control
  event for the controller that seated it and is not sent to any other seat. The controller decides
  what the room hears. The same holds for APP parts inside a seat's audio RTCP: they are surfaced,
  the reports in the same compound are read as before, and nothing is relayed.
- **A malformed datagram is counted and dropped.** `rtcp::app_packets` reads at most what the
  datagram's own length fields describe, never allocates and never panics; a datagram it cannot read
  to the end is counted per seat and logged at `debug`, and raises no event.
- **Events are not shed silently.** `rtcp_app` events use their own per-controller queue (4096),
  drained by the same connection loop. When it fills the *oldest* event is dropped, with an `error!`
  naming the room and seat, and `siphon_rtp_rtcp_app_dropped_total` / `statistics.rtcp_app_dropped_total`
  count it, so a floor message lost to a stuck controller is visible and never a surprise.
- **Liveness.** Datagrams that clear the gate stamp the floor endpoint's activity, and the inactivity
  scan takes the newer of a seat's audio and floor activity, so a seat that only sends floor traffic is
  not reported as quiet.
- **Teardown.** The floor endpoint is part of the seat's endpoints for `forward_leave`, a room's end,
  and an ICE failure, so it is freed with the seat and its route removed.
- **Two-party calls run the same gate.** A call's floor endpoints (`Leg::floor`) are `Redirect`ed and
  routed to `call_floor`, which applies layer 2 (the signalled floor address, tightened by the
  `received-from` hint, or the `symmetric` posture) and the learn-once latch per leg, and terminates the
  stream: nothing a party sends on it reaches the other party. They are part of the leg's endpoint set,
  so call teardown, the idle sweep's liveness reading and re-offers treat them like any other stream's
  endpoint, and a re-offer never moves a floor leg's gate. APP parts in a party's audio RTCP are read
  after the pipeline's own gate, decrypt and latch, and the compound is relayed as before. Each
  party's floor keys are its own: the offerer's from its `offer` profile, the answerer's from its
  `answer` profile (`answer_local` keys its one leg); one party may be keyed and the other not.
- **Audio RTCP of a floor call on the in-kernel relay leaves the kernel, behind the same gate.** A
  plain-relay call that carries a floor stream installs its relay rules with `rtcp_to_userspace`: RTP
  keeps forwarding in the backend, while an RTCP datagram (RFC 5761 §4 demux, muxed or on its own port)
  is handed to the `Redirect` stream **only after** layers 1 to 4 admitted it, in the UDP backend's
  `Forward` arm and in the XDP classifier alike. An unadmitted source is dropped there and never reaches
  userspace. The consumer (`rtcp_relay`) re-checks the rule's signalled-source filter, reads the APP
  parts (RFC 3550 §6.7), offers the datagram to the telemetry tap and relays it unchanged toward the
  peer's latched source, else its signalled RTCP address, as the backend's own arm does. It owns no
  latch of its own: the backend's is the one latch of the stream. The relay is registered with the call
  and removed at its teardown, and a re-answer that drops the floor stream removes it. Secure calls are
  not affected: their RTCP is already userspace.
- **A floor stream survives an HA failover without reopening learning or reusing an IV.** `checkpoint`
  reads the stream from the actor that owns it and records its gate, its reply address, its SSRC and, if
  keyed, its keys with the outgoing SRTCP index and the highest index received per key. `restore`
  re-binds the floor port, redirects it to the call-floor actor and registers the leg with the learn-once
  latch **already pinned** to the recorded source: a standby never lets the first sender win the stream
  (the RTPbleed rule), and a stream that had learned nothing learns once, as a new one does. The outgoing
  index resumes 2^16 past the recorded one (`SEND_INDEX_MARGIN`): the primary keeps sending between the
  checkpoint and its failure, and RFC 7714 §9.4 forbids protecting two packets under one key with one
  index. A margin that would leave the 31-bit index space refuses the restore; the index never wraps. The
  replay state of each key comes back closed at the highest received index (RFC 3711 §3.3.2), so the
  phone's last packets are not accepted twice; only packets the primary consumed after the checkpoint can
  be, once. The snapshot of a floor call carries its own version so a standby that predates this refuses
  it instead of resuming without the stream. A DTLS or data-channel floor stream is not carried (its keys
  come from the handshake) and the call is refused at `checkpoint`.

### WebRTC data channel (floor control for a browser seat)

A browser seat that bundles `m=application <port> UDP/DTLS/SCTP webrtc-datachannel` with its audio
(RFC 8841, RFC 8843) carries its MCPTT floor control on a data channel (`mcptt-floor`, 3GPP TS 24.380
has no WebRTC binding; the convention is siphon-rtp's own, docs/control/json.md). **This adds no UDP
ingress.** The SCTP association is carried as DTLS application data (RFC 8261 §5) inside the DTLS
association the seat's audio already runs, on the same `Redirect` endpoint:

- **Layers 1 to 4 are unchanged and come first.** The datagram is demultiplexed (RFC 7983), gated on
  the signalled or ICE-validated source and, on an ICE seat, held until the pair is validated, exactly
  as a DTLS handshake record is. A data channel record from any other source never reaches the driver.
- **Authenticated before parsed.** SCTP bytes are only handed to the SCTP stack after the DTLS record
  layer has decrypted them, and the DTLS association only completes after the peer's certificate has
  matched the `a=fingerprint` it signalled (RFC 5763 §5). Application data cannot arrive before that
  (`DtlsSession::write_application_data` refuses to send until then, and the driver feeds SCTP only
  from keyed-session events). An impersonator that cannot complete the handshake cannot reach the
  SCTP parser, the DCEP parser or the floor parser.
- **One owner.** The DTLS driver task of the seat's endpoint owns the DTLS session, the SCTP association
  and the channel state; it is the single task that reads them. The controller reaches it only through
  a bounded (64) mailbox, so a controller that outpaces the association gets `floor data channel
  congested` rather than a growing queue.
- **Bounded.** The advertised and enforced `a=max-message-size` is 65536, the receive window is twice
  that, and a larger message is dropped and counted. A floor message is parsed by the same
  `rtcp::app_packets` the UDP floor stream uses, which reads at most the message's own length fields.
  A string message, a malformed binary one, and a message on a stream that never completed its
  DATA_CHANNEL_OPEN are counted and dropped with no event. A message on another channel of a
  forwarding room's seat is too; on a two-party call's leg it is a general channel, below.
- **General channels (a two-party call's leg).** A channel with any label but the floor's is reported
  to the call's owner as `data_channel_open` / `data_channel_message` / `data_channel_closed` and is
  written to with `send_data_channel` / `open_data_channel` (owner-only, through the same bounded
  mailbox). The authenticated-before-parsed rule above covers it unchanged: these bytes are also
  only SCTP user messages inside the keyed DTLS association, and the controller sees a message only
  after the SCTP stack has reassembled it within `a=max-message-size`. Nothing here trusts the peer
  for memory: a leg carries at most 64 general channels, a controller's events for all of them
  share one bounded queue (512, counting a close slot reserved per open channel), and a channel that
  cannot be delivered is reset (RFC 8831 §6.7) and reported `overflow` rather than shed from the
  queue or buffered without bound. A peer cannot starve another controller: the queue is per
  controller, and the per-channel rate limit (10 000 a second) and size limit are the SCTP host's.
- **A negotiated stream opens without DCEP.** A stream the SDP mapped with `a=dcmap` (RFC 8864 §6.5,
  `webrtc_floor_dcsa`) is open once the association is, on the same authenticated DTLS association, so
  no new ingress and no earlier acceptance: only a stream id the signalled offer (or the answer to
  the engine's own offer) named is accepted without a DATA_CHANNEL_OPEN, and only for the floor
  label. Any other stream still needs its DATA_CHANNEL_OPEN or its messages are counted and dropped.
  A DATA_CHANNEL_OPEN on a negotiated stream is ignored and counted, never a reopen. A mapping with
  `max-retr` or `max-time` is not answered.
- **Teardown.** The channel lives and dies with the leg's endpoint: `forward_leave`, `delete` and a
  room's end drop the driver (and with it the association) and the channel plan together.
- **What is relaxed.** A leg with a data channel keeps its DTLS driver for the life of the leg, not for
  the 60 s last-flight retention window, and does not throttle its post-handshake DTLS output to the
  200 ms retransmission guard, which would otherwise drop SCTP packets. The guard was a CPU and
  bandwidth bound on a source that is already gated twice; SCTP's own congestion control bounds the
  channel traffic.

#### A data-only call (`PipelineKind::DataOnly`)

A call whose only section is the data channel (RFC 8841; `answer_local`, `offer_local`) has the same
DTLS driver and no media actor. The enforcement points are the ones above, and they are the same ones:

- **The leg is gated like any ICE leg.** Under the lite responder the handshake is held until a
  connectivity check validates a source (RFC 8445 §12) and the association's records go to it
  (§12.1.1). A later nomination of another pair moves them on the ICE rule alone: a data-only
  association is `IceRule` (§4 layer 4, "a later nomination"), so a fresh nominating check of equal or
  higher priority moves the path and a lower one is counted, while a phone call riding it classifies
  the endpoint for its own keys for as long as it lives. Under `--ice-full` the agent's selection does the same. An
  offer with no usable ICE runs on the signalled address, behind the source gate the profile draws.
  The bridge flow's own source gate is open under ICE, as for every ICE leg, because the datapath's
  layer-4 gate admits only the validated pair.
- **An ICE restart (RFC 8445 §9)** installs fresh credentials on the responder or agent while the
  previous session's validated source keeps carrying the association until the new session nominates
  one (§9.3); a check signed with the previous session's password is refused.
- **The association is bound to the signalled fingerprint** (RFC 5763 §5) whether or not `use_srtp` is
  negotiated. A **keyless** association (RFC 5764 §4.1.1) is therefore as authenticated as a keyed one;
  it only carries no SRTP keys. Such a leg never receives RTP: a datagram that is not STUN or DTLS is
  dropped before it reaches anything. A media leg still refuses a handshake that negotiated no
  profile (`UnsupportedProfile`); only a data-only leg is built to accept one.
- **A re-offer keeps the association only for an unchanged fingerprint and `a=tls-id`** (RFC 8842
  §5.5). A changed one retires the association and every channel with it (`association_lost`), so a
  stale peer cannot ride a new identity.
- **Every DTLS record carrying SCTP is bounded to about 1200 octets** (RFC 8261 §5): the SCTP packet
  size is capped at 1160, so a large message is fragmented into DATA chunks and never relies on IP
  fragmentation.
- **Interception and media verbs are refused by name.** There is no media to tap or record, so
  `attach_x3`, `start_recording` and the rest answer `data-only-call` instead of succeeding hollowly.

#### A phone call on a data-only association (`offer` / `answer` with an `association`)

A phone call whose WebRTC side rides a data-only call's transport (RFC 8843, RFC 8842 §5.5) adds no
endpoint, no handshake and no ICE session of its own, so nothing in the latch or the source gate is
new, and the data-only call's enforcement points stay the ones that decide what the shared endpoint
accepts:

- **One owner of the association's media.** The bridge flow of the data-only call's endpoint hands an
  accepted RTP datagram to the owner it names: nothing while no phone call rides it (a datagram that
  is not STUN or DTLS is dropped, as above), the phone call's media actor while one does
  (`DtlsBridge::set_media_owner`). The actor is keyed with the key the association's own handshake
  produced and retained (RFC 5764 §4.2); it holds the only copy of the crypto, as for any DTLS leg.
  The key is never produced by a second handshake, and an association whose handshake negotiated no
  `use_srtp` has none to give (`dtls-association-unkeyed`).
- **The gate is the data-only call's, not the phone call's.** Under ICE the datapath's layer-4 gate
  admits only the pair a connectivity check validated (§4 layer 4), and the actor's own gate narrows
  to the selected pair (RFC 8445 §12.1.1, §8.1.1) as the association follows a restart and a later
  nomination (`follow_association_ice`). Without ICE the gate is the exact signalled address, drawn by
  `AnswerWiring::near_gate` (the app offered) or `AnswerWiring::far_gate` (the app is rung, `side:
  far`) and **never** by the answer's profile: `symmetric` and `subnet-source` on
  the phone call are about the far party (they widen its leg, which owns its endpoint), and applying
  them to the borrowed leg would let a stranger holding SRTP latch the app's call before the app sent
  a packet. A regression test pins it: a valid-SRTP datagram from another host is relayed to nobody.
- **No re-latch, no void.** The actor latches the first accepted source and never moves to another
  (§4.7); until a pair is validated the leg sends nothing.
- **Ringing the app (`side: far`) does not move the shared transport before the answer says so.** The
  session offer restates the data-only call's own ICE credentials and candidates (no restart, no new
  gathering, no early-ICE arming on the borrowed endpoint) and its `m=application` section as it is;
  the app's answer is checked against the association (certificate, `a=tls-id`, complementary role,
  RFC 8842 §5.5) before the phone call installs anything, so an answer on another identity is refused
  and registers no second association on the endpoint. Only when the answer is accepted and carries ICE
  credentials other than the ones the app offered with (RFC 8445 §9: its edge restarted ICE) are they
  adopted as the association's peer credentials; the engine's own never change, and a stranger's
  checks, which cannot be signed with the engine's password, still validate nothing.
- **Each party sees only its own leg's ICE credentials.** The password of the association's ICE
  session is the MESSAGE-INTEGRITY key of every check toward its transport (RFC 8445 §7.2.2, RFC 5389
  §15.4), and a party holding it could sign checks that move the pair ICE validated. The call holds one
  set of credentials for both legs, and on the app's own call (`side: near`) it is the association's, so
  the far party's leg runs without ICE (as `ice: remove`, whatever the profile says): its offer and every
  re-offer toward it strip ICE, nothing is gathered or armed on its endpoints, and a far answer that
  carries ICE is not run. The app's half keeps the association's session. On a ringing call (`side: far`)
  the app is offered the association's credentials only, and the desk only the call's own. Per-leg
  credentials, which would let the far party run ICE of its own, need a set per leg in the call's state
  (answer, re-offer, snapshot) and are not done. Enforcement: `offer_borrowing`'s `far_ice_removed`.
- **One association at a time, one offer at a time.** The registry reserves the association atomically
  (`association-busy`) and an offer is outstanding until its answer (`association-offer-pending`, RFC
  3264 §4), so two controllers' commands cannot both take the transport.
- **The DTLS identity is the association's.** An offer naming another certificate or `a=tls-id` is
  refused (`association-dtls-changed`, RFC 8842 §3.1); a re-offer of the data-only call that replaces
  the association ends the phone call with it.
- **Teardown.** The phone call's end hands the media back to the data-only call (the association, its
  channels and its retained key untouched), and the data-only call's end ends the phone call first
  (`association_lost`), while the endpoint is still bound.

### Layer 5e — The WebSocket-takeover Redirect path
A **takeover** call (`ProfileFlags.ws_uri`, `PipelineKind::Ws`) points leg A's RTP endpoint at
`FlowAction::Redirect` and makes an external WebSocket media server A's far side; the A↔B
relay/transcode path is deliberately not wired. That makes the engine A's *only* peer — and therefore,
when A negotiated SRTP, A's cryptographic peer. It is a full inbound surface, so it carries its own
copy of Layers 1–4.

**Order of installation.** The bridge is registered (route, source gate and latch) before leg A's
`Redirect` lands, because a redirected datagram that finds no owner is dropped; the displaced relay is
switched off back to back with that redirect; and `ws_bridge_started` is announced only once the
redirect has succeeded. A refused redirect deregisters the bridge, aborts its tasks without any
lifecycle event, puts the displaced relay back, and fails the verb, so the call keeps relaying on its
old path.

> **Status (landed — secure takeover):** a takeover leg on a secure offerer terminates SRTP on its own
> `WsSecureLeg` (`engine/src/ws_bridge.rs`), keyed by SDES (RFC 4568) in the answer or by the RFC 5764
> handshake. Only `answer_local` supports it; `offer`/`answer` refuse it (see "Where a secure takeover
> is refused" below).

- **Source gate (RTPBleed, restated for `Redirect`).** `WsRegistry::dispatch` re-enforces the
  signalled-source gate (`Exact`/`Subnet`/`Any`, tightened by the `received-from` public-IP hint)
  before anything reaches the bridge — `Redirect` bypasses the datapath's Forward-path gate, exactly as
  on Layers 5a–5d.
- **Idle reap.** `WsRegistry::dispatch` stamps the endpoint's activity on each packet that clears the
  gate and, on a secure leg, SRTP authentication — before the bridge's mailbox, so a bridge that is
  momentarily behind is not mistaken for a dead call, and after both checks, so an off-source or
  forged packet cannot hold one open. A takeover leg is the one userspace `Redirect` consumer with no
  per-call actor to stamp from (the media pipeline, the conference room and the text relay each stamp
  from an actor that owns a datapath; a takeover leg's bridge task lives in `siphon-rtp-media` and
  never sees one), so the registry carries the datapath itself as a narrow `MediaActivity` handle on
  the route. Without it the endpoint's `last_seen` never leaves the call's `created_tick` and Layer 6
  tears the call down at the media timeout mid-conversation — indistinguishable, from the outside,
  from the caller hanging up.
- **The downlink runs on the engine's clock, not the server's, and never stops.** The bridge core
  drains its playout by *samples* — exactly one ptime per tick — rather than by whole WS frames, so
  the RTP cadence is the engine's whatever framing the server chose. This is a NAT property as much
  as a correctness one: the leg now emits continuously (a low-level comfort floor between turns
  rather than nothing), which is what keeps the pinhole toward a NATed caller open for the whole
  call. A takeover leg has no second party whose media would hold that pinhole open for it — it is
  the caller's only far side — so a leg that emitted only while the bot spoke left the return path to
  expire between turns, on top of reading as dead air.
- **The hint aims the downlink too, and the leg latches its own egress (§4 layers 2 and 3).** The
  same `(hint IP, signalled port)` pair the gate keys on is where the bridge's drain task starts
  sending, at every setup site — the two-leg `offer`, the single-leg `answer_local`, a `ws_uri` that
  arrives first at `answer`, and the runtime attach's fallback when the relay it displaced had not
  latched anything yet. From there `WsRegistry::dispatch` applies the same SSRC-consistent
  symmetric-RTP latch the relay and transcode paths use (`WsEgress`, sharing `SymmetricLatch` with
  `media_pipeline` so the two userspace `Redirect` paths cannot drift): the first packet to pass the
  gate — and, on a secure leg, SRTP authentication — re-points the downlink at the source it actually
  arrived from, a new source keeping the stream's SSRC follows a genuine NAT rebind, and a new source
  carrying a different SSRC never moves it. Only RTP media is offered to the latch, so a STUN or DTLS
  record on a muxed takeover port cannot steer the call's audio.
  - Gating on the hint while still *sending* to the private `c=` is the general defect §4 layer 2
    describes, but it is worse here than on a relay leg and it is worth being explicit about why:
    a relay leg is corrected by the datapath's latch on the peer's first accepted packet, whereas a
    takeover leg has no reverse relay direction and so no forward rule and no datapath latch behind
    it. Nothing corrected it, so a NATed caller's downlink went to an RFC 1918 address for the life
    of the call — signalling clean, uplink arriving and decoding perfectly, and silence back.
  - The `symmetric` profile flag was never the fix for this and is not one now. It widens the
    ingress *gate* to `Any`, a strictly weaker Layer 2, and before the latch existed it did nothing
    whatever about where the downlink was aimed — a takeover leg with it set still sent to the
    private `c=`. With the latch in place a `symmetric` takeover leg does now follow the first source
    that reaches it, exactly as a `symmetric` relay leg has always done; that width is what the flag
    asks for, and it is still the wrong tool here, because the `received-from` hint reaches the same
    destination while leaving the gate `Exact`.
  - On an **ICE** leg the latch is off entirely (`WsEgress::ice_managed`). The agent's selection is
    the only thing that may adopt a transport (Layer 4, RFC 8445 §7.3.1.3) — the same posture the
    datapath takes by installing `LatchPolicy::Off` on an ICE relay leg — so media from an unselected
    port on the selected address is forwarded but never re-points the downlink.
- **Only `answer_local` can be a secure offerer's far side, and that is a structural fact, not a
  policy.** The engine has to advertise *its own* keying (`a=crypto`, or `a=fingerprint` + the
  complement `a=setup` per RFC 5763 §5) in the answer that goes back to A. `answer_local` writes that
  answer itself. `offer`/`answer` do not: the answer delivered to A there is rewritten from **B's**
  SDP, and on a takeover call B does not exist. Advertising nothing (the pre-change behaviour) left A
  encrypting to an engine that had no key, and the downlink leaving in the clear.
- **The leg owns its crypto, and the crypto lives in one module.** `WsSecureLeg` holds the RFC 3711
  inbound and outbound contexts for the leg; the registry decrypts ingress on the way to the bridge and
  the bridge's drain task encrypts egress on the way out, both through that one type. The bridge itself
  never sees ciphertext and never sees the key — the same single-owner rule Layers 5b–5d follow.
- **Fail-closed in both directions.** An unkeyed leg (a DTLS handshake that has not finished), an SRTP
  authentication failure, or a crypto error drops the packet:
  - **ingress** — unkeyed or unauthenticated SRTP is never handed to the decoder, so ciphertext cannot
    be decoded as G.711 and streamed to the WS server as if it were audio (RFC 3711 §3.3);
  - **egress** — the downlink is *dropped*, never emitted in the clear. This is the half that matters
    most, and it is not hypothetical: the takeover bridge's ticker produces a downlink frame every
    ptime whether or not the leg is keyed, so a fail-open drain would spray plaintext RTP at a peer
    that negotiated encryption for the whole duration of the handshake.
  A takeover call has exactly **one** egress site — the bridge's drain task — because every other
  emitter (`play_media`, `play_dtmf`, pcap recording, SIPREC, the WS tee) already refuses a
  `PipelineKind::Ws` call and a takeover call has neither a media actor nor a forward rule. That is
  what makes a single encrypt point sufficient here, where Layer 5b needed a `push_egress` choke point.
- **SRTCP has no consumer and is dropped.** The bridge speaks PCM to the WS server, not RTCP, so an
  SRTCP packet on a muxed takeover port is discarded at the RFC 5761 §4 demux rather than decrypted and
  thrown away.
- **DTLS-SRTP reuses the existing bridge, unchanged.** The endpoint stays owned by `dtls_bridge.rs` for
  the two DTLS-specific jobs (the RFC 7983 demux and the handshake); accepted media is forwarded to the
  WS leg **still encrypted** via `PipelineTarget::Ws`, and the handshake's key is installed into the
  leg's `WsSecureLeg` before media is released — the same "key first, then publish" ordering
  `PipelineTarget::Call` and `PipelineTarget::Conference` use, with one fewer hop (the registry write
  is synchronous, so there is no mailbox to race).
- **Full ICE on a takeover leg, and why ice-lite is refused.** A takeover leg's egress belongs to the
  bridge's drain task, not to a datapath forward rule, so `Datapath::adopt_source` alone never reaches
  it — the selection is additionally routed to `WsRegistry::ice_selected` (driven from
  `Engine::drive_ice_agents`, exactly as a conference seat is), which re-points the drain's destination
  at the selected pair and narrows the source gate to it.
  - The pre-selection window is **not** permissive: the gate starts `Any` because a peer-reflexive
    check legitimately arrives from a transport the SDP never carried (RFC 8445 §7.3.1.3), and that is
    only safe because the `ice_pending` flag drops **all** media until the agent selects.
  - An ICE offerer with **no full agent** available (`--ice-full` off, or a peer that supplied no
    credentials/candidates) is **refused**, not downgraded to the ice-lite responder. The responder
    adopts the validated source into the datapath's own latch, which gates a `Forward` rule — and a
    takeover leg is `Redirect`, so that gate never runs. Accepting would produce a leg that is open at
    Layer 2 and deaf at Layer 4: wide to the world on ingress and sending its downlink to an address a
    NATed peer cannot receive on. `ICE=remove` remains the explicit escape hatch.
  - A DTLS takeover leg under full ICE holds its handshake for the selection (RFC 8445 §12,
    `gate_on_ice`), and only when an agent is actually running.
- **Where a secure takeover is refused.** Each refusal is returned at **offer** time (or at
  `answer_local`, which *is* the offer-time decision for a single-leg call) with a stable leading
  token, so a controller learns it before it commits to the dialog rather than discovering silent
  one-way audio afterwards:

  | Shape | Verb | Reason token |
  |---|---|---|
  | Secure (SDES or DTLS) offerer + `ws_uri` | `offer` / `answer` | `ws-takeover-secure-offerer` |
  | ICE offerer + `ws_uri` | `offer` / `answer` | `ws-takeover-ice-offerer` |
  | **SDES** offerer, no `ws_uri` (single-leg IVR/echo/voicemail) | `answer_local` | terminated on the single-leg media pipeline — the engine answers its own `a=crypto` and holds the `SecureLeg` |
  | **DTLS** offerer, no `ws_uri` (single-leg IVR/echo/voicemail) | `answer_local` | terminated on the single-leg media pipeline — the handshake runs in front of the endpoint (held for the ICE selection when an agent runs) and keys both directions, which send nothing until then |
  | `RTP/SAVP` with no usable `a=crypto`; `UDP/TLS/RTP/SAVPF` with no `a=fingerprint`; no engine certificate | `answer_local` | `ws-takeover-unkeyable` |
  | ICE offer with no credentials to serve (`ICE=force` on a plain offer) | `answer_local` | `ws-takeover-ice-unsupported` |

  The class of bug being closed is "accepted silently", not "DTLS specifically": every one of these
  used to return `ok` on a call whose media went nowhere.
- **Renegotiated SDES keys follow the takeover leg (RFC 4568 §6, §7.1.4).** A single-leg SDES call
  keeps the engine's key and the caller's key on the call, so a `reoffer` from the caller that
  carries a new `a=crypto` is answered with the engine's own key restated under the **tag of the
  line it accepted** (RFC 4568 §5.1.3; the caller's line is never echoed back) and re-keys the live
  `WsSecureLeg` before the answer is returned (`WsSecureLeg::adopt`, over `SecureLeg::adopt_moved`).
  The caller's new key opens ingress from then on and a repeated key keeps its context (rollover
  counter and send window, RFC 3711 §3.3.1, §9.1). A changed key from a caller whose address and
  port are unchanged carries the stream's inbound rollover over (RFC 4568 §7.1.4 is silent on it and
  the stream did not restart); a changed key from a caller whose **port** moved (same IP, same SSRC)
  opens a fresh inbound context at ROC 0 with no seeded sequence or replay state (RFC 4568 §7.1.4: a
  moved sender MUST bring a new key and a new context; §6.4: ROC is zero when an SSRC starts). That
  is all the ws route follows: a caller that moves to another **IP**, or to a new port with a **new
  SSRC**, is not followed (the gate and latch of the takeover leg are unchanged by a re-offer and the
  route has no superseded-port bar), so its media is dropped by them as before. The rule
  lives in `SecureLeg::adopt_moved`; on the single-leg path the re-offer computes the move from the
  call's last **real** remote address (`0.0.0.0` and port 0, the old-style hold of RFC 3264 §8.4,
  are never a move, in either direction, so a hold and its unhold are judged against the address
  before the hold; the value is not checkpointed and is learned again at the next re-offer), the two-leg SDES install paths still call `SecureLeg::adopt` and
  so always carry state. The call record and the leg change only once the answer is built: a
  re-offer refused anywhere earlier leaves the old crypto parameters in place (§7.1.4). A re-offer
  with a **new** key that finds no live leg to re-key (it is between owners during an attach or
  detach) is refused as `sdes-rekey-unavailable` before the call record is written, instead of
  being answered while the leg keeps its old key; a refusal that comes after A's address was recorded (a late rewrite error, or the
  re-key finding no leg after all) puts A's recorded address and its last real value back, so the
  retry is still judged against where A really was. A refresh that repeats both keys (master key,
  salt and MKI) is answered as
  before, while an MKI-only change is applied to the live leg or refused like a new key. A re-offer that moves the crypto-suite is refused rather than re-minted. **Limitation:** a
  new key brought on a `c=0.0.0.0` hold itself is judged unmoved (the hold names no sender), so a
  peer that moves and then opens that key at ROC 0 after a sequence wrap fails authentication; the
  key brought on the unhold is judged correctly. The previous
  inbound key is **not** kept alive: a packet sealed under it after the switch fails authentication
  and is counted as `auth`, so the re-key never widens what authenticates, and the source gate and
  the latch are untouched. A re-offer that no longer carries a usable `a=crypto` on a keyable suite
  is refused (`the caller's leg is SDES-SRTP (RFC 4568) and A's re-offer carries no usable a=crypto;
  not supported on a live call`) and the leg keeps its keys, where it used to be answered as plain
  RTP. The anchored path (`attach_ws_bridge` on an `answer_local` call) moves the very leg the
  pipeline holds, so a re-offer on either side of the attach lands on the same keys. A two-leg call
  has no SDES takeover to re-key on the bridge: `offer`/`answer` refuse it
  (`ws-takeover-secure-offerer`, above), and a runtime takeover of a secure call is taken from the
  media actor instead, which keeps the leg's own keys (Layer 5d-iv).
- **HA.** A takeover call is not restorable — the external WebSocket session is not replicable state —
  so `checkpoint` refuses a single-leg call outright and `restore` rejects a `Ws` snapshot. Securing
  the leg does not change that; it is refused for the same reason it was before.
- **Runtime lifecycle (`attach_ws_bridge` / `detach_ws_bridge`) inherits every layer above, and adds
  no new way in.** A bridge can now be attached to a call already up, moved to a different server, and
  removed again. None of that touches how a packet is accepted:
  - **An attach's `profile` is read for the wire rate and uplink processing only.** The symmetric /
    subnet-source flags that shape the gate at negotiation are not read from it, so a runtime attach
    cannot widen the gate the negotiation installed.
  - **A re-point carries the gate, the keying and the egress across; it never re-derives them.** The
    replacement bridge is handed the *live* `SourceFilter` — already narrowed to the selected pair if
    ICE has chosen one — the same `WsSecureLeg`, and the same egress watch. Rebuilding any of the
    three from the signalling would silently widen the Layer 2 gate back to the `c=` address, drop a
    secure leg's keys, and aim the downlink at an address a NATed peer cannot receive on. (The watch is
    also written with `send_replace` rather than `send`, so a selection landing while no drain task
    holds a receiver is still recorded for the bridge that follows.)
  - **Taking over a live relay keeps that relay's own gate, and follows its latch.** The bridge inherits
    the `accepted_source` from the `Forward` rule it displaces, so the leg is gated exactly as it was a
    packet earlier. Its downlink goes to the address the relay had **latched** (Layer 3) rather than the
    signalled `c=`, read through `Datapath::latched_source` — a symmetric-RTP peer's real port is
    routinely not the one its SDP advertised, so re-deriving the destination from the signalling would
    break precisely the calls the latch exists for. That read is for **continuity only**: it reports the
    media path as it stands and makes no claim that a connectivity check authenticated it, which is why
    it is a separate method from `ice_validated_source` and never feeds a trust decision.
  - **A runtime attach on a secure or ICE leg is taken over inside the media actor, not refused.** The
    two negotiation-time refusals (`ws-takeover-secure-offerer`, `ws-takeover-ice-offerer`) stay on
    `offer` and `answer` with `ws_uri`, where the bridge would own the leg. A runtime
    `attach_ws_bridge` on a secure (SDES, DTLS) or ICE call does not move the leg at all: the actor
    keeps the keys, the association and the selected pair, and takes the offerer from there
    (Layer 5d-iv). What this registry path still takes is a plain relay, with or without an
    interception; re-pointing an *existing* bridge is unaffected, that leg was keyed and armed when
    it was negotiated and the state is carried, not rebuilt.
  - **A bot can take over the engine's own leg.** On a single-leg call running on the engine's pipeline
    the attach stops the pipeline and **awaits** its exit before the bridge is installed, so the two
    never send on one endpoint together (RFC 3550 §5.1) and never share one SDES context (RFC 3711
    §9.1: one index, two senders, is a two-time pad). The context then *moves* to the bridge — the
    call's handle is the last one left, so it is unwrapped rather than cloned — and the gate is drawn
    from the call's stored posture exactly as the pipeline's was. Everything that can refuse does so
    before the pipeline stops; anything that fails after it puts the call back on a pipeline rather
    than leaving it with no media path.
  - **A detach restores exactly what the attach displaced.** The stored `Forward` rules are reinstalled
    verbatim, gate and latch policy included; the datapath keeps the latch in separate state, so a flow
    install does not disturb it and a NATed leg keeps the path it had. A bridge that was *negotiated*
    (`ws_uri`) on a single-leg call displaced nothing; its detach promotes the leg onto the engine's
    own pipeline, whose source gate is drawn from the call's stored posture and `received-from` hint —
    the same inputs the bridge's gate was drawn from, so the gate does not widen across the
    hand-over. An SDES leg's `SecureLeg` is moved, not re-derived, so the peer's rollover counter and
    replay window carry over (RFC 3711 §3.3.1). A DTLS leg keeps its association: the bridge's flow
    is retargeted from one owner to the other (`DtlsBridge::retarget`) and the key moves with it,
    so the peer sees no new handshake (RFC 8842 §5.5); a flow whose handshake is still running is
    not moved, since its session would key the owner being torn down. An ICE leg keeps its agent:
    each new owner starts on the pair already selected, and a selection that landed while neither
    owner had a route is read again once the new one exists. A two-leg negotiated takeover is
    refused before anything stops.
  - **An ICE takeover leg's downlink has no destination until its agent selects.** `WsEgress` holds
    `None` rather than the signalled address, so the drain sends nothing before the selection (RFC
    8445 §12), as a conference seat and the engine's own pipeline already did.
  - **`block_media` / `unblock_media` are refused on a takeover call.** A taken-over call still holds
    the displaced relay's `Forward` rules so its detach can reinstall them, and `unblock` walks exactly
    that list — it would have pulled leg A back off the bridge silently. This joins the existing
    refusals (`play_media`, `play_dtmf`, recording, SIPREC, the tee, `block_dtmf`), so the "one egress
    site" property above still holds.

### Layer 6 — Media timeout & dead-path teardown
A flow that has received no *accepted* packet for `T` ticks is torn down and reported.

> **Status (landed):** the **reaper + event delivery** — `Engine::reap_idle(idle_ticks,
> held_idle_ticks, setup_ticks)` frees calls whose media has been idle (returning their ports/FDs and
> registry/quota slots) and pushes `Event::MediaTimeout` to the owning control connection over the
> server's per-connection event channel (`Engine::register_client` + the connection `select!`-loop;
> bounded, drop-on-backpressure). Activity is stamped on every accepted packet against the datapath's
> logical clock (`now_ticks` / `advance_clock` / `last_activity`); the daemon advances it ~1 tick/s
> and sweeps.

- Frees ports/FDs (availability), surfaces one-way-audio and failed-NAT cases, and is the non-ICE
  analogue of consent loss.
- **Determinism:** the sweep clock is an injected tick source — `tokio::time` advances it in
  production, tests advance it explicitly via `advance_clock` (project rule: never `Instant::now()`).
- **Silence is only evidence while someone was expected to speak.** A dead media path and a call on
  hold are *identical* at the packet layer, and only the SDP distinguishes them. RFC 3264 §8.4 defines
  hold as an offer marked `sendonly` (answered `recvonly`), or `inactive` when both ends hold it, and
  is explicit that the holding party *"MAY send media (e.g., music on hold) or MAY send nothing"* — so
  `sendonly` guarantees a packet no more than `recvonly` does. Hold, park and queue are all this state
  and they last minutes, so a rule that reads "no packets from anyone" tears the call down while the
  user is still holding the handset.

  The engine therefore parses the direction attribute (RFC 4566 §6 / RFC 8866 §6.7, media-level
  winning over session-level — `sdp::MediaDirection`) on every offer, answer and `reoffer`, records it
  per party (`Call::near_direction` / `far_direction`), and treats a call where **either** party has
  taken the stream off `sendrecv` as *held* (`Call::is_held`). A held call is measured against
  `--held-media-timeout-secs` (default 7200, `0` = never) rather than `--media-timeout-secs`; an
  unhold re-offer re-arms the short timer, and the `Event::MediaTimeout` `reason`
  (`no_media` / `held_too_long`) reports which rule fired. Everything else is unchanged, down to the
  endpoint set read — a held call carrying music-on-hold refreshes its own ceiling like any other.

  **This does not weaken the gate.** The direction attribute only selects *which ceiling* applies; it
  never makes a packet acceptable. Liveness is still claimed only for media that cleared the source
  gate and, where there is crypto, SRTP authentication, so an attacker cannot extend a call's life by
  spraying it — and cannot shorten one either, since the attribute comes from the signalling path the
  controller already owns, not from the media path.
- **Silence that was never due is not evidence at all.** A controller anchors media when it *builds
  the offer*, before it dials, so a call that is still ringing has no media by definition — its
  activity sits at `Call::created_tick` because nothing was ever asked for, not because something
  stopped. Measured against `--media-timeout-secs` the anchor's budget races the controller's own ring
  budget and wins it (the anchor was created a fraction of a second before the ring deadline was
  armed), so a call that merely rang out is reported as a media fault and the controller's ring-timeout
  path — where its failure response and route-failure hook live — never runs.

  A call anchored by `offer` (`Call::anchored_before_answer`) that has carried **no** accepted packet
  on any endpoint is therefore measured against `--setup-timeout-secs` (default 300, `0` = never) and
  reported as `setup_timeout`. `answer_local` is excluded — that command *is* the answer, so media is
  due one round trip later — as is a call restored from an HA checkpoint, which was answered on the
  node that checkpointed it and whose media path the standby adopts live. The three ceilings are tried
  held → setup → dead path: the setup rule is the narrower claim, and the first accepted packet on any
  leg moves the call onto the dead-path rule for the rest of its life (`last_activity` is sticky), so a
  mid-call failure is still reaped at `--media-timeout-secs` unchanged. This is the split rtpengine
  makes between its `timeout` and its `silent-timeout`.

  **This does not weaken the gate either.** The ceiling is selected from how the call was *signalled*
  and from whether a packet has ever cleared the gate — never from the contents of an unaccepted one.
  An off-path attacker spraying a ringing call's port therefore moves nothing: its packets are dropped
  before they are stamped, and a dropped packet is neither liveness nor a first packet. A source that
  *does* pass the gate would move the call onto the shorter dead-path ceiling — but a source that
  passes the gate is, by construction, indistinguishable from the signalled peer, and it can already
  inject media, which is the larger problem the earlier layers exist to prevent. Note the direction:
  the setup ceiling is the longer one, so the only thing a gate-passing source can do here is shorten
  a budget, never extend one.
- **A data channel association's consent (RFC 7675 §5.1).** An ICE-lite leg sends no consent checks
  (RFC 7675 §4), but its peer does, about every 5 s, and that is the only liveness signal a data-only
  association has (the SCTP stack sends no heartbeats). The datapath therefore stamps, on its logical
  clock, each Binding request that passed MESSAGE-INTEGRITY **and** came from the endpoint's
  ICE-validated source (`Datapath::ice_consent_tick`, written in `handle_stun` beside the nomination).
  A valid check from any other source is answered, as RFC 8445 §7.3 requires, but is not stamped: it
  proves nothing about the pair the engine sends on, so a stranger who holds the credentials from the
  SDP can neither keep a dead association alive nor, below the nominated PRIORITY (RFC 8445 §8.1.1),
  move the path. The stamp feeds only the liveness sweep (`Engine::drive_association_liveness`),
  never the source gate or the latch: it adopts nothing and widens nothing. A leg judged this way is
  ended once the stamp is `--data-channel-liveness-timeout-secs` old (default 30). The `--ice-full`
  agent applies the same rule to its selected pair; a DTLS `close_notify`, alert or unreadable record
  ends the leg at once (`docs/control/json.md`, Liveness).
- **Conference seats follow the same rule** (`ConferenceRegistry::reap_idle`): a participant that
  joined `recvonly` or `inactive` — a listen-only webinar attendee — owes the room no media, so it is
  measured against the held ceiling instead of the media timeout. Seats have no *setup* ceiling: a
  controller only seats a leg it has already answered, so a seat is never in setup.

### 4.7 Data-model changes implied
> **Landed in M-S1:** `SourceFilter` (`Exact`/`Subnet`/`Any`) and `LatchPolicy`
> (`Off`/`SignalledOnly`/`Symmetric`) on `ForwardRule`, and an SSRC-aware latch state. The
> `last_seen` field and the timeout sweep arrive with layer 6.

Concrete, minimal, additive to the existing datapath seam:

- **`ForwardRule`** ([datapath/src/lib.rs](https://github.com/siphon-project/siphon-rtp/blob/main/crates/siphon-rtp-datapath/src/lib.rs)) gains:
  - `accepted_source: SourceFilter` — `Exact(IpAddr)` | `Subnet(IpAddr, prefix)` | `Any`.
  - `latch: LatchPolicy` — `Off` | `SignalledOnly` | `Symmetric`.
  (`out_dst` stays the send target; `allow_latch: bool` is subsumed by `latch`.)
- **Latch state** becomes `DashMap<EndpointId, LatchState { addr, ssrc: Option<u32>, last_seen }>`
  instead of a bare `SocketAddr`.
- **`recv_loop`** gains the pipeline: demux byte0 → source-gate → SSRC-consistent latch/relatch →
  dispatch. The unconditional `or_insert` is removed.
- **Engine** ([engine/src/engine/answer.rs](https://github.com/siphon-project/siphon-rtp/blob/main/crates/siphon-rtp-engine/src/engine/answer.rs)) fills
  `accepted_source` / `latch` from the parsed SDP remote address and `ProfileFlags.flags` at
  `answer` time, and starts the timeout sweep.
- **`siphon-rtp-media`** supplies the RTP header parse (version, PT, SSRC) the latch needs — already
  the right home.

---

## 5. Control-plane & DoS hardening (A3, availability)

Distinct from the media latch but part of the same security surface.

- **Port/FD exhaustion.** **Landed:** `alloc_endpoint` is now bounded — `UdpLoopbackDatapath`
  caps concurrent endpoints (`with_max_endpoints`, strict atomic reservation) and returns
  `PoolExhausted`, so `offer` fails cleanly and frees the ports on `delete` instead of exhausting
  host FDs. **Remaining:** a **per-client quota** (needs control-client identity) and wiring the cap
  to daemon config.
- **Control authz.** **Landed:** every call is owned by the `ClientId` of the control client that
  created it via `offer`; `answer` / `query` / `delete` from any other client see the call as
  unknown (so a client cannot tear down, inspect, or even probe for a call it does not own), and
  `list` returns only the caller's own calls.
- **Call scope relaxes ownership, on purpose.** **Landed:** a control frame may name a `scope`,
  and the engine keys the call by `(scope, call_id)` so that several functions on one call path
  can share an engine. An unscoped call is owned exactly as above. A scoped call is reachable by
  **every** client that names its scope, because two instances of one function have to be able
  to answer and release each other's offers. `list` stays the creating client's own calls, in one
  scope per request, so a controller's orphan reap still cannot delete a peer's calls. A scope is
  a name, not a credential: it is bounded (64 bytes of ASCII letters, digits, `-`, `_`) and
  validated on every verb, but any authenticated client may name any scope. **Remaining:**
  restricting scopes per connection, which needs a credential per controller before it means
  anything (one shared secret cannot tell controllers apart).
- **Control-client identity survives a reconnect.** **Landed:** `Authenticate` carries an optional
  `controller_id`, the stable identity of the controller *process*. The server resolves it to a
  `ClientId` — minted from the connection's own ordinal on first sight, returned unchanged on every
  later connection — so a reconnect re-attaches to the calls, the event sink and the quota row it
  already owned. A connection that presents no id keeps connection-scoped identity, which is the
  previous behaviour exactly.
  This is not a restart-only concern: the controller reconnects with backoff for the life of its
  process, and identity bound to the socket meant a TCP blip stranded every call that was live at
  that moment — `delete` answered `unknown call` so signalling could never tear the call down, a
  re-INVITE could not be renegotiated, the call-id was poisoned for the life of the dialog, and the
  `CallSummary` media CDR was pushed to a client that had gone. Ports, FDs and pipelines then stayed
  held until the idle reaper found them, and an orphan whose media still flowed was never idle.
  **Every scope is unchanged:** `list` and `delete` stay owner-scoped, and no all-scope variant of
  either exists — widening them would let one node delete another node's live calls on a shared
  engine. Once identity is stable the existing owner-scoped `list` is exactly the enumeration a
  controller's startup orphan reap needs, and it is safe on a shared engine by construction.
  A controller id is an **identity claim, not a credential**: where a secret is configured it is
  honoured only on a connection that presented the matching token; where none is configured any
  client can claim any id, which is the posture the whole control plane already has without a
  secret (see *Channel security* below for what closes that). It is claimed once per connection,
  never over live calls or joined conference seats, and is bounded in length — the engine retains a
  row per identity for as long as that identity owns calls or seats that joined a room, and drops it
  as soon as no connection is attached and none is left under it. **Remaining:** one live connection per identity — a second closes the first, newest
  wins, logged at `warn`. A genuine controller *pool* sharing one identity needs the event sink to
  become a set.
- **Channel security.** **Landed:** optional shared-secret authentication — when
  `$SIPHON_RTP_CONTROL_SECRET` is set, or `--control-secret-file` /
  `$SIPHON_RTP_CONTROL_SECRET_FILE` names a file holding the secret, a control connection must send
  `Authenticate` with the matching token (constant-time compared) before any other verb is honoured
  (`serve_with_auth`). Neither form reaches argv. Setting both is a fatal startup error and an empty
  secret file is refused, so a provisioning mistake cannot silently leave the control plane
  unauthenticated on a node configured to require a secret.
  **Remaining:** TLS on the control socket (mandatory the day SDES key material rides it) and binding
  it to a private interface by config.
- **Reflector/amplifier hygiene.** Do not forward toward a destination until it is validated (the
  layer-2 gate + "no forward before `answer`" already cover most of this); never echo to an
  unvalidated source.
- **Frame limits.** The control framing already caps at `MAX_FRAME_LEN` (1 MiB) — keep it; add a
  per-connection request rate limit.

---

## 6. Parser robustness (A4)

Every parser that eats untrusted bytes must **decode-or-error, never panic / never spin / never read
out of bounds** — already a project hard rule; restated as part of this surface:

- RTP/RTCP parser (`siphon-rtp-media`) — malformed/truncated packets.
- Codec frame decoders (AMR NB/WB, Opus, IuUP framing) — hostile bitstreams.
- SDP parser ([engine/src/sdp.rs](https://github.com/siphon-project/siphon-rtp/blob/main/crates/siphon-rtp-engine/src/sdp.rs)) and the JSON / (future)
  NG-bencode control parser.
- **Method:** `cargo-fuzz` (libFuzzer) targets in CI + `proptest` structural invariants
  (`parse(serialize(x)) == x`, bounded output under arbitrary input). **Landed (proptest, on
  stable / in `cargo test`+CI):** no-panic over arbitrary input for the RTP & RTCP parsers, the SDP
  parser, and the JSON control frame decoder, plus RTP write→parse and control encode→decode
  round-trips. **Remaining:** `cargo-fuzz` libFuzzer targets for continuous fuzzing (need the
  nightly toolchain, like the ebpf crates).

---

## 7. Test & acceptance plan (TDD, tests-first)

Security behavior is validated by adversarial tests on the NIC-free UDP-loopback datapath, not by
inspection:

- **RTPBleed regression:** attacker socket sends to a live engine port *before* the real peer; assert
  the engine does **not** latch to the attacker and the real peer still establishes. The headline
  test — it must fail against today's `or_insert` and pass after layer 2–3.
- **Mid-call hijack:** mid-stream spray from a new source with a *wrong* SSRC is rejected; a new source
  with the *correct* SSRC (simulated NAT rebind) re-latches. One check, opposite verdicts.
- **Demux:** STUN/DTLS/garbage to a media port never moves the media latch (layer 1).
- **Re-answer:** an early answer latches one far peer, the final answer moves it to another address
  with a new SSRC; the new peer's media flows, the near party's goes to the new peer, and the replaced
  peer and an off-path source spoofing the new SSRC stay gated out (layer 3, "re-answer").
- **Every backend, not only UDP-loopback:** the RTPBleed race, the hijack-versus-rebind check, the
  re-answer check and the demux check are written against the `Datapath` trait (`siphon_rtp_datapath::conformance`, behind
  the `conformance` feature), so another backend runs the same adversarial tests instead of
  inheriting none of their cover.
- **Source gate:** `SignalledOnly` rejects an off-address source; `Symmetric` (opt-in) accepts it.
- **Media timeout:** a flow goes silent → teardown + `Event::MediaTimeout`, driven by a logical clock.
- **Control authz:** client B cannot `Delete`/`Query` a call created by client A.
- **Port pool:** exhausting the pool fails `offer` cleanly and frees on `Delete`.
- **Fuzz:** RTP/RTCP/SDP/control corpora in CI (§6).

---

## 8. Milestones (priority order for this posture)

**M-S1 — Secure latch (RTPBleed fix + correct NAT).**
- **Landed:** layer 1 (RFC 7983 demux) + layer 2 (signalled-source gate) + layer 3 (SSRC-consistent
  latch) + the §4.7 `SourceFilter` / `LatchPolicy` / `ForwardRule` / SSRC latch-state change, wired
  through `engine::answer` (`ingress_rule`), plus **layer 6 media-timeout reaping** (`reap_idle`, on
  the deterministic logical clock). Tests on the UDP-loopback datapath: RTPBleed off-path regression
  (datapath + engine end-to-end), mid-call wrong-SSRC hijack rejected, same-SSRC NAT rebind followed,
  non-RTP (STUN) demux drop, and idle-call reaping.
- **Remaining:** the `/24` source-gate option (§9) — a tuning knob, not a gap. **M-S1 is otherwise
  complete**: layers 1–3 + media-timeout reaping with `Event::MediaTimeout` delivered to SIPhon over
  the new per-connection event channel.

**M-S2 — Control-plane & DoS hardening.** §5. **Landed:** the bounded media-port pool (clean `offer`
failure on exhaustion, freed on `delete`); the **per-client call quota**; **per-verb authz** (calls
private to their creating `ClientId`); and optional shared-secret **control-channel auth**
(`serve_with_auth`). **Remaining:** TLS + private-interface bind on the control socket, and
`cargo-fuzz` continuous targets (proptest robustness already landed, §6).

**M-S3 — ICE + consent.** Layer 4. **Landed:** the pure-Rust STUN codec (`siphon-rtp-stun`,
vector-validated), the datapath connectivity-check responder (`set_ice` + STUN-validated source
adoption; forged checks dropped), and the engine **ICE-lite** wiring — credential generation (OS
CSPRNG), SDP parse + ICE-lite re-origination (`a=ice-lite` + ufrag/pwd + host candidate), and
`set_ice` on every endpoint of an ICE leg (RTP + non-mux RTCP) at answer time; end-to-end tested.
Consent loss is handled via the media-timeout sweep (a valid check stamps activity). **Remaining:**
full (non-lite) ICE where the engine must *send* checks — the strongest NAT + anti-hijack story for
ICE-capable peers.

**M-S4 — SRTP / DTLS-SRTP (implemented).** Layer 5. SRTP-SDES ships in `siphon-rtp-srtp` +
`engine/src/srtp_bridge.rs`; DTLS-SRTP (RFC 5764) ships in `siphon-rtp-dtls` +
`engine/src/dtls_bridge.rs`. Both key the same `SecureLeg`; pure RustCrypto (no C), per the zero-C
hard rule.

**M-T — Built-in TURN server (RFC 5766), a coturn replacement.** §11. **Landed (M-T1–M-T7):** the
`siphon-rtp-turn` crate — the allocation actor, the coturn REST credential + stateless nonce, the
permission/channel/refresh state machine, the anti-abuse controls, and the **UDP + TCP + TLS**
listeners — drawing relay ports from the shared bounded datapath pool; wired into the daemon
(`--turn-udp/tcp/tls`, realm+secret from env) and the compose profiles, with a criterion relay bench
and a jemalloc allocation-churn soak. The codec lives in `siphon-rtp-stun::turn`. End-to-end tested on
the loopback datapath over every transport. **M-T8 (XDP channel-relay fast path) — foundation landed,
kernel TX remaining:** the map ABI (`TurnPeerKey`/`TurnChannelKey` etc. in `siphon-rtp-ebpf-common`,
ABI-tested) and the userspace `TurnFastPath` seam (installed on ChannelBind, withdrawn on teardown;
mock-tested) are in; the in-kernel ChannelData rewrite + `XDP_TX` is specified in the eBPF program's
docs and lands with the generic `XDP_TX` path it shares.

---

## 9. Open decisions
- **Source-gate strictness** — **resolved:** the default is **exact** source-IP (the tightest
  RTPBleed defence); the per-leg `subnet-source` `ProfileFlags` flag loosens it to the signalled IP's
  `/24` (v4) / `/64` (v6) for carriers that re-NAT or split RTP/RTCP within a block. (Security-first
  default — the reverse of rtpengine's looser default.)
- **Symmetric/`port-latching` policy** — when SIPhon should set `Symmetric` for a leg (which NAT
  classes warrant abandoning the source gate). Needs the SIPhon-side signalling rule.
- **Media-timeout `T`** — default seconds before dead-path teardown, and whether RTCP-only traffic
  keeps a flow alive.
- **Control-channel auth mechanism** — shared secret vs mTLS for the SIPhon ↔ engine link.

---

## 10. Spec index
RFC 3264 (offer/answer) · RFC 3550 §5,§8 / 3551 (RTP/RTCP) · RFC 4961 (symmetric RTP/RTCP) ·
RFC 6263 (RTP NAT keepalives) · RFC 7983 (STUN/DTLS/RTP demux) · RFC 8445 / 8839 / 8489 (ICE / SDP-for-ICE / STUN) ·
RFC 7675 (ICE consent freshness) · RFC 3711 (SRTP) · RFC 5764 (DTLS-SRTP) · RFC 4568 (SDES) ·
RFC 4566 (SDP) · RFC 5761 / 3605 (rtcp-mux / a=rtcp) · RFC 5766 / 8656 (TURN) · RFC 6062 (TURN-over-TCP) ·
RFC 1321 (MD5) · RFC 4648 (base64) · RFC 2104 / 2202 (HMAC) · ETSI TS 103 221-2 (lawful-interception
X2/X3 delivery). RTPBleed: Enable Security advisory, 2017.

---

## 10a. Consumers of the accepted-packet path

Everything that copies media out of the engine hangs off the same acceptance decision this document
describes, and each one sits at a deliberately chosen point on it. The differences are not
incidental — they are the security property of each consumer:

| Consumer | Tap point | Sees |
|---|---|---|
| pcap recording (`start recording`) | before `Direction::handle` | the **verbatim wire bytes**, so on a secure leg it records ciphertext — correct for debugging, since the point is to capture what was on the wire |
| SIPREC raw tee (`subscribe_*`) | in `handle`, after decrypt | plaintext, pre-transcode |
| WebSocket tee (`attach_ws_tee`) | post-decode fan-out; on a crypto bridge, between the bridge's transforms | decoded PCM — on a bridge, decoded by the tee's own task from the plaintext RTP the engine **accepted** (after the gate, the latch and the crypto), exactly where the X3 tap sits |
| Decoded recording (`start_recording`, `wav`) | the same two points as the tee | decoded PCM, written to disk. On a bridge it shares the tee's tap: an endpoint carries a set of plaintext taps keyed by consumer, so a tee and a recording coexist and each is removed without disturbing the other. The set moves with the endpoint when a renegotiation re-registers the bridge's flows |
| Fax terminal (`fax_receive`, `fax_send`) | in `FaxRegistry::dispatch`, after the source gate and the opaque latch (Layer 5g-ii) | the UDPTL the engine **accepted**, decoded into T.30 (and, when receiving, page data written to disk as TIFF Class F) |
| **Lawful interception (`attach_x3`)** | in `handle` after decrypt **and** after the authentication decision; plus both crypto bridges; in a conference room, on the seat's ingress right after the shared ingress chain accepted it and on the stream the room sends the seat, built and protected successfully, before it is queued; on a WebSocket-takeover leg, in `WsRegistry::dispatch` after the gate, the SRTP authentication and the latch, and in the bridge's drain task on the plaintext packet it sent, after it was protected and before the datagram goes out | plaintext RTP the engine **accepted**, and what the engine **sent** the seat |

The X3 tap is the strictest, and deliberately so. It must never deliver ciphertext (the agency has
no key) and must never deliver a packet the engine refused — a failed SRTP `unprotect`, a replay, or
media arriving before a DTLS handshake keys the leg — because forged traffic presented to an agency
as the target's media is worse than no delivery at all. It also runs on the SDES and DTLS **crypto
bridges**, which relay without ever entering the media pipeline: without that, a same-codec WebRTC
call would be silently uninterceptable. A bridge's taps belong to the endpoint, not to one
negotiation of the call: when a re-INVITE re-registers the bridge's flows, or replaces a DTLS
association, the rebuilt flow keeps the interception tap and the plaintext taps the old one carried.
A flow rebuilt without them would keep relaying while the delivery stopped, with nothing reporting it.

The source gate (layer 2) runs before all of them, so no consumer ever sees a packet from an
unsignalled source. See [Lawful interception](lawful-interception.md).

## 10b. Every refusal is counted, on every path

The `Forward` fast path counts its own drops. A `Redirect` endpoint does not: the datapath counts the
datagram as received and hands it on, and admission is decided by the consumer. So every consumer —
the media pipeline and its companion RTCP relays, the SDES and DTLS bridges, the conference (audio
and text), the text relay, the fax relay and terminal and the WebSocket takeover — reports each datagram through
`ingress::Ingress::record`, and `packets_dropped` means the same thing whichever path a leg is on.
Before this, only the SDES bridge counted, so a locally answered leg whose peer signalled an address
it never sent from ended with `packets_in` climbing, nothing sent and `packets_dropped: 0` — a number
that read as evidence of absence precisely when it was not.

The outcome has three values because two questions are being answered, not one:

| `Ingress` | Liveness (layer 6) | `packets_dropped` | When |
|---|---|---|---|
| `Accepted` | yes | no | past every gate |
| `DroppedFromPeer` | yes | yes | passed the source gate, then dropped: a failed SRTP authentication on the media or text pipeline, an unkeyed DTLS leg on the media pipeline, a fax datagram with no destination yet |
| `Refused` | no | yes | an unsignalled source, a latch rejection, ICE not yet selected, an unowned endpoint |

`DroppedFromPeer` keeps the liveness the media and text pipelines already gave an authentication
failure from the signalled source (a rekey or reorder must not reap a live call). Counting it does not
change what keeps a call alive; it only stops the drop being invisible. The conference and the
WebSocket takeover never counted an authentication failure as liveness and still do not.

A refusal is also logged once per flow and kind at `warn` (`ingress::RefusalLog`), naming the source
the datagram came from and the gate it failed — the signal that a NATed peer is signalling its private
address. Every later refusal of the same kind is `debug`, so a hostile stream cannot flood the log.
A datagram from the signalled peer that SRTP `unprotect` refuses is logged by *reason*, each with
its own first warning: failed authentication (the peer is not sending under the key its `a=crypto`
carried), an MKI the key does not carry, and a datagram that is not SRTP at all. The last is usually
a NAT keepalive on the media port and says nothing about the key, so it must not take the warning a
real key mismatch gets. The warning carries the datagram's size and the SSRC and sequence number its
header carries in the clear (RFC 3550 §5.1), which is what tells the causes apart without a capture.
SRTCP on a takeover leg is not counted: it has no consumer there and is discarded by design, and
counting it would give every healthy secure call a drop every few seconds.

The WebSocket takeover also counts every dropped datagram under a reason (`ingress::DropReasons`, one
relaxed atomic per reason, on the leg's egress state so a re-point keeps them): `source`, `latch`,
`auth`, `replay`, `not_srtp`, `unknown_mki`, `unkeyed`, `payload_type`, `mailbox_full`, `ice_pending`.
The end-of-call CDR line carries them as `dropped_by_reason` and `Event::CallSummary` as
`packets_dropped_by_reason`. A takeover leg decodes every format its answer settled (RFC 3264 §6.1
lets the peer send any of them) and refuses an authentic packet on any other payload type as
`payload_type`, with its own first warning naming the expected and received types; a refused direction can no longer be
silent. No gate changed: the reasons only name the refusals that were already there.

---

## 11. Built-in TURN server (RFC 5766) — the open-relay threat model

The engine ships its own TURN relay (`siphon-rtp-turn`), a drop-in for coturn on the WebRTC voice-AI
legs, so the deployment runs no external relay. A TURN server hands an authenticated client a public
relay address and forwards traffic between that address and arbitrary peers — i.e. it is, by
construction, **the open-relay / reflection primitive the rest of this document defends against**.
The same discipline applies: authenticate before relaying, gate every packet, never forward into the
void, and bound the resources.

Requests are read through the same STUN parser, so attributes spliced after `MESSAGE-INTEGRITY` (a
`LIFETIME` or `XOR-PEER-ADDRESS` on a captured Allocate or Refresh) are ignored, never acted on.

### 11.1 Relay model
- **Standalone listeners, shared relay pool.** Clients reach the server directly on its own ports
  (UDP `turn:`, TCP, TLS `turns:`), independent of the JSON control plane. Each allocation's **relay**
  endpoint is drawn from the **same bounded [`Datapath`] pool** the media plane uses, so the
  port/FD-exhaustion guard (§5) and the future XDP/AF_XDP acceleration both apply unchanged.
- **Relay bind posture.** The relay socket binds the datapath's configured IP (`UdpLoopbackDatapath::
  with_bind_ip`): **loopback in CI / NIC-free runs**, a **routable IP in production** so real peers can
  reach the relay. Prefer a *specific* public IP — the transmitted source then matches what the client
  was told — and use the TURN server's `relay_address` (`--turn-relay-ip`) to advertise the reachable
  address in XOR-RELAYED-ADDRESS when the bound IP differs (e.g. a `0.0.0.0` bind or a NAT'd host). A
  loopback bind relays only loopback peers, so a production relay needs a routable bind (or the XDP/
  public datapath).
- **Two-binary datapath model (the same relay-bind posture, kernel-accelerated).** The kernel fast
  path ships as a **separate binary**, not a Cargo feature. The default `siphon-rtp` binary is
  **UDP-only** and never links the eBPF/aya toolchain (the stable workspace and `cargo test` stay
  nightly-free); the `siphon-rtp-xdp-daemon` binary lives in the excluded `crates/siphon-rtp-xdp`
  workspace, depends **up into** the engine, and hands an `XdpDatapath` to the *same*
  `siphon_rtp_engine::run_with_datapath` runner. It attaches the kernel datapath only when
  `--xdp-interface` names a NIC **and** `--relay-bind-ip` is a **routable IPv4** (the fast path is
  IPv4-only and keys/advertises flows on that address — the reachability rule above); on any missing
  capability or attach/bind failure it logs and falls back to the UDP-loopback datapath, never a hard
  failure (the rtpengine posture). The relay-bind, source-gate, latch, and TURN rules in this document
  are enforced identically over either datapath — selection is the only difference between the two
  binaries.
- **Single-owner actor.** All allocation state lives in one task (`AllocationManager`) reached only
  through a bounded `flume` mailbox — no shared lock over allocation state, no lock across an `.await`
  (the concurrency rules). Peer datagrams arrive on the relay endpoint via `FlowAction::Redirect`
  and are routed to the actor by a single dispatcher that owns the shared `Datapath::rx()` stream.
- **Datapath relaxation (cited at the enforcement point).** A relay endpoint must forward *whatever*
  the peer sends, including STUN/TURN-shaped bytes a media socket would drop at layer 1. So `recv_loop` (`Inner::receive`)
  delivers raw datagrams to a non-ICE `Redirect` endpoint instead of swallowing first-byte ≤3
  (`udp.rs`). This **never** weakens the media plane: the layer-1 demux still drops ChannelData/STUN on
  *media* (`Forward`) sockets; ChannelData is only ever expected on the TURN server's **own** listener
  sockets, and a `Redirect` endpoint never writes the media latch (the TURN permission model is its
  source gate — see R2).

### 11.2 Enforcement (each cited where it runs, in `siphon-rtp-turn`)
| # | Control | Spec | Enforcement |
|---|---|---|---|
| R1 | **Mandatory auth on Allocate** — no anonymous allocations; a missing/invalid credential gets a 401 challenge with REALM + a fresh NONCE. Credentials are the coturn REST profile (`username = <unix-expiry>[:id]`, `password = base64(HMAC-SHA1(secret, username))`, key = `MD5(username:realm:password)`); the server recomputes the password and **enforces the embedded expiry**, so it stores no per-user secrets. | RFC 5766 §4, RFC 5389 §10.2 | `credentials::CredentialVerifier`; `manager::require_auth` |
| R2 | **Permission-gate every relayed packet, both directions** — a peer datagram with no live permission for its IP is dropped; a Send/ChannelData to an unpermitted peer is dropped. This *is* the relay's source gate; there is **no blind latch** (contrast layers 2–3). | RFC 5766 §8/§9/§10 | `handle_relay_inbound`, `handle_send_indication`, `handle_channel_data` |
| R3 | **Peer policy** (anti-SSRF / anti-reflection / open-relay), one of two modes (`--turn-peers`, below). `own-media` (default): CreatePermission and ChannelBind are accepted only toward an IP this node has live media endpoints on, every other peer, public or private, gets 403, and every relayed packet, both directions, must be to or from a live media endpoint. `denylist`: loopback / link-local / multicast / private ranges / the server's own IPs are refused with 403, public peers are allowed, and the packets are re-checked. The one exemption in `denylist` is the engine's own live media endpoints (below). | RFC 8656 §9.2, §11.2, §21 (coturn `denied-peer-ip`) | `PeerMode`, `TurnConfig::peer_access`, `TurnConfig::relay_peer_permitted` (`peer_policy.rs`), `PeerIpPolicy::permits`, `manager::relay_peer_allowed` |
| R4 | **Resource bounds:** relay ports come from the bounded pool → 508 on exhaustion; three allocation quotas, each → 486 Allocation Quota Reached and counted `reason="quota"`: per credential (`--turn-max-allocations-per-credential`, default 16), per client source IP (`--turn-max-allocations-per-client`, the canonical IP of the 5-tuple's client address, so ports and credentials share one count) and node total (`--turn-max-allocations`). The last two are off until set. | §5, RFC 8656 §7.2 | `AllocationManager::over_allocation_quota`; `Datapath::alloc_endpoint` |
| R5 | **Lifetimes + explicit teardown:** allocation (default 600 s, never granted more than `--turn-max-lifetime`, default 3600 s, which must be at least the 600 s default or the start is refused), permission (300 s), channel (600 s) all expire on the **logical clock**, swept by the TURN reaper (the analogue of the media-timeout sweep — *not* `Engine::reap_idle`, which would mistake a relay for an idle call); a Refresh with LIFETIME 0 deletes and frees the relay port. | RFC 5766 §6.2/§7/§8/§11 | `reap`, `delete_allocation` |
| R6 | **Per-allocation byte cap** (optional, `--turn-max-bytes-per-allocation`) bounds a single allocation's relayed bytes, both directions together. An allocation that would pass it is **ended** (not merely throttled: a dropped datagram per packet would leave a dead allocation holding its quota slot until it expires), logged at `warn` and counted `reason="byte_cap"`; the client learns of it as a 437 on its next request, since RFC 8656 has no server-initiated termination. Only a packet that passed the permission and peer checks counts, so a stranger flooding the relay address cannot spend the cap. | RFC 8656 §7.3 | `within_budget`, `end_over_byte_cap` |
| R7 | **Stateless nonce** = `base64(issued_tick ‖ HMAC(secret, issued_tick ‖ client_ip))`, bound to the client and validated by an age check against the logical clock → 438 Stale Nonce. No per-nonce map to exhaust. | RFC 5389 §10.2 | `credentials::NonceFactory` |
| R8 | **Allocation isolation** — 437 Allocation Mismatch for a second Allocate on a live 5-tuple or a non-Allocate verb without one; an Allocate retransmission (same transaction id) replays the cached response, never a 437. The 5-tuple includes the server transport + protocol, so a client's UDP/TCP/TLS allocations never collide. | RFC 5766 §6.2 | `handle_allocate` |


**R9 credential-expiry guarantee.** Every request on an allocation, Refresh included, is authenticated afresh (R1), and the embedded `<unix-expiry>` of the REST username is checked on each one. A Refresh signed with an expired credential is answered 401 and does not extend the allocation, so an allocation outlives its credential by at most the lifetime it already holds (never more than `--turn-max-lifetime`). Pinned by `a_refresh_past_the_credential_expiry_is_refused_with_401`.

**R10 connection-close guarantee.** An allocation is keyed by its 5-tuple (RFC 8656 §5), and over TCP or TLS the client side of that 5-tuple is the connection itself, whose source port cannot recur once it is closed (RFC 8656 §5). The RFC does not say what a closed stream does to its allocation (§7 only lets the lifetime run out), but then no client can ever refresh or use the allocation again while its relay endpoint, permissions, channels and quota slots stay held: a browser that reconnects would exhaust `--turn-max-allocations-per-credential` within an hour. So a closed (EOF, error, or framing desync) stream connection deletes its allocation through the same path as a Refresh with LIFETIME 0: every quota counter is decremented once, the relay endpoint, permissions and channels are released, and the gauge is updated. UDP has no connection and keeps the lifetime. Pinned by `closing_a_tcp_connection_frees_its_allocation_and_every_quota_slot` and the TLS twin.

**R3 mode: `--turn-peers own-media|denylist`** (config key `turn_peers`, environment `SIPHON_RTP_TURN_PEERS`; the flag wins over the key's environment fallback, default `own-media`). A TURN server that relays to any public address is an open UDP relay and reflector for whoever holds one valid credential, and a browser holds one by construction (RFC 8656 §21). So the default relays to this node's own media and nothing else:

- At **CreatePermission and ChannelBind**, the peer IP (canonicalised, `IpAddr::to_canonical`) must be one `OwnMediaEndpoints::hosts_media_on` reports. Anything else, public addresses included, is refused with 403 Forbidden (RFC 8656 §9.2, §11.2), installs nothing (a request with one refused peer installs none of its peers), and is counted `siphon_rtp_turn_refused_total{reason="peer_denied"}`.
- On **every relayed packet** (Send indication, ChannelData, and peer-to-client) the `(IP, port)` must be a live media endpoint right now (`OwnMediaEndpoints::is_live_media_endpoint`), else the packet is dropped and counted `peer_denied`. The permission is IP-only on the wire (RFC 8656 §9), so this per-packet check carries the security; there is no fast path that skips it, and a channel is never offered to the kernel fast path.
- With several nodes each node relays only to itself unless it is given the other nodes' media (`--turn-cluster-peers`, below), because each knows only its own endpoints.
- The daemon refuses to start in this mode without the engine's endpoint registry (the library refuses `Turn::spawn` the same way, `TurnError::OwnMediaWithoutEndpoints`); it never falls back to the denylist. `--turn-permit-private-peers` only widens the denylist, so it beside `own-media` is a fatal startup error instead of a flag that does nothing.
- `denylist` is today's behaviour: every public peer is allowed, so it is a general-purpose relay. An operator who ran this server as one sets `turn_peers: denylist`; the daemon logs a warning at start.

**R3 widening: `--turn-cluster-peers` (`own-media` only; config key `turn_cluster_peers`, environment `SIPHON_RTP_TURN_CLUSTER_PEERS`, comma-separated).** A multi-node deployment publishes one TURNS name that resolves to every node, so a browser's allocation can land on a node that is not the one holding its call's media. Without help that allocation is refused with 403 (RFC 8656 §9.2, §11.2). The list names the other nodes' media as `<IP or CIDR>[:<port-min>-<port-max>]` (IPv6 with a range in brackets); an entry without a range takes the engine's own media range (`--port-min` / `--port-max`), and with neither set startup is refused, so an entry never means every port.

- **The threat it widens.** The relay may now reach an address that is not this node's. A credential holder can aim this node's relay at any listed address, and an attacker who can get a bad address into the list reaches that network. The list is operator-supplied static config, read once at startup, and is never learned from a client, an SDP or the network.
- **How the per-packet check bounds it.** A permission is IP-only on the wire (RFC 8656 §9), so CreatePermission and ChannelBind judge the IP alone: it must host this node's media or fall inside an entry. The security is the per-packet check on every relayed datagram, both directions (Send indication, ChannelData, peer-to-client): the `(IP, port)` must be a live own media endpoint, or lie inside an entry **and** inside that entry's port range (`ClusterPeer::contains`, canonicalised with `IpAddr::to_canonical`). Any other port of a listed host, a listed host's SSH or TURN port included, is dropped and counted `peer_denied`, as in the default mode. Nothing is checked per call on a peer node: this node cannot know whether the far port is a live endpoint, so the range is the bound, and the operator's media port range plus the peer node's own source gate (§4) are what stop the rest.
- **Bounds on the list.** Startup is fatal on an unparsable entry, `port-min` above `port-max`, port 0, an unspecified, multicast or broadcast address, an address with host bits set below its prefix, or a network wider than an IPv4 `/16` or an IPv6 `/48`. The combination with `--turn-peers denylist` is also fatal: the denylist never consults the list, so accepting the option would look like a restriction that is not applied.
- **No kernel fast path.** A channel toward a cluster address is not offered to the fast path, for the reason an own-media channel is not: the in-kernel rewrite is fixed at bind time and cannot apply the per-packet range check.
- **The node's own entry** may sit in a list shared by every node: a live own endpoint passes as own media first, and the other ports of the entry's range pass as cluster peers, which is no wider than the range this node already hands out for calls.
- Relayed packets toward or from a cluster peer are counted `siphon_rtp_turn_cluster_relayed_packets_total{direction}`.

**R3 opt-out (denylist only).** `--turn-permit-private-peers` (config key `turn_permit_private_peers`) lifts only the loopback and private-range (RFC 1918 / unique-local) denials, for a lab or CI run where the peers genuinely live on a private network (the browser-in-CI relay-only scenario is one). Link-local and multicast stay refused, and the daemon logs a warning at startup because the flag weakens the default. It is off unless set, and must not be set on a server untrusted clients can reach.

**R3 exemption: the engine's own media endpoints (`denylist` mode; `own-media` applies the same two checks to every peer).** A TURN-only client on the engine's own network (a LAN deployment, or an RFC 1918 engine address behind 1:1 NAT) is handed a relayed candidate, and the engine's media port that candidate has to reach is on an address the denylist refuses, so without an exemption no media flows. `--turn-permit-private-peers` fixes that by opening every loopback and private peer, far more than the port needs. The rule is narrower, and it is two checks because a TURN permission names an IP only (RFC 8656 §9), so the IP alone cannot say which ports are meant:

- At **CreatePermission and ChannelBind**, an IP the policy denies *only* as loopback or private (`PeerIpPolicy::denied_only_by_range`) is accepted when the engine has a live media endpoint bound on it (`OwnMediaEndpoints::hosts_media_on`). Any other private IP is still 403. An address in `denied`, the unspecified address, and link-local and multicast stay 403 even when the engine is bound there, since RFC 8656 §21 gives no reason to relay to them.
- On **every relayed packet toward or from such a peer** (Send indication, ChannelData, and the peer-to-client direction) the `(IP, port)` pair must be a live engine media endpoint at that moment (`OwnMediaEndpoints::is_live_media_endpoint`, the engine's `MediaEndpointRegistry`, a sharded-map read that takes a shard read lock for the lookup and allocates nothing, about 26 ns). A packet for any other port of the host, including the TURN listeners and the relay sockets of every allocation (relay-to-relay hairpin), is dropped and logged at debug. A call that ends drops out of the registry on the release funnel, before its socket closes, so the permission a client still holds (it lasts 300 s) never reaches whatever binds that port next.
- Every peer address is canonicalised (`IpAddr::to_canonical`) on arrival, before the policy, the permission and channel tables, the registry lookup and the fast-path offer, so an IPv4-mapped IPv6 spelling (`::ffff:127.0.0.1`) gets exactly the rule of the plain IPv4 form: it cannot slip past the loopback, private or explicit `denied` checks, and a mapped engine endpoint gets the same per-port rule, no wider. Canonical rather than refused, because the relay socket is IPv4 and could not send to the mapped form anyway.
- A channel to such a peer is never offered to the kernel fast path: the in-kernel rewrite is fixed at bind time and cannot check liveness per packet.
- Peers the policy already permits skip all of this. With no registry configured the denylist is exactly as before.

**Residual window.** The liveness check and the send are not one atomic step across tasks. On the client-to-peer path (Send indication, ChannelData) there is no `.await` between `relay_peer_allowed` and the call to `datapath.send`, so the window is the time between the check and the datagram being handed to the kernel; a call torn down on another thread inside it can still have one packet addressed to a port that something else has meanwhile bound. The peer-to-client path checks the peer before the packet is delivered to the client and sends nothing to the peer, so it has no such window. The registry entry is removed before the socket is closed (`release_endpoint`), which keeps the window to that one in-flight packet.

What this does **not** do: the relayed packet arrives at the media endpoint from the engine's own relay address, so it passes that endpoint's own source gate (§4) only if the call signalled that address. A call whose leg accepts any source (`symmetric` latching) accepts a packet from any TURN client that holds a valid credential and a permission on the engine's IP, which is the same exposure that leg has from the open network. The registry holds an endpoint under its bound address; one bound to a wildcard address is held under each address the engine advertises for media in its family (the SDP `c=` / ICE host candidate a peer is told) with the socket's own port, and nothing else, so `0.0.0.0` media is reachable on its advertised address only. A wildcard endpoint with no advertised address of its family is not held, and no TURN peer can reach it. Own-media covers the engine's bound and advertised media addresses and nothing gathered: server-reflexive candidates (a NAT mapping that can change) and relayed candidates from an external TURN server (an allocation with its own lifetime) are deliberately not reachable through the built-in relay. The built-in server runs on the node, so it reaches the engine's bound and advertised addresses directly, and ICE pairs a browser's relayed candidate with the host candidate the engine always offers; allowing the engine's srflx or external relayed address through this relay would add no reachability and only a stale-allowance risk (RFC 8656 §21). The in-kernel XDP datapath is not covered: a packet the relay sends to a local address is delivered by the host's loopback path, which the XDP program does not see, and this has only been exercised on the UDP datapath.

#### TURN bound to one call

**R3 binding: `turn_tag` (RFC 8656 §21).** The own-media peer policy above bounds a credential to this node's media, not to one call: any valid credential can reach any live media endpoint of the node (and the `--turn-cluster-peers` ranges), and a browser holds its credential by construction. A credential handed out for call A can therefore relay into call B's media ports. Binding a credential to its call closes that.

- **The credential.** The coturn REST username stays `<unix-expiry>[:<id>]`, and the HMAC the password derives from covers the whole username, so the id cannot be forged or swapped without the secret. The controller names the call with `turn_tag` on the control verbs (`docs/control/json.md`) and mints the browser's credential with the id `tag.<turn_tag>`. The id is everything after the first `:`; only the `tag.` prefix binds.
- **Deciding the binding, from the username.** At Allocate the server looks at the username alone: a `tag.` id makes the allocation **call-bound for the rest of its life**, whether or not the call exists yet. This matters because a browser gathers (allocates) before it sends its offer; deciding at Allocate from registry state would leave that allocation node-wide for good, and anyone holding a tagged credential could allocate early to escape the binding on purpose. Any other id is node-wide exactly as before (the compatibility path).
- **Resolved at every use.** Which call a bound allocation reaches is looked up in the registry at each CreatePermission, ChannelBind and relayed packet (`OwnMediaEndpoints::call_binding`, the engine's `MediaEndpointRegistry`): an unregistered tag is the empty set (403, or drop counted `peer_denied`), a registered one is that call's live endpoints, and an ended call is the empty set again. The first time the tag resolves to a live call its generation is **pinned** on the allocation, and only that generation counts afterwards.
- **Judged by the call alone.** A bound allocation passes CreatePermission and ChannelBind only toward an IP that hosts one of its call's live endpoints (`call_hosts_media_on`, else 403 Forbidden, RFC 8656 §9.2, §11.2, counted `peer_denied`), and every relayed packet in both directions (Send indication, ChannelData, peer-to-client) only to or from one of the call's live `(IP, port)` endpoints (`is_call_media_endpoint`, else dropped and counted `peer_denied`). The permission is IP-only on the wire (RFC 8656 §9), so another call on the same IP is stopped by the per-packet check on the port, exactly as a bystander port is. Neither the denylist, the node's other endpoints nor `--turn-cluster-peers` widen it: the call's media is on this node by definition. It is never offered to the kernel fast path (it is not `PeerAccess::Open`).
- **A call that ends leaves an empty binding, never a node-wide one.** The registry keeps the tag until the call's teardown (`finish_call`, `teardown_call_instance`: delete, replacement by a new offer on the same call-id, the media-timeout reaper, a half-built call rolled back), and each endpoint leaves the call's set on the same release funnel as the node's (`release_endpoint`), before its socket closes. An allocation bound to the call then relays nothing. A replacement of the same call-id that takes the tag back is a **new generation**: an allocation pinned to the old generation reaches none of it, and only an allocation that first resolves afterwards is pinned to the new one. No other call can take the tag while it is retired.
- **A tag is single-use inside a retention window.** When a call that held a tag ends, the tag is *retired*: no call under another call-id can claim it until the window has run out (`--turn-tag-retention`, config `turn_tag_retention`, env `SIPHON_RTP_TURN_TAG_RETENTION`; default 24 h; seconds or `<n>s|m|h|d`; zero or nonsense refuses the start). Without this, a credential minted for call A would reach call B the moment B reused A's name, because a fresh allocation's tag resolves to whatever call holds it then. Set the window at least as long as the longest credential lifetime you mint. The window runs on the datapath's logical clock; retired tags sit in a time-ordered queue and a map, pruned on every claim and by the daemon's one-second tick, so memory is bounded by the calls ended in one window and the per-packet path never sees it. The same call-id may take its own tag back (a replacement of the dialog), as a new generation, which the old allocations, pinned to the old one, do not reach; a fresh allocation made with that credential reaches the replacement, which is the same call-id by construction.
- **One tag, one call.** A second call that claims a live or retired tag is refused before it allocates anything (`turn-tag-in-use`); a call keeps its first tag (`turn-tag-mismatch`); a tag is 1 to 64 bytes of `[A-Za-z0-9._~-]` (`turn-tag-invalid`; it excludes `:`, which separates the id from the expiry); a verb that takes a profile but does not honour the field refuses it (`turn-tag-unsupported`) rather than leave a credential node-wide while its controller believes it bound. A failed command never tags a call it did not create: the tag is claimed only once the verb has succeeded, and a claim that loses a race for the tag tears the call down.
- **Atomic with the call it names.** The settle that binds a call to its tag binds the creation (`Call::instance`) the command made or acted on, and only that one: a call-id deleted and made again between the verb and its settle is a different creation, which is not tagged, and the command is answered `call-replaced`. Binding, unbinding and releasing an endpoint run under one critical section (never held across an `.await`), and every cleanup is qualified by the creation that made the entry, so a teardown and a settle for one call land in either order and leave nothing reachable and no index entry behind.
- **Following the call.** After every control verb that names a call holding a tag, the engine re-reads the call's endpoints (`Call::all_endpoint_ids`: every leg's RTP, RTCP, text, image, floor and video endpoints) into the registry, so a re-offer, an `offer_far`, a far-leg delete or an added video stream is followed at once.
- **The compatibility path.** A credential whose id does not start with `tag.` (an id such as a node name, or a controller that does not send `turn_tag`) keeps the node-wide own-media (and cluster) behaviour, unchanged. This is the cost of not breaking a controller that has not adopted the field: such a credential is as wide as it was. The tagged credential may be minted at any time: it reaches nothing until the call registers the tag (`docs/deployment.md`).
- **Not covered.** The NG/bencode front-end has no equivalent key, so a call it controls is never tagged. A call bound to a tag cannot be checkpointed (the snapshot does not carry the tag, so a restore would run it node-wide: `checkpoint` answers `turn-tag-unsupported`). Conference and forwarding-room seats, subscriptions and the WebSocket bridge do not take the field, and a call that holds a tag cannot be seated in a conference room (`conference_seat` answers `turn-tag-unsupported`: a seat's endpoints belong to the room).
- **Residual window.** Between the per-packet check and the send, a port can retire and be reused by another call; that window is the same one the node-wide own-media mode has (see the residual window above), and the bound check does not close it.
- **Cost.** The per-packet check is two sharded-map reads (the call's entry, then the node's live set as a backstop against a stale port) and allocates nothing (`tests/media_endpoints_zero_alloc.rs`, bench `media_endpoints_bench`). Allocations are counted `siphon_rtp_turn_allocations_total{binding="call|node"}`.
- Code: `siphon-rtp-turn/src/call_binding.rs`, `peer_policy.rs` (`peer_access_bound`, `relay_peer_route_bound`), `manager.rs`; `siphon-rtp-engine/src/media_endpoints.rs`, `engine/turn_tag.rs`.

**R9: PROXY protocol from a TLS proxy (`--turn-proxy-protocol-from`).** Behind a TLS-terminating proxy
(`turns:` on 443) the TCP peer of every connection is the proxy, so the allocation 5-tuple (RFC 8656
§5), the nonce binding (R7) and every per-client limit would all key on one address. The proxy writes
a PROXY protocol v1 or v2 header first, and `proxy_protocol::read_header` takes the client address from
it. The rules, and why each is there:

- **A header is honoured only from a configured network.** `ProxyNetworks::contains` is checked on the
  connection's real source before a byte is read. From any other source nothing is parsed, the bytes
  go to the normal TURN framing (RFC 8656 §3.1 and §12.5: a STUN message or ChannelData) and a header
  fails it. If it were honoured anywhere, any client could pick the address it is accounted under and
  walk around the per-client limits and the nonce binding. A `/0` block is refused at startup for the
  same reason.
- **A trusted source must send one.** Missing, malformed, truncated, wrong family or late (5 s) means
  the connection is closed before any TURN byte is read and counted
  `siphon_rtp_turn_refused_total{reason="proxy_protocol"}`. It is not treated as a plain client:
  falling back would let a misconfigured proxy silently key everything on its own address.
- **Bounded, allocation-free.** The reader asks the parser how many bytes it needs and reads exactly
  that, so nothing behind the header (the TURN stream, or the TLS handshake on `turns:`) is consumed.
  v1 is at most 107 bytes, v2 at most 536 including TLVs (the specification's own bound); a length
  beyond that is refused before the body is awaited. The buffer is on the stack and the header is read
  once per connection.
- **One connection, one transport.** `FiveTuple::connection` is a process-unique number per TCP or
  TLS connection (0 for UDP), and the carried destination is the 5-tuple's server address. Two
  connections can therefore never share or address each other's allocation, whatever header they
  carry: a hostile or buggy proxy sending the same source and destination twice gets two
  allocations, and ChannelData (which carries no credentials) on one never rides the other's
  channels. The same holds without a proxy, where a closed connection's reused address used to
  select the old connection's allocation.
- **Nonces are per connection.** On a stream transport the nonce MAC covers the connection number as well as the client IP, so an authenticated request captured on one connection is stale on any other: replaying it is answered with a fresh challenge and spends no quota. UDP nonces are MACed as before.
- **Bounded waiting.** Only `max_pending_proxy_headers` (1024) connections from the trusted networks
  may be waiting for their header at once; one more is closed at once and counted `proxy_protocol`.
  The accept loops of the TCP and TLS listeners survive an accept error (descriptor exhaustion, an
  aborted connection) with a 50 ms to 1 s backoff and a warning, where they used to end on the first.
- **One client address.** The carried source becomes `FiveTuple::client` and nothing else is used
  afterwards: the allocation key, the 401 nonce binding, XOR-MAPPED-ADDRESS, logs and metrics. A
  per-client limit added later keys on the same field.
- **Only TCP over IPv4/IPv6 carries a client.** v2 `PROXY` with `UNSPEC`, a UNIX socket or a datagram
  transport is refused. A carried source with port 0 or an unspecified address is refused. `LOCAL`
  (v2) and `UNKNOWN` (v1) are the proxy's own connection (a health check): accepted, real address.
- Parser: `crates/siphon-rtp-turn/src/proxy_protocol.rs`, fuzzed by `turn_proxy_protocol_fuzz`.

### 11.3 Scope / deviations
- **Credentials:** the RFC 5766 long-term mechanism (MESSAGE-INTEGRITY = HMAC-SHA1, key =
  `MD5(username:realm:password)`). RFC 8656 MESSAGE-INTEGRITY-SHA256 is a deferred seam.
- **EVEN-PORT / RESERVATION-TOKEN** are rejected with 508 (cited deviation): the ephemeral `:0` relay
  pool gives no port-number control, and WebRTC never requests them.
- **Peer transport** is always UDP, even for TURN-over-TCP/TLS clients (browser posture); RFC 6062
  TCP-relay-*to-peer* is out of scope.
- The **acceptance tests** (`crates/siphon-rtp-turn/tests/turn_server.rs`) drive a real client over the
  loopback datapath: the full Allocate → CreatePermission → ChannelBind → relay round-trip both ways,
  plus 401 / 437 / 438 / 403, relay-without-permission drop, idempotent retransmit, and Refresh(0)
  teardown — the §7-style adversarial validation, applied to the relay.

---

## 12. Media interfaces and advertised address (egress topology)

A real carrier/SBC deploy separates two IPs the bare bind address conflates: the IP the engine's socket
**binds** (and sources media from) and the IP it **advertises** in the rewritten SDP. It also fronts more
than one network — a private `internal` side toward the core and a public `external` side toward the
access network. Both are policy the engine applies at SDP-rewrite time; neither weakens the ingress
posture of §4.

### 12.1 Advertised address ≠ bound address
The rewritten SDP (`c=`, `o=` on `replace: [origin]`, the ICE host `a=candidate`) advertises the
interface's **advertised** IP, while the socket binds the interface's **bind** IP and the advertised
**port** is always the bound one. This is what lets the engine bind a private or wildcard address yet
hand peers a routable one (1:1 NAT / a floating public IP), the SDP-layer analogue of the TURN
`--turn-relay-ip` split (§11). The single-homed case is `--advertise-ip <public>` (an AWS Elastic IP:
bind the private VPC address, advertise the EIP — same port, family-matched); the XDP fast path keeps
binding the private routable IP, so it is unaffected. With no override the advertised IP equals the
bound IP, so the default posture is unchanged.

- **Security invariant (no RTPbleed regression):** the advertised IP is **presentation-only**. It never
  feeds the layer-2 signalled-source gate, the layer-3 latch, or the forward/relay path — those key on
  the peer's *real* source (the SDP `c=`/`received-from`, §4.2) and on the engine's *bound* socket. An
  attacker learning the advertised IP from the SDP gains nothing the `c=` line did not already give
  them; the gate still requires the real signalled source. Enforcement: the advertised IP is carried as
  `EngineMedia.advertised_ip` / `Leg.advertised_ip` (presentation), entirely disjoint from
  `accepted_source` / `SourceFilter` (gate) and the bound `Endpoint.local_addr` (relay).

### 12.2 Named interfaces + `direction` (per-leg interface selection)
Operators define named interfaces (config `[[interface]] name / address / advertised`, repeating a name
for a second family). The control `direction` pair selects them per call: `direction[0]` → the near
(caller-facing / A) leg, `direction[1]` → the far (callee-facing / B) leg — so an inbound leg lands on
`internal` and the outbound leg on `external`, mirroring rtpengine. An absent or unknown name falls back
to the default interface (logged, never fatal — a stale `direction` from the proxy keeps the call
flowing). The single-interface advertised-IP override (§12.1) is the degenerate case: one synthesised
`default` interface from `relay_bind_ip` + `advertise_ip` (the `--advertise-ip` single-homed
Elastic-IP case: bind private, advertise the public IP, same port, family-matched).

- **Enforcement:** `siphon_rtp_engine::interface::InterfaceTable` (pure policy) resolves the pair to each
  leg's bind + advertised address; `Engine::leg_binding` maps it to a datapath bind IP and an advertised
  IP; the leg allocates via `Datapath::alloc_endpoint_on(bind_ip)`. A leg whose interface serves no
  address of the call's family falls back to the datapath's own address when that is of the family,
  and is otherwise refused (`no IPv6 media address configured`). There is never a cross-family bind
  (a v4 address in a `c=IN IP6` line is invalid SDP) and never a loopback one on a routable relay
  (a peer told to send to `::1` sends to itself).
- **Datapath reach:** the UDP backend binds any source IP directly. The XDP fast path carries a per-flow
  source IP end-to-end already (`FlowAction.out_local_ipv4`, no eBPF change), so per-leg source IPs work
  for addresses on its **one attached NIC**; a second source IP on a *different* NIC needs a second
  AF_XDP socket and is a follow-up (the advertised-IP override still works there).
- **HA:** the checkpoint records each leg's advertised IP and its full bound `ip:port`, and restore
  re-binds the exact source IP (`Datapath::alloc_endpoint_on_port_at`), so a call pinned to a named
  interface resumes on the same source and re-advertises the same public IP on a standby.
