# rtpengine NG front-end

siphon-rtp ships an optional rtpengine NG/bencode control listener so an existing
Kamailio or OpenSIPS deployment can swap rtpengine for siphon-rtp without touching its
routing script. Enable it with `--ng`:

```bash
siphon-rtp --control 127.0.0.1:8080 --ng 203.0.113.10:22222 --relay-bind-ip 203.0.113.10
```

It is off unless `--ng` is given. rtpengine's default control port is 22222, so a stock
Kamailio config keeps working:

```
modparam("rtpengine", "rtpengine_sock", "udp:203.0.113.10:22222")
```

Every NG command funnels into the same session engine as the
[native JSON protocol](json.md); the two front-ends share one call registry, so a call
created over NG is visible to the same metrics, timeouts, and reaping.

## Wire envelope

One UDP datagram per request: `<cookie><SP><bencode-dict>`, split on the first space.
The cookie is opaque and echoed verbatim on the response so the client can correlate.

```
6f3e8d92 d7:command4:pinge          request
6f3e8d92 d6:result4:ponge           response
```

- A datagram with no cookie separator cannot be correlated and is dropped.
- A malformed dict or an unknown `command` gets a proper
  `{"result": "error", "error-reason": "..."}` reply, never silence and never a crash, so
  the client fails fast instead of sitting in its retransmit timeout.
- Responses fit comfortably in one datagram (the read buffer matches the 64 KiB
  rtpengine client buffer).

The NG listener is **unauthenticated by design**, matching rtpengine. Anyone who can
reach the port controls media sessions. Bind it to a loopback or private control network
and firewall it; if you need authenticated control, use the
[native JSON front-end](json.md) with `SIPHON_RTP_CONTROL_SECRET`.

## Supported commands

Stock rtpengine verbs, with the exact command strings the parser matches:

| NG command | Native verb | Notes |
|---|---|---|
| `ping` | `ping` | Answers `result: pong`. |
| `offer` | `offer` | `call-id`, `from-tag`, `sdp` + the flag surface below. Returns the rewritten SDP. |
| `answer` | `answer` | Adds `to-tag`. |
| `delete` | `delete` | `to-tag` optional. |
| `query` | `query` | Answers `result: ok` with a `totals` dict of per-session counters (packets / bytes / loss); see parity notes. |
| `list` | `list` | Returns the live call-ids under `calls`. |
| `statistics` | `statistics` | Counters under a `statistics` sub-dict: `offers`, `answers`, `deletes`, `errors`, `sessions`. |
| `play media` | `play_media` | Source from `file`, `blob`, or `db-id` (`db-id` parses but the engine rejects it: no media database). `repeat-times`, `start-pos`, `duration`, `to-tag`. `repeat-times` is an integer here, as in rtpengine — the native contract's `"inf"` endless play has no NG spelling, so a looping hold bed needs the JSON control plane. |
| `stop media` | `stop_media` | |
| `play DTMF` | `play_dtmf` | `code`, `duration`, `volume`, `pause`, `to-tag` (RFC 4733 injection). |
| `silence media` / `unsilence media` | `silence_media` / `unsilence_media` | Requires a transcoding call. |
| `block media` / `unblock media` | `block_media` / `unblock_media` | |
| `block DTMF` / `unblock DTMF` | `block_dtmf` / `unblock_dtmf` | Drop mode only: the digit is still detected, just not relayed. rtpengine's replace-with-tone/PCM modes are not implemented. Rejected on SRTP/WebSocket calls. |
| `start recording` / `stop recording` | `start_recording` / `stop_recording` | `call-id` alone suffices (Kamailio's `rtpengine_start_recording()` sends only that); `recording-dir` names the pcap directory. Raw-RTP pcap; rejected on SRTP/WebSocket calls. |
| `subscribe request` | `subscribe_request` | SIPREC fork (RFC 7866). `from-tags` list or a single `from-tag`. The engine offers; an SDP in the request is rejected. |
| `subscribe answer` | `subscribe_answer` | |
| `unsubscribe` | `unsubscribe` | |

siphon-rtp extensions, **not** part of stock rtpengine's NG vocabulary. A stock rtpengine
behind the same dispatcher will reject these, so gate them on the node type:

| NG command | Native verb | Notes |
|---|---|---|
| `load` | `load` | Cluster load snapshot under a `load` sub-dict (`node-id`, `sessions`, `max-sessions`, `load-permille`, `transcode-sessions`, `cpu-permille` when sampled, `allocated-bytes`, `draining` as 0/1). |
| `node info` | `node_info` | Static identity under `node` (`node-id`, `version`, `media-addresses`, `codecs`, `features`, `max-sessions`, `draining`). |
| `drain` / `undrain` | `drain` / `undrain` | Stop/resume admitting new sessions for a rolling upgrade. |
| `checkpoint` | `checkpoint` | HA snapshot; the opaque blob comes back under `snapshot`. |
| `restore` | `restore` | Rebuild a checkpointed call on a standby. Same limits as native: passthrough, SDES-SRTP bridge, plaintext transcode, and secure transcode calls (WebSocket-bridged restore still unsupported). |

`answer_local`, `offer_local` and `offer_far` (an announcement in early media, then the callee) have
no NG spelling: NG has no verb for the engine answering or offering to a caller itself, so a call can
only be grown toward a far party over the [native JSON front-end](json.md#session-lifecycle).

## Codec directives

Transcoding is driven the same two ways rtpengine accepts, and both normalize to one
internal form:

- Flag strings in the `flags` list: `codec-transcode-PCMA`, `codec-mask-AMR-WB`,
  `codec-strip-G722`, `codec-offer-PCMU`, `codec-except-PCMU`, ...
- The structured `codec` dict (`{"transcode": ["PCMA"], "mask": ["AMR-WB"]}` in JSON
  terms), which is flattened to the same `codec-<op>-<NAME>` strings.
- An integer `ptime` key becomes a `ptime=N` directive.

The operations the engine honours on the far-side offer:

| Directive | Effect |
|---|---|
| `codec-strip-X` | Remove X from the offer. |
| `codec-mask-X` / `codec-consume-X` | Remove X from the offer but keep it usable near-side, engaging the transcoder. |
| `codec-transcode-X` | Add X to the offer; transcode engages when the far side selects it. |
| `codec-except-X` / `codec-accept-X` | Keep-list: X survives a `strip`/`mask` sweep. |
| `codec-offer-X` | Whitelist that sets the offered codec order (first flag preferred). |
| `strip`/`mask` with `all` or `full` | Sweep every codec except the keep-list. |

Names are matched case-insensitively. A `codec-transcode` target the engine cannot
encode is skipped rather than failing the call; the targets it can currently add are
`PCMU`, `PCMA`, `G722`, `GSM`, `G726-32`, `OPUS`, and (with the `amr` build feature) `AMR-WB` and
`AMR`, each of those two in both RFC 4867 payload formats.
See [Codec support](../codecs.md) for the full matrix.

## NAT, transport, and RTCP flags

The rest of the rtpengine flag surface the parser maps:

| Key | Meaning |
|---|---|
| `transport-protocol` | Far-leg transport (`RTP/AVP`, `RTP/SAVP`, `UDP/TLS/RTP/SAVPF`, ...). A DTLS-SRTP caller (`UDP/TLS/RTP/SAVPF`) with `RTP/SAVP` here is terminated and the callee keyed with the engine's own SDES key; with `UDP/TLS/RTP/SAVPF` it is refused (`secure-offerer-unsupported`). An SDES-SRTP caller (`RTP/SAVP`) with `UDP/TLS/RTP/SAVPF` here is carried the other way: the engine answers the caller's key with its own and terminates the callee's DTLS. |
| `ICE` | `remove` \| `force` \| `force-relay`. |
| `DTLS` | `passive` \| `active` \| `off`. |
| `replace` | SDP rewrite list, e.g. `origin`. |
| `direction` | NAT leg pair, e.g. `["external", "internal"]`. |
| `address family` (or `address-family`) | `IP4` \| `IP6` far-leg endpoints for v4/v6 interworking. |
| `record call` (or `record-call`) + `recording-dir` | Record from setup; pcap directory. |
| `received-from` (or `received from`) | `["IP4"\|"IP6", "<address>"]`: the real post-NAT source IP the proxy saw. Tightens the ingress source gate against RTPBleed-class attacks ([Security and NAT](../security-and-nat.md)). A family token that disagrees with the literal is ignored. Only the IP is gated, never the port. |
| `rtcp-mux` (or `rtcp.mux`) | Directive list (`offer`, `require`, `demux`, `accept`, `reject`, `remove`) overriding the RFC 5761 mux decision. |

## Parity notes

Honest differences from stock rtpengine, and from siphon-rtp's own native protocol:

- **Native-JSON-only surface.** NG does not expose `echo`, the `conference_*` verbs,
  `authenticate`, or the `ws_uri` WebSocket bridge. Those need the
  [JSON front-end](json.md).
- **No asynchronous events.** NG is strictly request/response over UDP. DTMF detection,
  media-timeout, and call-quality events are pushed only on native JSON connections.
- **`query` returns a `totals` dict** of per-session counters (`packets-in`, `packets-out`,
  `bytes-in`, `bytes-out`, `packets-lost`). rtpengine's fuller per-tag / per-SSRC breakdown is not
  replicated; the native `query` (full `SessionStats`) or Prometheus give richer numbers.
- **`block DTMF` is drop-mode only.** No tone/PCM replacement modes.
- **`play media` has no `db-id` backend.** The key parses for compatibility; the engine
  answers with an error.
- **Extensions are extensions.** `load`, `node info`, `drain`, `undrain`, `checkpoint`,
  `restore` are siphon-rtp additions; do not send them to a real rtpengine.
- **No call scope.** The NG protocol has no field for one, so every NG command addresses the
  unscoped call of its `call-id`, and all NG clients are one control client to the engine: a
  second proxy that offers a `call-id` another already anchored replaces that call. Functions
  that share a call path and an engine need the [JSON front-end](json.md#call-scope). Deriving a
  scope from `via-branch` was considered and left out: the front end does not read that key
  today, a `delete` without it means every branch of the call, and a proxy that re-offers under
  a new branch would land in a second call.
- **`offer` on a live call is a re-offer.** NG has no re-offer verb, so an `offer` whose `call-id`
  is live and whose `from-tag` is the call's A tag (or its B tag once answered) renegotiates the
  call on its existing ports: the interception, if any, rides through, and the `answer` that
  follows completes it (same tags for A's re-offer, `from-tag` B and `to-tag` A for B's). If the
  re-offer is refused (for example it drops the negotiated codec) the call is replaced as in a
  JSON `offer`, with new ports, and an interception ends as `call_ended`. An `offer` with a
  `from-tag` the call does not know (a forked call) replaces the call: forking is not supported.
  The JSON front-end `offer` always replaces; use its `reoffer` verb to renegotiate.
- **Unknown verbs return an error**, never a crash and never silence:
  `{"result": "error", "error-reason": "unsupported command: ..."}`.
- The bencode parser and NG mapper are fuzzed; malformed datagrams from the network
  decode-or-error, they do not panic the daemon.

## How to verify

Ping it by hand (bencode is printable for this case):

```bash
printf '1234 d7:command4:pinge' | nc -u -w1 127.0.0.1 22222
```

Expect `1234 d6:result4:ponge` back. From Kamailio, `kamcmd rtpengine.show all` should
list the socket as enabled after the first successful ping, and a test call through your
usual `rtpengine_manage()` route should show the rewritten `c=` line carrying the
`--relay-bind-ip` address.

## See also

- [Native JSON control protocol](json.md), the richer, authenticated interface.
- [Security and NAT](../security-and-nat.md), why the NG port must be private.
- [Codec support](../codecs.md), what transcoding the directives can actually invoke.
