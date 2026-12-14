# Secure media with SRTP (SDES)

The SIP-signalled crypto case: one call leg negotiates `RTP/SAVP` with an `a=crypto`
key in the SDP (SDES, RFC 4568), the other stays plain `RTP/AVP`. siphon-rtp
terminates SRTP (RFC 3711) on the secure side and relays or transcodes plaintext on
the other, entirely in pure Rust (RustCrypto, no libsrtp).

This is the classic SBC edge: a secure access or interconnect leg toward a plain
RTP core. For DTLS-keyed SRTP (WebRTC), see [WebRTC legs](webrtc.md).

## What is negotiated

- **Crypto-suites**: `AES_CM_128_HMAC_SHA1_80` (the SIP/VoLTE default, 10-byte
  auth tag) and `AES_CM_128_HMAC_SHA1_32` (4-byte tag). Anything else on an
  `a=crypto` line (AES-256, AEAD-GCM) is not implemented; unsupported lines in a
  peer's SDP are skipped and the first supported one keys the leg.
- **Key material**: the RFC 4568 §9.1 30-byte inline value, `master_key(16) ||
  master_salt(14)`, base64. The engine mints its own keys from the OS CSPRNG and
  never emits MKI or lifetime parameters on them (both optional). On the peer's
  line it uses the first inline key-param, ignores the lifetime and session
  parameters, and **honours the MKI** (`|<value>:<length>`, RFC 4568 §6.1): every
  SRTP and SRTCP packet under that key carries the MKI before its auth tag
  (RFC 3711 §3.1 / §3.4), so the engine expects it there and refuses a packet
  naming another. A peer that rolls to a second key-param under a new MKI is not
  followed.
- **Refused packets are counted.** A secure datagram that fails to authenticate,
  arrives from an unsignalled source, or is refused by the latch is counted in
  its endpoint's `packets_dropped`, and the first authentication failure on a
  flow is logged at `warn` (target `siphon_rtp::media`). A direction whose
  `packets_in` climbs while the other leg's `packets_out` stays at zero is now
  also visible as `packets_dropped` climbing.
- **RTP/RTCP**: both directions get independent SRTP and SRTCP contexts, derived
  from the same master key under the RFC 3711 §4.3 labels. `a=rtcp-mux`
  (RFC 5761) and non-muxed RTCP both work; on a non-muxed leg the companion RTCP
  port carries SRTCP.

## Who is secured: the leg you offer toward

The controller decides per call. Setting `transport_protocol: "RTP/SAVP"` on the
**offer** secures the far leg (the side the engine offers toward):

1. The engine generates a fresh `a=crypto` (tag 1, `AES_CM_128_HMAC_SHA1_80`),
   forces `RTP/SAVP` on the rewritten offer, and strips the offerer's own keying
   lines.
2. The far end answers `RTP/SAVP` with *its* `a=crypto`. That keys the leg: the
   engine encrypts toward the peer with the key it offered, and decrypts what the
   peer sends with the key from the answer. An answer without a usable `a=crypto`
   is an error (`missing a=crypto in the answer`), not a silent plaintext call.
3. The answer relayed back to the offerer is presented as plain `RTP/AVP`, with
   the far side's keying stripped.

If both legs share a codec this is a pure crypto bridge (packets are not decoded).
If the codecs differ, the engine runs the secure transcode path instead: decrypt,
transcode, re-encrypt, with SRTCP handled on the same keys. Both are selected
automatically from the SDP; there is no separate knob.

**Transcrypt is always explicit.** A secure leg bridged to an insecure leg exists
only because the controller asked for exactly that topology on the offer. The
engine never silently downgrades a secure leg to plaintext, and a packet that
fails SRTP authentication is dropped, never forwarded (see
[Security & NAT](../security-and-nat.md)).

**Terminating SRTP the *offerer* signals** — a secure caller, rather than a secure
callee — is wired in four places:

- **conference legs** (`conference_join` answers `RTP/SAVP` + `a=crypto`);
- **`answer_local`** — an SDES-SRTP caller reaches an IVR, an announcement, an
  echo test or a voicemail box directly, with the engine answering its own
  `a=crypto` and terminating the caller's SRTP on the single-leg media pipeline.
  See [A secure caller into an IVR](#a-secure-caller-into-an-ivr);
- the **two-party offer/answer relay** — the engine mints its own SDES key for the
  caller, answers with it, decrypts the caller's SRTP and relays plaintext to the
  callee (and back again, encrypted). See
  [A secure caller toward a plain callee](#a-secure-caller-toward-a-plain-callee);
- **both parties secure** — the engine holds a key pair per party and re-encrypts
  each datagram from one to the other. See
  [Two secure parties](#two-secure-parties-the-transcrypt-bridge).

A **DTLS caller toward an SDES callee** (a browser calling a desk phone that stays
on `RTP/SAVP`) is carried: ask for `transport_protocol: "RTP/SAVP"` on the `offer`
of the browser's `UDP/TLS/RTP/SAVPF` offer. The engine terminates the browser's
DTLS and offers the phone its own `a=crypto`, so each datagram is decrypted under
one keying and encrypted under the other, with a transcode twin when the call needs
the decoded audio. Video, a hold or split and a conference seat are not carried on
such a call yet (`secure-transcrypt-hold-unsupported`,
`secure-transcrypt-seat-unsupported`).

The mirror is carried too: an **SDES caller toward a DTLS callee** (a desk phone
calling a browser). Ask for `transport_protocol: "UDP/TLS/RTP/SAVPF"` on the `offer`
of the phone's `RTP/SAVP` offer, usually with `ice: force` for a browser behind ICE.
The engine answers the phone's `a=crypto` with its own key and offers the browser
DTLS-SRTP with its own fingerprint, terminating the browser's association, and
carries a phone that keeps RTCP on a port of its own. The same limits apply: video
is declined, and a hold, split or conference seat is refused by name.

A **DTLS caller toward a DTLS callee** (browser to browser) is terminated on both
legs, and it is the default: an `offer` of a `UDP/TLS/RTP/SAVPF` offer with no
`transport_protocol` and no `dtls` directive offers the callee DTLS-SRTP under the
engine's own fingerprint, as `transport_protocol: "UDP/TLS/RTP/SAVPF"` does. The
engine runs one DTLS association with each browser, and media opens once both
handshakes are done. When nothing needs the decoded audio the call is a pure crypto
bridge (packets are re-keyed, not decoded); a recording, noise suppression, a tee or a
codec mismatch runs it through the media actor instead. A re-answer that would move
it between the two is refused (`secure-dtls-both-renegotiation-unsupported`).
Recording and lawful interception work. Video is declined. On the media actor a
split and a conference seat of either browser work, each browser keeping its own
association; on the bridge they are refused by name
(`secure-dtls-both-split-unsupported`, `secure-dtls-both-seat-unsupported`). Ask
for `dtls: off` to get a plain callee instead.

Refusals for a DTLS caller come on the **`offer`**, because the far leg's keying
comes from the offer's own `transport_protocol`, so the engine knows before it
hands back an SDP and declines there rather than after the callee has rung and
answered (a caller without `a=rtcp-mux`, or a DTLS far leg on a data-only
association). The reason carries the stable `secure-offerer-unsupported` token,
so a controller can match on it without parsing the sentence that follows.

The other refusal is on the **`answer`**: `secure-answer-to-plain-offer`. A leg
that was offered plain `RTP/AVP` (no `transport_protocol` asked the engine to
offer it SRTP) and answers `RTP/SAVP` with its own `a=crypto` has answered a
different transport than it was offered, which RFC 3264 §6.1 does not allow, and
nothing can carry it: the engine never gave that leg a key. Offer the leg SRTP,
or have it answer plain. The call is left as it was, so a corrected answer is
still accepted.

A secure caller toward a plain callee whose call needs the decoded audio (a codec
mismatch, or `record_call`, `noise_suppression`, `echo_cancellation`,
`beep_detection` or `ws_tee` on the answer) is transcoded rather than bridged,
whichever keying it used: `SrtpOffererMedia` for SDES, `DtlsOffererMedia` for
DTLS. The media actor holds the caller's `SecureLeg`, decrypting what it sends
and encrypting what goes back, and the callee's side stays plain. A DTLS caller's
leg starts pending and is keyed when the handshake completes; until then nothing
crosses in either direction.

## Two secure parties: the transcrypt bridge

Two SRTP-only desk phones calling each other. Both legs are `RTP/SAVP` with their
own `a=crypto`, and the two keys have nothing to do with each other. Anchor it by
naming a secure far leg on the offer:

```json
{
  "id": 70,
  "command": "offer",
  "call_id": "3c81ff02@198.51.100.20",
  "from_tag": "b41d9e",
  "sdp": "<the caller's RTP/SAVP offer with its a=crypto>",
  "profile": { "transport_protocol": "RTP/SAVP" }
}
```

The callee answers `RTP/SAVP` with *its* key, and the call is up. The engine is
the cryptographic far side of both: it advertised its own key to each party, so
the caller's key never reaches the callee and the callee's never reaches the
caller. Every datagram is decrypted under the sender's key and re-encrypted under
the receiver's.

This is a crypto bridge, not a transcode. The payload is never decoded, so any
codec crosses — including ones the engine has no decoder for — and the cost is
one decrypt plus one encrypt, around half a microsecond per packet.

Ask for anything that needs the *samples* — `record_call`, a prompt,
`noise_suppression`, `echo_cancellation`, `beep_detection`, or simply a callee
answering a different codec — and the call resolves to the transcode form
instead, with no change to the request. The engine then holds the same two keys
in the media pipeline rather than in the bridge: each direction decrypts under
the party it faces and re-encrypts under the party it forwards to, and the
plaintext in between is what the recorder, the prompt mixer and the DSP attach
to. Neither party's key reaches the other either way. It costs what any
transcoding leg costs — a decode and an encode per frame on top of the two
crypto operations — so it is taken only when something actually needs it.

`checkpoint` is refused for a secure pair in both forms: the HA snapshot record
holds one secure leg and this call has two. The call itself is unaffected.

Until this landed, the pair was refused outright, and the refusal arrived on the
**answer**: both phones rang, the callee picked up, and the call collapsed a
fraction of a second later.

## Native JSON exchange

Offer (A is plain G.711; the profile secures the B side):

```json
{"id": 1, "command": "offer",
 "call_id": "a84b4c76e66710@198.51.100.10", "from_tag": "as7d900e",
 "sdp": "v=0\r\no=- 1 1 IN IP4 198.51.100.10\r\ns=-\r\nc=IN IP4 198.51.100.10\r\nt=0 0\r\nm=audio 30000 RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n",
 "profile": {"transport_protocol": "RTP/SAVP", "replace": ["origin"]}}
```

The response carries the rewritten SDP to send onward to B. Note the forced
transport and the engine's freshly minted key:

```
m=audio 40002 RTP/SAVP 8
a=rtpmap:8 PCMA/8000
a=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:EBESExQVFhcYGRobHB0eHyAhIiMkJSYnKCkqKywt
```

Answer, with B's SDP (B chose its own key):

```json
{"id": 2, "command": "answer",
 "call_id": "a84b4c76e66710@198.51.100.10", "from_tag": "as7d900e", "to_tag": "b1c2d3",
 "sdp": "v=0\r\no=- 2 2 IN IP4 203.0.113.40\r\ns=-\r\nc=IN IP4 203.0.113.40\r\nt=0 0\r\nm=audio 5004 RTP/SAVP 8\r\na=rtpmap:8 PCMA/8000\r\na=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:YGFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6e3x9\r\n"}
```

The response SDP (relayed to A) is back on `RTP/AVP` with no `a=crypto`. Media now
flows: A's plaintext is encrypted toward B, B's SRTP is authenticated, decrypted,
and relayed to A. Tear down with `delete` as usual.

## rtpengine NG exchange

The same call over the NG/bencode front-end (`--ng 127.0.0.1:22222`). The wire is
`<cookie> <bencode-dict>`; logically the offer dict is:

```
command:            offer
call-id:            a84b4c76e66710@198.51.100.10
from-tag:           as7d900e
sdp:                v=0 ... m=audio 30000 RTP/AVP 8 ...
transport-protocol: RTP/SAVP
replace:            [origin]
```

and the answer carries `command: answer`, `to-tag`, and B's `RTP/SAVP` SDP. From
Kamailio/OpenSIPS this is the stock rtpengine module:

```
rtpengine_offer("RTP/SAVP replace-origin");
rtpengine_answer("");
```

From SIPhon, use a media profile whose offer sets
`transport_protocol: "RTP/SAVP"`; the flags are the same ones SIPhon already
sends to rtpengine, so an existing deployment carries over unchanged.

## Anti-replay and packet-index handling

Straight RFC 3711, enforced per SSRC on every secure leg:

- The 48-bit packet index is recovered with the §3.3.1 rollover estimate, so
  streams survive 16-bit sequence wraps in both directions.
- A §3.3.2 sliding replay window (64 packets wide, the RFC minimum) rejects a
  duplicated index and anything too old to prove fresh. The replay check runs
  *before* the HMAC is spent (cheap early reject), but the window is only advanced
  *after* a packet authenticates, so a forged packet can never poison it or lock
  out the genuine one.
- SRTCP carries its explicit 31-bit index in the authenticated trailer (§3.4); the
  receive side applies the same replay window to it, no rollover guessing needed.
- Tag verification is constant-time. `AuthFailed` and `Replayed` packets are
  dropped and never cross to the other leg.

The replay/rollover state is the one piece of SRTP state that cannot be re-derived
from the SDES key, so `checkpoint` carries it and `restore` reseeds it on a
standby (an HA failover does not break a wrapped secure stream).

## What a secure leg costs

Measured per packet on one core (see the [README benchmarks](https://github.com/siphon-project/siphon-rtp#readme)):

| Operation | Time |
|---|--:|
| SRTP protect (AES-CM + HMAC-SHA1-80) | 243 ns |
| SRTP unprotect (verify + decrypt) | 262 ns |
| SRTCP protect / unprotect | 173 / 183 ns |
| Secure-leg protect / unprotect (incl. RFC 5761 demux) | 245 / 257 ns |
| Per-leg context setup (3x KDF derive) | 151 ns |

Roughly half a microsecond of crypto per relayed packet round trip. At 50 pps per
direction that is noise; budget for it only at very high call counts.

## What is rejected on a secure call, honestly

A plain SRTP bridge relays ciphertext without decoding it, so the media verbs
that need to see or synthesize audio are refused with a clear error rather than
half-working:

| Verb | Plain SRTP bridge | Secure transcode | Why |
|---|---|---|---|
| `block_media` / `unblock_media` | rejected | works | the bridge has no actor to gate; a transcoding call does |
| `silence_media` / `unsilence_media` | rejected | works | silence is synthesized in the egress codec, which needs decode/encode |
| `block_dtmf` / `unblock_dtmf` | rejected | works | the bridge never sees clear RFC 4733 telephone-events; the transcode actor does |
| `start_recording` (pcap) | rejected | rejected | the wire bytes are ciphertext; decrypt-then-record is a follow-up |
| `subscribe_request` (SIPREC) | rejected | accepted | the transcode actor decrypts ingress before the fork, so the SRS receives clear RTP; the bridge cannot tap plaintext |
| `play_media` / `play_dtmf` / `echo` | rejected | works | all need the media actor |

"Secure transcode" means the codecs differ across the bridge and the engine is
already decrypting into the media actor. The same rejections apply to
WebSocket-bridged calls. `checkpoint`/`restore` (HA warm standby) work for the
plain SRTP bridge, including the key material and rollover state; restoring a
secure-transcode call now works too (keys, rollover, and the transcode actor are
rebuilt).

## How to verify

Capture the two legs and check what is actually on the wire:

```bash
tcpdump -n -i any udp portrange 40000-40100 -X -c 4
```

On the secure leg you should see RTP-shaped headers (version 2, the negotiated
payload type still readable, per RFC 3711 the header is authenticated but not
encrypted) with an opaque payload exactly 10 bytes longer than the plain side's
(the 80-bit auth tag). The plain leg shows the same stream as cleartext G.711.
If you need to prove the ciphertext decrypts, feed the capture and the leg's
inline key to an offline SRTP decryption tool; the recovered audio must match the
plain leg.

Negative checks are as important:

- Replay a captured SRTP packet at the engine (e.g. with `tcpreplay`): it must
  not come out the plain side twice.
- Send plaintext RTP at the secure endpoint from the signalled peer address: auth
  fails, nothing is forwarded.
- Send anything from an unsignalled source address: dropped by the source gate
  before crypto is even attempted (the RTPBleed defence, see
  [Security & NAT](../security-and-nat.md)).

`query` on the call shows packet counters moving in both directions while audio
flows.

## See also

- [WebRTC legs](webrtc.md) for DTLS-keyed SRTP (RFC 5764), ICE, and TURN.
- [Recording & forking](recording.md) for what recording verbs do (and refuse to
  do) on secure calls.
- [Security & NAT](../security-and-nat.md) for the full threat model: source
  gating, latching, and why the bridge re-enforces the gate on the redirect path.


## A secure caller toward a plain callee

An SDES-SRTP desk phone calls a plaintext PSTN trunk. Nothing in the control flow
changes — `offer` then `answer`, as always:

```json
{"id": 70, "command": "offer", "call_id": "…", "from_tag": "a7c31f", "sdp": "<the caller's RTP/SAVP offer with its a=crypto>"}
```

The offer presented to the **callee** is plaintext `RTP/AVP` with **no**
`a=crypto`: the engine terminates the caller's SRTP, so the callee has no keying
to receive and the caller's key never leaves the engine.

The answer presented to the **caller** keeps `RTP/SAVP` and carries the engine's
**own** `a=crypto` — never the caller's echoed back. From then on the engine
decrypts the caller's ingress and encrypts everything it sends back, over a plain
crypto bridge: no decode, no re-encode, the mirror of the secure-callee case.

### What this fixed

Before, a secure offer on this path did two wrong things at once. The offer the
callee received **carried the caller's own `a=crypto`** — handing a third party
the caller's SRTP key — and the answer the caller received was `RTP/AVP`,
downgrading the very caller whose key had just been forwarded. Both are gone: an
`RTP/SAVP` offer with no usable `a=crypto` is now refused outright
(`secure-offerer-unkeyable`) rather than bridged in the clear.
## A secure caller into an IVR

An SDES-SRTP desk phone calls voicemail. `answer_local` is the verb — the engine
*is* the far side — and it answers the caller's `RTP/SAVP` offer with `RTP/SAVP`
and the engine's **own** `a=crypto`, never echoing the caller's key back:

```json
{
  "id": 60,
  "command": "answer_local",
  "call_id": "7f9a2b1c@198.51.100.20",
  "from_tag": "a7c31f",
  "sdp": "<the caller's RTP/SAVP offer with its a=crypto>"
}
```

From there it is an ordinary single-leg call: `play_media` plays the greeting,
`start_recording` with `format: "wav"` records the message, `play_dtmf` and the
`dtmf` event work as they do on a plaintext leg. The engine decrypts the caller's
SRTP before the transcoder sees it and encrypts everything it sends back, so
nothing in the media path handles the caller's audio in the clear on the wire.

This used to be refused outright (`secure-offerer-unsupported`), which meant a
TLS/SRTP phone could not reach an IVR or a voicemail box at all.

A **DTLS-SRTP** caller (a browser softphone) is answered the same way, with the
engine's own `a=fingerprint`: the handshake keys the pipeline, which sends the
caller nothing until it has. Browsers offer ICE, so run the engine with
`--ice-full`; the pipeline then sends only to the pair the agent selects. See
[WebRTC legs](webrtc.md).
