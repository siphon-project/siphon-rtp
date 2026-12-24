# Voice-AI: the RTP↔WebSocket bridge

siphon-rtp can attach a call leg's audio to an external WebSocket media server, the pattern
voice-AI stacks use (mod_audio_stream / mod_audio_fork style). Set `ws_uri` in the profile of a
native-JSON `offer` and the engine dials that URI as a WebSocket client, decodes the caller's
RTP to linear PCM, streams it uplink, and encodes PCM coming back down into RTP toward the
caller. Your agent server never touches RTP, jitter buffers, or codecs; it reads and writes raw
PCM frames on a WebSocket.

There are **two** modes, and they are separate fields on purpose:

| Mode | Field | What it does |
|---|---|---|
| **Takeover** | `ws_uri` / `attach_ws_bridge` | The WS server *is* leg A's far side. Duplex. A↔B is not wired. Use it when the AI answers the call. `attach_ws_bridge` also [moves or removes](#moving-and-removing-a-takeover-bridge) one mid-call. |
| **Tee** | `ws_tee` / `attach_ws_tee` | A send-only stream riding a call that keeps relaying normally. Use it to listen to a live two-party call. |

A call may hold both — they attach at different points. Takeover is the rest of this page;
the tee has [its own section](#teeing-a-live-call-to-a-websocket) further down.

Two things to be clear about up front:

- This is a native siphon-rtp extension. The `ws_uri` field exists only on the JSON-over-TCP
  control channel; the rtpengine NG/bencode front-end never sets it.
- The dial is bounded. Name resolution, the TCP connect, TLS and the WebSocket upgrade together
  get `--ws-connect-timeout-ms` (3 s by default). A server that accepts the connection and then
  says nothing fails the command that named it, with `dial <uri>: timed out after N ms ...`, and
  nothing else: the call's media is as it was, and the engine goes on serving every other
  command and call meanwhile. Each failure is logged at `warn` with its class (`timeout`,
  `connect`, `tls`, `handshake`) and counted, see [Observability](../observability.md).
- Both `ws://` and `wss://` are dialled. `wss://` runs the TLS handshake on the pure-Rust
  ring/rustls stack (no OpenSSL, no C), validating the server against the built-in webpki-roots
  Mozilla CA bundle. Prefer `wss://` when the WS server is off the trusted segment.

Adapters for OpenAI Realtime, gRPC media streaming, and a direct WebRTC leg are planned, not
shipped. What ships today is the raw-PCM WebSocket wire described below.

## The offer

```json
{
  "id": 1,
  "command": "offer",
  "call_id": "call-7@198.51.100.2",
  "from_tag": "caller",
  "sdp": "v=0\r\no=- 1 1 IN IP4 198.51.100.10\r\ns=-\r\nc=IN IP4 198.51.100.10\r\nt=0 0\r\nm=audio 30000 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n",
  "profile": { "ws_uri": "ws://127.0.0.1:9001/stream" }
}
```

The reply is a normal offer reply (the rewritten SDP advertising the engine's media address).
Behind it the engine has already dialed the WebSocket; if the dial, the redirect install, or the
codec setup fails, the half-built call is torn down and the offer errors.

The bridged leg is leg A, the offerer, using A's negotiated primary codec. The WS server becomes
A's far side, so the normal A↔B relay/transcode path is deliberately not wired on this call: B's
ports may still be allocated by offer/answer, but B's media is not bridged. `ws_uri` arriving
first on the `answer` also works (the bridge is then stood up against A's stored codec and
address).

The ingress is gated like every other leg: only packets from A's signalled source (or its
`received_from` public IP, when the proxy supplies one) reach the bridge. See
[Security & NAT](../security-and-nat.md).

## Which callers a takeover supports

A takeover makes the engine the caller's *only* peer, so it has to be able to terminate whatever
the caller negotiated — and it has to say so in the answer that goes back to the caller. That
answer is written by `answer_local`, but on `offer`/`answer` it is rewritten from **B's** SDP, and
a takeover call has no B. So the verb decides what a takeover can carry:

| Caller's `m=audio` | `offer` + `answer` | `answer_local` |
|---|---|---|
| `RTP/AVP` (plaintext) | supported | supported |
| `RTP/AVP` + ICE | refused (`ws-takeover-ice-offerer`) | supported: the full agent under `--ice-full`, the ICE-lite responder otherwise; refused (`ws-takeover-ice-unsupported`) only when the offer carries no ICE credentials (`ICE=force` on a plain offer) |
| `RTP/SAVP` + `a=crypto` (SDES-SRTP, RFC 4568) | refused (`ws-takeover-secure-offerer`) | supported |
| `UDP/TLS/RTP/SAVPF` (DTLS-SRTP, RFC 5764) | refused (`ws-takeover-secure-offerer`) | supported |

Every refusal is returned at **offer** time — before the controller commits to the dialog — with a
stable token at the front of the `reason`, so it can be branched on without parsing prose. The
alternative, which is what these paths used to do, is a clean `ok` on a call whose media goes
nowhere.

On a supported secure takeover the engine mints its **own** keying for the answer (an `a=crypto`
of its own for SDES, or its certificate fingerprint plus the complement `a=setup` role for DTLS —
RFC 5763 §5), decrypts the caller's ingress before decoding it, and encrypts the downlink before
sending it. It is fail-closed: while a DTLS handshake is still running, or if a packet fails SRTP
authentication, the frame is dropped — the downlink is never emitted in the clear toward a peer
that negotiated encryption. Two further consequences on a secure takeover:

- A browser behind NAT needs nothing extra: without `--ice-full` the ICE-lite responder answers the
  caller's checks, and the bridge sends nothing until a nominating check (`USE-CANDIDATE`, RFC 8445
  §7.3.1.5) validates a source, then sends the downlink there (§12.1.1) and follows a later
  nomination. `ICE=remove` still strips the caller's ICE and runs the leg on the signalled address.
- An **SDES-SRTP** caller with no `ws_uri` is terminated by `answer_local` on the single-leg media
  pipeline: the engine answers its own `a=crypto` and holds the `SecureLeg`, so an IVR, announcement,
  echo test or voicemail box works for a secure caller directly.
- A **DTLS-SRTP** caller with no `ws_uri` is terminated the same way: the handshake runs in front of
  the single-leg pipeline and keys it, and nothing is sent toward the caller until it has. An ICE
  caller is served on the leg too (the full agent under `--ice-full`, the ICE-lite responder
  otherwise), and the handshake and the pipeline's egress go only to the pair ICE chose.

## The WebSocket wire

Text frames carry a small `{"type": ..., "data": ...}` JSON control envelope (camelCase fields);
binary frames carry raw audio. Audio stays off the JSON path entirely: no base64, one binary
frame per ptime.

The first frame the server receives is `start`, announcing the leg and the audio format:

```json
{
  "type": "start",
  "data": {
    "streamId": "ws-call-7@198.51.100.2",
    "callId": "call-7@198.51.100.2",
    "direction": "duplex",
    "media": {
      "encoding": "L16", "sampleRate": 8000, "channels": 1,
      "bitDepth": 16, "endianness": "little", "ptime": 20
    }
  }
}
```

`metadata` is present only when the controller's `attach_ws_bridge` carried one: the opaque JSON
object of that attach, passed through unread (for instance why a caller is handed back to the bot).
It belongs to one attach, so a re-point sends the new attach's value on the new socket and an
attach without one sends no `metadata` key. A bot that ignores it is unaffected.

```json
{"type": "start", "data": {"streamId": "...", "callId": "...", "direction": "duplex",
 "media": {"...": "..."}, "metadata": {"reason": "breakout"}}}
```

`sampleRate` is **the negotiated wire rate, and it is authoritative** — the rate of every binary
frame in *both* directions, for the whole life of the stream. Frame it against this number, not
against whatever codec you believe the call is using.

By default it is the codec's native PCM rate: 8000 for a G.711 leg, 16000 for a G.722 leg (G.722
audio is 16 kHz even though its RTP clock is 8 kHz, RFC 3551 §4.5.2). Set the `ws_sample_rate`
profile flag to choose it instead — see [Choosing the wire sample rate](#choosing-the-wire-sample-rate).
`ptime` follows the negotiated packet time, default 20 ms.

After `start`:

- **Uplink (call → server).** Every ptime tick, one binary frame of little-endian L16 mono PCM.
  At 8 kHz / 20 ms that is 320 bytes per frame. The engine has already jitter-buffered, decoded,
  and (on loss) concealed, so frames arrive on a steady clock.
- **Downlink (server → call).** Send binary frames of the same format. The engine queues them
  (bounded, 8 frames, drop-oldest: late audio is worthless) and renders one frame per tick,
  encoding to A's codec and packetizing with the engine's own SSRC and sequence numbers. Just
  start sending PCM; no announcement message is required.
- **Barge-in.** Send `clear` to flush anything still queued for playout; it takes effect within
  one tick and the engine replies with a `mark` named `cleared` so you can resynchronize turn
  boundaries:

  ```json
  { "type": "clear", "data": { "streamId": "ws-call-7@198.51.100.2", "reason": "barge_in" } }
  ```

- **Close.** Send `stop` (or just close the socket) and the bridge ends; deleting the call from
  the control channel tears the bridge and the WS connection down too.

One byte-order gotcha worth repeating: the WS wire is little-endian L16, while RTP L16
(RFC 3551) is big-endian. The engine byte-swaps at the RTP boundary; your server should treat
the WS side as plain host-order 16-bit samples and never see the difference.

### Choosing the wire sample rate

The wire rate is **independent of the leg's codec rate**. `ws_sample_rate` on the takeover profile
picks it, and the engine resamples in both directions: leg → wire on the uplink, wire → leg on the
downlink before re-encoding. So an 8 kHz G.711 call can speak 16 kHz L16 to a model that wants
wideband input, and a server that renders 24 kHz TTS into that same call has it played back at the
right speed and pitch instead of the wrong one.

```json
{
  "command": "offer",
  "call_id": "call-7@198.51.100.2",
  "from_tag": "a1b2",
  "sdp": "v=0\r\n...",
  "profile": {
    "ws_uri": "ws://127.0.0.1:9001/stream",
    "ws_sample_rate": 16000
  }
}
```

- Valid rates are multiples of 1000 from 8000 to 48000. Anything else — 0, 44100, 96000 — is
  **rejected** on the offer/answer with a message naming the reason. The engine never silently
  clamps: a rate you did not ask for would drift against your clock with nothing to point at.
- Omit the flag for today's behaviour: the leg's own codec rate, and no conversion anywhere. Asking
  for the rate you already have is also free — no resampler is built.
- Uplink noise suppression (`noise_suppression`) and echo cancellation (`echo_cancellation`) run in
  the **wire** domain, because that is what the far side hears and it is the only placement that
  keeps the echo canceller's near-end and far-end reference in one rate. The suppressor exists only
  at 8 and 16 kHz, so another wire rate leaves it off (logged at `warn`) — the *feature* degrades,
  the negotiated rate does not change.
- Picking 16 kHz here changes what the echo canceller can reach. Its caps are *sample* counts, so
  each is half as many milliseconds at 16 kHz as at 8 kHz: the delay search reaches 512 ms against
  1 s, and the long-tail filter 1 s against 2 s. Both cover the whole range `echo_delay_search_ms`
  accepts, but the wideband stream is always the one that runs out first, and 16 kHz is exactly what
  a speech model wants — which is why the long-tail ceiling is published as a duration both rates can
  serve rather than as whatever the taps happen to buy. If the caller is behind a carrier, set the
  window explicitly; see [When the caller is far away](#when-the-caller-is-far-away).
- The turn-taking VAD is unaffected: `ws_vad_threshold` is a **mean-square** (per-sample) energy, so
  it means the same thing at any rate, and `ws_vad_hangover_ms` is a duration in ptime frames.
- Conversion is not free: expect a few microseconds per 20 ms frame per engaged direction, paid only
  when the rates actually differ.

The envelope also defines `play_start` / `play_stop` / `mark` / `dtmf` / `event` message types
for compatibility with the mod_audio_stream family. In v1 the engine honours `clear` and `stop`,
and rejects an inline (base64) `play_start` with an `error` message; downlink audio needs no
`play_start` at all, binary frames are enough.

## Turn-taking, barge-in, and echo control

A handful of optional profile flags move the turn-taking work into the engine so your inference
server does not have to run its own VAD or fight the phone's echo of the AI. All are
native-JSON-only and inert without `ws_uri`.

- **`ws_vad`** runs a local VAD on the uplink and emits two text control frames on the caller's
  speech edges: `speech_started` when the caller starts talking and `speech_stopped` (the turn
  endpoint) when they stop. The server gets clean turn boundaries with no VAD of its own, which
  cuts turn latency.
- **`ws_barge_in`** adds engine-side barge-in: the moment the caller starts speaking, the bridge
  flushes the queued downlink playout in the same tick (no server round-trip) and sends
  `speech_started`. It implies `ws_vad`. This is the counterpart to the server-initiated `clear`
  above: `clear` is the server flushing on its own decision, `ws_barge_in` is the engine flushing
  the instant the caller talks over the AI.
- **`ws_vad_engine`** picks *which* detector runs — see the next section.
- **`ws_vad_min_speech_ms`** requires the uplink to read as speech **continuously** for that long
  before the speech-start edge fires. See [Not barging in on a cough](#not-barging-in-on-a-cough).
- **`ws_vad_threshold`** (mean-square energy, higher is less sensitive, default ≈ 1_000_000) and
  **`ws_vad_hangover_ms`** (how long speech is held after energy drops before `speech_stopped`
  fires, default ≈ 200 ms) tune the **energy** detector specifically.

### Choosing a detector

|  | `energy` (default) | `neural` |
|---|---|---|
| answers | "is something loud here" | "is what is here speech" |
| cost | ~30 ns per 20 ms frame | ~37 µs per 32 ms window. End to end on the bridge tick that is **~27 µs per 20 ms frame on an 8 kHz leg** (window cost amortised over the frame clock, plus the 8 → 16 kHz resample of every frame) against ~83 ns with the energy gate — about 0.14 % of one core per call |
| turn-detect floor | one media frame | 32 ms + up to one media frame |
| tuning | `ws_vad_threshold`, `ws_vad_hangover_ms` | none needed |
| fires on hum / breathing / fan noise | yes | no |

`energy` is a threshold on frame energy. It is exact, free, and correct for what it claims, but as
a *turn* detector it interrupts on things that are not a turn: 50 Hz mains hum, a breath into a
close-talking handset and a cooling fan all clear an absolute energy threshold. Keep it where a
false turn start is harmless — mute detection, cheap talk-spurt marking, a call where nobody barges
in.

`neural` runs the Silero v5 network, hand-written in pure Rust and embedded in the binary (309 633
parameters, ~1.2 MB; **no** inference runtime, no shared library, no extra deployment artifact —
`siphon-rtp` stays one static binary). On synthetic hum and breathing at **four times** the default
energy threshold — signals the energy gate fires on throughout — it peaks at probability 0.07 and
0.35 respectively, well under the 0.5 speech threshold. Pick it for turn taking and barge-in with a
conversational agent.

Selecting a detector the engine cannot build for the leg **fails the offer** with a reason; it is
never silently downgraded to the energy gate, because a controller that asked for `neural` asked
for it precisely to stop barge-in firing on noise.

#### Framing and the latency floor

The network consumes exactly 512 samples at 16 kHz — **32 ms** — with 64 samples of context carried
from the previous window and its recurrent state carried across windows. That is the framing it was
trained on, so the engine does not re-window it to the 20 ms media tick: it accumulates frames and
fires the network on each completed window. A decision therefore describes audio that ended 32 ms
ago, plus up to one media frame of accumulation remainder — **32–52 ms at a 20 ms ptime** — before
`ws_vad_min_speech_ms` adds anything on top.

A leg that is not already at 16 kHz (every G.711 call) is resampled into the detector by the
engine's own polyphase resampler. Nothing is refused for its rate.

#### What it will not do: echo

A speech classifier cannot reject acoustic echo, because echo of speech *is* speech. Measured
against the reference on far-end speech through a room response, the network still calls it speech
down to about −36 dB of echo-return loss, and only goes quiet at −42 dB:

| echo-return loss | 0 dB | −12 dB | −24 dB | −30 dB | −36 dB | −42 dB |
|---|---|---|---|---|---|---|
| windows called speech (of 64) | 59 | 56 | 54 | 50 | 36 | 0 |

So on a loudspeaker or handsfree endpoint, **`echo_cancellation` is not optional under barge-in** —
it is what puts the residual below the detector, and neither detector can substitute for it.

This is not a shortcoming of Silero, and a better classifier would not help. The agent's voice
returning through a handset *is* speech; a detector that rejected it would be broken. Nothing
computable from the uplink alone separates "a person talking" from "the machine talking, delayed".
The signal that does is the far-end reference — what was played, and when — and only the echo
canceller has it.

So with `echo_cancellation` on, the engine lets the canceller **veto the turn edge**: while the
uplink is, on the canceller's own evidence, the agent's audio coming back, `speech_started` and
barge-in do not fire. It is selective rather than half-duplex — a caller genuinely talking over the
agent produces a signal the canceller cannot predict from the reference, so they still get through,
and once a caller's turn is open the agent's echo can never close it. The veto answers only on
positive evidence, so a canceller that has found nothing vetoes nothing: it can quieten the agent,
never the caller.

Two limits worth knowing:

- **Nothing can veto before the canceller locks onto the echo**, because until then there is no
  estimate to correlate against — roughly the first 1.5 s of far-end audio at the default search
  window. An agent that speaks first can still interrupt itself once, at the very start of a call.
- It needs the canceller to be **finding** the echo, which is the whole of
  [When the caller is far away](#when-the-caller-is-far-away). On a leg whose echo returns from
  beyond the search window there is no verdict to give, and the veto correctly stays out of the way.

### Not barging in on a cough

Both detectors have a *trailing* hold, so speech is not chopped up at its end. Neither has a
*leading* one by default: the speech-start edge fires on the very first frame that reads as speech,
which is what lets a cough, a door, a keyboard or one burst of echo interrupt the prompt.

**`ws_vad_min_speech_ms`** is that missing leading requirement — the uplink must read as speech for
that many milliseconds *continuously* before `speech_started` (and barge-in) fires; anything shorter
is discarded and the counter restarts. It is rounded up to whole ptime frames and it adds directly
to turn-start latency, so 60–120 ms is the useful range: long enough to swallow a transient, short
enough that a caller talking over the AI still feels heard. It works with either detector, and
pairing it with `neural` is the combination that makes barge-in feel right.

- **`echo_cancellation`** cancels the phone's echo of the AI on the uplink toward the server: the
  bridge runs `siphon-rtp-dsp`'s echo canceller on the caller's uplink using the AI downlink (what
  the engine last sent toward the caller) as the far-end reference, in the **wire** domain — the
  `ws_sample_rate` the stream negotiated, not the leg's codec rate (see the wire-rate section above;
  the two are the same when no rate was requested). That placement is what keeps the canceller's
  near end and its far-end reference in one rate and one frame length. This stops the AI hearing
  itself looped back through the caller's handset, which otherwise triggers false barge-ins and
  derails the model. The canceller exists only at 8 and 16 kHz, so a wire rate outside that leaves
  the uplink uncancelled.

```json
{
  "id": 1,
  "command": "offer",
  "call_id": "call-7@198.51.100.2",
  "from_tag": "caller",
  "sdp": "...",
  "profile": {
    "ws_uri": "ws://127.0.0.1:9001/stream",
    "ws_vad": true,
    "ws_barge_in": true,
    "ws_vad_engine": "neural",
    "ws_vad_min_speech_ms": 100,
    "echo_cancellation": true
  }
}
```

### When the caller is far away

`echo_cancellation` first has to *find* the echo before it can subtract it, and that search has a
range. The delay it must span is not the handset's acoustic path — the reference is what the engine
sent toward the caller, and the echo comes back on the caller's uplink, so the entire media path is
in the loop **twice** with the acoustic reflection in the middle:

```
engine → (WAN) → SBC → carrier → mobile network → handset
                                                     ↓ acoustic
engine ← (WAN) ← SBC ← carrier ← mobile network ← handset
```

A softphone on the same network comes back inside a few tens of milliseconds. A mobile handset
behind a PSTN carrier does not: the wide-area hop is rarely the dominant term (tens of ms round
trip), but the carrier and mobile legs conventionally run 100–200 ms *each way* before the acoustic
path is reached at all, which puts the returning echo somewhere past 200 ms.

The default window is **256 ms**. Where the far party is, is a property of your deployment, so
widen it per leg when the callers are remote:

```json
{
  "profile": {
    "ws_uri": "ws://127.0.0.1:9001/stream",
    "ws_barge_in": true,
    "echo_cancellation": true,
    "echo_delay_search_ms": 512
  }
}
```

**Getting this wrong is quiet, which is why it is worth setting deliberately.** The estimator
commits the tallest correlation peak inside whatever window it was given, so an echo that returns
from beyond that window does not produce an error or an absent canceller — it produces a lock on
noise, and the filter then adapts against a reference that is not the echo. The canceller runs, the
leg counters look healthy, and no configuration is wrong anywhere. The symptom surfaces two
components away: the agent starts a sentence, its own voice arrives back on the uplink, the VAD
correctly identifies it as speech, barge-in fires, and **the agent interrupts itself** — on a caller
who said nothing. Every obvious suspect (VAD threshold, `ws_vad_min_speech_ms`, the prompt, the
model) is in the wrong place.

To check rather than guess, watch the engine:

```
RUST_LOG=siphon_rtp::media=debug
```

Each leg logs the delay it located and the window it found it in once the estimate locks. A leg
whose search finds nothing commits nothing and passes the uplink through uncancelled, and logs that
it found no echo. That is correct on a line with none, and it is also what "the echo path is longer
than the window" looks like from inside. Fleet-wide, compare
`siphon_rtp_aec_delay_weak_locks_total` against `siphon_rtp_aec_delay_locks_total`; see
[Observability](../observability.md#is-the-echo-canceller-actually-cancelling-anything).

Widening is not free, so it is a knob rather than a bigger default. The estimation FFT is sized at
at least twice the window and rounded to a power of two, so crossing 256 ms at a 16 kHz wire rate
doubles both the estimator's per-leg memory and the audio it needs before its first lock —
**1.5 s → 3.1 s of far-end speech**, during which nothing is cancelled. On a bridge whose agent
speaks first, that is the greeting. Accepted range is 16–1000 ms; a value outside it is rejected on
the offer/answer, and one the negotiated rate cannot express is clamped down with a warning rather
than dropping the canceller.

### When you would rather not guess at all

Widening the window makes the estimator more likely to find the echo. It does not make it *certain*,
and when it is wrong it is wrong silently. If a route is bad enough that you would rather remove the
guess than tune it, `echo_long_tail` spans the whole path with the filter itself:

```json
{
  "profile": {
    "ws_uri": "ws://127.0.0.1:9001/stream",
    "ws_barge_in": true,
    "echo_cancellation": true,
    "echo_long_tail": true,
    "echo_delay_search_ms": 512
  }
}
```

There is no estimator in this mode, so there is no lock to get wrong — `echo_delay_search_ms` becomes
the **tail length** rather than a search window (16–1000 ms). What it costs instead is honest and
gradual, because the filter is doing with taps what the estimator was doing with one number. Measured
per 20 ms frame on one pinned core of a laptop host, two figures per tail. The first is the best case
(criterion `aec_long_tail`: a white-noise far end and a clean echo, where the foreground adapts with a
background that is the same filter and is not run, so one filter's cost). The second is the one to
size by (criterion `aec_parted_state`: speech-shaped far end, a caller over one second of each 8 s
cycle, line noise). A caller speaking over the far end freezes the foreground within seconds, the
two-path detector's background filter then runs as a second filter that adapts on every far-end block,
and the two stay parted until a copy or a reset joins them, so each block pays both:

| tail | 8 kHz, one filter | 8 kHz, parted | 16 kHz, one filter | 16 kHz, parted |
|---|---|---|---|---|
| 64 ms (`K = 4`; the estimating build adds one partition: about +15% on one filter, about +29% parted, 61 µs and 137 µs) | 28 µs | 47 µs | 62 µs | 105 µs |
| 256 ms | 88 µs | 148 µs | 195 µs | 331 µs |
| 512 ms | 168 µs | 286 µs | 373 µs | 638 µs |
| 1000 ms | 322 µs | 541 µs | 720 µs | 1.2 ms |

The parted state costs about **1.7×** the single filter at every tail and rate, as the mean over a
call with a caller one second in eight (a host-neutral ratio; the microseconds scale with the host).
While both filters adapt, which is about four frames in five of that call, it is about **1.8×**: a
1 s tail at 16 kHz sustains ~1.3 ms per frame, about 6.5 % of a core, and that is the figure to size by.

So a 512 ms tail is about **6×** a `K = 4` filter and a 1 s one about **11.5×** (against the estimating build's `K = 5`, about 5× and 10×),
with per-leg state going 303 KiB → 552 KiB over the same span. At the worst corner — the 1 s ceiling
at 16 kHz — that is ~1.2 ms per frame once the filters part, about 6 % of a core per call (3.6 % for
one filter), so a hundred concurrent wideband long-tail legs is better than six cores of pure echo
cancellation. Budget for it on the routes that need it rather than
enabling it fleet-wide, and re-measure the box's concurrency ceiling if you raise an existing
deployment's tail: the worst corner doubled when the ceiling moved from 512 ms to 1 s.

**Ask for the tail the path needs, not the ceiling.** A relayed call to a mobile puts the media path
in the loop twice with the acoustic reflection in the middle, so the echo can return anywhere from
tens of milliseconds to most of a second; a tail shorter than that has no taps covering the echo and
cancels nothing there while reporting no error, and a tail longer than it just costs more. The
example above uses 512 ms because that suits a carrier-reached handset; raise it toward the ceiling
only where the echo actually returns later.

The trade is really about which failure you prefer. Estimation is precise and cheap when it works and
cancels nothing when it does not. A long tail is never wrong about where the echo is, only slower and
dearer. On a route that has already burned you, the second is the better deal.

One consequence to know: a long-tail leg has no estimator, so it emits **none** of the delay-lock
reporting above — no lock line, no weak-lock warning, no `never_locked`. The build line names the
mode instead, so `RUST_LOG=siphon_rtp::media=debug` still tells you which posture a leg is running.

### Cleaning up what is left over

Neither posture cancels perfectly, and a handset that re-encodes (any mobile leg) leaves nonlinear
residual no linear filter can reach. `echo_residual_suppression` chains a frequency-selective
post-filter on that remainder:

```json
{ "profile": { "echo_cancellation": true, "echo_residual_suppression": true } }
```

It is off by default because it costs **latency**, not just cycles: one analysis window, about 32 ms,
on top of the canceller's own ~16 ms. On a transcoded call that is free real estate. On a turn-taking
bridge it is added to the round trip an interruption has to travel, so turn it on when the residual
is actually the problem — a caller who reports the agent talking over itself *despite* a healthy
delay lock is the case it is for. It exists only at 8 and 16 kHz; at any other rate it is logged and
the linear canceller runs without it, rather than the leg losing echo cancellation altogether.

## A minimal server

An echo agent in Python (`pip install websockets`), enough to prove the path end to end:

```python
import asyncio, json, websockets

async def handle(ws):
    async for message in ws:
        if isinstance(message, bytes):
            await ws.send(message)          # echo PCM back into the call
        else:
            control = json.loads(message)
            if control["type"] == "start":
                print("stream", control["data"]["streamId"], control["data"]["media"])

async def main():
    async with websockets.serve(handle, "127.0.0.1", 9001):
        await asyncio.Future()

asyncio.run(main())
```

Offer with `ws_uri: "ws://127.0.0.1:9001/stream"`, send RTP at the engine's answered port, and
you hear yourself back with roughly one jitter-buffer frame plus one playout frame of delay.

## Limits on a WS-bridged call

The on-the-wire bytes of a WS call are not the clear two-party media, so several runtime verbs
are rejected on it: `block_media` / `silence_media`, `start_recording` (pcap), SIPREC
`subscribe_request`, `block_dtmf`, and `attach_ws_tee`. That is also what keeps a *secure*
takeover honest: the bridge's downlink drain is the call's only egress site, so one encrypt point
covers the whole surface. HA `checkpoint` works on a two-leg WS call but `restore` of a WS call is
rejected (the WS connection cannot be rebuilt from a snapshot), and `checkpoint` refuses a
single-leg call — including every `answer_local` takeover — outright. Latency is tuned
for voice-AI: a shallow jitter buffer (target one frame) and the bounded playout queue keep
mouth-to-ear delay low at the cost of a little more concealment under jitter.

**A takeover call negotiated with `ws_uri` cannot be bridged to a second party in place.** A WS
call's leg B ports are allocated by offer/answer, which makes it look like a later `answer` might
hand the caller to a real party — it does not. `answer` short-circuits on a WS call and returns the
rewritten SDP without installing any A↔B path, so the caller's media keeps going to the WS server
and leg B receives nothing. Moving a WS-bridged caller onto a live second leg (keeping A's ports and
SSRC continuous so no re-INVITE is needed) is a distinct transition that is **not implemented**. The
way to hand such a call away is a SIP-level transfer (REFER), which takes the call off this engine's
WS bridge entirely. The reverse direction *is* available — see below: a call that is already a plain
two-party relay can be taken over and handed back.

## Moving and removing a takeover bridge

`ws_uri` stands a bridge up at negotiation. Two verbs give it a lifecycle after that:

| Verb | On a call that already has a bridge | On a call that has none |
|---|---|---|
| `attach_ws_bridge` | **re-point** it at a different server | **take over** a live two-party relay |
| `detach_ws_bridge` | put the media path back | no-op (idempotent) |

```json
{ "id": 7, "command": "attach_ws_bridge",
  "call_id": "abc@example.com", "from_tag": "1a2b", "ws_uri": "ws://127.0.0.1:9002/stream" }
```

**The profile.** `attach_ws_bridge` takes an optional `profile`, the same object `answer_local`
takes, and reads the same fields from it the answer path reads alongside `ws_uri`: `ws_sample_rate`,
`noise_suppression`, `echo_cancellation` and the other `echo_*` settings, and `ws_vad` /
`ws_vad_engine` / `ws_vad_threshold` / `ws_vad_hangover_ms` / `ws_vad_min_speech_ms` /
`ws_barge_in`. A bot attached with the profile it would have been answered with gets the same wire
and the same uplink processing. Nothing else in the profile is read: the codec, the source gate and
the keying stay the leg's own, so an attach cannot widen the gate the negotiation installed. A
profile the answer path would refuse is refused here too, before anything is dialled or stopped.

```json
{ "id": 8, "command": "attach_ws_bridge",
  "call_id": "abc@example.com", "from_tag": "1a2b", "ws_uri": "ws://127.0.0.1:9002/stream",
  "profile": { "ws_sample_rate": 16000, "ws_vad": true, "ws_barge_in": true,
               "echo_cancellation": true, "noise_suppression": true } }
```

**Without a profile**, a takeover (of a relay, or of a call the engine answered) runs at the leg's
own codec rate with every uplink stage off: no VAD, no barge-in, no echo cancellation, no noise
suppression. A G.711 leg's `start` frame then reports 8000, not the 16000 the same bot gets from
`answer_local` with `ws_sample_rate: 16000`. A re-point without a profile keeps what the bridge had;
one with a profile replaces it.

**Re-pointing** is the one to reach for when a live call's audio has to move to a different consumer
— a second model, a fallback when the first server drains, a handoff between two stages of a flow.
The leg does not renegotiate: same ports, same codec, same wire rate and uplink VAD / noise
suppression / echo cancellation (unless the re-point names a `profile`), same source gate, same SRTP keying, same ICE-selected path. Only
the far side moves, so there is no re-INVITE and the caller hears a gap, not a new call. The old
connection is closed and *awaited* before the new one is registered, so the two never overlap on the
leg. You get one `ws_bridge_ended` (`reason: "detached"`) and one `ws_bridge_started` for the new
URI, both carrying the call's `stream_id`.

**Taking over a live call** points the offerer at the WS server and **parks** the other party: on the
actor path it hears digital silence on its own stream until you detach (a plain-RTP ICE relay is
promoted into the actor first, so its parties get the engine's own stream, with a new SSRC); on a plain
relay it is sent nothing. That is what a takeover is; put the other
party on hold at the SIP layer if it should not simply hear silence. A plain relay is taken over by
unwiring A↔B. A secure (SDES or DTLS), ICE or transcoding call is taken over inside the media
actor: no re-INVITE, no new handshake, the keys and the selected pair stay. Only an answered
two-party call can be taken over. A call that carries taps (WS tees, a decoded recording, SIPREC,
a pcap capture, a DTMF block, an X3 interception) is taken over **with them running**: no restart,
no second `start`, one recording file. The "what the caller hears" channel of the recording and of every tee records
the bot, the caller's own channel stays the caller, and the other party's voice is on no channel while the caller is taken; pcap and
X3 record the wire (the bot toward the caller, silence toward the parked party); SIPREC keeps each
party's ingress; the caller's DTMF goes to the bot.

**Playing to the parked party.** On the actor path, `play_media` (and `play_dtmf`, `stop_media`)
naming the *other* party's tag plays to it while the bot has the caller: a hold prompt or a tone, on
the stream that party already had, contiguous with the silence either side of it. The caller and the
bot never hear it, and the bot keeps hearing the caller. `play_finished` arrives as usual. A play
naming the *caller* is refused `play-media-party-taken-over` (and a DTMF burst
`play-dtmf-party-taken-over`): the caller hears the bot. `detach_ws_bridge` stops whatever is still
playing to the parked party first (`play_finished` with `stopped`), so no prompt carries into the
reconnected call. An unheld plain relay takes the registry path, which has no pipeline to play into;
hold it with a tap, or use a secure, ICE or transcoding call, if you need prompts to the parked party.
Every refusal carries its own token:

| Shape | Reason token |
|---|---|
| Echo-test mode on (echo reflects each party to itself) | `ws-takeover-echo` |
| Seated in a conference room | `ws-takeover-seated` |
| Answered by the engine itself (`answer_local`) and since given a far party | `ws-takeover-answer-local` |
| Already bridged or split (a re-point of an actor takeover too: detach, then attach) | `ws-takeover-already-bridged` |
| DTLS handshake not complete within five seconds | `ws-takeover-dtls-pending` |
| Bundled or separate video | `ws-takeover-bundled-video` |
| RFC 4103 text stream | `ws-takeover-text` |
| T.38 fax stream, or a `fax_passthrough` call | `ws-takeover-fax-passthrough` |
| Source of a multi-source tee (an X3 interception does not change this) | `ws-takeover-secondary-source`, or `ws-takeover-multi-source-tee` for its first source |
| Source of a multi-source recording | `ws-takeover-multi-source-recording` |
| A prompt, overlay or fetch in flight | `ws-takeover-prompt-playing` |
| `play_media` naming the taken party, during the takeover | `play-media-party-taken-over` (`play-dtmf-party-taken-over` for `play_dtmf`) |
| Parties number a format differently | `ws-takeover-payload-type-map` |
| Codec the bridge cannot decode | `ws-takeover-undecodable` |
| `ws_sample_rate` the bridge cannot serve | `ws-takeover-sample-rate` |
| DTLS re-handshake while taken over | `ws-takeover-renegotiation` |
| Unanswered offer | `ws-takeover-not-answered` |
| `party: answerer` on an unanswered or single-leg call | `ws-takeover-no-answerer` |
| A request naming the other party than the running takeover | `ws-takeover-party-mismatch` |

An engine takes a secure, ICE or transcoding call over only if `node_info` `features` lists
`ws_takeover_actor`; one without it refuses such a call.

**Taking over the answerer.** `attach_ws_bridge` with `party: "answerer"` puts the bot where the
`to_tag` leg is and parks the offerer instead: the bot hears the answerer and is played to it, the
offerer hears digital silence on the stream it had, and a detach reconnects them. It always runs on
the media actor (a plain unheld relay included), keeps the answerer's keys, association and selected
pair, and is refused `ws-takeover-no-answerer` on a call with no answerer. A tee or recording keeps
each channel on its leg (first = the offerer, second = the answerer), and the first channel, which
would have been what the answerer hears, records the bot. `ws_bridge_started` and `ws_bridge_ended`
carry `party`. Gate it on `node_info` `features` listing `ws_takeover_party`: an engine without it
ignores the field and takes the offerer.

**Joining a call the engine answered.** A call answered with `answer_local` (and no `ws_uri`) runs
on the engine's own pipeline, and `attach_ws_bridge` hands that leg to the bot: the pipeline is
stopped, the bot gets the caller, and a later `detach_ws_bridge` gives the leg back to a fresh
pipeline. An SDES-SRTP caller keeps its SRTP context through both hand-overs, a DTLS-SRTP caller
keeps its association (no new handshake), and an ICE caller keeps its agent and selected pair. A
prompt still playing
when the bot joins ends with `play_finished` (`error`). A decoded recording (`wav` / `ogg_opus`)
moves with the leg: onto the bot, across a re-point to another bot, and back on a detach, so the
call is one file and one `recording_finished` however often it changes hands, caller on the left and
whoever the caller heard on the right. Refused while anything else runs on the pipeline, since
stopping it would stop that silently:

| Shape | Reason token |
|---|---|
| pcap recording, WS tee, SIPREC subscription, DTMF block or echo on the leg (an X3 interception is carried onto the bot) | `ws-takeover-anchor-busy` |

The first two are the same structural refusals `offer` and `answer` make for `ws_uri`, for the same
reasons: on a two-leg call the engine is not the offerer's cryptographic far side, and no ICE agent
is armed to re-point a takeover leg's egress. Negotiate those takeovers with `answer_local`.

**Detaching** reinstalls the exact forward rules the takeover displaced — gate and latch policy
included — and the two parties hear each other again.

A bridge **negotiated** with `ws_uri` on a single-leg call (`answer_local`, or an offer nobody
answered) displaced nothing, so detaching it hands the caller to the engine's own pipeline instead:
the same anchor `answer_local` builds without a bot. From there `play_media`, recording, DTMF and a
fresh `attach_ws_bridge` all work, which is what lets a bot understand the caller, step away, and let
the controller play an announcement, take a message or route the call. An SDES-SRTP leg keeps its
SRTP context across the hand-over and a DTLS-SRTP leg its association, so the caller never
handshakes again. An ICE leg keeps its agent: the pipeline starts on the pair already selected and
follows any later one. Two shapes are refused, each before anything stops:

| Shape | Refusal |
|---|---|
| A negotiated takeover on a two-leg call (never wired A to B) | `ws-bridge-negotiated-two-leg` |
| A DTLS-SRTP leg whose handshake has not completed yet | `ws-bridge-detach-dtls-pending` |

Re-point the first, or `delete` the call; retry the second once media flows.

An ICE takeover's downlink waits for the agent's selection and then goes to the selected pair,
never to the signalled `c=` (RFC 8445 §12).

`block_media` / `unblock_media` are refused on a taken-over call for a related reason: the call is
still holding the displaced relay's forward rules for its detach, and an unblock walks that list.

## Knowing when a bridge dies

A takeover bridge is leg A's **only** far side, so one that stops without you asking is a live call
gone silent. `ws_bridge_ended` says so, once, whichever end gave up:

```json
{ "event": "ws_bridge_ended", "call_id": "abc@example.com", "from_tag": "1a2b",
  "stream_id": "ws-abc@example.com", "reason": "server_closed" }
```

`detached` is the only orderly reason (a `detach_ws_bridge`, or the close half of a re-point).
`server_closed`, `server_stopped` and `transport_error` all mean the consumer went away mid-call;
`call_ended` means the call did.

**`ws_bridge_ended` always follows its own `ws_bridge_started`**, so it is safe to key per-stream
state on the start and clear it on the end — an end never arrives for a `stream_id` you have not
been told about. Worth saying explicitly because the two can be microseconds apart: a server that
closes on the handshake ends the bridge almost as soon as it starts, and both events are then in
flight together. The same guarantee holds for `ws_tee_started` / `ws_tee_ended`. The engine does **not** silently re-point or restore anything on
its own — it holds the leg where it is and tells you, so the decision (re-point to a fallback,
detach back to the relay, or tear the call down) stays with the controller. It is also logged at
WARN, so a node with no event consumer still leaves a trace.

## Teeing a live call to a WebSocket

Takeover replaces leg A's far side. A **tee** does the opposite: the call relays (or transcodes)
exactly as it would have, and a *copy* of the decoded audio is streamed to a WebSocket server.
That is what you want for live transcription, supervisor monitoring, or real-time analytics on a
normal two-party call — the parties keep talking to each other, and the AI listens.

The tee attaches where SIPREC forking already attaches: the post-decode fan-out. One decode of
each stream feeds the peer, the recorder, any SIPREC subscription **and** the WebSocket. There is
no second jitter buffer and no second concealment decision, so the WS consumer hears exactly what
the call carried.

Attach it on a live call:

```json
{
  "id": 7,
  "command": "attach_ws_tee",
  "call_id": "call-7@198.51.100.2",
  "from_tag": "caller",
  "ws_uri": "ws://127.0.0.1:9002/tee",
  "direction": "both",
  "channels": 2
}
```

or declaratively at answer time with `"profile": { "ws_tee": "ws://127.0.0.1:9002/tee" }`, which
saves a round-trip. `detach_ws_tee` (same `call_id` / `from_tag`) stops it; it is idempotent, and
`delete` tears any tee down with the call.

- **`direction`** — `both` (default), `caller`, or `callee`. `caller` is the offerer's audio.
- **`channels`** — with `direction: both`, `2` interleaves the two legs as stereo L16 (channel 0
  caller, channel 1 callee) and `1` mixes them to mono with saturation. A single-leg tee is always
  mono. Stereo on one connection beats one socket per leg: you get speaker separation for free.

The wire is the same envelope as takeover, except `start` announces `"direction": "send"` and
carries the track labels (`inbound` / `outbound`). Audio flows one way only — a v1 tee never
injects into the call. The wire sample rate follows the *caller* leg's decoded PCM rate, and a
callee on a different codec is resampled into it, so a stereo frame is always one rate.

Two behaviours worth knowing before you build on it:

- **A silent leg produces no frames.** The tee is driven by decoded ingress packets, not a clock,
  so a muted or gapped leg simply emits nothing (unlike takeover, whose ticker emits silence). A
  stereo tee needs a frame from *both* legs before it can interleave one, so a one-sided
  conversation streams only as fast as the quieter side.
- **A slow consumer loses frames, never the call.** The queue between the media path and the
  socket is bounded and drops on overflow. The `siphon_rtp_ws_tee_frames_dropped_total` metric and
  the `frames_dropped` field on the `ws_tee_ended` event tell you when that happened; the call's
  own RTP is never delayed by a byte.

The controller sees two events: `ws_tee_started` (with the negotiated `channels` / `sampleRate`
and the `stream_id` matching the `start` frame) and `ws_tee_ended` with a `reason`
(`detached`, `server_closed`, `server_stopped`, `call_ended`, `transport_error`) plus the lifetime
frame counters — so a stream that dies is visible, not silent.

Attaching a tee to a plain in-kernel relay promotes it to the userspace media pipeline for the
tee's lifetime and demotes it again on detach. A tee cannot be attached to a takeover
(`ws_uri`) call — that call has no relay path to copy — or to an SRTP-bridge call, whose
`Redirect` path carries ciphertext without decoding. Like `ws_uri`, the tee is native-JSON only;
the NG/bencode front-end does not carry it.

## Splitting a live call to one bot

A tee listens and a takeover replaces one leg. A **split** puts a bot *between* the two parties of
a call: each party hears only what the bot sends back for it, and the bot hears both. That is the
shape of live interpreting (each party hears the other, translated), of whisper coaching, and of
any feature where an AI speaks into a call that is otherwise a plain conversation. When the
feature is switched off the direct path comes back as it was, with no re-INVITE.

```json
{ "id": 9, "command": "attach_ws_split", "call_id": "call-9@198.51.100.2", "from_tag": "caller",
  "ws_uri": "wss://bot.example.net/call", "sample_rate": 16000 }
```

```json
{ "id": 10, "command": "detach_ws_split", "call_id": "call-9@198.51.100.2", "from_tag": "caller" }
```

**One socket, two channels.** The `start` frame announces `"direction": "duplex"`, `"channels": 2`
and `tracks: ["inbound", "outbound"]`, in L16 little-endian at `sample_rate` (`8000`, `16000` by
default, `24000` or `48000`). Both directions are interleaved stereo:

| Channel | Uplink (engine to bot) | Downlink (bot to engine) |
| --- | --- | --- |
| 0 | what the offerer said (the `from_tag` party) | played to the offerer |
| 1 | what the answerer said | played to the answerer |

A frame may be any length, as long as it is whole stereo samples in total; the engine reassembles
20 ms chunks per channel. The legs keep their own codecs: the engine decodes each party, resamples
to the wire rate, and encodes the bot's audio back into whatever each leg negotiated (G.711, AMR,
Opus), on the RTP stream the leg was already receiving.

**The downlink is clock driven, not event driven.** Every 20 ms each party is played one chunk of
its own channel, or silence if the bot has sent nothing for it, so the two parties never wait on each
other: a bot that translates one direction at a time leaves the other channel quiet and that party
hears silence while the stream stays alive. The queue behind each party holds one second and drops
its oldest audio past that, because a bot answers faster than real time in bursts and a
synthesised sentence should not be cut short, but audio that is a second late is not worth playing.
A `clear` control frame from the bot flushes both queues (barge-in); `stop` ends the split.

**Nothing crosses while it is attached.** A party's audio goes to the bot and nowhere else, DTMF
events included (they are still reported to the controller). Recordings, a WebSocket tee and
SIPREC keep the parties' *own* voices, not the bot's; a `both` recording's second channel is the
other party as it would have been heard, so a transcript made from it is the conversation, not the
translation.

**Lawful interception sees the wires, not the originals.** An X3 interception (`attach_x3`) is not
refused on a split call and keeps delivering through attach, detach, a re-offer and the bot going
away. While split it carries, for the target, its own voice (`from_target`) and what the target's
leg is actually sent (`to_target`): the bot's translation, or the silence the playout clock sends
when the bot is quiet or gone. The other party's original voice, which the target no longer hears, is
not delivered as audio the target heard. After a detach `to_target` is the other party again. See
[Lawful interception](../lawful-interception.md#split-calls).

**What it works on.** An answered two-party call: a plain relay, a transcoding call, SDES-SRTP on
either leg or both, and DTLS-SRTP with or without ICE on either leg (a browser caller to a plain
carrier, or the carrier calling a browser). Each leg's SRTP contexts and DTLS association are used
as they are, never rebuilt, so the far end sees one stream throughout. Refused up front, with the
call untouched and the bot never dialled: a call the engine answered itself (`ws-split-answer-local`),
a leg seated in a conference room, an unanswered call (`ws-split-not-answered`), a call with a split
or a takeover already on it (`ws-split-already-bridged`), and a source of a multi-source tee
(`ws-split-secondary-source`).

**Uplink processing.** `offerer_profile` and `answerer_profile` take the same profile object as
`attach_ws_bridge`, and a split runs only its `noise_suppression`; the rest (echo cancellation,
`ws_vad*`, `ws_barge_in`) is refused with `ws-split-profile` rather than accepted and ignored.

**The one rule: isolation ends only when you detach.** Once `attach_ws_split` has succeeded (you
have its ok and `ws_split_started`), the call's parties never hear each other again until a
`detach_ws_split` you sent has succeeded. Before that, an attach that is refused or fails puts
the previous path back and the call is as it was. The bot going
away, a re-offer, an internal failure, a failover to a standby and a delete do not lift it (a delete
ends the call, so there is nothing to hear). If a detach fails (it answers with an error saying the
media actor did not confirm), nothing changed and the call is still isolated: send it again. A detach
that failed is never applied later behind your back, and one whose answer was lost is settled by
sending it again.

**Hold, resume and session refreshes** re-INVITE the call, and the split follows them: the socket
and the queues stay, the replacement media path starts out isolated, and nothing of one party
reaches the other in between. A DTLS re-handshake (the far end presents a new certificate) cannot
be followed and cannot be allowed to reconnect the parties, so its answer is refused
(`ws-split-renegotiation`): detach first, then re-INVITE. If the engine cannot re-attach the split
to the rebuilt media path it ends the stream with `ws_split_ended{renegotiated}` and leaves the call
isolated and silent.

**After any `ws_split_ended`, detach.** `ws_split_started` and `ws_split_ended` bracket the stream,
once each. `reason` is `detached`, `ws_closed`, `ws_stopped`, `ws_error`, `call_deleted`,
`renegotiated` or `restored` (a standby restored a call that was checkpointed while split, with no
socket). Whatever the reason other than `detached` and `call_deleted`, the call is isolated and
silent in both directions until you act: the engine does *not* put the parties back in touch by
itself, since that would suddenly connect two people who were relying on an interpreter.
`detach_ws_split` restores direct audio; detach and attach again to reconnect a bot. Attaching while
a dead split is still on the call is refused (`ws-split-already-bridged`) so the two states are
never mixed.

A native-JSON verb, like the tee and the takeover; `node_info` lists the `ws_split` feature.

## How to verify

- `tracing` logs the dial at offer time; a failed dial fails the offer with the reason.
- On the server, assert the first frame is `start` and that uplink binary frames are exactly
  `sampleRate / 1000 * ptime * 2` bytes, where `sampleRate` is the **negotiated wire rate** the
  `start` frame announced.
- **Wire rate.** As with takeover, the tee's rate is independent of the codec: pass `sample_rate` on
  `attach_ws_tee` (or `ws_tee_sample_rate` in the profile) and every tapped leg is resampled into it
  before framing, so a stereo tee over legs on two different codecs still produces one coherent
  stream. Same 8000–48000 band, same multiple-of-1000 rule, same rejection-rather-than-clamp
  posture. Omitted, the tee follows the tapped leg's own codec rate exactly as before. A tee is
  send-only, so only the uplink direction converts.
- Send a known tone as downlink PCM and capture A's inbound RTP: the payload decodes to your
  tone, stamped with the engine's SSRC.
- `query` on the call still reports packet counters; `delete` ends both the call and the WS
  connection.
