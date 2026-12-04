# Codec support

All codecs are hand-written pure Rust, no C libraries, and each one is accepted only
when it matches its official reference test vectors bit for bit. This page is the matrix
of what the engine can decode and encode today. It is deliberately conservative: if a
codec is not in the table, the engine cannot transcode it (it can still relay it, see
below).

## Passthrough is not transcoding

The relay never executes a codec. On a passthrough call the RTP payload is forwarded
byte-for-byte, so **any** codec relays: EVS, G.729, Opus, anything a peer negotiates
end-to-end. The codec implementations below are only invoked when you ask the engine to
*transcode* (decode + re-encode), inject prompts, mix a conference, or bridge to
WebSocket. That distinction also carries the patent posture: relaying an encumbered
codec is free, running it is not. See [Codec licensing](codec-licensing.md).

## When the engine decides to transcode

A codec implementation is only ever reached on a call the engine transcodes, and it decides that
from the offer/answer, once, at `answer`:

- **B selected a codec A also offered** — the ordinary case. RFC 3264 §6.1 makes the answerer's
  choice the format for the stream, and the engine relays that answer to A unchanged, so both
  parties end up on it. Plain relay, no codec executed, whatever A happened to list first. An offer
  of `G729 PCMA` answered as `PCMA` is a G.711 relay, not a G.729 call.
- **B selected a codec A never offered** — only reachable when `codec-transcode-X` added it to the
  offer B saw. The two sides genuinely differ, so the transcoder runs and A is answered with its own
  codec.
- **The profile withheld A's codec from B** (`codec-mask-X`, `codec-consume-X`, or a `codec-offer`
  whitelist that omits it) — the operator asking for exactly that transcode. A stays on a codec B
  never saw.
- **Something else needs the audio** — recording at answer (`record-call`), noise suppression, echo
  cancellation or record-tone detection put the call on the media path even when both legs share a
  codec, and that path decodes.

Only the last three need the codec compiled in. On a call that transcodes, A is held on the first
codec of its offer this build can transcode, in A's order, so an offer led by a codec the engine
only relays is still answered when a later one can be run; the `answer` fails, naming A's codec
and B's, only when none can. When recording or another audio feature names a codec this build
cannot build, the `answer` fails and says which codec and which direction — it does not quietly
relay a stream the far side cannot decode.

## The matrix

| Codec | SDP name (PT) | Decode | Encode | Bit-exact against | Cargo feature |
|---|---|---|---|---|---|
| G.711 µ-law | `PCMU` (0) | yes | yes | ITU-T G.711 companding law, exhaustive over all 256 code words | none (always on) |
| G.711 A-law | `PCMA` (8) | yes | yes | ITU-T G.711 companding law, exhaustive over all 256 code words | none |
| L16 / linear PCM | `L16` (dynamic) | yes | yes | trivial (RFC 3551 §4.5.11) | none |
| G.722 | `G722` (9) | yes | yes | ITU-T G.722 Appendix II conformance sequences, mode 1 (64 kbit/s) | none |
| G.726 16/24/32/40 | `G726-16/-24/-32/-40` (dynamic), `G721` alias | yes | yes | ITU-T STL test sequences, all four rates, both laws | none |
| GSM Full-Rate | `GSM` (3) | yes | yes | ETSI/3GPP TS 06.10 sequences, coder and decoder | none |
| Comfort noise | `CN` (13) | generate only | no | RFC 3389 (a generator, not a codec) | none |
| AMR-WB | `AMR-WB` (dynamic) | all 9 modes | all 9 modes | 3GPP TS 26.174 vectors, per mode | `amr` |
| AMR-NB | `AMR` (dynamic) | all 8 modes | all 8 modes | 3GPP TS 26.074 vectors | `amr` |
| Opus | `opus` (dynamic, `opus/48000/2`) | yes — SILK, CELT and Hybrid, mono and stereo, all bandwidths and frame durations, PLC and in-band FEC | yes — SILK, CELT and Hybrid, mono and stereo, VBR / constrained VBR / CBR, LBRR/FEC and DTX | all 12 official RFC 6716 vectors (mono + stereo), plus exact per-packet `final_range`; the encoder against libopus' own decoder over the full configuration matrix | none (royalty-free) |
| G.729 (+ Annex B) | `G729` (18) | yes | yes | ITU-T G.729 Release 3 sequences — all nine decode byte-exact, all six with an input encode byte-exact; Annex B all six decode and all four encode byte-exact | `g729` |
| EVS | `EVS` (dynamic, `EVS/16000`) | yes — EVS primary modes 1 and 2 and AMR-WB IO, both RTP payload formats | yes — every mode, both payload formats, DTX, channel-aware, rate and bandwidth switching, AMR-WB IO | all 979 TS 26.444 EVS and all 1590 AMR-WB IO decoder sequences and all 818 encoder sequences, byte for byte; the RTP path against the reference's own storage-format codec and Wireshark's dissector | `evs` |

**G.729 Annex B** — voice-activity detection, discontinuous transmission and comfort-noise
generation — is implemented in both directions. An inactive frame becomes either a two-octet silence
descriptor or nothing at all, and the decoder makes the background the descriptor last described,
stepping the level rather than jumping so the two ends stay together frame for frame.

RFC 3555 §4.1.13 makes `annexb=yes` the **default** when the attribute is absent, and the engine
follows that: a peer that sends no `a=fmtp:18 annexb=` is taken to want Annex B, and only an explicit
`annexb=no` turns discontinuous transmission off for what the engine *sends*. The engine states its
own posture explicitly in every G.729 answer it presents (`a=fmtp:18 annexb=yes` or `…=no`), rather
than leaving it implied — the parameter's default means silence is itself a declaration. Descriptors are decoded
whatever the leg negotiated — a peer that sends one despite answering `no` is better decoded than
dropped. A frame the encoder chooses not to send produces no RTP packet at all; the egress timestamp
still advances (the audio happened) while the sequence number does not (a skipped frame is not a lost
one, and counting it as loss would corrupt the peer's RFC 3550 §6.4.1 reception report).

A payload carries one kind or the other, never a mixture: the length is all a receiver has to tell a
descriptor from speech. Where a packet time spans several codec frames and they disagree, the speech
frames win — dropping coded speech to describe the background would take a word off the front of a
sentence.

**Annex A** needs nothing of its own: it is a reduced-complexity encoder whose bitstream the base
decoder reads (ITU-T G.729 Annex A §A.1), so a peer running it interoperates already.

**Payload type 18 resolves without an `a=rtpmap`**, because RFC 3551 §6 assigns it statically and
plenty of gateways leave the attribute out. And the annex spellings gateways send in the rtpmap —
`G729A`, `G729B`, `G729AB` — all fold onto the one registered name: they are the same bitstream
family, and Annex B is selected by `annexb=`, not by the name.

Relaying is unaffected by any of this — the engine never executes a codec on that path.

**What `node_info` lists.** The `codecs` list of `node_info` is derived from the codec factory, not
kept beside it: a codec is listed exactly when this build both decodes and encodes it, so `G729`,
`AMR`, `AMR-WB` and `EVS` appear on a build with their feature and on no other. `CN` is listed
although it has no encoder (it is a generator), and `telephone-event` although it is not a codec.

The engine resolves a codec from the `a=rtpmap` encoding name (case-insensitive, RFC
4566 §6), falling back to the RFC 3551 §6 static payload-type table (`PCMU` 0, `GSM` 3,
`PCMA` 8, `G722` 9, `CN` 13) when no rtpmap is present. `telephone-event` (RFC 4733
DTMF) is not an audio codec; the media path detects and repacketizes it out of band.

## Per-codec notes

**G.711.** 8 kHz mono, one byte per sample; decode is a 256-entry table lookup. Packet
loss is concealed by ITU-T G.711 Appendix I waveform substitution in every decoder the
factory builds: the last pitch period is replayed (pitch searched between 66 and 200 Hz),
faded by 20 % per 10 ms after the first 10 ms, muted after 60 ms, and cross-faded into the
first good frame. A decoder built bare (`G711::ulaw()`) still writes silence. No
bit-exact vectors exist for it; the tests check the pitch found, the fade and the joins.
The 3.75 ms output delay of the Appendix is not taken, since a relay cannot hold samples back.

**G.722.** Carries 16 kHz audio but the RTP clock stays 8000 by the RFC 3551 §4.5.2
historical quirk; the engine gets this right in both SDP and timestamps. Mode 1
(64 kbit/s) only, which is what SIP deployments use.

**G.726.** All four rates encode and decode, bit-exact against the ITU-T STL test
sequences for every rate and both companding laws, including the 40 kbit/s overload
condition. The fixed-point arithmetic follows the spandsp reference lineage; that
provenance (and its licensing question) is tracked in
[Codec licensing](codec-licensing.md#provenance).

**GSM-FR.** GSM 06.10 full-rate, 13 kbit/s, the 33-byte RTP frame of RFC 3551 §4.5.8.
Both directions validated frame-by-frame against the ETSI sequences with zero tolerance.

**Comfort noise.** RFC 3389 payloads are *decoded* into synthesized noise at the leg's
rate. There is deliberately no CN encoder in the factory: emitting CN is a DTX policy
decision of the media path, not a per-frame codec.

**AMR-WB** (behind `amr`). Decode covers all 9 speech modes, 6.60 through 23.85 kbit/s,
bit-exact against the 3GPP TS 26.174 vectors, including the RFC 4867 payload
un-sorting. Encode is likewise vector-exact for all 9 modes, mode 8's high-band gain
tier included. This is the VoLTE codec; it is what the `amr` feature exists for. How a
stream is framed and which mode it is sent in is negotiated, see
[AMR on RTP](#amr-on-rtp) below.

**AMR-NB** (behind `amr`). Decode and encode both cover all 8 speech modes (4.75 through
12.2 kbit/s), bit-exact against 3GPP TS 26.074: MR475, MR515, MR59, MR67, MR74, MR795
(7.95 kbit/s), MR102 (10.2 kbit/s) and MR122 (12.2 kbit/s, the GSM-EFR-equivalent mode).
MR795 carries an adaptive gain quantizer (a pre-quantizer over three pitch-gain candidates,
a gain adaptor, then a modified codebook-gain search) and is the only mode that sends two
gain indices per subframe. This is a full AMR-NB encoder for G.711 transcoding in both
directions. A lost or damaged AMR-NB frame is concealed per 3GPP TS 26.091 exactly as the
TS 26.073 reference decoder does (bit-exact against it): LSF, pitch lag and gains are extrapolated
from the last frames and attenuated by the bad-frame state machine, with the background-noise
detector and excitation control; a frame with the Q bit clear still contributes its innovation
bits. DTX (SID frames, comfort noise) is not implemented, see below.

**Opus.** **Both directions are complete and wired into the codec factory**, so an Opus leg
transcodes either way — Opus ↔ G.711 and Opus ↔ AMR-WB, the WebRTC-trunk and voice-AI
cases — end to end, and Opus is advertised in the `node_info` capability list.

*Decode* covers everything RFC 6716 §4 defines: SILK-only, CELT-only and Hybrid including
mid-packet mode switching and redundancy frames, all five bandwidths, every frame duration
from 2.5 ms to a 120 ms multi-frame packet, full stereo, all five output rates, PLC,
in-band FEC (LBRR) and DTX. It is gated on all 12 official RFC 6716 test vectors in both
the mono and the stereo pass, and additionally on exact `final_range` equality for every
packet of every vector — bitstream-exactness, which the §6 `opus_compare` tolerance metric
cannot see.

*Encode* covers the same ground: real mode / bandwidth / channel decisions driven by the
target rate and the signal (not a fixed mode), VBR, constrained VBR and CBR, LBRR/FEC
generation and DTX. It is gated by encoding the configuration matrix and holding the result
up to libopus' own decoder and `opus_compare`.

Three things the negotiated SDP contributes to the decoder, and nothing else does: the
output sample rate (the RFC 7587 §4.1 clock rate, 48 kHz), the ingress channel count (the
peer's `sprop-stereo`, §6.1 — *not* the rtpmap `/2`, which §7 mandates even for mono), and
the nominal frame (the negotiated `ptime`). A packet carrying more than the negotiated
ptime still decodes in full: the media path's decode buffer is sized for the 120 ms
ceiling, which is exactly why a 60 ms Opus sender does not lose audio.

The encoder takes the same three plus the peer's remaining `a=fmtp` limits (below). Its
frame is the negotiated `ptime` **snapped down to a duration Opus can emit** — RFC 6716 §2
defines 2.5/5/10/20/40/60 ms frames and §3.2 extends that to 80/100/120 ms multi-frame
packets, so `a=ptime:30` (legal SDP, and common on G.711 trunks) is sent as 20 ms rather
than failing every encode. RFC 4566 §6 makes `ptime` a recommendation, so this is within
spec; the decode side snaps identically, which keeps both halves of one leg describing the
same frame. (The `a=ptime` the engine *advertises* is still the negotiated value, so on an
off-grid ptime the advertisement rounds up on what is sent — harmless, since a shorter
packet than advertised is always acceptable, but worth knowing when reading a trace.)
The application is `VoIP` (libopus `OPUS_APPLICATION_VOIP`) — every Opus leg the
engine encodes toward is a telephony leg. Egress is mono; Opus is **stateful**, so it never
joins the conference's shared-encode fan-out (each listener gets its own encode).

The rest of the engine surface is in place. The engine parses and honours the RFC 7587
payload format:

- `a=rtpmap:<pt> opus/48000/2` is emitted **unconditionally**, mono included — RFC 7587 §7
  requires the channel count, and it names the RTP channel count, not the audio one. A
  peer that signals a different clock rate or channel count is corrected to 48000/2
  (RFC 7587 §4.1 — Opus clocks RTP at 48 kHz in every mode).
- The `a=fmtp` parameters of RFC 7587 §6.1 are parsed onto the negotiated codec and **every
  one of them is honoured**. An absent or malformed parameter falls back to its RFC default
  and an out-of-range value is clamped into the range the RFC permits; nothing there can
  panic.

  | Parameter | What it drives | Observable on the wire as |
  |---|---|---|
  | `sprop-stereo` | the ingress channel count the decoder is built for | — (it describes the peer's stream) |
  | `maxptime` | caps the leg's egress `ptime` | shorter packets, `a=ptime` in the answer |
  | `maxaveragebitrate` | the encoder's target bitrate (`OPUS_SET_BITRATE`) | packet size, and the mode/bandwidth the rate then selects in the TOC |
  | `maxplaybackrate` | the encoder's maximum bandwidth (`OPUS_SET_MAX_BANDWIDTH`), per the §3.1.1 rate↔bandwidth table | the bandwidth coded in the TOC byte |
  | `cbr` | rate control: CBR vs constrained VBR (`OPUS_SET_VBR`) | every packet padded to one constant length |
  | `useinbandfec` | LBRR generation (`OPUS_SET_INBAND_FEC`) | each SILK/hybrid packet carries a recoverable copy of the previous frame |
  | `usedtx` | discontinuous transmission (`OPUS_SET_DTX`) | a silent run collapses to bare one-byte TOC packets |
  | `stereo` | nothing — it is a *ceiling* (§7.1), and the engine's egress is mono regardless | — |

  One wrinkle worth stating: libopus will not spend bits on an LBRR copy while its packet-loss
  figure is 0 (`decide_fec`, `opus_encoder.c:811`), so `useinbandfec=1` alone would generate no
  FEC at all. The engine therefore also hands the encoder a conservative 5 % loss assumption when
  the peer declares it — 5 % being the highest figure at which libopus will *not* trade audio
  bandwidth away to afford FEC, so the peer keeps the bandwidth its `maxplaybackrate` bought.
  When per-leg RTCP loss feedback reaches the encoder that assumption becomes the measured figure.
- Frame durations up to 120 ms are carried end to end. RFC 7587 §6.1 allows a ptime that
  long and RFC 6716 §3.2 lets a single packet carry 120 ms whatever ptime was negotiated,
  so the media path's frame buffers are sized for 48 kHz × 120 ms × 2 channels.
- Every parameter the engine declares back is its own posture, not an echo of the peer's:
  the answer carries `a=fmtp:<pt> stereo=0;sprop-stereo=0` (the engine's media path is
  mono — see "Channels and PCM layout" below) plus `a=ptime` and `a=maxptime:120`.

Because Opus is royalty-free (RFC 6716 is an IETF royalty-free design), it gets **no Cargo
feature** — see [Codec licensing](codec-licensing.md). It appears in the `node_info`
capability list only when the factory can build a decoder *and* an encoder for it — which it
now can, so a dispatcher may route Opus calls here, and could never have been told about a
transcode this build cannot perform.

## AMR on RTP

Both codecs use the payload format of RFC 4867, and everything about a stream is what the
offer/answer settled. Nothing is guessed from the packets.

**Payload format.** Both formats are implemented, for sending and receiving: bandwidth-efficient
(RFC 4867 §4.3, the default: `octet-align` absent or `0`) and octet-aligned (§4.4,
`octet-align=1`). A stream is read and written in the one it negotiated. A payload that is not
exactly what its own table of contents describes is dropped and counted as a decode error
(§4.5.1), and the stream carries on with the next packet.

**What an answer returns** (RFC 4867 §8.3.1). `octet-align`, `crc`, `robust-sorting` and the
`mode-set` come back exactly as offered, an absent one staying absent. The engine adds
`mode-change-capability=2` (it can restrict mode changes to every second frame) and returns an
offered `max-red`. It obeys the peer's `mode-change-period` and `mode-change-neighbor` when it
sends and declares neither itself, since it accepts a change on any frame to any mode. Unknown
parameters are removed. The answer carries `a=maxptime:240`: up to twelve frames per packet are
accepted (3GPP TS 26.114 §7.5.2.1.2.3).

**What is not implemented, and what happens then.** Frame CRCs (`crc=1`), robust sorting
(`robust-sorting=1`), interleaving (`interleaving=N`), more than one channel, and a `mode-set`
naming a mode the codec does not have. A payload type that asks for one of these is not selected:
the answer falls to the next payload type of the offer, the usual one being the same codec in a
plain configuration, and an offer with nothing else is refused with `no-encodable-codec`.

**Several AMR payload types in one offer.** A VoLTE handset offers each codec twice, bandwidth-
efficient first and octet-aligned second (3GPP TS 26.114 Table A.1.2). The first payload type the
engine can serve wins, so that offer is answered AMR-WB bandwidth-efficient, as Table A.3.1 has it.

**When the engine offers AMR** (`codec-transcode-AMR-WB`, `codec-transcode-AMR`), it offers both
formats, bandwidth-efficient first (GSMA IR.92 §3.2.5), each with `mode-change-capability=2;max-red=0`
and no `mode-set`.

**The mode sent.** The highest mode of the negotiated `mode-set`, or of all modes when there is
none (3GPP TS 26.114 §7.5.2.1.2.1): 12.2 kbit/s for AMR, 23.85 kbit/s for AMR-WB. `--amr-max-mode`
and `--amr-wb-max-mode` lower that ceiling for the whole node (`--amr-wb-max-mode 2` holds wideband
legs at 12.65 kbit/s); the mode sent is then the highest of the set at or below it, and when the
whole set lies above it, the lowest of the set. No mode outside the `mode-set` is ever sent.

**Codec mode requests.** The CMR in each received payload caps the mode sent back to that party
from the next frame on, CMR 15 lifts the cap, and a request for a mode outside the `mode-set`, or
for a value that is not a mode, is ignored (RFC 4867 §4.3.1). With `mode-change-period=2`
negotiated, the mode changes on every second frame only; with `mode-change-neighbor=1`, one mode
of the set at a time. The engine itself sends CMR 15 unless `--amr-mode-request` /
`--amr-wb-mode-request` name a mode, which is then sent on every stream whose `mode-set` has it.

**Frames per packet.** One per 20 ms of the negotiated `ptime`, up to four (TS 26.114 §7.4.2); a
`ptime` below 40 sends one. Received packets may carry up to twelve.

**Receiving.** Every frame of a packet is decoded, 20 ms each. A frame with the Q bit clear, and an
AMR-WB `SPEECH_LOST` frame, are concealed rather than decoded. A frame in a mode outside the
`mode-set` is decoded all the same.

**Discontinuous transmission is not implemented.** The encoders send speech frames only, never
SID frames, whatever the peer negotiated. A received SID frame starts a silence period, which is
played as digital silence, not synthesised comfort noise: the SID frame and each `NO_DATA` frame
until speech returns become 20 ms of silence. Between the peer's SID updates no packet arrives and
nothing is generated for that time.

**Redundancy is not implemented.** The engine sends none. A peer that sends redundant copies of
earlier frames (RFC 4867 §3.7.1) has them decoded as if they were new audio.

## Channels and PCM layout

Every telephony codec here is mono. Opus is the first that need not be (RFC 7587 §6.1
signals mono or stereo through the `stereo` / `sprop-stereo` fmtp parameters), so the
`Decoder`/`Encoder` trait boundary fixes the layout once, for all codecs:

- **PCM is interleaved.** A multi-channel frame is `L, R, L, R, …` — channel-major within a
  sample instant, never planar. That is the layout `opus_decode` produces and the layout
  RIFF/WAVE stores, so no repacking happens at either edge.
- `CodecParams::frame_samples()` is the frame length in **samples per channel** (i.e. in
  time); `CodecParams::frame_values()` is the **`i16` count of one interleaved frame**. A
  buffer is sized by `frame_values`, a duration or RTP-timestamp step by `frame_samples`.
  `Decoder::frame_samples()` / `Encoder::frame_samples()` are the *buffer* contract, so they
  are interleaved counts. For every mono codec the two numbers are identical.
- **The media path itself is mono.** The mixer, resampler, jitter buffer, echo canceller,
  noise suppressor, and RTP timestamp arithmetic are all single-channel. A multi-channel
  decoded frame is therefore folded to mono once, immediately after `decode`, by
  `siphon_rtp_codec::downmix_to_mono` (the arithmetic mean of the channels at each instant),
  and everything downstream — including the recorder, which stays a 1-channel WAV — sees
  mono. The fold is driven by `params().channels`, not by the codec's identity, so it applies
  to any future multi-channel codec without a special case.
- **The engine's own egress is mono**, and it says so: `sprop-stereo=0` on every Opus answer.
  That is spec-clean — RFC 7587 §7.1 makes `stereo` a ceiling ("MUST NOT send stereo" when
  0), never an obligation to use it — and it saves the peer the bitrate of a channel the
  engine would discard. A stereo Opus stream still **relays** untouched, since passthrough
  never runs a codec.

Going genuinely multi-channel end to end (a stereo mixer, a two-channel resampler, a stereo
WAV) is a separate change; nothing in the codec work depends on it.

<a id="evs"></a>
**EVS.** Encode and decode, behind the `evs` feature (an active patent pool; see
[Codec licensing](codec-licensing.md)).

*What works with `evs` built in.*

- The decoder reproduces every TS 26.444 decoder sequence byte for byte: the EVS primary modes (the
  ACELP, HQ and TCX cores with every bandwidth extension, 2.8 to 128 kbit/s, NB to FB), the AMR-WB
  interoperable (IO) mode, SID and NO_DATA comfort noise, frame-erasure concealment, channel-aware
  partial copies and the switches between the modes.
- Both RTP payload formats of TS 26.445 Annex A are read: the **compact** one (one frame, its size
  names it; an AMR-WB IO frame with its 3-bit CMR) and the **header-full** one (optional CMR octet,
  a table of contents, any number of frames up to 12 per packet, the `Q` bit, SPEECH_LOST, NO_DATA,
  an AMR-WB IO SID with its STI bit). With `hf-only=1` every payload is header-full. Without it a
  payload is compact exactly when its size in bits is one of the 22 compact sizes, except 56 bits
  with the first bit set, which is an AMR-WB IO SID behind a CMR octet (A.2.1.3).
- `a=fmtp` is read per the registration: `hf-only`, `evs-mode-switch`, `dtx`, `dtx-recv`, `br`,
  `br-send`, `br-recv`, `bw`, `bw-send`, `bw-recv`, `cmr`, `ch-aw-recv`, `mode-set` and `max-red`.
  An unknown parameter is ignored; a known one with a value the registration does not permit (or
  written twice) marks the payload type malformed: it is relayed as ever and never decoded on a guess.
  The decoder's output rate is that of the widest bandwidth the peer may send (`bw-send`, else `bw`,
  else fullband): 8, 16, 32 or 48 kHz. The RTP clock stays 16000 whatever the output rate.
- A lost packet is concealed by the decoder; in a silence period it keeps producing comfort noise.
- The encoder reproduces every TS 26.444 encoder sequence byte for byte (primary modes, SC-VBR,
  channel-aware, DTX, rate and bandwidth switching, AMR-WB IO) and writes either payload format.
  It is built from the peer's `a=fmtp`, read as limits on what the engine sends: `br-recv` / `br`
  bound the rate, `bw-recv` / `bw` the bandwidth, `dtx-recv` / `dtx` switch DTX (on by default),
  `ch-aw-recv` starts channel-aware mode at 13.2 kbit/s, `hf-only=1` makes every payload
  header-full, `cmr=1` puts a CMR octet in every payload and `cmr=-1` turns the field off, and
  `evs-mode-switch=1` with `mode-set` starts in the AMR-WB IO mode. With no `br` the stream starts
  at 13.2 kbit/s (12.65 kbit/s in the AMR-WB IO mode).
- The low end of a `bw` range is a floor the encoder keeps: `bw=wb` or `bw=wb-swb` never codes
  narrowband, even for narrowband input. The reference encoder treats `bw` as a ceiling only, so
  this is a deliberate deviation. A configuration the encoder cannot honour (a floor above wideband
  with `evs-mode-switch=1`, a rate range the bandwidth cannot carry, `ch-aw-recv` without 13.2
  kbit/s) is not selected: the payload type is answered by the next codec of the offer.
- The codec mode request of a payload steers the encoder of the stream sent back to that peer, from
  the next frame, clamped to the peer's `br-recv`, `bw-recv` and `mode-set` (TS 26.445 A.2.2.1.1);
  "no request" returns to the start mode. It is wired in the two-leg media pipeline, as AMR's is.

*What the engine does with an EVS leg.*

| | with `evs` | without |
|---|---|---|
| Relay EVS to EVS | forwarded as it arrived, no codec | the same |
| Decoded recording (`start_recording`), WS tee, SIPREC decoded forks | decoded off the relay beside the verbatim forward | refused: no decoder |
| `record_call` | the call stays a relay and a decoded copy of each party is recorded beside it (a recording needs only the audio, so the live call is not re-encoded) | refused: no decoder |
| A call that transcodes to or from EVS (G.711, AMR-WB, any other codec), noise suppression, echo cancellation, beep detection, echo, prompts, a WebSocket takeover, a conference seat | works | refused, naming the `evs` feature |
| `codec-transcode-EVS` | offered, on payload type 127 | not offered (an unknown target) |
| `node_info` `codecs` | listed | not listed |

*What the engine offers and answers.* The offer and answer rules are those of the IANA `audio/EVS`
registration (3GPP TS 26.445 A.3; the 3GPP text itself is not in this repository). When the engine
offers EVS (`codec-transcode-EVS`, a conference seat offer) it states `br=5.9-128;bw=nb-fb;max-red=0`: every
bit rate and bandwidth the codec carries, the EVS primary mode, both payload formats. When it
answers an offer that carries EVS (the leg is transcoded or seated), the parameters that apply to
both directions (`hf-only`, `evs-mode-switch`, `mode-set`, `cmr`, `dtx`, `br`, `bw`) are
returned as offered, which is the intersection with what the engine does (everything). `br-send` and
`bw-send` come back as `br-recv` and `bw-recv` and the other way round, since the answer is read from
the other end; `dtx-recv` and `ch-aw-recv` are the offerer's own wishes for what it receives and are
not returned. `max-red` is a declaration about what its author sends (RFC 4867 §8.1, to which the
registration refers), so the offerer's is never echoed: the engine sends no redundant frames and
always states `max-red=0`, because leaving it out would mean no limit. A frame a peer sends again
in a later packet is decoded once (see the decoder notes above). On a relay the far side's
answer passes through untouched. In a transcode offer EVS goes where the caller listed it, and a
codec the engine adds goes after the caller's own; EVS sits after AMR-WB and before G.722 among the
codecs a conference seat is offered (the engine's own order).

**How the RTP path is validated.** The depacketizer is held to three references that do not share
its code: the reference encoder's own storage-format output for every EVS rate and AMR-WB IO mode
(each frame, with its G.192 twin, must read back to exactly the G.192 bits, which settles the bit
order, the AMR-WB IO sorting and the STI bit); Wireshark's EVS dissector (every payload size, every
CMR octet, table-of-contents fields); and the reference decoder run on the storage format
(`EVS_dec -mime`), against which all 2569 TS 26.444 decoder sequences, wrapped into both payload
formats, decode byte for byte. 108 of them (DTX combined with frame erasure) differ from the
`.OUT` files the reference's G.192 decoder wrote, because an RTP frame says what it is (SPEECH_LOST,
NO_DATA, the STI bit) where a G.192 file leaves the decoder to infer it; for those the reference's
storage-format decoder gives the engine's output exactly.

## The `amr` feature

`amr` is the only Cargo feature in the workspace and it is **off by default**. AMR-NB
and AMR-WB carry no explicit royalty-free grant, so the default binary does not even
compile their code; the factory returns a clean "requires the `amr` build feature" error
if a call demands AMR transcoding. Build with it only if you hold the licences:

```bash
cargo build --release --features amr
```

Passthrough of AMR in either variant needs no feature and no licence. The reasoning,
and the posture for every other encumbered codec, is in
[Codec licensing](codec-licensing.md).

## How conformance is enforced

Every codec ships its reference-vector test in-tree (ITU-T and 3GPP vectors are
licensed artifacts, so the files themselves are fetched separately; the tests skip with
a loud notice when absent and run bit-exact when present). Round-trip tests are treated
as insufficient on principle: a shared encode/decode bug passes a round-trip, so
acceptance is always against the official vectors. Hostile bitstreams are covered
separately: the RTP parser and frame decoders are fuzzed, and a malformed payload off
the network decodes-or-errors, never panics.
