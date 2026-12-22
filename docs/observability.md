# Observability & call quality

How to see what the engine is doing and how good the media sounds. Three surfaces: a Prometheus
HTTP endpoint (process/control health), RTCP reception reports (per-stream quality on the wire), and
the native control channel's `call_quality` events (per-leg jitter / loss / MOS, pushed to SIPhon).

## 1. Prometheus / health HTTP endpoint

Enabled with `--metrics-addr <ip:port>`. A hand-rolled HTTP/1.1 server (no hyper/axum), one request
per connection, never blocking the engine. Routes: `GET /metrics`, `GET /healthz`, `GET /readyz`.
`/metrics` is `text/plain; version=0.0.4` — numbers only, at most one label per series, trivially scrapeable.

| series | type | meaning |
|---|---|---|
| `siphon_rtp_sessions` | gauge | live calls in the session registry |
| `siphon_rtp_conference_rooms` | gauge | live conference rooms |
| `siphon_rtp_conference_participants` | gauge | live conference participants across all rooms |
| `siphon_rtp_offers_total` | counter | control `offer` commands accepted |
| `siphon_rtp_answers_total` | counter | control `answer` commands accepted |
| `siphon_rtp_deletes_total` | counter | control `delete` commands accepted |
| `siphon_rtp_conference_joins_total` | counter | conference `join` commands accepted |
| `siphon_rtp_conference_offers_total` | counter | conference `offer` commands accepted (a seat the room dials out) |
| `siphon_rtp_conference_answers_total` | counter | conference `answer` commands accepted (the answer to an offered seat) |
| `siphon_rtp_conference_leaves_total` | counter | conference `leave` commands accepted |
| `siphon_rtp_scoped_offers_total` | counter | `offer` / `answer_local` commands accepted that named a call scope |
| `siphon_rtp_control_errors_total` | counter | control commands that returned an error |
| `siphon_rtp_control_rate_limited_total` | counter | control commands rejected by the rate limiter |
| `siphon_rtp_transcode_sessions` | gauge | live media-processing (transcode / bridge) sessions |
| `siphon_rtp_max_sessions` | gauge | advertised session cap (`--max-sessions`, 0 = unlimited) |
| `siphon_rtp_load_permille` | gauge | cluster load score, 0–1000 (the max of session utilisation and CPU) |
| `siphon_rtp_cpu_permille` | gauge | sampled CPU utilisation, 0–1000 |
| `siphon_rtp_draining` | gauge | 1 when the node is draining (rejecting new sessions), else 0 |
| `siphon_rtp_ws_tees` | gauge | live WebSocket tees (send-only copies of a relaying call) |
| `siphon_rtp_pcap_captures` | gauge | per-call pcap captures running now |
| `siphon_rtp_pcap_packets_written_total` | counter | packets written to per-call pcap capture files |
| `siphon_rtp_pcap_packets_dropped_total` | counter | packets a capture lost to a full writer queue (`pcap_buffer_packets`) |
| `siphon_rtp_pcap_files_finalized_total` | counter | capture files closed and renamed to their final name |
| `siphon_rtp_ws_tee_frames_sent_total` | counter | audio frames handed to a tee transport |
| `siphon_rtp_ws_tee_frames_dropped_total` | counter | tee frames dropped because the consumer stalled or a leg frame could not be decoded for the tee (the call is unaffected) |
| `siphon_rtp_ws_dial_timeouts_total` | counter | WebSocket dials given up at `--ws-connect-timeout-ms`: the endpoint accepted the connection and never finished TLS or the upgrade |
| `siphon_rtp_ws_dial_connect_failures_total` | counter | WebSocket dials whose TCP connection was refused, reset or unroutable |
| `siphon_rtp_ws_dial_tls_failures_total` | counter | WebSocket dials whose TLS handshake was refused |
| `siphon_rtp_ws_dial_handshake_failures_total` | counter | WebSocket dials answered with something other than an upgrade |
| `siphon_rtp_ws_bridges` | gauge | live WebSocket **takeover** bridges (the WS server is one party's far side) |
| `siphon_rtp_aec_delay_locks_total` | counter | echo-canceller bulk delays committed by GCC-PHAT (first locks and re-aligns); only a located echo commits |
| `siphon_rtp_aec_delay_weak_locks_total` | counter | echo cancellers that searched ~10 s and judged peaks but accepted none (too flat to be an echo, or never confirmed at one lag over three blocks), so committed nothing and passed the leg through uncancelled |
| `siphon_rtp_aec_delay_never_locked_total` | counter | echo cancellers that consumed ~10 s of audio without a far end that played enough (more than silence) for any block to be correlated |
| `siphon_rtp_aec_delay_rewidens_total` | counter | narrowed delay scans that widened back because the peak inside the re-lock margin stayed flat: the echo left the margin, or a caller talked over the far end for a few seconds |
| `siphon_rtp_jemalloc_allocated_bytes` | gauge | live heap (jemalloc `stats.allocated`) |
| `siphon_rtp_turn_allocations{transport}` | gauge | live built-in TURN allocations by the transport the client reached the server over (`udp`, `tcp`, `tls`); back to 0 when they are deleted or expire |
| `siphon_rtp_turn_allocations_total{binding}` | counter | built-in TURN allocations created since start, by binding: `call` (the credential's REST id named a live call, so the allocation reaches that call's media only, RFC 8656 §21) or `node` (it named none: node-wide own-media) |
| `siphon_rtp_turn_relayed_bytes_total{direction}` | counter | payload bytes the built-in TURN server relayed (`client_to_peer`, `peer_to_client`) |
| `siphon_rtp_turn_refused_total{reason}` | counter | TURN requests refused and relayed packets dropped: `unauthorized` (401, including the one that opens every long-term-credential exchange), `stale_nonce` (438), `quota` (486: the per-credential, per-client-address or node-total allocation quota), `byte_cap` (an allocation ended because it would have relayed past `--turn-max-bytes-per-allocation`, with the datagram that crossed it), `proxy_protocol` (a connection from a trusted proxy network that did not open with a valid PROXY protocol header, closed before any TURN byte is read), `peer_denied` (403 for a peer the peer policy refuses, which in the default `own-media` mode is every peer that is not this node's own media, and every relayed packet dropped for the same reason, RFC 8656 §9.2, §11.2, §21) |
| `siphon_rtp_turn_cluster_relayed_packets_total{direction}` | counter | datagrams the built-in TURN server relayed to (`to_peer`) or from (`to_client`) another cluster node's media, an address matched by `--turn-cluster-peers` and not this node's own live endpoint; 0 without the option |
| `siphon_rtp_data_channel_closed_total{reason}` | counter | WebRTC data channels closed and reported to the controller, once each: `peer`, `local`, `overflow`, `rate`, `too_large`, `association_lost` (every label always present). |
| `siphon_rtp_data_channel_messages_total{direction}` | counter | Data channel messages carried, `in` from a peer and `out` toward one (the floor channel's included). |
| `siphon_rtp_data_channel_bytes_total{direction}` | counter | Data channel message bytes carried, by the same directions. |

Gauges are read on demand at scrape time from the live registries (`Metrics::render` takes a
[`LiveGauges`]); counters are monotonic and incremented on the control path. The jemalloc gauge is
the leak signal — in production alert on `rate(siphon_rtp_jemalloc_allocated_bytes[30m]) > 0` while
`siphon_rtp_sessions` is flat (jemalloc retains freed pages, so RSS is too noisy).

### Is the echo canceller actually cancelling anything?

`echo_cancellation` has no success signal of its own. The canceller's delay estimator looks for
the correlation peak an echo leaves inside its search window, and only a peak that stands well clear
of the correlation floor is committed. Until one is, the canceller does nothing: the near end passes
through byte for byte, exactly as if cancellation were off. A canceller running against a lag picked
out of noise is worse than none. Its filter fits whatever the near end carries, and on a voice-AI
bridge that projects the agent's own voice into the uplink.

So a leg that never finds a peak is not a failure in itself. A line that returns no echo (a
four-wire carrier leg, most digital endpoints) is supposed to end up there. But an echo that returns
from further away than the window reaches looks exactly the same from inside the window. The ratio
says which one a node is mostly seeing:

```promql
rate(siphon_rtp_aec_delay_weak_locks_total[15m])
  / (rate(siphon_rtp_aec_delay_weak_locks_total[15m]) + rate(siphon_rtp_aec_delay_locks_total[15m]))
```

`weak_locks_total` counts cancellers that searched for ~10 s and found nothing they could commit.
A high ratio on legs that audibly carry echo (callers hear themselves, an agent barges in on its own
voice) means the echo path is longer than the configured search window, so raise
`echo_delay_search_ms` on those legs (see the [control reference](control/json.md) and the
[voice-AI cookbook](cookbook/voice-ai.md)). A high ratio on legs without audible echo is just those
legs. `siphon_rtp_aec_delay_never_locked_total` is the different case where nothing could be judged
at all: a far end that never played a full block of audio to correlate against, or only silence. A
caller talking over the far end does not land here: the estimator takes every block, whatever the
caller is doing, and a talker that is not the echo only flattens the correlation surface.

Once a leg's echo is located confidently the estimator narrows its peak search to a margin around
that delay, so lags the echo demonstrably does not occupy stop competing for the pick. It widens back
by itself when the echo leaves the margin, and `siphon_rtp_aec_delay_rewidens_total` counts that:

```promql
rate(siphon_rtp_aec_delay_rewidens_total[15m]) / rate(siphon_rtp_aec_delay_locks_total[15m])
```

A trickle is normal — a re-INVITE onto a different carrier route moves the path, and the estimator
follows it. So is a caller who talks over the far end for a few seconds: every block of it flattens
the correlation surface, so the count is not only paths that moved. A ratio that climbs says the
routes this node carries are unstable, that callers are talking over the far end a lot, or that the
margin (a fixed fraction of `echo_delay_search_ms`) is too tight for the paths, in which case a wider
window widens the margin with it.

Per-leg detail is on the `siphon_rtp::media` tracing target rather than in a metric label — a
canceller is owned by a single per-call actor and is not reachable from a scrape. At `debug` each
leg logs the delay it located and the window it was found in; at `warn` it logs a weak lock, a delay
sitting in the last eighth of its window (the next carrier hop pushes it outside), and an estimator
that never locked. To watch one call:

```
RUST_LOG=siphon_rtp::media=debug
```

## 2. RTCP reception reports (RFC 3550 §6.4.1)

Each conference participant gets a periodic (~5 s) per-leg RTCP **Sender Report** on its rtcp-mux
endpoint (RFC 5761), carrying the NTP↔RTP mapping (lip-sync) + sender counts, plus a **reception
report** block on that participant's inbound stream:

- **cumulative lost** + **extended highest sequence** — packet loss the engine observed.
- **interarrival jitter** — RFC 3550 §A.8, in RTP-clock units. Computed from each datagram's
  *receive-time* arrival (`RxPacket.arrival`, stamped at the datapath, **not** at actor-ingest — so
  it reflects network timing, not queueing latency) versus the packet's RTP timestamp.
- **LSR / DLSR** — middle 32 bits of the last inbound SR's NTP timestamp, and the delay since
  receiving it (1/65536 s), so the peer can derive round-trip time. The engine consumes inbound SRs
  to populate these.

The plain 2-party relay path forwards RTCP untouched — there the endpoints compute their own
statistics; the engine only terminates (and thus measures) RTP where it decodes/mixes (conferences,
transcoding bridges).

## 3. `call_quality` control events (MOS)

Every few seconds the engine pushes one `Event::CallQuality` per active leg to SIPhon over the
JSON control channel, so the control plane sees live quality without parsing RTCP itself. It fires
for conference participants (keyed by `conference_id`) and for ordinary 2-party relay and transcode
legs (keyed by `call_id`); exactly one identifier is present, matching the
[JSON control](control/json.md) and [monitoring](cookbook/monitoring.md) contract:

```json
{ "event": "call_quality", "conference_id": "room-7", "from_tag": "alice",
  "jitter_ms": 1.125, "loss_percent": 0.0, "mos": 4.41 }
```

- **jitter_ms** — the RFC 3550 interarrival jitter, in milliseconds.
- **loss_percent** — residual inbound loss the listener hears (jitter-buffer concealed/discarded
  slots over `expected = highest − base + 1`).
- **mos** — MOS-CQE (1.0–4.5) from the **ITU-T G.107 E-model** in [`siphon-rtp-hep`'s `mos`
  module](https://github.com/siphon-project/siphon-rtp/blob/main/crates/siphon-rtp-hep/src/mos.rs) — the one canonical estimator, shared with the HEP
  export path:

  ```text
  R   = 93.2 − Id − Ie-eff       (default Ro−Is = 93.2; A = 0; relay has no echo path)
  MOS = f(R)                      (G.107 Annex B)
  ```

  `Id` is the delay impairment (jitter feeds in via the de-jitter buffer, ≈ 2× jitter, and measured
  one-way network delay now feeds `Id` too), `Ie-eff` the
  codec impairment (G.113 Appendix I `Ie`/`Bpl`) degraded by loss. The conference maps each leg's
  payload type to a `siphon_rtp_hep::mos::Codec` and feeds the measured loss + jitter in.

### Limitations / roadmap

- **One-way network delay is now measured** on the conference path: RTT is derived from inbound
  reception reports (RRs) and folded into the G.107 MOS, so MOS now reflects jitter, loss, codec,
  and measured one-way delay. The plain-relay path still uses delay `0` (only the conference path
  measures RTT).
- **Per-codec impairment** beyond the G.711 default is a small follow-up (the override hook exists).
- **Wideband** codecs (G.722, AMR-WB) want the G.107.1 wideband extension; the narrowband model here
  is an approximation for them.
- **2-party relay and transcode** legs now emit `call_quality` too, keyed by `call_id` (conferences
  by `conference_id`): the transcode path on a ~5 s tick, the plain-relay path from each endpoint's
  RTCP reception reports.
- **HEP3 / Homer** RTCP export ships (enabled by `SIPHON_RTP_HEP_COLLECTOR`, with
  `SIPHON_RTP_HEP_AGENT_ID`), sending each leg's received RTCP as HEP3 captures. The G.107 MOS now
  rides BOTH the `call_quality` control events AND the exported HEP type-35 QoS report (alongside the
  raw RTCP capture).
  - **Which legs.** The datapath taps the plain relay (in userspace, and in-kernel on XDP). A leg the
    engine carries in userspace publishes its own RTCP after decrypting it: the SDES and DTLS-SRTP
    bridges, and the media pipeline (transcoded calls, secure transcodes, locally answered legs).
    The captured payload is always plaintext. Conference seats and WebSocket takeover legs terminate
    RTCP rather than relay it; they publish what they receive too, with the seat's or leg's own
    engine address as the capture's destination (a secure takeover leg's SRTCP is authenticated and
    decrypted for this alone — the bridge still never sees it).
  - **Correlation.** Each capture's correlation id is the SIP `Call-ID` of the leg's dialog, which
    the controller names as `sip_call_id` on the offer (offerer's leg) and the answer (answerer's
    leg), or on `conference_join` for a seat (each seat is its own dialog). A B2BUA's two legs are two dialogs, so each is filed under its own. Unset, a leg is
    correlated by the engine `call_id` — correct over NG, where that is the Call-ID, and nowhere
    else, since a controller's media id is not a SIP identifier a collector can join on.

## 4. End-of-call CDR (`call_summary` / the `siphon_rtp::cdr` log block)

At teardown — controller `delete` or the media-timeout reap — the engine emits one CDR per call: a
`siphon_rtp::cdr` log block, and its structured twin `Event::CallSummary` on the control channel, so
the SBC merges the media figures with its own SIP record. Both carry the datapath packet/byte counters
plus, where a userspace media actor measured it, the RFC 3550 loss/jitter and the G.107 MOS shape.

**One entry per party, not per socket.** A two-party call has two: the near (offerer, `from_tag`) leg
and the far (answerer, `to_tag`) leg, each with its own counters and its own inbound quality. A
**single-leg** call — one the engine answered itself, with no far party (IVR, announcement, echo, and
every voice-AI call: `answer_local`, or an offer the controller put in its own 200 OK) — has exactly
**one**: the caller. It carries the call's whole packet/byte total and the caller's measured quality.

So a consumer should iterate `legs` and key on `tag`; one that assumes `legs[1]` exists breaks on every
IVR and voice-AI call.

An `answer_local` call binds one socket pair, on the leg the answer advertises — there is no second
party and so no second leg. An *unanswered* `offer` is the one single-leg shape that still holds two:
the offer allocated a B-facing leg in case a B side answered, and none did. Its idle leg contributes
zero to the totals above.

### RFC 6035 voice-quality reports

A controller that reports call quality to a collector over SIP (the `vq-rtcpxr` event package, RFC
6035) builds the report body from a `call_summary` leg with `siphon_rtp_proto::vq_rtcpxr`. It supplies
what only it knows, the Call-ID, the parties' identities, the groups and the dialog, and
`SessionReport::for_leg` fills in the rest from the leg. The report is written from the engine's side
of that leg: `LocalAddr` is the engine's media address with the SSRC it sent the party, `RemoteAddr` is
where the party sent from with its own SSRC, and `LocalMetrics` carries the payload type and codec, the
network loss rate and the interarrival jitter, plus the round-trip delay and the G.107 MOS as `MOSCQ`
when an RTT was measured. A MOS estimated from loss and jitter alone is left out rather than labelled a
conversational score.

Two kinds of leg have no report. A leg relayed without a userspace media actor has no measured SSRC,
and a call restored from an HA checkpoint does not know when it started. `for_leg` refuses both with
`VqReportError::Missing` instead of inventing the field. Sending the report, as a PUBLISH or a NOTIFY
to a subscribed collector, is the controller's job: the engine speaks no SIP.

## 5. RFC 4103 Real-Time Text content QoS on HEP

When a call negotiated a plaintext `m=text` (RFC 4103) stream **and** a text-observability feature
promoted it to the userspace processor (recording, or `text_events`), the engine ships that leg's
**text content QoS** to the same HEP collector at **end of call** — the wire complement to the
`CallSummary` event's per-leg `text` field. One report per direction that carried a measured stream:
the near leg is the offerer's A→B stream, the far leg the answerer's B→A stream.

HEP3 has **no** standard field or chunk for Real-Time Text QoS, so rather than invent a vendor chunk
(uningestable, and a collision risk against the generic chunk ids) this rides the **existing**
report-capture transport that the voice MOS report already uses: the **same** `protocol_type` **35**
(`REPORT_JSON`), the **same** `PAYLOAD` chunk (`0x000f`) carrying a JSON document, correlated by the
**same** `CORRELATION_ID` chunk (`0x0011`) = call-id — so a passive collector groups the text report
with the rest of the call, exactly as it does the raw-RTCP and voice-QoS captures. This does not alter
the wire shape of any existing HEP packet; a text report is its own datagram.

Only the **JSON schema** is a siphon-rtp extension, and it self-describes: the first field is a
discriminator `"report":"rtt-text"`, so a collector routes it without a full parse and never confuses
it with the voice report (which has no `report` field and instead carries `mos`/`codec`). The payload:

```json
{"report":"rtt-text","correlation_id":"<call-id>","tag":"<leg-tag>","direction":"a_to_b",
 "packets":7,"characters":21,"missing_markers":1,"recovered_from_redundancy":2}
```

- **direction** — `"a_to_b"` (offerer → answerer) or `"b_to_a"`; **tag** is the tag of the leg that
  *sent* the text (mirrors the CDR's per-direction attribution).
- **packets** — RTP packets accepted on this leg's inbound T.140 stream (post source-gate).
- **characters** — UTF-8 characters delivered after RED depacketization + T.140 reassembly, including
  redundancy-recovered characters and the U+FFFD missing-text markers.
- **missing_markers** — U+FFFD markers inserted for gaps redundancy could not recover (RFC 4103 §5.3):
  the unrecoverable-loss signal.
- **recovered_from_redundancy** — generations recovered from RFC 2198 RED redundancy (RFC 4103 §4.2).

An audio-only call, or a text stream left on the in-kernel relay (never measured), ships no such
report. The exact HEP3 byte layout (magic + total length + every generic TLV chunk) is pinned by a
byte-exact test in [`siphon-rtp-hep`](https://github.com/siphon-project/siphon-rtp/blob/main/crates/siphon-rtp-hep/src/lib.rs);
the JSON schema lives in that crate's
[`text_report`](https://github.com/siphon-project/siphon-rtp/blob/main/crates/siphon-rtp-hep/src/text_report.rs)
module. To eyeball a capture,
Wireshark's HEP dissector decodes the chunks and shows the JSON payload verbatim.

See also [`security-and-nat.md`](security-and-nat.md) for the relay's accept/latch/forward model.
