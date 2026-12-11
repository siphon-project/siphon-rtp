# siphon-rtp-loadgen

Relay capacity harness for [siphon-rtp](https://github.com/siphon-project/siphon-rtp). **A
development tool, not part of the product** — unpublished, and never built into the runtime image.

It answers a question no criterion bench in the tree can: *how many concurrent relay calls does one
node sustain?* The existing benches measure per-packet **compute** (RTP parse, SSRC rewrite, SRTP)
with no socket I/O — and the relay's real cost is not compute. It is two syscalls and a handful of
map lookups per packet, spread one-packet-per-20 ms across one socket per media stream. That is a
property of the running system, so it is measured by running the system.

The harness boots the real engine on the real userspace UDP datapath, establishes N plain relay
calls through the engine's own control surface, and drives real RTP through all of them.

```sh
# one point
cargo run --release -p siphon-rtp-loadgen -- --calls 500 --duration 30

# a sweep, which is the useful thing: one point cannot show where the curve bends
cargo run --release -p siphon-rtp-loadgen -- \
    --sweep 100,250,500,1000,2000 --duration 30 --json results.json
```

## Soak mode: does the engine give everything back?

`--soak` swaps the capacity measurement for the leak gate. It holds `--calls` concurrent calls for
`--soak-duration`, every call a full lifecycle (offer, answer, real codec frames both ways for the
hold time, delete), and judges the run at the end.

Call shapes (`--soak-mix relay=4,conference=1,...`, default weights in parentheses):

| shape | what runs |
|---|---|
| `relay` (4) | plain G.711, PCMU and PCMA alternating |
| `transcode-opus` (2) | G.711 caller, Opus callee, userspace transcode actor |
| `transcode-amr-wb` (2) | G.711 to AMR-WB, only when built with `--features amr` |
| `sdes-transcrypt` (2) | SDES-SRTP on both legs under unrelated keys |
| `sdes-to-plain` (2) | SDES-SRTP caller, plain callee |
| `conference` (1) | `--soak-conference-seats` seats join; one leaves and a newcomer joins mid-call |
| `dtls-to-plain` (1) | DTLS-SRTP caller (real handshake against the engine), plain callee |

The mix is a fixed schedule, not a random pick, so a short run still reaches every shape. Phones
encode a tone with the engine's own codec crate, seal it with the SRTP crate where the leg is secure,
and decode what comes back. A frame that fails to unseal, parse or decode is a **failed frame**; a gap
in received RTP sequence numbers (RFC 3550 A.1) is **loss**.

Every `--soak-sample-interval` it records jemalloc `allocated` (and `resident`, for information),
every per-call registry (sessions, controllers, conference rooms and seats, media actors and routes,
SRTP bridge flows, DTLS sessions, WebSocket and recording stores), open descriptors, threads, and the
call and packet counters. A canary round of every shape runs before the clock starts, so a broken
shape fails in seconds and the one-off startup costs are behind the baseline.

Every `--soak-drain-interval` (default 10 min) it also takes a drained checkpoint: new calls pause, the
live ones finish their hold and tear down, it waits until no call is alive and every registry reads 0
(the same wait and timeouts as the final drain), reads `allocated`, and resumes churn. A checkpoint
that cannot drain is a FAIL naming what was left, never skipped.

At the end it stops new calls, lets the live ones finish, waits for the registries, and judges:

| criterion | bar |
|---|---|
| registries drained | every registry at 0 after the drain, and the drain finished inside `--soak-drain-timeout` |
| drained checkpoints reached | every checkpoint drained to 0 live calls and every registry at 0 |
| allocated flat | least-squares slope of `allocated` through the drained checkpoints after `--soak-warmup`, with its one-sided 95% upper bound (slope plus t times the standard error) at most `--soak-max-slope` bytes/min (default 1024), through every checkpoint or through the later half of them (never fewer than 4) |
| 0 failed calls | no failed setup, no refused teardown, no leg that sent and got almost nothing back, no call slot that panicked (a panic is a failed call and the slot stays dead) |
| 0 failed frames | every received frame decodes |
| 0 engine-side refusals | the engine's own counters read 0 for every call: ingress frames a media actor failed to decode, packets it refused for a payload type, and datagrams the datapath dropped (the `packets_dropped` of the call summary) |
| delivery | at most `--soak-max-loss-percent` of the frames one phone sent fail to reach the other, counted per direction over the call |
| loss | sequence-gap loss at most `--soak-max-loss-percent` (default 1) |
| every shape exercised | each shape in the mix set up at least one call under churn (the pre-soak canary round does not count) |
| descriptors returned | open descriptors after the drain at most the baseline + 8 |
| process readings readable | no read of the descriptor table or thread count failed |

Two of those exist because a phone alone cannot see the loss. The engine decodes each frame and
re-encodes it with its own, gapless sequence numbers, so a frame it fails to decode or refuses leaves
no gap for the far phone to count and no failed frame on any phone. The engine's own counters and the
end-to-end sent-against-received tally are what show it. `--soak-inject-fault corrupt-opus` (hidden)
corrupts every tenth Opus frame to prove both go red, and `panic-call` proves a panicked call slot
fails the run. A run with a fault armed is expected to FAIL and is never a release gate.

The canary round and the relay-shard warm-up run before the baseline is read: the datapath starts
its relay threads (and their epoll descriptors) lazily and never stops them, so a baseline taken
before they exist would read their one-off cost as a leak. The sample buffer is sized from the plan
before the measured window opens, so keeping the samples does not itself add a slope to `allocated`.

The criteria fail closed: too few samples to fit, or no stream measured for loss, is a FAIL, not a
pass. The plan is validated before any call is made, so a soak too short for its sampling interval is
refused up front. The exit code is 0 on PASS, 1 on FAIL, 2 if the soak could not run. `--json PATH`
writes the full report with every sample.

Flatness is judged at the drained checkpoints, not on the readings taken under load. With a hundred
calls up, which ones happen to be in flight swings `allocated` by about a megabyte, so over a few
hours the slope's standard error is bigger than the 1 KiB/min bar and a point estimate passes or fails
on noise. A drained reading has no in-flight state, and the run passes only when the 95% upper bound
of the slope is under the bar, so a noisy series cannot pass on a lucky line. A 4 h run at the default
interval gives about 21 checkpoints after the warm-up. The t quantile comes from the published table
in `soak/fit.rs`, no new crate. The slope through the readings under load (every
`--soak-sample-interval`) stays in the report, marked information only. Tighten or loosen
`--soak-max-slope` on evidence, and never lower it to make a run go green.

The engine's per-call hash maps never shrink, and a shard grows each time its own occupancy reaches
a new peak. With fresh keys on every call those peaks creep up and then saturate, so `allocated` at
the checkpoints climbs at first and levels off. A straight line through the whole window reads that
fill as growth, so a run that fails the bound over every checkpoint gets a second look at the later
half of them. A leak grows as fast there as anywhere and fails both. On a 4 h run at 100 calls
(AMR-WB transcode, relay and conference) the whole-window bound was +925 B/min and the later half's
+310 B/min; 2.5 h into the same run the whole-window bound was still +1593. A warm-up shorter than
30 minutes prints a warning: the fill is still under way and a FAIL on flatness is not evidence of a
leak.

### Running it on a separate host

The binary links jemalloc and the workspace crates only, so the soak host needs no Rust toolchain,
but it does need a glibc at least as new as the one the binary was built against. A build on a
newer distribution than the soak host will not start there. Build in a container of the host's
distribution (Debian 13 here) and copy the one file:

```sh
docker run --rm --user "$(id -u):$(id -g)" -e HOME=/tmp -e CARGO_TARGET_DIR=/src/target/trixie \
  -v "$PWD:/src" -w /src rust:trixie \
  cargo build --release -p siphon-rtp-loadgen --features amr   # drop --features amr for a build without AMR
scp target/trixie/release/siphon-rtp-loadgen soak-host:
```

Then on that host, inside tmux so the run survives your session:

```sh
tmux new -d -s soak 'ulimit -n 65536; ./siphon-rtp-loadgen --soak --calls 100 --soak-duration 4h --soak-warmup 30m --soak-sample-interval 5m --soak-hold 30s --json soak.json 2>&1 | tee soak.log'
tmux attach -t soak
```

`--calls 100` with a four-seat conference needs about 2,000 descriptors; the harness refuses to start
if the soft limit is too low. The binary re-executes itself once with jemalloc's thread cache off,
which `stats.allocated` needs to count live bytes. Fetch `soak.json` back with `scp`.

### What the soak does not cover

- **No NIC, no XDP.** Phones and engine are on loopback, over the UDP-loopback datapath.
- **In-process control only.** The engine's control API is called directly, not through the TCP or
  NG front-ends.
- **Not covered shapes:** ICE, TURN, WebSocket takeover and tees, recording, video, text and fax,
  forwarding rooms, re-offers, HA checkpoint and restore. Those have their own control-plane leak
  tests but no media soak here.
- **Registries no shape touches.** Of the 15 registries sampled, `controllers`, `pending_seats`,
  `ws_tees`, `ws_bridges`, `ws_splits`, `recordings` and `dtls_floor_channels` stay at 0 under every
  shape, so their "drained to 0" check is vacuous in this soak. (`sessions`, `conference_rooms`,
  `conference_participants`, `media_calls`, `media_routes`, `srtp_flows`, `srtp_latched` and
  `dtls_sessions` are driven by the mix.) The report's `registries_peak` and its printed "never above
  0" line say which ones a given run actually exercised.
- **Engine counters only where the engine has them.** The media-actor decode and payload-refusal
  counters exist for calls that run a userspace pipeline (the transcode shapes); a plain relay call
  has none, and the datapath's drop count is its only engine-side signal. Conference calls have no
  call summary, so a conference is judged on silent seats, failed frames and loss only.
- **Synthetic phones.** A tone, a fixed 20 ms ptime, no jitter, no loss, no reordering on the wire.
- **Not production soak.** A clean run is evidence the state machine does not leak under churn, not a
  claim about real traffic.

## The number to read

**`ENGINE cost per packet`** — engine CPU microseconds per relayed packet.

Not "N calls worked". That a run completed without loss says the box was not saturated; it does not
say where saturation is. The per-packet cost does, and a sizing table for any core count follows
from it by arithmetic.

The generator shares the process with the engine and performs comparable syscall work, so a
whole-process CPU figure would roughly double-count. The engine and the generator get **separate
Tokio runtimes with distinct thread-name prefixes** (`sr-engine`, `sr-loadgen`), and CPU is
attributed per thread from `/proc/self/task`. The generator's own share is printed alongside, as
disclosure rather than as part of the figure.

## What it does not measure

- **The NIC.** Phones and engine endpoints are on loopback, so the driver, NAPI and the device queue
  are absent. The syscall and scheduling cost is real; the packet's path through a real interface is
  not. Treat the result as a **lower bound** on the cost over a physical NIC.
- **Anything but plain relay.** In capacity mode there is no transcoding, SRTP, ICE or conferencing;
  those are separate per-packet costs with their own benches. (`--soak` does run them, for leaks.)
- **Production soak.** Per the project's own standard, a synthetic run is not real-traffic soak
  testing and does not make anything production-ready.

## Two limits worth knowing before a large run

- **File descriptors.** Each call needs six: four engine endpoints (RTP + RTCP on each leg) and two
  synthetic phones. A default 1024 soft limit is exhausted at 159 calls. The harness reads
  `/proc/self/limits` and warns before it starts rather than failing mid-run with bind errors.
- **CPU resolution.** `/proc` reports CPU in 10 ms ticks per thread, so a small run measures
  quantisation noise rather than cost. Below one CPU-second the report marks the per-packet figure
  `NOT TRUSTWORTHY` instead of printing a number that looks quotable.
- **Harness memory at large call counts.** Each receive task keeps its own latency histogram
  (160 KB), and there is one receive task per socket, so a 2 000-call run spends roughly 640 MB on
  histograms alone. Harmless on a development box, but it means the harness itself needs headroom
  the engine does not. **Follow-up:** group sockets into receive shards (one histogram per shard,
  via `FuturesUnordered`) rather than one per socket. That would also make the generator cheaper,
  which improves the methodology — but it changes the receive concurrency model, so any figures
  recorded before it lands must be re-measured after.

## On the clock

The project bans `Instant::now()` in DSP tests, because a logical sample clock is what makes
jitter/resampler/AEC tests deterministic. This harness uses the wall clock deliberately: throughput
and scheduling latency *are* wall-clock questions, and there is nothing here to make deterministic.

## License

MIT
