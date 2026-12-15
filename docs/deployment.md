# Deployment & operations

siphon-rtp ships as one statically linkable daemon binary, `siphon-rtp`. Control front-ends,
datapath, codecs, SRTP/DTLS, TURN and the media plane all compile into that one artifact. No
rtpengine, no kernel module to build, no C libraries to package.

This page is the single-node "how": install, the real configuration surface, and the operations
runbook. For multi-node topologies (dispatcher scale-out, drain-aware upgrades, warm-standby HA),
read [Scaling, clustering & HA](scaling-and-ha.md).

- [Install](#install)
- [The CLI](#the-cli)
- [Environment variables](#environment-variables)
- [The config file](#the-config-file)
- [Production posture](#production-posture)
- [TURNS on 443 behind a TLS proxy](#turns-on-443-behind-a-tls-proxy)
- [docker-compose profiles](#docker-compose-profiles)
- [Operations runbook](#operations-runbook)

For how many calls a node carries and which limit you hit first, see
[Capacity & sizing](capacity.md); for the host and engine settings that move those numbers, see
[Performance & tuning](performance.md).

---

## Install

From crates.io:

```sh
cargo install siphon-rtp
siphon-rtp --control 127.0.0.1:8080
```

AMR-NB / AMR-WB transcoding is behind the `amr` Cargo feature, off by default for patent posture
(see [Codec licensing & patents](codec-licensing.md)):

```sh
cargo install siphon-rtp --features amr
```

EVS is behind the `evs` feature on the same terms. With it the engine transcodes EVS, offers it, and
records, streams and forks EVS legs decoded ([EVS](codecs.md#evs)).

From source:

```sh
git clone https://github.com/siphon-project/siphon-rtp
cd siphon-rtp
cargo build --release -p siphon-rtp          # add --features amr for AMR transcoding, evs for EVS
./target/release/siphon-rtp --control 127.0.0.1:8080
```

In a container. The `Dockerfile` builds a fully static musl binary onto a distroless base, so the
runtime image is the binary and nothing else:

```sh
docker build -t siphon-rtp .
docker run --rm -p 8080:8080 siphon-rtp
# with AMR compiled in:
docker build --build-arg CARGO_FEATURES=amr -t siphon-rtp:amr .
```

Tagged releases publish the same image to GHCR (`ghcr.io/siphon-project/siphon-rtp`, semver tags)
and attach binary tarballs for `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu` to the
GitHub release, alongside an SBOM ([Supply chain & SBOM](supply-chain.md)).

Note that *relaying* a codec never needs the codec: passthrough forwards any payload type without
running codec code. The `amr` feature only matters when the engine transcodes.

## The CLI

The full flag surface of the default `siphon-rtp` binary, verbatim from `siphon-rtp --help`. The
default binary has **no `--xdp` flag** and always runs the UDP datapath ([Datapath](datapath.md));
the XDP datapath ships as the separate `siphon-rtp-xdp-daemon` binary, which adds `--xdp-interface`
(and `--xdp-queue`) on top of this same flag surface.

| Flag | Default | What it does |
|---|---|---|
| `--config <PATH>` | none | Optional config file (rtpengine-style declarative config), YAML (`.yaml` / `.yml`); a `.toml` file is still read but deprecated, and any other extension is refused. Missing or malformed file is a fatal startup error. |
| `--control <ADDR>` | `127.0.0.1:8080` | Native JSON-over-TCP control listener (length-prefixed JSON, async events). |
| `--ng <ADDR>` | off | rtpengine NG/bencode control listener (UDP). Off unless given; rtpengine's conventional port is 22222. |
| `--relay-bind-ip <IP>` | loopback | Bind relay/media sockets to this IP. The production posture; without it media only reaches loopback peers. |
| `--advertise-ip <IP>` | bound IP | Public IP advertised in offer/answer SDP (`c=`/`m=`/`o=`/ICE candidate) instead of the bound IP, for a single-homed host behind 1:1 NAT (e.g. an Elastic IP): bind private with `--relay-bind-ip`, advertise the public IP here, same port. Emit-only (does not affect the bind, the source gate, the latch, or TURN). For a multi-network split use `[[interface]]` + the control `direction` instead. |
| `--port-min <PORT>` / `--port-max <PORT>` | OS-ephemeral | Bounded media port range (rtpengine `port-min`/`port-max` parity). Both-or-neither; a half-set or inverted range is a fatal startup error. Required for HA takeover. |
| `--relay-threads <N>` | one per CPU | Threads that receive and relay media on the userspace datapath; each waits on its own epoll over a share of the media sockets. Counts the CPUs the process may run on, so `taskset` or a cgroup cpuset narrows the default. Zero is refused. |
| `--relay-batch-window-us <N>` | `100` | How long a relay thread that just found work waits before looking for more, so a busy thread serves many sockets per wake-up instead of one. Idle threads still block, so it adds latency only under load, at most the window. Caps one socket at one datagram per window (10 000/s at `100`), so keep it well under the fastest stream's packet interval. `0` is off. |
| `--media-dscp <DSCP>` | `EF` | DiffServ marking (RFC 2474) on outbound media. A name (`EF`, `CS3`, `AF41`, `VA`, `BE`, …) or a raw `0`–`63`. `EF` is TOS byte 184 — Asterisk's `tos_audio`, rtpengine's `--tos`. `BE`/`0` disables marking and leaves the TOS byte untouched. Applies to every egress path (UDP sockets, AF_XDP TX, in-kernel XDP_TX); never to the control, metrics, HEP or WS sockets. |
| `--metrics-addr <ADDR>` | off | Prometheus + health HTTP: `GET /metrics`, `GET /healthz`, `GET /readyz`. |
| `--healthcheck <ADDR>` | off | Probe instead of serve: ask `GET /healthz` on a running engine's `--metrics-addr`, exit `0` on a `200` and `1` otherwise, and start nothing. See [Health probes](#health-probes). |
| `--max-control-rps <N>` | `5000` | Per-connection control request cap (requests/second). `0` disables the limit. |
| `--amr-max-mode <0-7>` / `--amr-wb-max-mode <0-8>` | unset | Highest AMR / AMR-WB mode the node sends. Unset: the highest mode of each stream's negotiated `mode-set` (12.2 and 23.85 kbit/s with none). `--amr-wb-max-mode 2` holds wideband legs at 12.65 kbit/s. Only on `amr` builds; see [AMR on RTP](codecs.md#amr-on-rtp). |
| `--amr-mode-request <0-7>` / `--amr-wb-mode-request <0-8>` | unset | Codec mode request the node puts in every AMR / AMR-WB payload it sends, asking the peer for no mode above it. Unset: 15, no request. |
| `--ws-connect-timeout-ms <N>` | `3000` | Bound on a WebSocket dial the engine makes on a controller's word (`attach_ws_tee`, `attach_ws_bridge`, a `ws_uri` or `ws_tee` profile): name resolution, TCP connect, TLS and the upgrade together. The command that asked fails when it runs out; no other command waits for it. |
| `--prompt-cache-bytes <N>` | `67108864` (64 MiB) | Decoded prompt audio to cache, so a bed played to many callers is decoded once. Keyed by path + mtime + size, so re-recording a prompt takes effect on the next play. `0` disables caching. |
| `--control-secret-file <PATH>` | none | File holding the control-plane shared secret, read once at start. Surrounding whitespace (including the trailing newline) is trimmed. Mutually exclusive with `SIPHON_RTP_CONTROL_SECRET`. |
| `--media-timeout-secs <N>` | `30` | Reap a call after N seconds with no accepted media (dead-path detection). Applies only while the call is on two-way media *and* has carried at least one packet; a held call uses the setting below, one still in setup the one after that. |
| `--held-media-timeout-secs <N>` | `7200` | Reap a **held** call (one party signalled `sendonly` / `recvonly` / `inactive`) after N seconds. `0` never reaps one. |
| `--forward-room-idle-secs <N>` | `3600` | Free a push-to-talk forwarding room after N seconds in which **every** seat has received nothing at all (no RTP, RTCP or floor packet), reporting each seat to its client as a `media_timeout`. A backstop for a room nobody ended, never a judgement of one seat; a live group cannot trip it because its receivers send RTCP reports (RFC 3550 §6.2). `0` never frees one. |
| `--setup-timeout-secs <N>` | `300` | Reap a call that has **never** carried a packet after N seconds — one anchored but not yet answered, which is still ringing rather than dead. `0` never reaps one. rtpengine's `silent-timeout`. |
| `--shutdown-grace-secs <N>` | `25` | Bounded drain of live calls on SIGTERM/SIGINT before exiting. |
| `--node-id <STRING>` | `$HOSTNAME`, else `siphon-rtp` | Stable cluster node id reported by `load` / `node_info`. |
| `--max-sessions <N>` | `0` (unlimited) | Advertised session capacity for cluster load scoring. Does not itself cap admission. |
| `--turn-realm <REALM>` / `--turn-secret-file <PATH>` | none | Realm and `static-auth-secret` file of the built-in TURN server; config keys `turn_realm`, `turn_secret_file`. TURN is on when a realm **and** a secret are set; one without the other is a fatal startup error. The file is read once at start, surrounding whitespace is trimmed, and an empty or unreadable file is refused. Mutually exclusive with `SIPHON_RTP_TURN_SECRET`. |
| `--turn-udp <ADDR>` / `--turn-tcp <ADDR>` / `--turn-tls <ADDR>` | off | Built-in TURN server listeners (`turn:` / `turns:`, RFC 5766/8656). |
| `--turn-tls-cert <PATH>` / `--turn-tls-key <PATH>` | none | PEM certificate chain and private key for the `turns:` listener. |
| `--turn-proxy-protocol-from <CIDR>[,<CIDR>...]` | none | Networks of the TLS-terminating proxies in front of `--turn-tcp` / `--turn-tls`; config key `turn_proxy_protocol_from` (a list), env `SIPHON_RTP_TURN_PROXY_PROTOCOL_FROM` (comma separated; the flag or key wins). A connection from one of these must open with a PROXY protocol v1 or v2 header carrying the client address, read before the TLS handshake; one without a valid header is closed and counted `siphon_rtp_turn_refused_total{reason="proxy_protocol"}`. A header from any other source is never honoured. A `/0` block, an unparsable entry, or the option without a TCP or TLS listener is a fatal startup error. See [TURNS on 443 behind a TLS proxy](#turns-on-443-behind-a-tls-proxy). |
| `--turn-relay-ip <IP>` | datapath-assigned | Public IP advertised in XOR-RELAYED-ADDRESS when the bound IP is not the reachable one (NAT'd host). |
| `--turn-peers <own-media\|denylist>` | `own-media` | Which peers the built-in TURN server relays to; config key `turn_peers`, env `SIPHON_RTP_TURN_PEERS` (the flag or key wins). `own-media` permits only hosts that carry this node's media and relays only to its live media ports: any other peer is refused with 403 (RFC 8656 §9.2, §11.2, counted `siphon_rtp_turn_refused_total{reason="peer_denied"}`) and any datagram to a port that is not a live endpoint is dropped, so one credential cannot turn the node into a UDP relay or reflector (RFC 8656 §21). `denylist` relays to any public peer and refuses loopback, private, link-local and multicast ones, a general-purpose relay (logs a warning). **Changed default:** a node that served TURN as a general-purpose relay sets `turn_peers: denylist`. An unknown value is a fatal startup error. |
| `--turn-permit-private-peers` | off | Let the built-in TURN server relay to loopback and RFC 1918 / unique-local peers, which it refuses by default (anti-SSRF, RFC 8656 §21). Link-local and multicast stay refused. Only with `--turn-peers denylist` (with `own-media` it is a fatal startup error). For a private lab or CI only, never a TURN server reachable by untrusted clients; logs a warning at startup. Not needed for a TURN-only client to reach this engine's own media ports: those are always reachable through a relayed candidate, per packet and only while the call's endpoint is live (security-and-nat.md §11 R3). |
| `--turn-cluster-peers <ENTRY>[,<ENTRY>...]` | none | The other nodes' media the built-in TURN server may also relay to, for a multi-node TURNS name (see [Multi-node TURNS](#multi-node-turns)); config key `turn_cluster_peers` (a list), env `SIPHON_RTP_TURN_CLUSTER_PEERS` (comma-separated; the flag or key wins). An entry is `<IP or CIDR>[:<port-min>-<port-max>]`, IPv6 with a range in brackets; without a range it covers `--port-min` / `--port-max`, and startup is refused when neither is set. Fatal on a malformed entry, port 0, an inverted range, an unspecified / multicast / broadcast address, a network wider than an IPv4 /16 or IPv6 /48, and beside `--turn-peers denylist`. |
| `--turn-max-allocations-per-credential <N>` / `--turn-max-allocations <N>` / `--turn-max-allocations-per-client <N>` | `16` / no cap / no cap | Allocation quotas of the built-in TURN server: per credential (username), on the whole node, and per client source IP address (the canonical IP, so a client's ports and credentials share one count; clients behind one NAT share it too). One more is refused with 486 Allocation Quota Reached (RFC 8656 §7.2) and counted `siphon_rtp_turn_refused_total{reason="quota"}`. Config keys `turn_max_allocations_per_credential`, `turn_max_allocations`, `turn_max_allocations_per_client`; env `SIPHON_RTP_TURN_MAX_ALLOCATIONS_PER_CREDENTIAL`, `SIPHON_RTP_TURN_MAX_ALLOCATIONS`, `SIPHON_RTP_TURN_MAX_ALLOCATIONS_PER_CLIENT` (flag, then key, then variable, then default). `0` is a fatal startup error: an option left out is the unlimited one. Without a node total the relay port pool is the bound (508 on exhaustion). |
| `--turn-max-lifetime <SECONDS>` | `3600` | Longest lifetime an Allocate or Refresh is granted (RFC 8656 §7.2). At least `600`, the RFC default lifetime (§3.2): a lower value is a fatal startup error, as is `0`. Config key `turn_max_lifetime`, env `SIPHON_RTP_TURN_MAX_LIFETIME`. A Refresh signed with an expired REST credential is refused with 401, so no allocation outlives its credential by more than one lifetime. |
| `--turn-max-bytes-per-allocation <BYTES>` | no cap | Most payload bytes one allocation may relay, both directions together. The allocation that would pass it is **ended** (the datagram that crossed it is not relayed, a later request on it gets 437), logged at `warn` and counted `siphon_rtp_turn_refused_total{reason="byte_cap"}`. Config key `turn_max_bytes_per_allocation`, env `SIPHON_RTP_TURN_MAX_BYTES_PER_ALLOCATION`. `0` is a fatal startup error. |
| `--turn-tag-retention <DURATION>` | `24h` | How long a TURN tag a call has held stays taken after the call ends (see [Binding a TURN credential to its call](#binding-a-turn-credential-to-its-call)); config key `turn_tag_retention`, env `SIPHON_RTP_TURN_TAG_RETENTION` (the flag or key wins). Seconds, or `<n>s`, `<n>m`, `<n>h`, `<n>d`. Zero, empty or unparsable is a fatal startup error. Set it at least as long as the longest credential lifetime you mint. |
| `--stun-server <ADDR>` | none | STUN server probed for a server-reflexive ICE candidate (RFC 8445 §5.1.1). Repeatable. |
| `--turn-client <URI>` | none | TURN server to allocate relayed ICE candidates from, `turn:host[:port]` (UDP), `turn:host[:port]?transport=tcp` (TCP) or `turns:host[:port]` (TLS, default port 5349). Repeatable, raced; the first to allocate wins and the others are deleted. The leg to peers is UDP whichever you pick. `turns:` is verified against the hostname in the URI; `turns:...?transport=udp` (DTLS) is refused. Requires `--ice-full` and `--turn-client-secret-file`. |
| `--turn-client-secret-file <PATH>` | none | File holding the TURN server's `static-auth-secret` (coturn `use-auth-secret`); each allocation mints `<expiry>:<node id>` credentials from it. |
| `--turn-client-ca-file <PATH>` | none | PEM CA bundle a `turns:` server must chain to, replacing the public web roots (the default). Refused without a `turns:` server. |
| `--turn-client-ttl <SECS>` | `86400` | How long a minted TURN username stays valid. Must outlive the longest call (RFC 8656 §7.2). |
| `--ice-full` | off | Run the full RFC 8445 ICE agent (checklists, connectivity checks, nomination) instead of ICE-lite responder-only. |
| `--ice-consent` | off | RFC 7675 consent freshness: probe the validated pair and tear the call down on consent loss. |
| `--consent-interval-secs <N>` | — | Consent-check interval; only meaningful together with `--ice-consent`. |
| `--consent-timeout-secs <N>` | `30` | Consent timeout before teardown (RFC 7675 §5.1); only with `--ice-consent`. |
| `--data-channel-max-message-size <BYTES>` | `65536` | Largest WebRTC data channel message accepted, and the `a=max-message-size` every data channel SDP advertises (RFC 8841 §6.1); 1024 to 16777216. Config key `data_channel_max_message_size`, env `SIPHON_RTP_DATA_CHANNEL_MAX_MESSAGE_SIZE` (the flag or key wins). A message over it closes its channel with `too_large`. |
| `--data-channel-max-messages-per-second <N>` | `10000` | Sustained inbound messages per second on one data channel, at least 1; past it and the burst the channel closes with `rate`. Config key `data_channel_max_messages_per_second`, env `SIPHON_RTP_DATA_CHANNEL_MAX_MESSAGES_PER_SECOND`. |
| `--data-channel-burst <N>` | `2000` | Messages one data channel may receive back to back before the rate applies, at least 1. Config key `data_channel_burst`, env `SIPHON_RTP_DATA_CHANNEL_BURST`. |
| `--data-channel-liveness-timeout-secs <N>` | `30` | Seconds a data channel peer may send no ICE consent check (RFC 7675 §5.1) before its association is lost: every channel closes with `association_lost` and the call ends; 10 to 3600. Config key `data_channel_liveness_timeout_secs`, env `SIPHON_RTP_DATA_CHANNEL_LIVENESS_TIMEOUT_SECS`. A zero or out-of-range value of any of the four is a fatal startup error. |

## Environment variables

Secret *values* are deliberately not flags and not config-file keys, so they never land in argv or a
world-readable file:

| Variable | Effect |
|---|---|
| `SIPHON_RTP_CONTROL_SECRET` | Enables control-plane authentication: a JSON-over-TCP connection must send `authenticate` with this token before any other verb is honoured. The NG front-end is never authenticated (see the runbook). |
| `SIPHON_RTP_CONTROL_SECRET_FILE` | The same secret, read from a file instead — the `*_FILE` convention container images use. Equivalent to `--control-secret-file`, which wins if both are given. Setting it **and** `SIPHON_RTP_CONTROL_SECRET` is a fatal startup error rather than a silent preference: the two would be different secrets in every case worth worrying about, and quietly picking one means the controller authenticates against a secret you did not think was in use. An empty file is refused, so a provisioning mistake cannot silently turn authentication off. |
| `SIPHON_RTP_TURN_REALM` + `SIPHON_RTP_TURN_SECRET` | Enable the built-in TURN server (coturn `static-auth-secret` REST credential profile). At least one `--turn-*` listener must then be given. A realm without a secret, or the reverse, is a fatal startup error. `--turn-realm` wins over the realm variable. |
| `SIPHON_RTP_TURN_PEERS` | The TURN peer mode, `own-media` or `denylist` (equivalent to `--turn-peers` / `turn_peers`, which win if given). Unset means `own-media`. |
| `SIPHON_RTP_TURN_PROXY_PROTOCOL_FROM` | The proxy networks, comma separated (equivalent to `--turn-proxy-protocol-from` / `turn_proxy_protocol_from`, which win if given). Unset means no network sends a header. |
| `SIPHON_RTP_TURN_TAG_RETENTION` | The TURN tag retention (equivalent to `--turn-tag-retention` / `turn_tag_retention`, which win if given). Unset means 24 hours. |
| `SIPHON_RTP_TURN_CLUSTER_PEERS` | Comma-separated cluster media peers for the TURN server (equivalent to `--turn-cluster-peers` / `turn_cluster_peers`, which win if given). |
| `SIPHON_RTP_TURN_SECRET_FILE` | The TURN secret read from a file instead (equivalent to `--turn-secret-file`, which wins if both are given). Setting it **and** `SIPHON_RTP_TURN_SECRET` is a fatal startup error, for the same reason as the control secret. |
| `SIPHON_RTP_TURN_MAX_ALLOCATIONS_PER_CREDENTIAL`, `SIPHON_RTP_TURN_MAX_ALLOCATIONS`, `SIPHON_RTP_TURN_MAX_ALLOCATIONS_PER_CLIENT`, `SIPHON_RTP_TURN_MAX_LIFETIME`, `SIPHON_RTP_TURN_MAX_BYTES_PER_ALLOCATION` | The TURN quotas and lifetime cap, each equivalent to its `--turn-max-*` flag and `turn_max_*` key, which win if given. A value that is not a whole number, or `0`, is a fatal startup error. |
| `SIPHON_RTP_HEP_COLLECTOR` (+ optional `SIPHON_RTP_HEP_AGENT_ID`) | Export relayed RTCP as HEP3 to a Homer / VoIPmonitor collector, as `host:port`. The host is a DNS name or an IP literal (IPv6 in brackets). Unset or empty leaves export off. A value that is not a usable `host:port`, or an agent id that is not a number, **fails the start**. A well-formed collector that does not resolve or connect yet does not: the engine starts, logs it once at `error`, and retries every 10 s until export begins. The name is resolved once, when the export connects. |
| `SIPHON_RTP_DATA_CHANNEL_MAX_MESSAGE_SIZE`, `SIPHON_RTP_DATA_CHANNEL_MAX_MESSAGES_PER_SECOND`, `SIPHON_RTP_DATA_CHANNEL_BURST`, `SIPHON_RTP_DATA_CHANNEL_LIVENESS_TIMEOUT_SECS` | The four data channel settings as whole numbers (equivalent to `--data-channel-max-message-size`, `--data-channel-max-messages-per-second`, `--data-channel-burst`, `--data-channel-liveness-timeout-secs` and their config keys, which win if given). A value that is not a number, zero, or out of range is a fatal startup error. |
| `RUST_LOG` | `tracing` env-filter directive (e.g. `info,siphon_rtp_engine=debug`). Wins over the config file's `log_filter`. Used verbatim: set it and the built-in default below no longer applies. |

## The config file

Everything the CLI can set, the file can set too (`--config /etc/siphon-rtp/config.yaml`). Keys
mirror the long flags (`--relay-bind-ip` becomes `relay_bind_ip`). Precedence, highest wins:

1. an explicit CLI flag (something you actually typed),
2. the config file,
3. the built-in default.

Unknown or mistyped keys are a hard parse error, not a silently ignored line. A fully documented
sample ships in the repo as
[`crates/siphon-rtp-engine/config.example.yaml`](https://github.com/siphon-project/siphon-rtp/blob/main/crates/siphon-rtp-engine/config.example.yaml).

The parser follows the file extension. YAML is the format; a `.toml` file (the format before this one,
same keys) is still read, with a deprecation warning at startup naming the file and the `.yaml` path to
move it to. Named interfaces are a YAML list under `interface:` (a TOML `[[interface]]` table array).

```yaml
# /etc/siphon-rtp/config.yaml
control: "192.0.2.10:8080"
ng: "192.0.2.10:22222"
relay_bind_ip: "198.51.100.10"
port_min: 30000
port_max: 40000
metrics_addr: "192.0.2.10:9090"
node_id: "rtp-1"
max_sessions: 4000
log_filter: "info"
```

## Production posture

The defaults are safe for a lab, not useful for production: the control plane binds loopback and,
more importantly, so do the media sockets. A production node looks like this (192.0.2.0/24 as the
management network, 198.51.100.10 as the routable media address):

```sh
export SIPHON_RTP_CONTROL_SECRET="<shared secret>"
siphon-rtp \
  --control 192.0.2.10:8080 \
  --relay-bind-ip 198.51.100.10 \
  --port-min 30000 --port-max 40000 \
  --metrics-addr 192.0.2.10:9090 \
  --node-id rtp-1 \
  --max-sessions 4000
```

Why each of these:

- **`--relay-bind-ip`** is the switch from lab to production. Media endpoints bind this IP and the
  rewritten SDP advertises it (RFC 3264 offer/answer), so real peers can reach the relay. Leave it
  unset and everything still works, but only against loopback peers.
- **`--advertise-ip`** covers the host whose reachable address is not a local one — a cloud host
  behind 1:1 NAT (e.g. an AWS Elastic IP). Bind the private/routable local IP with `--relay-bind-ip`
  (the XDP fast path needs a real local IPv4), and advertise the public IP here; the rewritten SDP
  hands peers the public address while the socket keeps binding private, same port. It is emit-only:
  the source gate and the symmetric-RTP latch still key on the real remote/bound addresses. For a
  host that fronts two networks (a private core side and a public access side), define named
  `[[interface]]` entries in the config file instead and let the control `direction` pair pick the
  interface per leg — the single `--advertise-ip` is the one-interface shorthand.
- **`--port-min` / `--port-max`** pins media to a firewallable UDP window. Size it for your
  concurrency: up to 4 ports per call (RTP + RTCP on each leg), 2 with rtcp-mux (RFC 5761). A pool
  of 30000-40000 comfortably covers ~2,500 calls at the worst case. A deterministic range is also
  the prerequisite for warm-standby HA takeover
  ([Scaling, clustering & HA](scaling-and-ha.md#warm-standby-ha)).
- **`--media-dscp`** is what makes the network treat the media as voice. It defaults to `EF`
  (DSCP 46, RFC 3246 — RFC 4594 §4.1 assigns it the Telephony service class), which is the TOS byte
  184 you already set as `tos_audio` in Asterisk or `tos` in rtpengine, so a node that configures
  nothing still marks correctly. Set it to `BE` only where something upstream marks for you — that
  leaves the TOS byte untouched rather than writing an explicit zero over an existing marking. Note
  that marking is a *request*: an access network that does not trust or honour DSCP will bleach it
  at its edge, and marking alone does not create capacity. It is the media plane only; the control,
  metrics, HEP and WS-bridge sockets are never marked.
- **`--metrics-addr`** on the management interface, never the public one. It serves the readiness
  probe your dispatcher and orchestrator need.
- **Control listeners stay on a trusted network.** Set `SIPHON_RTP_CONTROL_SECRET` for the JSON
  front-end. The NG front-end (`--ng`) is unauthenticated by design, exactly like rtpengine's, so
  it belongs on a private control VLAN or loopback only.
- **`--node-id` / `--max-sessions`** give the SIP dispatcher a stable identity and a capacity
  figure to rank nodes by (`load` / `node_info`).
- Add the `--turn-*` listeners only if you terminate WebRTC and need TURN
  (see the [WebRTC cookbook](cookbook/webrtc.md)).

A minimal systemd unit:

```ini
[Unit]
Description=siphon-rtp media engine
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=/usr/local/bin/siphon-rtp --config /etc/siphon-rtp/config.yaml
Environment=RUST_LOG=info
# secrets.env (mode 0600) carries SIPHON_RTP_CONTROL_SECRET and the TURN/HEP variables.
EnvironmentFile=/etc/siphon-rtp/secrets.env
Restart=on-failure
# SIGTERM triggers the bounded drain; give it slightly more than --shutdown-grace-secs.
TimeoutStopSec=30
User=siphon-rtp
AmbientCapabilities=
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
```

No capabilities are needed: the UDP datapath is plain sockets on unprivileged ports.

## TURNS on 443 behind a TLS proxy

Browsers behind a restrictive firewall only reach `turns:` on port 443. The usual shape is a TLS
proxy on 443 that selects the backend by SNI (a per-node TURN name), terminates TLS, and forwards the
plain TCP stream to this node's `--turn-tcp` listener. Without help every client would look like the
proxy: one allocation 5-tuple, one nonce binding, one bucket for every per-client limit. The proxy
therefore writes a PROXY protocol header (v1 or v2) in front of each connection, and this server
takes the client address from it.

```
browser --TLS--> proxy :443 (SNI turn-a.example.com) --TCP + PROXY v2--> siphon-rtp --turn-tcp 10.0.0.5:3478
                                                                         --UDP--> peers (this node's own media)
```

```
siphon-rtp --turn-realm turn.example.com --turn-secret-file /run/secrets/siphon-rtp-turn \
           --turn-tcp 10.0.0.5:3478 --turn-proxy-protocol-from 10.0.0.0/28
```

No `--turn-udp` is needed: the client leg is TCP, the relay leg to the node's media is UDP (RFC 8656),
and the default `--turn-peers own-media` limits it to this node's live media ports. A generic proxy
stanza, with HAProxy as the example (any proxy that can send PROXY protocol v2 does the same):

```
frontend turns
    bind :443
    mode tcp
    tcp-request inspect-delay 5s
    tcp-request content accept if { req.ssl_hello_type 1 }
    use_backend siphon_rtp_turn if { req.ssl_sni -i turn-a.example.com }

backend siphon_rtp_turn
    mode tcp
    server node-a 10.0.0.5:3478 send-proxy-v2
```

Rules the server enforces:

- **Only the proxy's networks may send a header.** `--turn-proxy-protocol-from` lists them, as tightly
  as you can (a `/0` block is refused). A connection from inside them must open with a valid header
  within 5 seconds, or it is closed and counted under `reason="proxy_protocol"`. A connection from
  anywhere else is served as before and is never parsed for a header, so a client cannot choose the
  address it is accounted under by sending one. Do not expose the `--turn-tcp` port to the internet
  and list the proxy's networks too: bind it on the private network the proxy reaches.
- **The same applies to `--turn-tls`**, where the header comes before the TLS handshake (the proxy
  forwards the encrypted stream and prefixes it). For 443 with TLS terminated at the proxy, use
  `--turn-tcp` and keep the certificate on the proxy.
- At most 1024 connections from the proxy's networks may be waiting for their header at once;
  further ones are closed at once and counted `proxy_protocol`.
- A PROXY v2 `LOCAL` command (the proxy's own health check) is accepted and uses the real connection
  address. Only TCP over IPv4 or IPv6 is accepted as a carried address: `UNSPEC`, UNIX sockets and
  datagram transports are refused. TLVs are skipped.
- Logs carry the carried client address; credentials never.

## docker-compose profiles

The repo's `docker-compose.yml` carries two profiles:

```sh
docker compose --profile dev up --build     # shell image + veth pair, BPF caps granted
docker compose --profile prod up --build    # distroless, host networking
```

- **dev** builds the `runtime-dev` image (adds `iproute2` and an entrypoint that mounts bpffs and
  creates a `siphon0`/`siphon-peer` veth pair) and grants `NET_ADMIN`/`BPF`/`SYS_ADMIN` plus
  unlimited memlock. Those caps are what running the separate `siphon-rtp-xdp-daemon` needs; the
  default image ships the UDP `siphon-rtp` build, which does not use them.
- **prod** runs the distroless `runtime` image with `network_mode: host` and requires
  `SIPHON_RTP_TURN_REALM` / `SIPHON_RTP_TURN_SECRET` to be set (it refuses to start with them
  unset; the dev profile has insecure defaults). It starts the TURN listeners on 3478.

Two honest caveats:

1. The `CARGO_FEATURES` build arg only toggles `amr` (leave it empty or set it to `amr`). **XDP is a
   separate binary (`siphon-rtp-xdp-daemon`), never a Cargo feature** — there is no `xdp` feature, and
   passing one fails the build. Both profiles run the UDP datapath ([Datapath](datapath.md)).
2. The compose commands do not pass `--relay-bind-ip`, so relayed media stays on loopback. For
   real peers, append `--relay-bind-ip <host IP>` (and a `--port-min`/`--port-max` window) to the
   `command:` list, which is trivial under host networking in the prod profile.

## Operations runbook

### Graceful drain and rolling upgrades

Two mechanisms, used in sequence:

1. **The `drain` control verb** (native JSON and NG; `undrain` reverses it). A draining node
   refuses the session-creating verbs, `offer`, `conference_join` and `conference_offer`, with
   `"node is draining; not accepting new sessions"`. Everything else keeps working: `answer` for
   calls already in setup, `delete`, `query`, media control on live calls, and the census verbs.
   `/readyz` flips to `503` and the `siphon_rtp_draining` gauge goes to `1`, so dispatchers and
   orchestrators stop routing to it without being told twice.
2. **SIGTERM / SIGINT.** The daemon immediately stops accepting new control connections, then
   waits up to `--shutdown-grace-secs` (default 25) for the live session count to reach zero
   before exiting. Sessions still live when the grace elapses are torn down abruptly (and logged).

A rolling upgrade is therefore:

```text
1. send `drain`                      # readyz -> 503, no new sessions
2. watch siphon_rtp_sessions -> 0    # existing calls run to completion
3. SIGTERM                           # bounded tail for stragglers
4. replace the binary / image, start # a fresh process starts undrained
```

In Kubernetes: probes on `/healthz` and `/readyz`, a `preStop` hook that issues `drain` and waits,
and `terminationGracePeriodSeconds` comfortably above `--shutdown-grace-secs`.

### Health probes

Served on `--metrics-addr`:

- **Liveness: `GET /healthz`** answers `200` for as long as the process is alive. It does *not*
  flip during drain; a liveness probe that failed mid-drain would make the orchestrator kill the
  node before it finished draining.
- **Readiness: `GET /readyz`** answers `200` normally and `503` while draining, so load balancers
  and Kubernetes pull the node from rotation the moment you issue `drain`.

Kubernetes probes these over HTTP itself. A plain container runtime runs a command *inside* the
container, and the runtime image is distroless: there is no shell, `curl` or `wget` to run. The
engine binary carries the probe instead. `--healthcheck <ADDR>` asks `GET /healthz` on a running
engine and exits `0` on a `200`, `1` on anything else (refused, no answer within 2 s, another
status), with the reason on stderr. It reads no configuration and binds nothing.

```yaml
services:
  siphon-rtp:
    command: ["--control", "0.0.0.0:8080", "--metrics-addr", "127.0.0.1:9464"]
    healthcheck:
      test: ["CMD", "/usr/local/bin/siphon-rtp", "--healthcheck", "127.0.0.1:9464"]
      interval: 10s
      timeout: 5s
      retries: 3
```

It probes liveness on purpose. A health check wired to `/readyz` would mark a draining node
unhealthy, and a runtime that restarts unhealthy containers would then cut its remaining calls.

### Media-timeout reaping

A call that stops receiving media is dead signalling-wise sooner or later, but the engine does not
wait for the proxy to notice: after `--media-timeout-secs` (default 30) with no *accepted* media,
a call that was carrying media is reaped and the owning controller receives a `media_timeout` event
on the control channel. "Accepted" is measured after the source gate, so an attacker spraying packets
at a media port cannot keep a dead call alive (see
[Security & NAT design](security-and-nat.md), layer 6). Conference participants are reaped on the
same sweep and empty rooms are torn down. Two other states get ceilings of their own — a **held**
call and one still in **setup** — because their silence means something different; both are below.

**A held call is not a dead one.** Hold, park and queue are exactly the states in which both parties
legitimately stop sending, and RFC 3264 §8.4 says so explicitly — the party placing a call on hold
*"MAY send media (e.g., music on hold) or MAY send nothing"*, and its peer answers `recvonly` and
correctly sends nothing back. At the packet layer that is indistinguishable from a dead path; only
the SDP tells them apart. So the engine reads the direction attribute (RFC 4566 §6: `a=sendrecv` /
`a=sendonly` / `a=recvonly` / `a=inactive`, media-level winning over session-level) on every offer,
answer and `reoffer`, and a call where either party has taken the stream off `sendrecv` is measured
against `--held-media-timeout-secs` (default 7200) instead. Taking the call off hold re-arms the
short timer. The `media_timeout` event's `reason` says which rule fired — `no_media`,
`held_too_long` or `setup_timeout` — so a controller can tell "the path died" from "nobody came back
to it" from "nothing ever arrived". A held call that *does* carry music-on-hold refreshes its own
ceiling like any other media.

A conference seat that joined `recvonly` or `inactive` (a listen-only webinar attendee) is treated
the same way on the same sweep.

**A call that is still ringing is not a dead one either.** A controller anchors media when it builds
the offer, *before* it dials, so a call nobody has answered yet has no media by definition — its
silence is not a path that failed, it is a path that has not been asked for. Judged by
`--media-timeout-secs` the anchor's budget races the controller's own ring budget and, with both at
their defaults, wins it: the anchor was created a fraction of a second before the ring deadline was
armed, so a call that merely rang out ends as a media fault and the controller's ring-timeout path —
which is where the failure response and the route-failure hook live — never runs.

So a call anchored by `offer` that has carried **no** accepted packet at all is measured against
`--setup-timeout-secs` (default 300, `0` = never) and reported as `reason: setup_timeout`: a call
that never connected, not one that died. The first accepted packet on any leg moves it onto the
dead-path rule for the rest of its life, so a mid-call failure is still reaped at
`--media-timeout-secs` exactly as before. `answer_local` gets no setup phase — that command *is* the
answer, so media is due one round trip later — and neither does a call restored from an HA
checkpoint, which was answered on the node that checkpointed it. This is the same split rtpengine
makes between its `timeout` and its `silent-timeout`.

Raising `--media-timeout-secs` globally is **not** the way to support hold or ringing: it would stop
the engine cleaning up a genuinely dead path in reasonable time, which is the whole reason the reaper
exists.

### Control-plane protection

- **Rate limiting.** Each control connection gets a token bucket of `--max-control-rps`
  requests/second (default 5000, `0` disables). A breaching request is answered
  `Error { "rate limit exceeded" }` before any work is done, counted in
  `siphon_rtp_control_rate_limited_total`, and logged as one warning per connection per second.
  SIPhon drives an engine over a single connection and spends three requests on a basic anchored
  call (`offer`, `answer`, `delete`), more with re-INVITEs, hold or playback, so the cap bounds a
  whole node's call rate: the default carries ~1600 basic anchored calls a second. A node that
  needs more raises it; a flood held at the cap costs under one core of control work and cannot
  probe authentication.
- **Authentication.** With `SIPHON_RTP_CONTROL_SECRET` set, a JSON-over-TCP connection must send
  the `authenticate` verb with the matching token before anything else is honoured (the comparison
  is constant-time). The NG/bencode front-end has no authentication, matching rtpengine, so treat
  `--ng` as trusted-network-only.
- **Ownership.** A call is private to the control connection that created it. Another connection
  cannot query, delete, checkpoint or otherwise touch it (it sees `unknown call`), so a
  compromised or misbehaving second controller cannot enumerate calls. A call anchored under a
  scope is shared on purpose with every client that names the scope; see the next section.

### Multi-node TURNS

A deployment that publishes one TURNS name resolving to every node lets a browser's TURN allocation land on a node that is not the one holding its call's media. The default `own-media` peer policy relays only to this node's own media, so that allocation would be refused with 403 (RFC 8656 §9.2, §11.2). Give each node the other nodes' media:

```yaml
turn_peers: "own-media"
port_min: 30000
port_max: 40000
# Two other nodes, on the media range this node uses too, and one with its own range.
turn_cluster_peers: ["198.51.100.20", "198.51.100.21:30000-40000", "[2001:db8::22]:30000-40000"]
```

The same on the command line: `--turn-cluster-peers 198.51.100.20,198.51.100.21:30000-40000`, or `SIPHON_RTP_TURN_CLUSTER_PEERS=198.51.100.20,198.51.100.21:30000-40000`. A config shared by every node may list the node's own address too; that is harmless.

The list must match the addresses the browsers' ICE candidates actually target, that is each node's advertised media address (`advertise_ip` or the interface's advertised address). The relay reaches a peer on whatever address the entry names, so if the media legs advertise the VPC or private addresses, list those and not the public ones.

Security note: every relayed packet, both directions, is checked against the entry's address **and** its port range, so listing a host never opens its other ports, and a channel toward a listed address never takes the kernel fast path. A packet outside is dropped and counted `siphon_rtp_turn_refused_total{reason="peer_denied"}`; relayed traffic is counted `siphon_rtp_turn_cluster_relayed_packets_total{direction}`. The list is read once at startup and never learned from a client. See [security-and-nat.md](security-and-nat.md), section 11.2 (R3).

### Binding a TURN credential to its call

Under the default `own-media` peer policy a valid TURN credential reaches every live media endpoint of the node, and a browser holds its credential by construction, so a credential handed out for call A can relay into call B's media ports (RFC 8656 §21). A controller closes that with two steps, per call:

1. Send `turn_tag: "<tag>"` in the `profile` of the call's `offer` and `answer` (1 to 64 bytes of `[A-Za-z0-9._~-]`, one tag per live call; `reoffer`, `answer_local`, `offer_local` and `offer_far` take it too). A tag another live call holds is refused with `turn-tag-in-use`, a malformed one with `turn-tag-invalid`.
2. Mint the browser's coturn REST credential with the id `tag.<tag>`, at any time (a browser allocates before it offers, so there is no need to wait for the call):

```
username = <unix-expiry>:tag.<tag>        e.g. 1800000000:tag.call-7f9a2b1c
password = base64(HMAC-SHA1(turn_secret, username))
```

An allocation made with that credential is call-bound for life and reaches **the call that registers the tag, and no other**, in both directions: nothing until the call registers it, that call's media endpoints while it lives, and nothing again once it has ended. The id is part of the HMAC input, so a client cannot swap it for another call's tag, and allocating early does not escape the binding. Only the `tag.` prefix binds: a credential with any other id (a node name, none) keeps the node-wide own-media behaviour, which is the compatibility path for a controller that has not adopted `turn_tag`.

A tag is single-use: when the call ends, its tag stays taken for `--turn-tag-retention` (config `turn_tag_retention`, env `SIPHON_RTP_TURN_TAG_RETENTION`; seconds or `<n>s|m|h|d`, default 24 h, zero or nonsense refuses the start), and no call under another call-id can claim it. Set it at least as long as the longest credential lifetime you mint, so no credential outlives the window it protects. Reusing a tag for a different call inside the window is refused with `turn-tag-in-use`; use a fresh tag per call.

`siphon_rtp_turn_allocations_total{binding="call"}` against `{binding="node"}` shows how many allocations took each path: a deployment that has adopted the field sees the `node` series stop moving. A call bound to a tag cannot be checkpointed for HA (`checkpoint` answers `turn-tag-unsupported`), and a call controlled over the NG/bencode front-end has no such key. See [Security and NAT](security-and-nat.md#turn-bound-to-one-call).

### Sharing one engine between functions

One engine can anchor media for several network functions, including several that sit on the
same call. Without any configuration it cannot: SIP proxies keep the `Call-ID`, so a P-CSCF and
the BGCF behind it both name their engine call by the same id, the engine holds one call per id,
and the second function is answered `unknown call`. That forces an engine per function.

A **scope** lifts it. Each function puts its own name on the control frames it sends, and the
engine keys the call by `(scope, call_id)`
([control reference](control/json.md#call-scope)). There is nothing to configure on the engine;
the scope is chosen in the controller.

Take a breakout call in an IMS core, UE to P-CSCF to BGCF to trunk, on one engine:

```text
   UE ----------- [ anchor "pcscf" ] ----------- [ anchor "bgcf" ] ----------- trunk
                     ports A / B                    ports C / D

   control frames, all with call_id 7f9a2b1c@198.51.100.20:
     P-CSCF   {"scope": "pcscf", "command": "offer",  ...}   -> port B toward the core
     BGCF     {"scope": "bgcf",  "command": "offer",  ...}   -> port D toward the trunk
     BGCF     {"scope": "bgcf",  "command": "answer", ...}   -> port C toward the P-CSCF's anchor
     P-CSCF   {"scope": "pcscf", "command": "answer", ...}   -> port A toward the UE
```

Media crosses the engine twice, once per anchor, exactly as it would cross two engines. The two
calls share nothing but the id: each has its own ports, its own timers and its own events, and a
`delete` from the BGCF leaves the P-CSCF's anchor relaying.

How to choose scopes:

- **One scope per function.** `pcscf`, `bgcf`, `mrf`, `atcf`. Every instance of a function uses
  the same one.
- **Instances of one function share theirs.** With two P-CSCF instances on one engine, an on-net
  call can enter at one and leave at the other. Both use `pcscf`, so the `offer` from the
  originating instance and the `answer` from the terminating instance meet in one call with two
  legs, as they do on a single instance. Giving each instance its own scope would split that
  call in two.
- **A function that anchors once per call needs no more than that.** A second scope per
  direction (`pcscf-orig`, `pcscf-term`) is only for a controller that really sends two
  offer/answer pairs for one `Call-ID`, and then media crosses the engine once more.
- **Keep `controller_id` per instance.** The scope says which function a call belongs to; the
  controller id says which process created it, and still decides the quota, the `list` result
  and where the call's own events go.

What to know before turning it on:

- Every engine in the pool has to list `scope` in `node_info` `features`. An engine without it
  ignores the key and reads every frame as unscoped, which puts the functions back in one call.
- A scope is not an access boundary. Any controller that holds the control secret can name any
  scope. Functions that must not reach each other's calls belong on separate engines.
- A call's events (`media_timeout`, `call_summary`, `dtmf` and the rest) go to the instance
  that sent the `offer`. With two instances sharing a scope, the answering instance does not
  receive them; only a `play_finished` follows the instance that sent the `play_media`.
- `siphon_rtp_scoped_offers_total` counts the calls anchored under a scope. Scope names are not
  a metric label.
- The NG front end has no scope: every NG client addresses the unscoped call.

### Metrics and alerting

Scrape `GET /metrics` (Prometheus text exposition). The full series list, RTCP quality reporting
and the G.107 MOS pipeline are documented in
[Observability & call quality](observability.md). The operationally load-bearing alerts:

| Signal | Alert when | Why |
|---|---|---|
| `siphon_rtp_jemalloc_allocated_bytes` | `rate(...[30m]) > 0` while `siphon_rtp_sessions` is flat | A real leak. Gate on jemalloc `allocated`, not RSS (jemalloc retains freed pages). |
| `siphon_rtp_control_errors_total` | sustained rate > 0 | The proxy and the engine disagree about something; read the engine log. |
| `siphon_rtp_control_rate_limited_total` | any increase | Either a misbehaving controller or a flood at the control port. |
| `siphon_rtp_load_permille` | approaching 1000 | Node saturated by sessions or CPU; the dispatcher should already be steering away. |
| `siphon_rtp_draining` | `1` outside a planned upgrade | Someone (or some automation) drained the node. |

### Logs

Structured `tracing` output to stdout/journald. Filter with `RUST_LOG`
(e.g. `RUST_LOG=info,siphon_rtp_engine=debug`); the config file's `log_filter` applies only when
the environment sets nothing. With neither set the built-in default is `info` plus
`rtc_dtls::handshake::handshake_message_client_hello=error` and
`rtc_dtls::handshake::handshake_message_server_hello=error`: a DTLS-1.3-capable browser offers TLS 1.3
extensions (`supported_versions`, `psk_key_exchange_modes`, `key_share`) that the DTLS 1.2 handshake
correctly ignores (RFC 5246 section 7.4.1.4, RFC 8446 section 4.1.2), and the DTLS library logs each as
a warning. An explicit `RUST_LOG` or `log_filter` replaces that default, so add the same two directives
to it (for example `info,rtc_dtls::handshake::handshake_message_client_hello=error,rtc_dtls::handshake::handshake_message_server_hello=error`)
to keep them quiet, or drop them to see the warnings.
