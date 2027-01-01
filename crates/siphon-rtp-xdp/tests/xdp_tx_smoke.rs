//! Live veth `XDP_TX` smoke for the in-kernel `action::FORWARD` relay.
//!
//! Creates a veth pair, attaches the classifier to one side in SKB (generic) mode, installs a
//! `FORWARD` `FLOWS` entry, injects a matching RTP/UDP datagram on the peer, and captures the frame
//! the program `XDP_TX`s back — asserting the full L2/L3/L4 rewrite and that both checksums validate
//! at the receiver (RFC 1071 / RFC 768). This is the on-wire counterpart to the host proptest that
//! pins the incremental checksum math.
//!
//! It also exercises the **Stage 3a per-flow feedback** on the wire: after the relay it reads back the
//! per-flow `FLOW_STATS` (asserting `packets_in`/`packets_out`/`bytes_*` counted the datagram and the
//! kernel stamped `last_seen_ns` for `last_activity`) and the learned latch in the `FLOWS` value
//! (asserting the kernel wrote the peer's source back — the `symmetric` latch policy, RFC 3550 §8).
//!
//! The **superseded-port bar** is exercised live as well (`xdp_superseded_bar_*`): a flow barring one
//! source transport, with its deadline from the loader's own computation
//! (`superseded_bar_deadline_ns`), must drop that transport while the bar stands, relay any other
//! source, and hear the barred one again once the kernel clock passes the deadline
//! (docs/security-and-nat.md §4 layer 3).
//!
//! It **self-skips** (logs + returns Ok) only when the environment lacks the privilege or kernel
//! support to run it at all: `CAP_NET_ADMIN` / veth creation, `CAP_BPF` for the program load, or
//! generic-XDP attach. So `cargo test` stays green on an unprivileged box. A program that the kernel
//! refuses to load for any other reason (a verifier rejection) is a **failure** carrying the
//! verifier output, and so is a relayed frame that never shows up: a skip there would let a
//! classifier that cannot load pass CI. Run as root on a kernel-capable box, it runs for real.
//!
//! Only RFC 5737 / TEST-NET documentation addresses are used (no real subscriber data).

use std::fs;
use std::io;
use std::mem;
use std::net::Ipv4Addr;
use std::os::fd::RawFd;
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use siphon_rtp_datapath::Dscp;
use siphon_rtp_ebpf_common::{action, latch, latch_state, source, FlowAction, FlowKey};
use siphon_rtp_xdp::headers::{self, FrameAddrs, ETH_HDR_LEN, IPV4_HDR_LEN, UDP_HDR_LEN};
use siphon_rtp_xdp::{superseded_bar_deadline_ns, AttachMode, Loader, XdpError};

// veth pair + addressing (documentation ranges only).
const VETH_ENGINE: &str = "sxveth0"; // classifier attaches here (the "engine" NIC)
const VETH_PEER: &str = "sxveth1"; // we inject on / capture from here
const ENGINE_IP: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 1); // sxveth0 local address + relay src
const NEXT_HOP_IP: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 2); // rewritten destination (static neigh)
const CALLER_IP: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 10); // the injected datagram's source

/// Set (to anything) to turn every skip into a failure: the privileged CI run must really run.
const REQUIRE_LIVE_VARIABLE: &str = "SIPHON_RTP_XDP_SMOKE_REQUIRE_LIVE";

// bpf(2) constants (uapi/linux/bpf.h), absent from libc.
const BPF_MAP_CREATE: libc::c_long = 0;
const BPF_MAP_TYPE_ARRAY: u32 = 2;

const ENGINE_PORT: u16 = 30000; // the FLOWS key port (where the caller's media lands)
const OUT_DST_PORT: u16 = 7000; // rewritten destination port
const OUT_SRC_PORT: u16 = 40000; // rewritten (engine egress) source port
const CALLER_PORT: u16 = 5000;

/// A minimal RTP media payload (V=2, PT=0 PCMU, SSRC 0x11223344) + a few sample bytes.
const RTP_PAYLOAD: [u8; 16] = [
    0x80, 0x00, 0x00, 0x2A, 0x00, 0x00, 0x01, 0x00, 0x11, 0x22, 0x33, 0x44, 0xDE, 0xAD, 0xBE, 0xEF,
];

/// Both cases use the one veth pair, so they must not overlap when the harness runs them in parallel.
static VETH_LOCK: Mutex<()> = Mutex::new(());

#[test]
fn xdp_tx_forward_rewrites_and_relays_on_veth() {
    match run_smoke() {
        Ok(SmokeOutcome::Ran) => {} // asserted inside
        // CI runs this as root and sets the variable, so an environment that cannot run the smoke
        // fails the job instead of passing it without having loaded anything.
        Ok(SmokeOutcome::Skipped(reason)) if std::env::var_os(REQUIRE_LIVE_VARIABLE).is_some() => {
            panic!("veth XDP_TX smoke skipped but {REQUIRE_LIVE_VARIABLE} is set: {reason}");
        }
        Ok(SmokeOutcome::Skipped(reason)) => {
            eprintln!("skipping veth XDP_TX smoke: {reason}");
        }
        Err(error) => panic!("veth XDP_TX smoke failed: {error}"),
    }
}

enum SmokeOutcome {
    Ran,
    Skipped(String),
}

/// The veth pair, its attached classifier and the capture socket on the peer side.
struct Fixture {
    _guard: VethGuard,
    engine_mac: [u8; 6],
    peer_mac: [u8; 6],
    loader: Loader,
    capture: PacketSocket,
}

/// Bring up the pair and attach the classifier. `Ok(Err(reason))` is the skip case (unprivileged, no
/// veth, no generic XDP); `Err` is a failure that is not an environment limit.
fn bring_up() -> Result<Result<Fixture, String>, String> {
    // Fresh start: remove any stale pair from a previous aborted run (ignore failure).
    let _ = run_ip(&["link", "del", VETH_ENGINE]);

    // Create the veth pair. Failure here is the unprivileged / unsupported case → skip.
    if run_ip(&[
        "link",
        "add",
        VETH_ENGINE,
        "type",
        "veth",
        "peer",
        "name",
        VETH_PEER,
    ])
    .is_err()
    {
        return Ok(Err(
            "cannot create a veth pair (no CAP_NET_ADMIN?)".to_string()
        ));
    }
    // Everything from here tears the pair down on the way out.
    let guard = VethGuard;

    for args in [
        vec!["link", "set", VETH_ENGINE, "up"],
        vec!["link", "set", VETH_PEER, "up"],
        vec!["addr", "add", "203.0.113.1/24", "dev", VETH_ENGINE],
    ] {
        if run_ip(&args).is_err() {
            return Ok(Err(format!("`ip {}` failed", args.join(" "))));
        }
    }

    // `bpf_fib_lookup` refuses a lookup on an interface that does not forward
    // (`BPF_FIB_LKUP_RET_FWD_DISABLED`), and the kernel default is off. The relay is a forwarding
    // hop, so enable it on the engine veth only (it is deleted with the pair), whatever the host's
    // global `ip_forward` is. An unwritable /proc/sys is an environment limit, not a failure.
    if fs::write(
        format!("/proc/sys/net/ipv4/conf/{VETH_ENGINE}/forwarding"),
        b"1",
    )
    .is_err()
    {
        return Ok(Err("cannot enable IPv4 forwarding on the veth".to_string()));
    }

    // Let udev finish renaming and addressing the new links before anything reads them (best effort:
    // absent on a minimal host).
    let _ = Command::new("udevadm").arg("settle").status();

    let engine_mac = read_mac(VETH_ENGINE)?;
    let peer_mac = read_mac(VETH_PEER)?;

    // Static neighbour so the FIB lookup for the rewritten destination resolves to the peer MAC
    // (no ARP needed) → the program takes the resolved XDP_TX path, not the userspace fallback.
    if add_static_neighbour(&peer_mac).is_err() {
        return Ok(Err("cannot add a static neighbour".to_string()));
    }

    // `CAP_NET_ADMIN` (veth) does not imply BPF privilege. Probe it directly: the rendered load error
    // carries no errno, and `EACCES` there can equally be a verifier rejection, so it is never
    // read as "no privilege".
    match probe_bpf_privilege() {
        Ok(()) => {}
        Err(libc::EPERM) => {
            return Ok(Err(
                "no BPF privilege (bpf(BPF_MAP_CREATE) returned EPERM)".to_string()
            ));
        }
        Err(errno) => return Err(format!("bpf(BPF_MAP_CREATE) probe failed: errno {errno}")),
    }

    // Attach the classifier to the engine side in SKB mode. Failure → skip (no generic XDP).
    let loader = match Loader::load(VETH_ENGINE, AttachMode::Skb, Dscp::DEFAULT) {
        Ok(loader) => loader,
        // With BPF privilege proven above, any load failure (BPF_PROG_LOAD, a verifier rejection)
        // is a real defect.
        Err(error @ XdpError::Load(_)) => {
            return Err(format!("the kernel rejected the XDP program: {error}"));
        }
        // No generic-XDP support on this interface / kernel.
        Err(error) => {
            return Ok(Err(format!("cannot attach XDP: {error}")));
        }
    };

    let capture = PacketSocket::open(if_nametoindex(VETH_PEER)?)?;
    capture.set_recv_timeout(Duration::from_secs(2))?;
    Ok(Ok(Fixture {
        _guard: guard,
        engine_mac,
        peer_mac,
        loader,
        capture,
    }))
}

fn run_smoke() -> Result<SmokeOutcome, String> {
    let _serial = VETH_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Fixture {
        _guard,
        mut loader,
        capture,
        ..
    } = match bring_up()? {
        Ok(fixture) => fixture,
        Err(reason) => return Ok(SmokeOutcome::Skipped(reason)),
    };

    // Install the FORWARD flow. The key mirrors what the kernel computes from the packet (the
    // native-order destination transport), so it uses `from_ne_bytes` of the network-order bytes.
    let key = FlowKey {
        local_ipv4: u32::from_ne_bytes(ENGINE_IP.octets()),
        local_port: u16::from_ne_bytes(ENGINE_PORT.to_be_bytes()),
        _pad: 0,
    };
    let flow = FlowAction {
        kind: action::FORWARD,
        // Symmetric latch: the kernel learns the peer's real source (RFC 3550 §8) so we can assert the
        // Stage 3a latch readback, while still forwarding to the configured destination below (the
        // relay never forwards to a flow's own ingress latch) — so the rewrite assertions are unchanged.
        latch_policy: latch::SYMMETRIC,
        source_kind: source::ANY,
        source_prefix: 0,
        source_ipv4: 0,
        // Address fields are host-order values (`from_be_bytes`), matching the loader's encoding.
        out_ipv4: u32::from_be_bytes(NEXT_HOP_IP.octets()),
        out_local_ipv4: u32::from_be_bytes(ENGINE_IP.octets()),
        // Port fields are network-order (`to_be`), matching the loader's encoding.
        out_port: OUT_DST_PORT.to_be(),
        out_src_port: OUT_SRC_PORT.to_be(),
        latched_ipv4: 0,
        latched_ssrc: 0,
        latched_port: 0,
        latch_valid: 0,
        ice: 0,
        redirect_queue: 0,
        rtcp_to_userspace: 0,
        reserved: [0; 3],
        superseded_until_ns: 0,
        ice_pending_ipv4: 0,
        ice_pending_port: 0,
        ice_pending_budget: 0,
        ice_track_streams: 0,
    };
    loader
        .set_flow(key, flow)
        .map_err(|error| format!("set_flow: {error}"))?;

    // Attaching the program (or a network manager on the host) can flush the entry added above: on a
    // hosted runner it was gone by the time the datagram arrived, the lookup found no neighbour and
    // the relay fell back to userspace. Check it, and re-add it right before the inject, so the
    // smoke exercises the resolved path whatever happened in between. A real neighbour comes from
    // ARP, so this is a test-environment concern only.
    // Hosts running udev apply a name-derived MAC to a new veth asynchronously, so the addresses
    // read at creation can be stale. Read them again now, after the attach and the flow install,
    // which is what the frames below are built from and asserted against.
    let engine_mac = read_mac(VETH_ENGINE)?;
    let peer_mac = read_mac(VETH_PEER)?;
    let neighbour_flushed = !neighbour_present(&peer_mac);
    add_static_neighbour(&peer_mac).map_err(|error| format!("re-add the neighbour: {error}"))?;
    if !neighbour_present(&peer_mac) {
        return Err(format!(
            "the static neighbour is not present right before the inject\n{}",
            environment_report()
        ));
    }

    // Build the datagram the caller sends to the engine (valid checksums via the loader's builder).
    let inbound = FrameAddrs {
        dst_mac: engine_mac,
        src_mac: peer_mac,
        src_ip: CALLER_IP,
        dst_ip: ENGINE_IP,
        src_port: CALLER_PORT,
        dst_port: ENGINE_PORT,
        // An unmarked UA: the relay is what stamps the DSCP, so the inbound frame carries none.
        tos: 0x00,
    };
    let mut inbound_frame = vec![0u8; headers::TOTAL_HDR_LEN + RTP_PAYLOAD.len()];
    let inbound_len = headers::build_udp_frame(&inbound, &RTP_PAYLOAD, &mut inbound_frame)
        .ok_or("build inbound frame")?;

    // Inject: sending the frame out the peer delivers it to the engine's RX, where XDP runs.
    capture.send(&inbound_frame[..inbound_len], &engine_mac)?;

    // Capture the frame the program XDP_TXs back out the engine (arrives on the peer's RX). Filter
    // to the rewritten destination so we ignore our own outgoing copy and any stray traffic.
    let mut buffer = [0u8; 2048];
    let deadline = std::time::Instant::now() + Duration::from_secs(3);
    loop {
        if std::time::Instant::now() >= deadline {
            // The program loaded and attached, so a missing relayed frame is a regression.
            let stats = loader.flow_stats(key);
            return Err(format!(
                "no relayed frame observed after the program attached (per-flow stats: {stats:?}; \
                 the neighbour added before the attach was {} by the time of the inject)\n{}",
                if neighbour_flushed {
                    "GONE"
                } else {
                    "still present"
                },
                environment_report()
            ));
        }
        let received = match capture.recv(&mut buffer) {
            Ok(len) => len,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(error) => return Err(format!("recv: {error}")),
        };
        let frame = &buffer[..received];
        let Some(parsed) = headers::parse_udp_frame(frame) else {
            continue;
        };
        // Only the relayed (rewritten) frame is destined to the next hop.
        if parsed.dst_ip != NEXT_HOP_IP {
            continue;
        }
        // Our own outgoing copy of the injected frame is delivered to this socket too, and generic
        // XDP rewrites the buffer it shares with that copy in place: caught mid-rewrite it already
        // carries the next-hop address but still our (peer) source MAC. The relayed frame always
        // leaves with the engine NIC as its source, so a frame from the peer is not the relay yet.
        if frame.get(6..12) == Some(&peer_mac[..]) {
            continue;
        }

        // --- Assertions: the full L2/L3/L4 rewrite is correct. --------------------------------
        assert_eq!(
            parsed.src_ip, ENGINE_IP,
            "L3 source rewritten to the engine address"
        );
        assert_eq!(
            parsed.dst_ip, NEXT_HOP_IP,
            "L3 destination rewritten to the next hop"
        );
        assert_eq!(parsed.src_port, OUT_SRC_PORT, "L4 source port rewritten");
        assert_eq!(
            parsed.dst_port, OUT_DST_PORT,
            "L4 destination port rewritten"
        );

        // L2: source MAC is the engine NIC, destination MAC is the resolved next hop (peer).
        assert_eq!(
            &frame[0..6],
            &peer_mac[..],
            "destination MAC = resolved next hop"
        );
        assert_eq!(&frame[6..12], &engine_mac[..], "source MAC = egress NIC");

        // Payload is relayed byte-for-byte.
        assert_eq!(
            &frame[parsed.payload_offset..parsed.payload_offset + parsed.payload_len],
            &RTP_PAYLOAD[..],
            "RTP payload relayed unchanged",
        );

        // The in-kernel relay stamped the media DSCP (RFC 2474 §3) onto a frame that arrived
        // unmarked: EF (46, RFC 3246) << 2 == 0xB8, the same byte the userspace datapath sets. The
        // header-checksum assertion just below is what proves the incremental fixup went with it.
        assert_eq!(
            frame[ETH_HDR_LEN + 1],
            0xB8,
            "relayed frame marked EF by the in-kernel fast path",
        );

        // Both checksums validate at the receiver (RFC 1071 / RFC 768): re-summing the header (its
        // checksum field included) yields 0; the UDP segment yields 0 or the 0xFFFF substitution.
        let ip_header = &frame[ETH_HDR_LEN..ETH_HDR_LEN + IPV4_HDR_LEN];
        assert_eq!(
            headers::ones_complement_checksum(ip_header),
            0,
            "rewritten IPv4 header checksum validates",
        );
        let udp_start = ETH_HDR_LEN + IPV4_HDR_LEN;
        let udp_len = (UDP_HDR_LEN + parsed.payload_len) as u16;
        let udp_check = headers::udp_checksum(
            parsed.src_ip,
            parsed.dst_ip,
            &frame[udp_start..received],
            udp_len,
        );
        assert!(
            udp_check == 0 || udp_check == 0xFFFF,
            "rewritten UDP checksum validates (got {udp_check:#06x})",
        );

        // --- Stage 3a: the kernel fed per-flow stats + activity + the learned latch back to us. ----
        // Per-flow counters (summed across CPUs). We only reach here after capturing the relayed
        // frame, so the XDP_TX path ran: at least one packet in and one out, nothing dropped.
        let stats = loader
            .flow_stats(key)
            .map_err(|error| format!("flow_stats: {error}"))?
            .ok_or("no per-flow FLOW_STATS entry after a forwarded packet")?;
        assert!(
            stats.packets_in >= 1,
            "per-flow packets_in counted the ingress (got {})",
            stats.packets_in
        );
        assert!(
            stats.packets_out >= 1,
            "per-flow packets_out counted the relay (got {})",
            stats.packets_out
        );
        assert_eq!(
            stats.packets_dropped, 0,
            "the forwarded packet was not dropped"
        );
        // Bytes count the UDP payload (per packet), matching the loopback backend's accounting.
        assert_eq!(
            stats.bytes_in,
            stats.packets_in * RTP_PAYLOAD.len() as u64,
            "bytes_in counts the UDP payload per packet",
        );
        assert_eq!(
            stats.bytes_out,
            stats.packets_out * RTP_PAYLOAD.len() as u64,
            "bytes_out counts the UDP payload per packet",
        );
        // last_activity feedback: the kernel stamped a monotonic bpf_ktime_get_ns() on the accepted
        // packet (the value the loader maps into the tick domain).
        assert!(
            stats.last_seen_ns > 0,
            "the kernel stamped last_seen_ns on the accepted packet",
        );

        // Learned-latch readback: the symmetric latch learned the peer's real source in-kernel and
        // wrote it into the FLOWS value (host order — from_be_bytes of the wire fields).
        let learned = loader
            .flow(key)
            .map_err(|error| format!("flow: {error}"))?
            .ok_or("FLOWS entry disappeared")?;
        assert_eq!(
            learned.latch_valid, 1,
            "the kernel learned the peer source (symmetric latch)",
        );
        assert_eq!(
            learned.latched_ipv4,
            u32::from_be_bytes(CALLER_IP.octets()),
            "latched peer IPv4 (host order)",
        );
        assert_eq!(
            learned.latched_port, CALLER_PORT,
            "latched peer port (host order)",
        );
        assert_eq!(
            learned.latched_ssrc, 0x1122_3344,
            "latched peer SSRC (from the RTP header)",
        );

        return Ok(SmokeOutcome::Ran);
    }
}

/// Install the permanent neighbour entry for the rewritten destination, so the FIB lookup resolves
/// it to the peer MAC without ARP.
fn add_static_neighbour(peer_mac: &[u8; 6]) -> Result<(), String> {
    run_ip(&[
        "neigh",
        "replace",
        "203.0.113.2",
        "lladdr",
        &mac_to_string(peer_mac),
        "dev",
        VETH_ENGINE,
        "nud",
        "permanent",
    ])
}

/// Whether the next-hop neighbour entry currently resolves to the peer MAC.
fn neighbour_present(peer_mac: &[u8; 6]) -> bool {
    Command::new("ip")
        .args(["neigh", "show", "203.0.113.2", "dev", VETH_ENGINE])
        .output()
        .map(|output| String::from_utf8_lossy(&output.stdout).contains(&mac_to_string(peer_mac)))
        .unwrap_or(false)
}

/// What the kernel's next-hop lookup (`bpf_fib_lookup`) depends on, for a failure message: the
/// program reports no drop reason, and a CI runner cannot be inspected afterwards.
fn environment_report() -> String {
    let mut report = String::from("environment at failure:\n");
    let kernel = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default();
    report.push_str(&format!("kernel {}", kernel.trim()));
    for scope in ["all", "default", VETH_ENGINE] {
        for name in ["forwarding", "rp_filter"] {
            let value = fs::read_to_string(format!("/proc/sys/net/ipv4/conf/{scope}/{name}"))
                .map_or_else(
                    |error| format!("unreadable ({error})"),
                    |v| v.trim().to_string(),
                );
            report.push_str(&format!("\nconf.{scope}.{name} = {value}"));
        }
    }
    let ip_forward = fs::read_to_string("/proc/sys/net/ipv4/ip_forward").unwrap_or_default();
    report.push_str(&format!("\nip_forward = {}", ip_forward.trim()));
    for args in [
        vec!["-d", "link", "show", "dev", VETH_ENGINE],
        vec!["addr", "show", "dev", VETH_ENGINE],
        vec!["neigh", "show", "dev", VETH_ENGINE],
        vec!["route", "show", "table", "all"],
        vec!["rule", "show"],
        vec![
            "route",
            "get",
            "203.0.113.2",
            "from",
            "203.0.113.1",
            "iif",
            VETH_ENGINE,
        ],
    ] {
        let output = Command::new("ip").args(&args).output();
        let text = match output {
            Ok(output) => format!(
                "{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            ),
            Err(error) => format!("spawn failed: {error}"),
        };
        report.push_str(&format!("\n$ ip {}\n{}", args.join(" "), text.trim_end()));
    }
    report
}

/// Create and close a one-entry array map with a raw `bpf(BPF_MAP_CREATE)`. `Err(errno)` is the
/// kernel's errno; the caller treats only `EPERM` as missing privilege.
fn probe_bpf_privilege() -> Result<(), i32> {
    // `union bpf_attr`, map-create arm: map_type, key_size, value_size, max_entries (u32 each).
    let mut attribute = [0u8; 128];
    for (index, field) in [BPF_MAP_TYPE_ARRAY, 4, 4, 1].into_iter().enumerate() {
        attribute[index * 4..index * 4 + 4].copy_from_slice(&u32::to_ne_bytes(field));
    }
    let descriptor = unsafe {
        libc::syscall(
            libc::SYS_bpf,
            BPF_MAP_CREATE,
            attribute.as_mut_ptr(),
            attribute.len(),
        )
    };
    if descriptor >= 0 {
        unsafe { libc::close(descriptor as i32) };
        return Ok(());
    }
    Err(io::Error::last_os_error().raw_os_error().unwrap_or(0))
}

/// The second source port the legitimate peer sends from after a renegotiation moved it.
const MOVED_PORT: u16 = 5004;
/// The engine port of the flow whose barred transport the test watches expire (flow B).
const ENGINE_PORT_EXPIRING: u16 = 30002;
/// The rewritten destination port of flow B, to tell its relayed frames from flow A's.
const OUT_DST_PORT_EXPIRING: u16 = 7002;
/// Margin past the deadline before the test expects the bar to have lifted.
const AFTER_DEADLINE_MARGIN: Duration = Duration::from_millis(300);

fn flow_key_for(port: u16) -> FlowKey {
    FlowKey {
        local_ipv4: u32::from_ne_bytes(ENGINE_IP.octets()),
        local_port: u16::from_ne_bytes(port.to_be_bytes()),
        _pad: 0,
    }
}

/// A `FORWARD` flow whose latch is superseded: the transport `CALLER_IP:CALLER_PORT` is barred until
/// `until_ns`, the kernel clock's deadline, and any other source may learn.
fn superseded_flow(out_dst_port: u16, until_ns: u64) -> FlowAction {
    FlowAction {
        kind: action::FORWARD,
        latch_policy: latch::SYMMETRIC,
        source_kind: source::ANY,
        source_prefix: 0,
        source_ipv4: 0,
        out_ipv4: u32::from_be_bytes(NEXT_HOP_IP.octets()),
        out_local_ipv4: u32::from_be_bytes(ENGINE_IP.octets()),
        out_port: out_dst_port.to_be(),
        out_src_port: OUT_SRC_PORT.to_be(),
        // The barred transport, host order like every learned latch.
        latched_ipv4: u32::from_be_bytes(CALLER_IP.octets()),
        latched_ssrc: 0,
        latched_port: CALLER_PORT,
        latch_valid: latch_state::SUPERSEDED,
        ice: 0,
        redirect_queue: 0,
        rtcp_to_userspace: 0,
        reserved: [0; 3],
        superseded_until_ns: until_ns,
        ice_pending_ipv4: 0,
        ice_pending_port: 0,
        ice_pending_budget: 0,
        ice_track_streams: 0,
    }
}

/// Inject one RTP datagram from `CALLER_IP:src_port` to the engine's `dst_port`.
fn inject(fixture: &mut Fixture, src_port: u16, dst_port: u16) -> Result<(), String> {
    // udev may still be rewriting the veth MACs and the attach or a network manager can flush the
    // static neighbour, so both are re-read and re-added right before every inject.
    fixture.engine_mac = read_mac(VETH_ENGINE)?;
    fixture.peer_mac = read_mac(VETH_PEER)?;
    add_static_neighbour(&fixture.peer_mac)
        .map_err(|error| format!("re-add the neighbour: {error}"))?;
    if !neighbour_present(&fixture.peer_mac) {
        return Err(format!(
            "the static neighbour is not present right before the inject\n{}",
            environment_report()
        ));
    }
    let addrs = FrameAddrs {
        dst_mac: fixture.engine_mac,
        src_mac: fixture.peer_mac,
        src_ip: CALLER_IP,
        dst_ip: ENGINE_IP,
        src_port,
        dst_port,
        tos: 0x00,
    };
    let mut frame = vec![0u8; headers::TOTAL_HDR_LEN + RTP_PAYLOAD.len()];
    let length =
        headers::build_udp_frame(&addrs, &RTP_PAYLOAD, &mut frame).ok_or("build inbound frame")?;
    fixture.capture.send(&frame[..length], &fixture.engine_mac)
}

/// Whether the program relays a frame to the next hop's `dst_port` within `within`.
fn relayed_within(capture: &PacketSocket, dst_port: u16, within: Duration) -> Result<bool, String> {
    capture.set_recv_timeout(Duration::from_millis(100))?;
    let deadline = Instant::now() + within;
    let mut buffer = [0u8; 2048];
    while Instant::now() < deadline {
        let received = match capture.recv(&mut buffer) {
            Ok(length) => length,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => continue,
            Err(error) => return Err(format!("recv: {error}")),
        };
        // Our own injected copy has the engine as destination; only the rewritten frame goes on.
        if let Some(parsed) = headers::parse_udp_frame(&buffer[..received]) {
            if parsed.dst_ip == NEXT_HOP_IP && parsed.dst_port == dst_port {
                return Ok(true);
            }
        }
    }
    Ok(false)
}

#[test]
fn xdp_superseded_bar_drops_the_old_port_then_lifts_at_its_deadline_on_veth() {
    match run_superseded_bar() {
        Ok(SmokeOutcome::Ran) => {}
        Ok(SmokeOutcome::Skipped(reason)) if std::env::var_os(REQUIRE_LIVE_VARIABLE).is_some() => {
            panic!(
                "veth superseded-bar smoke skipped but {REQUIRE_LIVE_VARIABLE} is set: {reason}"
            );
        }
        Ok(SmokeOutcome::Skipped(reason)) => {
            eprintln!("skipping veth superseded-bar smoke: {reason}");
        }
        Err(error) => panic!("veth superseded-bar smoke failed: {error}"),
    }
}

/// docs/security-and-nat.md §4 layer 3, on a real kernel: a flow whose peer moved bars the transport
/// it moved away from for `SUPERSEDED_BAR_MICROS`, learns any other source in the meantime, and once
/// the kernel clock passes the deadline hears the old transport like any source.
fn run_superseded_bar() -> Result<SmokeOutcome, String> {
    let _serial = VETH_LOCK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut fixture = match bring_up()? {
        Ok(fixture) => fixture,
        Err(reason) => return Ok(SmokeOutcome::Skipped(reason)),
    };

    // Two flows barring the same transport with the same deadline: flow A sees the legitimate source
    // while the bar stands, flow B the barred one both before and after the deadline (a latch on A
    // would lift its bar, so the barred transport is watched on its own flow).
    let window = Duration::from_micros(siphon_rtp_datapath::SUPERSEDED_BAR_MICROS);
    let armed = Instant::now();
    let until_ns = superseded_bar_deadline_ns();
    assert_ne!(
        until_ns,
        u64::MAX,
        "no namespace offset: the deadline was not armed"
    );
    let key_a = flow_key_for(ENGINE_PORT);
    let key_b = flow_key_for(ENGINE_PORT_EXPIRING);
    fixture
        .loader
        .set_flow(key_a, superseded_flow(OUT_DST_PORT, until_ns))
        .map_err(|error| format!("set_flow A: {error}"))?;
    fixture
        .loader
        .set_flow(key_b, superseded_flow(OUT_DST_PORT_EXPIRING, until_ns))
        .map_err(|error| format!("set_flow B: {error}"))?;

    // (a) The barred transport is dropped while the bar stands: nothing reaches the next hop, the
    // kernel counts the drop, and the flow still holds the bar (nothing learned).
    inject(&mut fixture, CALLER_PORT, ENGINE_PORT_EXPIRING)?;
    assert!(
        !relayed_within(
            &fixture.capture,
            OUT_DST_PORT_EXPIRING,
            Duration::from_millis(400)
        )?,
        "a datagram from the barred transport was relayed while the bar stood\n{}",
        environment_report(),
    );
    let barred_stats = fixture
        .loader
        .flow_stats(key_b)
        .map_err(|error| format!("flow_stats B: {error}"))?
        .ok_or("no FLOW_STATS entry for the barred flow")?;
    assert_eq!(
        barred_stats.packets_dropped, 1,
        "the barred datagram was counted as dropped"
    );
    assert_eq!(barred_stats.packets_out, 0, "nothing was relayed");
    let held = fixture
        .loader
        .flow(key_b)
        .map_err(|error| format!("flow B: {error}"))?
        .ok_or("flow B disappeared")?;
    assert_eq!(
        held.latch_valid,
        latch_state::SUPERSEDED,
        "a dropped barred datagram learns nothing"
    );

    // (b) Any other source is relayed during the bar, and its latch lifts the bar on that flow.
    inject(&mut fixture, MOVED_PORT, ENGINE_PORT)?;
    assert!(
        relayed_within(&fixture.capture, OUT_DST_PORT, Duration::from_secs(1))?,
        "a datagram from another source was not relayed while the bar stood\n{}",
        environment_report(),
    );
    let learned = fixture
        .loader
        .flow(key_a)
        .map_err(|error| format!("flow A: {error}"))?
        .ok_or("flow A disappeared")?;
    assert_eq!(learned.latch_valid, latch_state::LATCHED);
    assert_eq!(learned.latched_port, MOVED_PORT, "the other source latched");
    assert!(
        armed.elapsed() < window,
        "the bar's window passed before it was checked ({:?}); the drop in (a) proves nothing",
        armed.elapsed(),
    );

    // (c) Once the kernel clock passes the deadline the old transport is heard like any source: it is
    // relayed and learned.
    std::thread::sleep((window + AFTER_DEADLINE_MARGIN).saturating_sub(armed.elapsed()));
    inject(&mut fixture, CALLER_PORT, ENGINE_PORT_EXPIRING)?;
    assert!(
        relayed_within(
            &fixture.capture,
            OUT_DST_PORT_EXPIRING,
            Duration::from_secs(1)
        )?,
        "the barred transport was still dropped after the bar's deadline\n{}",
        environment_report(),
    );
    let expired = fixture
        .loader
        .flow(key_b)
        .map_err(|error| format!("flow B: {error}"))?
        .ok_or("flow B disappeared")?;
    assert_eq!(expired.latch_valid, latch_state::LATCHED);
    assert_eq!(
        expired.latched_port, CALLER_PORT,
        "the old transport latched after the deadline"
    );
    Ok(SmokeOutcome::Ran)
}

/// Deletes the veth pair on drop (deleting one side removes both).
struct VethGuard;
impl Drop for VethGuard {
    fn drop(&mut self) {
        let _ = run_ip(&["link", "del", VETH_ENGINE]);
    }
}

/// Run `ip <args>`, returning `Ok` only on a zero exit (so callers can skip on permission failure).
fn run_ip(args: &[&str]) -> Result<(), String> {
    let status = Command::new("ip")
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .map_err(|error| format!("spawn ip: {error}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("ip {} exited {status}", args.join(" ")))
    }
}

/// Read an interface's hardware address from sysfs (no ioctl needed).
fn read_mac(interface: &str) -> Result<[u8; 6], String> {
    let text = fs::read_to_string(format!("/sys/class/net/{interface}/address"))
        .map_err(|error| format!("read MAC of {interface}: {error}"))?;
    let mut mac = [0u8; 6];
    for (slot, byte) in mac.iter_mut().zip(text.trim().split(':')) {
        *slot = u8::from_str_radix(byte, 16).map_err(|error| format!("parse MAC: {error}"))?;
    }
    Ok(mac)
}

fn mac_to_string(mac: &[u8; 6]) -> String {
    mac.iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

fn if_nametoindex(interface: &str) -> Result<i32, String> {
    let cstr = std::ffi::CString::new(interface).map_err(|error| error.to_string())?;
    let index = unsafe { libc::if_nametoindex(cstr.as_ptr()) };
    if index == 0 {
        Err(format!("if_nametoindex({interface}) failed"))
    } else {
        Ok(index as i32)
    }
}

/// A raw `AF_PACKET` socket bound to one interface, for injecting and capturing L2 frames.
struct PacketSocket {
    fd: RawFd,
    ifindex: i32,
}

impl PacketSocket {
    fn open(ifindex: i32) -> Result<Self, String> {
        let protocol = (libc::ETH_P_ALL as u16).to_be() as i32;
        let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, protocol) };
        if fd < 0 {
            return Err(format!("socket(AF_PACKET): {}", io::Error::last_os_error()));
        }
        let mut addr: libc::sockaddr_ll = unsafe { mem::zeroed() };
        addr.sll_family = libc::AF_PACKET as u16;
        addr.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
        addr.sll_ifindex = ifindex;
        let ret = unsafe {
            libc::bind(
                fd,
                &addr as *const libc::sockaddr_ll as *const libc::sockaddr,
                mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            let error = io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(format!("bind(AF_PACKET): {error}"));
        }
        Ok(Self { fd, ifindex })
    }

    fn set_recv_timeout(&self, timeout: Duration) -> Result<(), String> {
        let tv = libc::timeval {
            tv_sec: timeout.as_secs() as libc::time_t,
            tv_usec: timeout.subsec_micros() as libc::suseconds_t,
        };
        let ret = unsafe {
            libc::setsockopt(
                self.fd,
                libc::SOL_SOCKET,
                libc::SO_RCVTIMEO,
                &tv as *const libc::timeval as *const libc::c_void,
                mem::size_of::<libc::timeval>() as libc::socklen_t,
            )
        };
        if ret < 0 {
            Err(format!(
                "setsockopt(SO_RCVTIMEO): {}",
                io::Error::last_os_error()
            ))
        } else {
            Ok(())
        }
    }

    fn send(&self, frame: &[u8], dst_mac: &[u8; 6]) -> Result<(), String> {
        let mut addr: libc::sockaddr_ll = unsafe { mem::zeroed() };
        addr.sll_family = libc::AF_PACKET as u16;
        addr.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
        addr.sll_ifindex = self.ifindex;
        addr.sll_halen = 6;
        addr.sll_addr[..6].copy_from_slice(dst_mac);
        let sent = unsafe {
            libc::sendto(
                self.fd,
                frame.as_ptr() as *const libc::c_void,
                frame.len(),
                0,
                &addr as *const libc::sockaddr_ll as *const libc::sockaddr,
                mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if sent < 0 {
            Err(format!("sendto: {}", io::Error::last_os_error()))
        } else {
            Ok(())
        }
    }

    fn recv(&self, buffer: &mut [u8]) -> io::Result<usize> {
        let received = unsafe {
            libc::recv(
                self.fd,
                buffer.as_mut_ptr() as *mut libc::c_void,
                buffer.len(),
                0,
            )
        };
        if received < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(received as usize)
        }
    }
}

impl Drop for PacketSocket {
    fn drop(&mut self) {
        unsafe { libc::close(self.fd) };
    }
}
