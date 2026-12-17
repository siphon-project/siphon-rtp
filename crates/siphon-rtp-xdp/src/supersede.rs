//! Keeping a superseded transport from re-latching after a renegotiation moves a peer
//! (docs/security-and-nat.md §4 layer 3).
//!
//! When a rule toward an endpoint names a new signalled destination, the peer that endpoint hears
//! from has moved. The replaced socket can keep sending its old stream for a while, and the first
//! packet into an empty latch would pin it again. So the transport the latch held is written into
//! the kernel flow as [`latch_state::SUPERSEDED`]: the classifier refuses that one transport and
//! learns any other, after which the latch is an ordinary one again. The bar also runs out
//! [`SUPERSEDED_BAR_MICROS`](siphon_rtp_datapath::SUPERSEDED_BAR_MICROS) after the move
//! (`FlowAction::superseded_until_ns`, on the kernel's `CLOCK_MONOTONIC`), so a peer that stays on
//! its old port is heard.

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use dashmap::DashMap;
use siphon_rtp_datapath::{EndpointId, ForwardRule};
use siphon_rtp_ebpf_common::{latch_state, FlowAction, FlowKey};

use crate::{learned_latch_from_action, Loader};

/// Per-endpoint state the supersede step needs across flow installs.
pub(crate) struct Supersede {
    /// This process's time-namespace offset of `CLOCK_MONOTONIC` in nanoseconds
    /// (time_namespaces(7)), read once at start: what the loader's clock reads minus what the
    /// kernel's `bpf_ktime_get_ns` reads. `None` when `/proc/self/timens_offsets` exists but could
    /// not be parsed, in which case no deadline is armed.
    monotonic_offset_ns: Option<i64>,
    /// The signalled destination the latest `Forward` rule toward each endpoint names: the peer that
    /// endpoint hears from. A rule naming another one is a move of that peer.
    peer_signalled: DashMap<EndpointId, SocketAddr>,
    /// The source each endpoint's kernel latch held when its own flow was last rewritten, which
    /// rebuilds the action with nothing latched. A move noticed after that rewrite supersedes this.
    replaced_latch: DashMap<EndpointId, SocketAddrV4>,
}

impl Default for Supersede {
    fn default() -> Self {
        Self::with_monotonic_offset(read_monotonic_offset())
    }
}

/// The time namespace's `CLOCK_MONOTONIC` offset, from `/proc/self/timens_offsets`. No file (a
/// kernel before 5.6, which has no time namespaces) means none. An unreadable or unparseable one is
/// logged and gives `None`: the bar's deadline is then not armed rather than guessed.
fn read_monotonic_offset() -> Option<i64> {
    match std::fs::read("/proc/self/timens_offsets") {
        Ok(text) => match parse_monotonic_offset(&text) {
            Ok(offset) => Some(offset),
            Err(reason) => {
                tracing::error!(target: "siphon_rtp::datapath", %reason, "cannot parse /proc/self/timens_offsets; a superseded transport stays barred until the flow learns a source");
                None
            }
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Some(0),
        Err(error) => {
            tracing::error!(target: "siphon_rtp::datapath", %error, "cannot read /proc/self/timens_offsets; a superseded transport stays barred until the flow learns a source");
            None
        }
    }
}

/// The `monotonic` offset in `/proc/self/timens_offsets` (time_namespaces(7): one
/// `<clock> <seconds> <nanoseconds>` line per clock), in nanoseconds. A file without a `monotonic`
/// line means none.
fn parse_monotonic_offset(text: &[u8]) -> Result<i64, &'static str> {
    let text = std::str::from_utf8(text).map_err(|_| "not UTF-8")?;
    let Some(line) = text
        .lines()
        .find(|line| line.split_whitespace().next() == Some("monotonic"))
    else {
        return Ok(0);
    };
    let mut fields = line.split_whitespace().skip(1);
    let (Some(seconds), Some(nanoseconds), None) = (fields.next(), fields.next(), fields.next())
    else {
        return Err("the monotonic line is not `monotonic <seconds> <nanoseconds>`");
    };
    let seconds: i64 = seconds
        .parse()
        .map_err(|_| "the seconds are not a number")?;
    let nanoseconds: i64 = nanoseconds
        .parse()
        .map_err(|_| "the nanoseconds are not a number")?;
    if !(0..1_000_000_000).contains(&nanoseconds) {
        return Err("the nanoseconds are out of range");
    }
    seconds
        .checked_mul(1_000_000_000)
        .and_then(|whole| whole.checked_add(nanoseconds))
        .ok_or("the offset overflows")
}

/// The kernel clock's reading (`bpf_ktime_get_ns`, outside any time namespace) at the moment this
/// process reads `user_now_ns` on its own `CLOCK_MONOTONIC`, which carries `offset_ns`.
fn kernel_now_ns(user_now_ns: u64, offset_ns: i64) -> u64 {
    // user = kernel + offset (time_namespaces(7)), so kernel = user - offset; saturating both ways.
    match offset_ns.checked_neg() {
        Some(back) => user_now_ns.saturating_add_signed(back),
        // i64::MIN: subtracting it adds more than any u64 holds.
        None => u64::MAX,
    }
}

impl Supersede {
    /// The kernel-clock deadline of a bar set now, `user_now_ns` being this process's
    /// `CLOCK_MONOTONIC`: [`SUPERSEDED_BAR_MICROS`](siphon_rtp_datapath::SUPERSEDED_BAR_MICROS)
    /// after the kernel's now, saturating so it never wraps into the past. With no known namespace
    /// offset none is armed (`u64::MAX`): the bar lifts on the flow's next latch, never early.
    pub(crate) fn bar_deadline(&self, user_now_ns: u64) -> u64 {
        let window_ns = siphon_rtp_datapath::SUPERSEDED_BAR_MICROS.saturating_mul(1_000);
        match self.monotonic_offset_ns {
            Some(offset_ns) => kernel_now_ns(user_now_ns, offset_ns).saturating_add(window_ns),
            None => u64::MAX,
        }
    }

    /// The kernel clock's reading at `user_now_ns` (the domain `superseded_until_ns` is in). With no
    /// known namespace offset none is armed, so a stored deadline of `u64::MAX` never reads expired
    /// and nothing earlier than it does either: `0` keeps every bar pending.
    pub(crate) fn kernel_now_ns(&self, user_now_ns: u64) -> u64 {
        self.monotonic_offset_ns
            .map_or(0, |offset_ns| kernel_now_ns(user_now_ns, offset_ns))
    }

    fn with_monotonic_offset(monotonic_offset_ns: Option<i64>) -> Self {
        Self {
            monotonic_offset_ns,
            peer_signalled: DashMap::new(),
            replaced_latch: DashMap::new(),
        }
    }

    /// Before `endpoint`'s flow at `key` is rewritten with `fresh`: remember the source its latch
    /// held, and keep a superseded transport barred across the rewrite.
    pub(crate) fn before_rewrite(
        &self,
        loader: &Loader,
        endpoint: EndpointId,
        key: FlowKey,
        fresh: &mut FlowAction,
    ) {
        if let Ok(Some(previous)) = loader.flow(key) {
            if let Some(latched) = learned_latch_from_action(&previous) {
                self.replaced_latch.insert(endpoint, latched.source);
            }
            carry_superseded(&previous, fresh);
        }
    }

    /// After a `Forward` `rule` was installed: when it names a different signalled destination for
    /// its out endpoint (flow at `key`, `None` when unknown) than the rule before it did, bar the
    /// transport that endpoint's latch held, or the one signalled before when nothing latched. An ICE endpoint is left alone; its latch is the
    /// check-validated path.
    pub(crate) fn after_forward(
        &self,
        loader: &mut Loader,
        rule: &ForwardRule,
        key: Option<FlowKey>,
        is_ice: bool,
    ) {
        let peer = rule.out_endpoint;
        let Some(destination) = rule.out_dst else {
            return;
        };
        let previous = self.peer_signalled.insert(peer, destination);
        if !siphon_rtp_datapath::signalled_peer_moved(previous, Some(destination)) || is_ice {
            return;
        }
        let Some(key) = key else {
            return;
        };
        let replaced = self.replaced_latch.remove(&peer).map(|(_, source)| source);
        let existing = match loader.flow(key) {
            Ok(Some(existing)) => existing,
            Ok(None) => return,
            Err(error) => {
                tracing::warn!(target: "siphon_rtp::datapath", endpoint = ?peer, %error, "reading the flow to supersede its latch failed");
                return;
            }
        };
        let user_now_ns = crate::monotonic_ns();
        if let Some(updated) = superseded_action(
            &existing,
            replaced,
            previous,
            destination,
            self.kernel_now_ns(user_now_ns),
            self.bar_deadline(user_now_ns),
        ) {
            if let Err(error) = loader.set_flow(key, updated) {
                tracing::warn!(target: "siphon_rtp::datapath", endpoint = ?peer, %error, "writing the superseded latch into the kernel flow failed");
            }
        }
    }

    /// Drop everything kept for `endpoint` when it is removed.
    pub(crate) fn forget(&self, endpoint: EndpointId) {
        self.peer_signalled.remove(&endpoint);
        self.replaced_latch.remove(&endpoint);
    }
}

/// `existing` with its latch superseded by a move of its peer to `destination`: the source it had
/// latched (or, when its own rewrite already emptied the latch, `replaced`, or when nothing ever
/// latched, `signalled_before`, the destination signalled before the move) is stored as the one
/// transport it may not learn, until the kernel clock reaches `until_ns`
/// ([`Supersede::bar_deadline`]). `None` when there is nothing to bar, the latch is already
/// superseded, or the barred transport would be the new peer itself.
fn superseded_action(
    existing: &FlowAction,
    replaced: Option<SocketAddrV4>,
    signalled_before: Option<SocketAddr>,
    destination: SocketAddr,
    now_ns: u64,
    until_ns: u64,
) -> Option<FlowAction> {
    let held = SocketAddr::V4(SocketAddrV4::new(
        Ipv4Addr::from(existing.latched_ipv4),
        existing.latched_port,
    ));
    let (latched, carried) = match existing.latch_valid {
        latch_state::LATCHED => (Some(held), None),
        latch_state::NONE => (None, None),
        // A bar an earlier move set and nothing has lifted: it outranks the previously signalled
        // destination and keeps its own deadline.
        latch_state::SUPERSEDED
            if siphon_rtp_datapath::superseded_bar_pending(
                existing.superseded_until_ns,
                now_ns,
            ) =>
        {
            (None, Some(held))
        }
        // A bar that ran out is as good as none: treated like an empty latch.
        latch_state::SUPERSEDED => (None, None),
        _ => return None,
    };
    // The shared rule (docs/security-and-nat.md §4 layer 3, "superseded"): what the flow latched,
    // else the bar it carries or its own rewrite replaced, else the destination signalled before the
    // move, so a move that comes before the first packet still bars the replaced socket.
    let barred = siphon_rtp_datapath::superseded_transport(
        latched,
        carried.or(replaced.map(SocketAddr::V4)),
        signalled_before,
        Some(destination),
    );
    let barred = match (barred, carried) {
        // The peer moved back onto the barred transport: it is the peer again, nothing stays barred.
        (None, Some(_)) => {
            let mut cleared = *existing;
            cleared.latched_ipv4 = 0;
            cleared.latched_port = 0;
            cleared.latched_ssrc = 0;
            cleared.latch_valid = latch_state::NONE;
            cleared.superseded_until_ns = 0;
            return Some(cleared);
        }
        // Still barred: the move does not restart the window.
        (Some(_), Some(_)) => return None,
        (Some(SocketAddr::V4(barred)), None) => barred,
        _ => return None,
    };
    let mut updated = *existing;
    updated.latched_ipv4 = u32::from(*barred.ip());
    updated.latched_port = barred.port();
    updated.latched_ssrc = 0;
    updated.latch_valid = latch_state::SUPERSEDED;
    updated.superseded_until_ns = until_ns;
    Some(updated)
}

/// Keep a superseded transport barred across a rewrite of the flow, which builds the action with
/// nothing latched: the bar lasts until the flow learns a source or its deadline passes, not until
/// its next install.
fn carry_superseded(previous: &FlowAction, fresh: &mut FlowAction) {
    if previous.latch_valid == latch_state::SUPERSEDED && fresh.latch_valid == latch_state::NONE {
        fresh.latched_ipv4 = previous.latched_ipv4;
        fresh.latched_port = previous.latched_port;
        fresh.latched_ssrc = 0;
        fresh.latch_valid = latch_state::SUPERSEDED;
        // The deadline the move set: a rewrite never restarts the window.
        fresh.superseded_until_ns = previous.superseded_until_ns;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::latched_action;

    /// The kernel clock when a test's move happens (`CLOCK_MONOTONIC` nanoseconds).
    const NOW: u64 = 7_000_000_000;
    /// The window in the kernel clock's unit.
    const WINDOW_NS: u64 = siphon_rtp_datapath::SUPERSEDED_BAR_MICROS * 1_000;

    #[test]
    fn the_monotonic_offset_is_read_from_the_time_namespace_file() {
        let host = b"monotonic           0         0\nboottime            0         0\n";
        assert_eq!(parse_monotonic_offset(host), Ok(0));
        let ahead = b"monotonic        3600         0\nboottime            0         0\n";
        assert_eq!(parse_monotonic_offset(ahead), Ok(3_600_000_000_000));
        // The kernel keeps nanoseconds in [0, 1e9) and the sign on the seconds.
        let behind = b"monotonic         -61 500000000\nboottime            0         0\n";
        assert_eq!(parse_monotonic_offset(behind), Ok(-60_500_000_000));
        let no_monotonic = b"boottime            5         0\n";
        assert_eq!(parse_monotonic_offset(no_monotonic), Ok(0));
        assert_eq!(parse_monotonic_offset(b""), Ok(0));
        for garbage in [
            &b"monotonic abc 0\n"[..],
            b"monotonic 5\n",
            b"monotonic 5 1000000000\n",
            b"monotonic 5 -1\n",
            b"monotonic 5 0 7\n",
            b"monotonic 99999999999999999999 0\n",
            b"\xff\xfe\n",
        ] {
            assert!(
                parse_monotonic_offset(garbage).is_err(),
                "{:?}",
                String::from_utf8_lossy(garbage)
            );
        }
    }

    #[test]
    fn a_namespace_offset_never_moves_the_kernel_deadline() {
        let kernel_now = 100_000_000_000u64;
        for offset in [-60_000_000_000i64, 3_600_000_000_000, 0] {
            let user_now = kernel_now.saturating_add_signed(offset);
            let barred = Supersede::with_monotonic_offset(Some(offset)).bar_deadline(user_now);
            assert_eq!(barred, kernel_now + WINDOW_NS, "offset {offset}");
        }
        // Saturating at both ends rather than wrapping.
        assert_eq!(kernel_now_ns(5, 10), 0);
        assert_eq!(kernel_now_ns(u64::MAX, -10), u64::MAX);
        // An offset that could not be read arms no deadline: the bar stands until a latch.
        assert_eq!(
            Supersede::with_monotonic_offset(None).bar_deadline(kernel_now),
            u64::MAX
        );
    }

    #[test]
    fn a_bar_runs_out_a_window_after_the_move_and_a_rewrite_keeps_its_deadline() {
        let moved: SocketAddr = "198.51.100.10:5004".parse().expect("address");
        let barred = superseded_action(
            &latched_action(latch_state::LATCHED),
            None,
            None,
            moved,
            NOW,
            NOW + WINDOW_NS,
        )
        .expect("barred");
        assert_eq!(barred.superseded_until_ns, NOW + WINDOW_NS);
        // A rewrite of the flow later on carries the bar with the deadline the move set.
        let mut fresh = latched_action(latch_state::NONE);
        carry_superseded(&barred, &mut fresh);
        assert_eq!(fresh.superseded_until_ns, NOW + WINDOW_NS);
        // The kernel's decision on that flow: barred until the deadline, learned from it on.
        let stored = siphon_rtp_ebpf_common::rewrite::Latched {
            ipv4: fresh.latched_ipv4,
            port: fresh.latched_port,
            ssrc: fresh.latched_ssrc,
        };
        let decide = |now_ns| {
            siphon_rtp_ebpf_common::rewrite::stored_latch_decision(
                fresh.latch_valid,
                stored,
                siphon_rtp_ebpf_common::rewrite::SupersededBar {
                    until_ns: fresh.superseded_until_ns,
                    now_ns,
                },
                fresh.latched_ipv4,
                fresh.latched_port,
                Some(9),
            )
        };
        assert_eq!(
            decide(NOW + WINDOW_NS - 1),
            siphon_rtp_ebpf_common::rewrite::LatchVerdict::Drop
        );
        assert!(matches!(
            decide(NOW + WINDOW_NS),
            siphon_rtp_ebpf_common::rewrite::LatchVerdict::Learn(_)
        ));
        // A deadline that would overflow saturates rather than wrapping into the past.
        assert_eq!(
            Supersede::with_monotonic_offset(Some(0)).bar_deadline(u64::MAX),
            u64::MAX
        );
    }

    #[test]
    fn a_move_supersedes_the_latched_source_and_never_the_new_peer() {
        let old: SocketAddr = "198.51.100.10:5000".parse().expect("address");
        let moved: SocketAddr = "198.51.100.10:5004".parse().expect("address");
        let updated = superseded_action(
            &latched_action(latch_state::LATCHED),
            None,
            None,
            moved,
            NOW,
            NOW + WINDOW_NS,
        )
        .expect("the latched source is barred");
        assert_eq!(updated.latch_valid, latch_state::SUPERSEDED);
        assert_eq!(
            SocketAddr::V4(SocketAddrV4::new(
                Ipv4Addr::from(updated.latched_ipv4),
                updated.latched_port
            )),
            old
        );
        assert_eq!(updated.latched_ssrc, 0);
        // A superseded flow reports nothing learned to the sweep.
        assert_eq!(learned_latch_from_action(&updated), None);
        // The peer moving back onto the latched transport is not barred from it.
        assert_eq!(
            superseded_action(
                &latched_action(latch_state::LATCHED),
                None,
                None,
                old,
                NOW,
                NOW + WINDOW_NS
            ),
            None
        );
    }

    #[test]
    fn a_move_noticed_after_the_flows_own_rewrite_bars_what_that_rewrite_replaced() {
        let replaced = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 10), 5000);
        let moved: SocketAddr = "198.51.100.10:5004".parse().expect("address");
        let updated = superseded_action(
            &latched_action(latch_state::NONE),
            Some(replaced),
            None,
            moved,
            NOW,
            NOW,
        )
        .expect("the replaced source is barred");
        assert_eq!(updated.latch_valid, latch_state::SUPERSEDED);
        assert_eq!(updated.latched_port, 5000);
        // Nothing latched, nothing replaced and nothing signalled before: nothing to bar.
        assert_eq!(
            superseded_action(
                &latched_action(latch_state::NONE),
                None,
                None,
                moved,
                NOW,
                NOW + WINDOW_NS
            ),
            None
        );
    }

    #[test]
    fn a_move_before_any_latch_bars_the_previously_signalled_destination() {
        let before: SocketAddr = "198.51.100.10:5000".parse().expect("address");
        let moved: SocketAddr = "198.51.100.10:5004".parse().expect("address");
        let updated = superseded_action(
            &latched_action(latch_state::NONE),
            None,
            Some(before),
            moved,
            NOW,
            NOW + WINDOW_NS,
        )
        .expect("the previously signalled destination is barred");
        assert_eq!(updated.latch_valid, latch_state::SUPERSEDED);
        assert_eq!(
            updated.latched_ipv4,
            u32::from(Ipv4Addr::new(198, 51, 100, 10))
        );
        assert_eq!(updated.latched_port, 5000);
        assert_eq!(updated.latched_ssrc, 0);
        assert_eq!(updated.superseded_until_ns, NOW + WINDOW_NS);
        // A replaced latch is the more specific answer and wins over the signalled one.
        let replaced = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 10), 5008);
        let updated = superseded_action(
            &latched_action(latch_state::NONE),
            Some(replaced),
            Some(before),
            moved,
            NOW,
            NOW,
        )
        .expect("barred");
        assert_eq!(updated.latched_port, 5008);
        // Moving back onto the previously signalled transport bars nothing.
        assert_eq!(
            superseded_action(
                &latched_action(latch_state::NONE),
                None,
                Some(moved),
                moved,
                NOW,
                NOW
            ),
            None
        );
        // A flow whose bar is still pending is left as it is.
        let mut pending = latched_action(latch_state::SUPERSEDED);
        pending.superseded_until_ns = NOW + WINDOW_NS;
        assert_eq!(
            superseded_action(&pending, None, Some(before), moved, NOW, NOW),
            None
        );
    }

    #[test]
    fn successive_moves_keep_the_carried_bar_and_a_move_back_clears_it() {
        let first: SocketAddr = "198.51.100.10:5000".parse().expect("address");
        let second: SocketAddr = "198.51.100.10:5004".parse().expect("address");
        let third: SocketAddr = "198.51.100.10:5008".parse().expect("address");
        // A -> B with nothing latched bars A.
        let barred = superseded_action(
            &latched_action(latch_state::NONE),
            None,
            Some(first),
            second,
            NOW,
            NOW + WINDOW_NS,
        )
        .expect("A is barred");
        // B -> C before anything latched: A stays barred with the deadline the first move set.
        assert_eq!(
            superseded_action(&barred, None, Some(second), third, NOW, NOW + 5 * WINDOW_NS),
            None
        );
        // B -> A: the peer is back on the barred transport, which is cleared.
        let cleared =
            superseded_action(&barred, None, Some(second), first, NOW, NOW + 5 * WINDOW_NS)
                .expect("the bar is cleared");
        assert_eq!(cleared.latch_valid, latch_state::NONE);
        assert_eq!(cleared.latched_port, 0);
    }

    #[test]
    fn an_expired_bar_is_not_carried_into_a_further_move() {
        let first: SocketAddr = "198.51.100.10:5000".parse().expect("address");
        let second: SocketAddr = "198.51.100.10:5004".parse().expect("address");
        let third: SocketAddr = "198.51.100.10:5008".parse().expect("address");
        let barred = superseded_action(
            &latched_action(latch_state::NONE),
            None,
            Some(first),
            second,
            NOW,
            NOW + WINDOW_NS,
        )
        .expect("A is barred");
        // B -> C inside the window: A stays, deadline kept.
        assert_eq!(
            superseded_action(
                &barred,
                None,
                Some(second),
                third,
                NOW + WINDOW_NS - 1,
                NOW + 9 * WINDOW_NS
            ),
            None
        );
        // B -> C after it ran out: B is barred with a fresh deadline.
        let fresh = superseded_action(
            &barred,
            None,
            Some(second),
            third,
            NOW + WINDOW_NS,
            NOW + 9 * WINDOW_NS,
        )
        .expect("B is barred afresh");
        assert_eq!(fresh.latch_valid, latch_state::SUPERSEDED);
        assert_eq!(fresh.latched_port, 5004);
        assert_eq!(fresh.superseded_until_ns, NOW + 9 * WINDOW_NS);
    }

    #[test]
    fn a_rewrite_keeps_a_superseded_transport_barred_but_never_overwrites_a_latch() {
        let previous = superseded_action(
            &latched_action(latch_state::LATCHED),
            None,
            None,
            "198.51.100.10:5004".parse().expect("address"),
            NOW,
            NOW + WINDOW_NS,
        )
        .expect("superseded");
        let mut fresh = latched_action(latch_state::NONE);
        fresh.latched_ipv4 = 0;
        fresh.latched_port = 0;
        carry_superseded(&previous, &mut fresh);
        assert_eq!(fresh.latch_valid, latch_state::SUPERSEDED);
        assert_eq!(fresh.latched_port, 5000);
        // An ICE posture that stamped an adoption is not touched.
        let mut adopted = latched_action(latch_state::LATCHED);
        adopted.latched_port = 7000;
        carry_superseded(&previous, &mut adopted);
        assert_eq!(adopted.latch_valid, latch_state::LATCHED);
        assert_eq!(adopted.latched_port, 7000);
        // A plain previous latch is not carried: a rewrite empties it, as it always has.
        let mut fresh = latched_action(latch_state::NONE);
        carry_superseded(&latched_action(latch_state::LATCHED), &mut fresh);
        assert_eq!(fresh.latch_valid, latch_state::NONE);
    }
}
