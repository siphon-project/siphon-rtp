//! What the soak reads off the running process: the allocator, the descriptor table, and every
//! registry the engine keeps per call.
//!
//! The allocator is read through jemalloc's own counters, the same surface the engine's leak gate
//! uses (`stats.allocated`, live bytes, not RSS: jemalloc retains freed pages, so RSS cannot tell a
//! leak from retention). Two preconditions make that number mean what it says, and both are checked
//! rather than assumed, because a soak that reads a counter nothing feeds would pass vacuously:
//! jemalloc has to be the global allocator, and its thread cache has to be off (a free parked in a
//! worker's cache is still counted live, which is noise on the order of the leak being hunted).

use std::sync::Arc;

use serde::Serialize;
use siphon_rtp_datapath::udp::UdpLoopbackDatapath;
use siphon_rtp_engine::Engine;

use crate::runner::LoadgenError;

/// Every per-call store the engine keeps, as live counts. All of them must be zero once the soak has
/// drained: a non-zero one is a call, route, flow or task that outlived its call.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct Registries {
    /// Calls in the session registry (`Engine::session_count`).
    pub sessions: usize,
    /// Stable controller identities held (`Engine::controller_count`).
    pub controllers: usize,
    /// Live conference rooms.
    pub conference_rooms: usize,
    /// Live conference participants across all rooms.
    pub conference_participants: usize,
    /// Seats waiting on a dial-out.
    pub pending_seats: usize,
    /// Live WebSocket tees.
    pub ws_tees: usize,
    /// Live WebSocket takeover bridges.
    pub ws_bridges: usize,
    /// Live WebSocket split bridges.
    pub ws_splits: usize,
    /// Live decoded recordings.
    pub recordings: usize,
    /// Media-call actors (every call that left the in-kernel relay for the userspace pipeline).
    pub media_calls: usize,
    /// Endpoints routed to a media-call actor.
    pub media_routes: usize,
    /// Registered SRTP crypto-bridge flows.
    pub srtp_flows: usize,
    /// SRTP crypto-bridge endpoints with a latched source.
    pub srtp_latched: usize,
    /// SRTP crypto-bridge endpoints whose egress follows a validated ICE pair.
    pub srtp_ice_paths: usize,
    /// DTLS driver tasks (one per live association).
    pub dtls_sessions: usize,
    /// DTLS legs holding a data-channel plan.
    pub dtls_floor_channels: usize,
    /// DTLS pipeline legs holding a per-reason drop breakdown.
    pub dtls_drop_breakdowns: usize,
}

impl Registries {
    /// Read every registry off a live engine.
    #[must_use]
    pub fn read(engine: &Engine<UdpLoopbackDatapath>) -> Self {
        let conference = engine.conference();
        let media = engine.media();
        let bridge = engine.bridge();
        let dtls = engine.dtls_bridge();
        Self {
            sessions: engine.session_count(),
            controllers: engine.controller_count(),
            conference_rooms: conference.room_count(),
            conference_participants: conference.participant_count(),
            pending_seats: engine.pending_seat_count(),
            ws_tees: engine.ws_tee_count(),
            ws_bridges: engine.ws_bridge_count(),
            ws_splits: engine.ws_split_count(),
            recordings: engine.recording_count(),
            media_calls: media.call_count(),
            media_routes: media.route_count(),
            srtp_flows: bridge.flow_count(),
            srtp_latched: bridge.latched_count(),
            srtp_ice_paths: bridge.ice_path_count(),
            dtls_sessions: dtls.session_count(),
            dtls_floor_channels: dtls.floor_channel_count(),
            dtls_drop_breakdowns: dtls.drop_breakdown_count(),
        }
    }

    /// Every registry as `(name, live count)`, in a stable order, for the report.
    #[must_use]
    pub fn entries(&self) -> [(&'static str, usize); 16] {
        [
            ("sessions", self.sessions),
            ("controllers", self.controllers),
            ("conference_rooms", self.conference_rooms),
            ("conference_participants", self.conference_participants),
            ("pending_seats", self.pending_seats),
            ("ws_tees", self.ws_tees),
            ("ws_bridges", self.ws_bridges),
            ("ws_splits", self.ws_splits),
            ("recordings", self.recordings),
            ("media_calls", self.media_calls),
            ("media_routes", self.media_routes),
            ("srtp_flows", self.srtp_flows),
            ("srtp_latched", self.srtp_latched),
            ("srtp_ice_paths", self.srtp_ice_paths),
            ("dtls_sessions", self.dtls_sessions),
            ("dtls_floor_channels", self.dtls_floor_channels),
            ("dtls_drop_breakdowns", self.dtls_drop_breakdowns),
        ]
    }

    /// Names and counts of the registries that are not empty.
    #[must_use]
    pub fn non_empty(&self) -> Vec<(&'static str, usize)> {
        self.entries()
            .into_iter()
            .filter(|(_, count)| *count > 0)
            .collect()
    }

    /// The field-wise maximum of two readings: what each registry reached at its highest.
    #[must_use]
    pub fn peak_with(&self, other: &Self) -> Self {
        let (mine, theirs) = (self.entries(), other.entries());
        let mut peak = Self::default();
        let fields: [&mut usize; 16] = [
            &mut peak.sessions,
            &mut peak.controllers,
            &mut peak.conference_rooms,
            &mut peak.conference_participants,
            &mut peak.pending_seats,
            &mut peak.ws_tees,
            &mut peak.ws_bridges,
            &mut peak.ws_splits,
            &mut peak.recordings,
            &mut peak.media_calls,
            &mut peak.media_routes,
            &mut peak.srtp_flows,
            &mut peak.srtp_latched,
            &mut peak.srtp_ice_paths,
            &mut peak.dtls_sessions,
            &mut peak.dtls_floor_channels,
            &mut peak.dtls_drop_breakdowns,
        ];
        for (index, field) in fields.into_iter().enumerate() {
            *field = mine[index].1.max(theirs[index].1);
        }
        peak
    }

    /// Whether every registry is empty.
    #[must_use]
    pub fn is_drained(&self) -> bool {
        self.non_empty().is_empty()
    }
}

/// The process-wide readings of one sample.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize)]
pub struct ProcessStats {
    /// jemalloc `stats.allocated`: live bytes.
    pub allocated_bytes: u64,
    /// jemalloc `stats.resident`, for information only (it includes retained pages).
    pub resident_bytes: u64,
    /// Open file descriptors. Meaningless when [`Self::descriptors_readable`] is false.
    pub open_descriptors: u64,
    /// Whether the descriptor table could be read. A failed read is not "0 descriptors": that would
    /// make a leaked-descriptor check pass on exactly the host where it cannot look.
    pub descriptors_readable: bool,
    /// Threads in the process. Meaningless when [`Self::threads_readable`] is false.
    pub threads: u64,
    /// Whether the thread count could be read.
    pub threads_readable: bool,
}

impl ProcessStats {
    /// Whether every reading was taken.
    #[must_use]
    pub fn fully_readable(&self) -> bool {
        self.descriptors_readable && self.threads_readable
    }
}

/// Read the allocator counters, advancing jemalloc's epoch first so they are fresh.
pub fn read_allocator() -> Result<(u64, u64), LoadgenError> {
    tikv_jemalloc_ctl::epoch::advance()
        .map_err(|error| LoadgenError::Allocator(format!("advance epoch: {error}")))?;
    let allocated = tikv_jemalloc_ctl::stats::allocated::read()
        .map_err(|error| LoadgenError::Allocator(format!("read stats.allocated: {error}")))?;
    let resident = tikv_jemalloc_ctl::stats::resident::read()
        .map_err(|error| LoadgenError::Allocator(format!("read stats.resident: {error}")))?;
    Ok((allocated as u64, resident as u64))
}

/// Refuse to soak unless the allocator readings mean what the criterion assumes.
///
/// Proves jemalloc is the *global* allocator by allocating a block and watching this thread's
/// jemalloc allocation counter move by at least that much (the counters of a jemalloc nothing
/// allocates through sit still, and a flat line from a dead counter would read as a pass), and that
/// the thread cache is off.
pub fn verify_allocator() -> Result<(), LoadgenError> {
    verify_allocator_while(|| {})
}

/// [`verify_allocator`], running `during_probe` while the probe block is live.
///
/// The probe reads `thread.allocated`, the bytes this thread has ever allocated, not the
/// process-wide `stats.allocated`. The process-wide counter is net of frees on every thread, so
/// another thread freeing memory during the probe (a previous soak's runtime still winding down,
/// a worker dropping a buffer) cancels the probe block out and the check refuses a working
/// allocator. The per-thread counter only grows and only this thread moves it. The hook exists so
/// a test can free memory inside the window and pin that.
pub fn verify_allocator_while(during_probe: impl FnOnce()) -> Result<(), LoadgenError> {
    const PROBE_BYTES: usize = 4 << 20;

    let counter = tikv_jemalloc_ctl::thread::allocatedp::read()
        .map_err(|error| LoadgenError::Allocator(format!("read thread.allocatedp: {error}")))?;
    let before = counter.get();
    let block = std::hint::black_box(vec![1u8; PROBE_BYTES]);
    during_probe();
    let during = counter.get();
    drop(std::hint::black_box(block));
    if during.saturating_sub(before) < PROBE_BYTES as u64 {
        return Err(LoadgenError::Allocator(
            "jemalloc is not the global allocator: allocating 4 MiB did not move \
             thread.allocated, so a soak would read a counter nothing feeds"
                .into(),
        ));
    }
    let thread_cache = tikv_jemalloc_ctl::opt::tcache::read()
        .map_err(|error| LoadgenError::Allocator(format!("read opt.tcache: {error}")))?;
    if thread_cache {
        return Err(LoadgenError::Allocator(
            "jemalloc's thread cache is on, so stats.allocated counts cache-resident frees as live \
             and the flatness criterion would measure noise; run with \
             _RJEM_MALLOC_CONF=tcache:false (the binary re-executes itself with it)"
                .into(),
        ));
    }
    Ok(())
}

/// Count the entries of a descriptor directory, `None` when it cannot be read. One of them is the
/// directory handle being read, a constant offset that does not move the baseline comparison.
fn count_descriptors_in(directory: &std::path::Path) -> Option<u64> {
    let entries = std::fs::read_dir(directory).ok()?;
    let mut count = 0u64;
    for entry in entries {
        entry.ok()?;
        count += 1;
    }
    Some(count)
}

/// Pull the `Threads:` figure out of `/proc/self/status` text.
fn parse_threads(status: &str) -> Option<u64> {
    status
        .lines()
        .find_map(|line| line.strip_prefix("Threads:"))
        .and_then(|value| value.trim().parse().ok())
}

/// Read the process readings from the given procfs locations. Blocking filesystem reads, so callers
/// on the runtime go through [`sample_process`].
fn read_process_stats_from(
    descriptor_directory: &std::path::Path,
    status_file: &std::path::Path,
) -> Result<ProcessStats, LoadgenError> {
    let (allocated_bytes, resident_bytes) = read_allocator()?;
    let descriptors = count_descriptors_in(descriptor_directory);
    let threads = std::fs::read_to_string(status_file)
        .ok()
        .and_then(|status| parse_threads(&status));
    Ok(ProcessStats {
        allocated_bytes,
        resident_bytes,
        open_descriptors: descriptors.unwrap_or(0),
        descriptors_readable: descriptors.is_some(),
        threads: threads.unwrap_or(0),
        threads_readable: threads.is_some(),
    })
}

/// Read the process readings off the runtime's worker threads, so a slow `/proc` read never holds a
/// reactor thread.
pub async fn sample_process() -> Result<ProcessStats, LoadgenError> {
    tokio::task::spawn_blocking(|| {
        read_process_stats_from(
            std::path::Path::new("/proc/self/fd"),
            std::path::Path::new("/proc/self/status"),
        )
    })
    .await
    .map_err(|error| LoadgenError::Allocator(format!("sampling task: {error}")))?
}

/// Read the registries of a shared engine.
#[must_use]
pub fn read_registries(engine: &Arc<Engine<UdpLoopbackDatapath>>) -> Registries {
    Registries::read(engine)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_set_of_registries_is_drained() {
        let registries = Registries::default();
        assert!(registries.is_drained());
        assert!(registries.non_empty().is_empty());
    }

    #[test]
    fn a_single_stranded_entry_is_named() {
        let registries = Registries {
            srtp_flows: 3,
            ..Registries::default()
        };
        assert!(!registries.is_drained());
        assert_eq!(registries.non_empty(), vec![("srtp_flows", 3)]);
    }

    #[test]
    fn every_registry_appears_exactly_once_in_the_entries() {
        let names: Vec<&str> = Registries::default()
            .entries()
            .iter()
            .map(|(name, _)| *name)
            .collect();
        let mut sorted = names.clone();
        sorted.sort_unstable();
        sorted.dedup();
        assert_eq!(sorted.len(), names.len(), "no name is listed twice");
    }

    #[test]
    fn every_registry_field_is_counted_in_the_entries() {
        // A field added to the struct but not to `entries` would never be asserted to drain.
        let all = Registries {
            sessions: 1,
            controllers: 1,
            conference_rooms: 1,
            conference_participants: 1,
            pending_seats: 1,
            ws_tees: 1,
            ws_bridges: 1,
            ws_splits: 1,
            recordings: 1,
            media_calls: 1,
            media_routes: 1,
            srtp_flows: 1,
            srtp_latched: 1,
            srtp_ice_paths: 1,
            dtls_sessions: 1,
            dtls_floor_channels: 1,
            dtls_drop_breakdowns: 1,
        };
        assert_eq!(all.non_empty().len(), all.entries().len());
    }

    #[test]
    fn reads_the_thread_count_from_status_text() {
        let status = "Name:\tsiphon\nUmask:\t0022\nThreads:\t42\nSigQ:\t0/1\n";
        assert_eq!(parse_threads(status), Some(42));
        assert_eq!(parse_threads("Name:\tx\n"), None);
        assert_eq!(parse_threads("Threads:\tmany\n"), None);
    }

    #[test]
    fn a_fresh_engine_has_every_registry_empty() {
        let engine = Arc::new(Engine::new(UdpLoopbackDatapath::new()));
        assert!(read_registries(&engine).is_drained());
    }

    #[test]
    fn the_descriptor_table_of_a_running_process_is_not_empty() {
        assert!(count_descriptors_in(std::path::Path::new("/proc/self/fd")).is_some_and(|n| n > 0));
    }

    #[test]
    fn an_unreadable_descriptor_table_is_unreadable_not_zero() {
        let missing = std::path::Path::new("/nonexistent/fd");
        assert_eq!(count_descriptors_in(missing), None);
        let stats = read_process_stats_from(missing, std::path::Path::new("/proc/self/status"))
            .expect("the allocator still reads");
        assert!(
            !stats.descriptors_readable,
            "fail-open would read as 0 descriptors"
        );
        assert!(stats.threads_readable);
        assert!(!stats.fully_readable());
    }

    #[test]
    fn an_unreadable_status_file_is_flagged_too() {
        let stats = read_process_stats_from(
            std::path::Path::new("/proc/self/fd"),
            std::path::Path::new("/nonexistent/status"),
        )
        .expect("the allocator still reads");
        assert!(stats.descriptors_readable);
        assert!(!stats.threads_readable);
    }

    #[test]
    fn a_healthy_reading_is_fully_readable() {
        let stats = read_process_stats_from(
            std::path::Path::new("/proc/self/fd"),
            std::path::Path::new("/proc/self/status"),
        )
        .expect("read");
        assert!(stats.fully_readable());
        assert!(stats.open_descriptors > 0 && stats.threads > 0);
    }

    #[test]
    fn the_peak_is_the_field_wise_maximum() {
        let low = Registries {
            sessions: 5,
            srtp_flows: 1,
            ..Registries::default()
        };
        let high = Registries {
            sessions: 2,
            conference_rooms: 3,
            ..Registries::default()
        };
        let peak = low.peak_with(&high);
        assert_eq!(
            (peak.sessions, peak.srtp_flows, peak.conference_rooms),
            (5, 1, 3)
        );
        assert_eq!(
            peak.peak_with(&Registries::default()),
            peak,
            "idempotent against zero"
        );
    }

    #[test]
    fn the_peak_covers_every_registry_field() {
        let all = Registries {
            sessions: 1,
            controllers: 1,
            conference_rooms: 1,
            conference_participants: 1,
            pending_seats: 1,
            ws_tees: 1,
            ws_bridges: 1,
            ws_splits: 1,
            recordings: 1,
            media_calls: 1,
            media_routes: 1,
            srtp_flows: 1,
            srtp_latched: 1,
            srtp_ice_paths: 1,
            dtls_sessions: 1,
            dtls_floor_channels: 1,
            dtls_drop_breakdowns: 1,
        };
        assert_eq!(Registries::default().peak_with(&all), all);
    }
}
