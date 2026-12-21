//! The per-call media pcap spool: where capture files go, how they are written and how long they stay.
//!
//! A controller decides **which** calls are captured and what each file keeps
//! ([`siphon_rtp_proto::CaptureRequest`]); this node decides **where** its files go and how long they
//! stay. Files are `<spool>/<layout>/<name>.<node_id>.media.pcap`, written as `.part` and renamed on
//! close ([`writer`]), and aged out by `retention`.
//!
//! * `layout`: the folder template, rendered in UTC.
//! * [`tap`]: the packet-side hook the media actors call; classifies, truncates, queues.
//! * [`writer`]: the task that drains a capture's queue to its file.
//! * [`reorder`]: puts the queue's records back in timestamp order on the way to the file.
//! * `retention`: the sweep that keeps the spool inside its age and size limits.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime};

use siphon_rtp_proto::CapturePayload;

pub(crate) mod layout;
pub mod reorder;
pub(crate) mod retention;
pub mod tap;
pub mod writer;

pub use tap::{CaptureSink, CaptureTap, PcapTotals};

/// The node's spool settings, resolved from the config and CLI (the daemon's `pcap_resolve`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SpoolConfig {
    /// Root of the spool. Created on first use.
    pub directory: PathBuf,
    /// Folder template under the root, a strftime-style string rendered in UTC.
    pub layout: String,
    /// Finished captures older than this are deleted.
    pub max_age: Duration,
    /// The spool is kept under this many bytes, oldest finished captures first.
    pub max_total_bytes: u64,
    /// How often the retention sweep runs.
    pub sweep_interval: Duration,
    /// Records queued per capture between the media actor and its writer.
    pub buffer_packets: usize,
    /// The most audio content a capture on this node may keep: a request for `full` audio on a node
    /// capped at `header_only` is refused, never silently reduced.
    pub audio_max: CapturePayload,
}

impl SpoolConfig {
    /// A spool at `directory` with the documented defaults.
    #[must_use]
    pub fn new(directory: impl Into<PathBuf>) -> Self {
        Self {
            directory: directory.into(),
            layout: DEFAULT_LAYOUT.to_string(),
            max_age: Duration::from_secs(DEFAULT_MAX_AGE_SECS),
            max_total_bytes: DEFAULT_MAX_TOTAL_BYTES,
            sweep_interval: Duration::from_secs(DEFAULT_SWEEP_INTERVAL_SECS),
            buffer_packets: DEFAULT_BUFFER_PACKETS,
            audio_max: CapturePayload::HeaderOnly,
        }
    }
}

/// `pcap_layout` default: a folder per day, then per hour.
pub const DEFAULT_LAYOUT: &str = "%Y-%m-%d/%H";
/// `pcap_max_age_secs` default: seven days.
pub const DEFAULT_MAX_AGE_SECS: u64 = 604_800;
/// `pcap_max_total_bytes` default: 50 GiB.
pub const DEFAULT_MAX_TOTAL_BYTES: u64 = 53_687_091_200;
/// `pcap_sweep_interval_secs` default.
pub const DEFAULT_SWEEP_INTERVAL_SECS: u64 = 300;
/// `pcap_buffer_packets` default.
pub const DEFAULT_BUFFER_PACKETS: usize = 8_192;

/// A node id made safe to put in a file name: anything outside `A-Za-z0-9._-` becomes `_`.
#[must_use]
pub(crate) fn file_safe_node_id(node_id: &str) -> String {
    let safe: String = node_id
        .chars()
        .map(|character| {
            if character.is_ascii_alphanumeric() || matches!(character, '.' | '_' | '-') {
                character
            } else {
                '_'
            }
        })
        .collect();
    if safe.is_empty() || safe.starts_with('.') {
        format!("node{safe}")
    } else {
        safe
    }
}

/// Where one capture's file goes, at `now`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct CapturePaths {
    pub(crate) folder: PathBuf,
    pub(crate) part: PathBuf,
    pub(crate) finished: PathBuf,
}

/// The paths of the capture `name` on `node_id`, started at `now`.
///
/// # Errors
/// The layout does not render (it was validated at startup, so this is a defensive refusal).
pub(crate) fn capture_paths(
    config: &SpoolConfig,
    node_id: &str,
    name: &str,
    now: SystemTime,
) -> Result<CapturePaths, layout::LayoutError> {
    let seconds = now
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs());
    let relative = layout::render(&config.layout, &layout::CivilTime::from_unix(seconds))?;
    let folder = if relative.is_empty() {
        config.directory.clone()
    } else {
        config.directory.join(relative)
    };
    let stem = format!("{name}.{}", file_safe_node_id(node_id));
    Ok(CapturePaths {
        part: folder.join(format!("{stem}{}", retention::PART_SUFFIX)),
        finished: folder.join(format!("{stem}{}", retention::FINAL_SUFFIX)),
        folder,
    })
}

/// Paces the retention sweep and keeps two from overlapping.
#[derive(Debug, Default)]
pub(crate) struct SweepPacer {
    last_unix_seconds: AtomicU64,
    running: AtomicBool,
}

impl SweepPacer {
    /// Whether a sweep is due at `now`; when it is, claims it.
    pub(crate) fn claim(&self, now: SystemTime, interval: Duration) -> bool {
        let seconds = now
            .duration_since(SystemTime::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_secs());
        if seconds < self.last_unix_seconds.load(Ordering::Relaxed) + interval.as_secs() {
            return false;
        }
        if self.running.swap(true, Ordering::AcqRel) {
            return false;
        }
        self.last_unix_seconds.store(seconds, Ordering::Relaxed);
        true
    }

    /// Release the claim once the sweep is over.
    pub(crate) fn finish(&self) {
        self.running.store(false, Ordering::Release);
    }
}

/// Run the retention sweep for `config` at `now` (blocking filesystem work).
pub(crate) fn sweep_spool(
    config: &SpoolConfig,
    now: SystemTime,
    live: &HashSet<PathBuf>,
) -> std::io::Result<retention::SweepReport> {
    if !Path::new(&config.directory).exists() {
        return Ok(retention::SweepReport::default());
    }
    retention::sweep(
        &config.directory,
        now,
        config.max_age,
        config.max_total_bytes,
        live,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_capture_lands_in_its_hour_folder_under_its_name_and_node() {
        let config = SpoolConfig::new("/var/spool/siphon-rtp/pcap");
        // 2026-12-18T14:30:00Z
        let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_797_604_200);
        let paths = capture_paths(&config, "rtp-ams-3", "c1", now).expect("paths");
        assert_eq!(
            paths.finished,
            Path::new("/var/spool/siphon-rtp/pcap/2026-12-18/14/c1.rtp-ams-3.media.pcap")
        );
        assert_eq!(
            paths.part,
            Path::new("/var/spool/siphon-rtp/pcap/2026-12-18/14/c1.rtp-ams-3.media.pcap.part")
        );
        assert_eq!(
            paths.folder,
            Path::new("/var/spool/siphon-rtp/pcap/2026-12-18/14")
        );
    }

    #[test]
    fn an_empty_layout_puts_files_in_the_spool_directory() {
        let mut config = SpoolConfig::new("/spool");
        config.layout = String::new();
        let paths = capture_paths(&config, "n1", "c1", SystemTime::UNIX_EPOCH).expect("paths");
        assert_eq!(paths.finished, Path::new("/spool/c1.n1.media.pcap"));
    }

    #[test]
    fn a_node_id_cannot_climb_out_of_the_folder() {
        assert_eq!(file_safe_node_id("rtp-ams-3.example"), "rtp-ams-3.example");
        assert_eq!(file_safe_node_id("a/b c"), "a_b_c");
        assert_eq!(file_safe_node_id("../x"), "node.._x");
        assert_eq!(file_safe_node_id(""), "node");
    }

    #[test]
    fn the_sweep_runs_once_per_interval_and_never_twice_at_once() {
        let pacer = SweepPacer::default();
        let interval = Duration::from_secs(300);
        let at = |seconds: u64| SystemTime::UNIX_EPOCH + Duration::from_secs(seconds);
        assert!(pacer.claim(at(1_000_000), interval));
        assert!(
            !pacer.claim(at(1_000_001), interval),
            "one is still running"
        );
        pacer.finish();
        assert!(!pacer.claim(at(1_000_100), interval), "not due yet");
        assert!(pacer.claim(at(1_000_300), interval));
    }
}
