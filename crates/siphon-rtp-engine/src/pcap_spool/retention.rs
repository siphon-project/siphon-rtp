//! The spool's retention sweep: the oldest finished captures go first, by age and then by total size.
//!
//! What may be deleted is deliberately narrow: a finished capture file (`*.media.pcap`) and the
//! `.part` leftover of a capture that is **not** live (a crash). A `.part` of a live capture is never
//! touched, whatever its age or the spool's size, and no `.part` is ever deleted for size (only a
//! stale one, by age). Folders the sweep empties are removed, never the
//! spool directory itself, and nothing outside the layout's own files is deleted.
//!
//! The clock and the live set are arguments, so the policy is tested against a fake clock and a
//! temporary directory. The scan is blocking filesystem work and runs on a blocking thread.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

/// Suffix of a finished capture file.
pub(crate) const FINAL_SUFFIX: &str = ".media.pcap";
/// Suffix of a capture file still being written.
pub(crate) const PART_SUFFIX: &str = ".media.pcap.part";

/// What one sweep did.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SweepReport {
    pub(crate) removed_by_age: usize,
    pub(crate) removed_by_size: usize,
    pub(crate) folders_removed: usize,
    /// Bytes of spool files left after the sweep.
    pub(crate) bytes_kept: u64,
}

struct SpoolFile {
    path: PathBuf,
    modified: SystemTime,
    length: u64,
    /// A `.part` of a live capture: never deleted.
    live: bool,
    /// A `.part` at all, live or not: deleted by age when nobody is writing it, never by size (a
    /// capture that opened after the live set was read looks the same).
    partial: bool,
}

/// Sweep `root`: delete what is older than `max_age` at `now`, then the oldest finished files until
/// the spool fits `max_total_bytes`. `live` holds the `.part` paths of running captures.
pub(crate) fn sweep(
    root: &Path,
    now: SystemTime,
    max_age: Duration,
    max_total_bytes: u64,
    live: &HashSet<PathBuf>,
) -> std::io::Result<SweepReport> {
    let mut files = Vec::new();
    let mut folders = Vec::new();
    collect(root, live, &mut files, &mut folders)?;
    let mut report = SweepReport::default();
    // Oldest first, so the size pass takes the oldest and the age pass can stop at the first keeper.
    files.sort_by_key(|file| file.modified);
    let mut kept: Vec<SpoolFile> = Vec::with_capacity(files.len());
    for file in files {
        let expired = now
            .duration_since(file.modified)
            .is_ok_and(|age| age > max_age);
        if expired && !file.live && std::fs::remove_file(&file.path).is_ok() {
            report.removed_by_age += 1;
        } else {
            kept.push(file);
        }
    }
    let mut total: u64 = kept.iter().map(|file| file.length).sum();
    for file in &kept {
        if total <= max_total_bytes {
            break;
        }
        if file.live || file.partial {
            continue;
        }
        if std::fs::remove_file(&file.path).is_ok() {
            total = total.saturating_sub(file.length);
            report.removed_by_size += 1;
        }
    }
    report.bytes_kept = total;
    // Deepest folders first, so a folder emptied by removing its children goes in the same sweep.
    folders.sort_by_key(|folder| std::cmp::Reverse(folder.components().count()));
    for folder in folders {
        // `remove_dir` refuses a folder that still holds anything, which is exactly the check wanted.
        if std::fs::remove_dir(&folder).is_ok() {
            report.folders_removed += 1;
        }
    }
    Ok(report)
}

fn collect(
    folder: &Path,
    live: &HashSet<PathBuf>,
    files: &mut Vec<SpoolFile>,
    folders: &mut Vec<PathBuf>,
) -> std::io::Result<()> {
    for entry in std::fs::read_dir(folder)? {
        let entry = entry?;
        let file_type = entry.file_type()?;
        let path = entry.path();
        if file_type.is_dir() {
            // A folder that cannot be read is left alone; the rest of the spool is still swept.
            if collect(&path, live, files, folders).is_ok() {
                folders.push(path);
            }
        } else if file_type.is_file() {
            let name = entry.file_name();
            let name = name.to_string_lossy();
            if name.ends_with(FINAL_SUFFIX) || name.ends_with(PART_SUFFIX) {
                let metadata = entry.metadata()?;
                files.push(SpoolFile {
                    live: live.contains(&path),
                    partial: name.ends_with(PART_SUFFIX),
                    modified: metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH),
                    length: metadata.len(),
                    path,
                });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    const NOW_SECONDS: u64 = 1_800_000_000;

    fn now() -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_secs(NOW_SECONDS)
    }

    /// A file of `length` bytes last written `age_secs` before the fake now.
    fn file(root: &Path, relative: &str, length: usize, age_secs: u64) -> PathBuf {
        let path = root.join(relative);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("folder");
        let mut handle = std::fs::File::create(&path).expect("create");
        handle.write_all(&vec![0u8; length]).expect("write");
        handle
            .set_modified(now() - Duration::from_secs(age_secs))
            .expect("mtime");
        path
    }

    fn sweep_with(root: &Path, max_age_secs: u64, max_total: u64, live: &[&Path]) -> SweepReport {
        let live: HashSet<PathBuf> = live.iter().map(|path| path.to_path_buf()).collect();
        sweep(
            root,
            now(),
            Duration::from_secs(max_age_secs),
            max_total,
            &live,
        )
        .expect("sweep")
    }

    #[test]
    fn files_older_than_the_age_limit_go_and_their_empty_folders_with_them() {
        let spool = tempfile::tempdir().expect("tempdir");
        let old = file(
            spool.path(),
            "2026-12-01/08/old.n1.media.pcap",
            100,
            700_000,
        );
        let recent = file(spool.path(), "2026-12-18/08/new.n1.media.pcap", 100, 60);
        let report = sweep_with(spool.path(), 604_800, u64::MAX, &[]);
        assert_eq!((report.removed_by_age, report.removed_by_size), (1, 0));
        assert!(!old.exists());
        assert!(recent.exists());
        assert!(
            !spool.path().join("2026-12-01").exists(),
            "the emptied hour and day folders go"
        );
        assert!(spool.path().join("2026-12-18/08").exists());
        assert!(spool.path().exists(), "never the spool directory itself");
        assert_eq!(report.folders_removed, 2);
    }

    #[test]
    fn the_oldest_files_go_first_when_the_spool_is_over_its_size() {
        let spool = tempfile::tempdir().expect("tempdir");
        let oldest = file(spool.path(), "d1/h1/a.n1.media.pcap", 400, 300);
        let middle = file(spool.path(), "d1/h2/b.n1.media.pcap", 400, 200);
        let newest = file(spool.path(), "d2/h1/c.n1.media.pcap", 400, 100);
        let report = sweep_with(spool.path(), 604_800, 900, &[]);
        assert_eq!(report.removed_by_size, 1);
        assert!(!oldest.exists());
        assert!(middle.exists() && newest.exists());
        assert_eq!(report.bytes_kept, 800);
        let report = sweep_with(spool.path(), 604_800, 500, &[]);
        assert_eq!(report.removed_by_size, 1);
        assert!(!middle.exists() && newest.exists());
    }

    #[test]
    fn the_part_file_of_a_live_capture_is_never_deleted() {
        let spool = tempfile::tempdir().expect("tempdir");
        let live_part = file(
            spool.path(),
            "d1/h1/live.n1.media.pcap.part",
            5_000,
            900_000,
        );
        let stale_part = file(
            spool.path(),
            "d1/h1/crashed.n1.media.pcap.part",
            100,
            900_000,
        );
        let finished = file(spool.path(), "d1/h1/done.n1.media.pcap", 100, 900_000);
        // Over both limits: the live one is the only thing that must survive.
        let report = sweep_with(spool.path(), 604_800, 10, &[live_part.as_path()]);
        assert!(live_part.exists(), "a live capture's .part is untouchable");
        assert!(
            !stale_part.exists(),
            "a .part nobody is writing is crash debris"
        );
        assert!(!finished.exists());
        assert_eq!(report.removed_by_age, 2);
    }

    #[test]
    fn a_live_part_that_alone_exceeds_the_size_limit_stops_the_sweep_not_the_capture() {
        let spool = tempfile::tempdir().expect("tempdir");
        let live_part = file(spool.path(), "d/h/live.n1.media.pcap.part", 5_000, 10);
        let finished = file(spool.path(), "d/h/done.n1.media.pcap", 100, 20);
        let report = sweep_with(spool.path(), 604_800, 1_000, &[live_part.as_path()]);
        assert!(live_part.exists());
        assert!(!finished.exists(), "everything deletable went");
        assert_eq!(report.bytes_kept, 5_000);
    }

    #[test]
    fn only_the_engines_own_files_are_ever_deleted() {
        let spool = tempfile::tempdir().expect("tempdir");
        let foreign = file(spool.path(), "d/h/notes.txt", 100, 900_000);
        let merged = file(spool.path(), "d/h/c1.pcap", 100, 900_000);
        let report = sweep_with(spool.path(), 1, 0, &[]);
        assert!(foreign.exists() && merged.exists());
        assert_eq!(report.removed_by_age + report.removed_by_size, 0);
    }

    #[test]
    fn an_empty_or_missing_spool_is_not_an_error() {
        let spool = tempfile::tempdir().expect("tempdir");
        assert_eq!(sweep_with(spool.path(), 1, 1, &[]), SweepReport::default());
        assert!(sweep(
            &spool.path().join("missing"),
            now(),
            Duration::from_secs(1),
            1,
            &HashSet::new()
        )
        .is_err());
    }
}
