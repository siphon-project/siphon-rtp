//! The task that streams one capture's records to disk and closes the file.
//!
//! The file is written under a `.part` name, flushed and synced when the capture ends, and only then
//! renamed to its final name: a reader that waits for the final name, or for
//! [`Event::PcapFinalized`], never opens a half-written file. Writing is async and the queue in front
//! of it is bounded, so a slow disk costs packets (counted) and never stalls a call. Records pass
//! through a [`ReorderBuffer`] on the way, so the file goes forward in time although several media
//! actors feed the one queue.

use std::path::{Path, PathBuf};
use std::sync::atomic::Ordering;
use std::sync::Arc;

use siphon_rtp_media::pcap;
use siphon_rtp_proto::{CaptureEndReason, Event};
use tokio::io::AsyncWriteExt;

use super::reorder::ReorderBuffer;
use super::tap::{CaptureSink, PcapTotals};
use siphon_rtp_media::pcap::CapturedPacket;

/// Who a finished capture is reported for.
pub struct CaptureIdentity {
    pub call_id: String,
    pub from_tag: String,
    pub coverage: siphon_rtp_proto::CaptureCoverage,
    pub name: String,
}

/// Everything the writer needs, moved into its task.
pub struct WriterJob {
    pub file: tokio::fs::File,
    pub part_path: PathBuf,
    pub final_path: PathBuf,
    pub receiver: flume::Receiver<CapturedPacket>,
    pub sink: Arc<CaptureSink>,
    /// Becomes `Some(reason)` when the capture is told to end.
    pub stop: tokio::sync::watch::Receiver<Option<CaptureEndReason>>,
    pub identity: CaptureIdentity,
    pub events: Option<flume::Sender<Event>>,
    pub totals: Arc<PcapTotals>,
}

/// What the writer ended with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WriterOutcome {
    pub packets: u64,
    pub reason: CaptureEndReason,
    pub path: PathBuf,
}

/// Run one capture's writer to its end and report the finished file. See the module documentation.
pub async fn run_writer(job: WriterJob) -> WriterOutcome {
    let WriterJob {
        mut file,
        part_path,
        final_path,
        receiver,
        sink,
        mut stop,
        identity,
        events,
        totals,
    } = job;
    let mut packets = 0u64;
    let mut failed = false;
    let mut reorder = ReorderBuffer::default();
    // Releases what a quiet call holds (see `ReorderBuffer`): twice a window, so a record waits at
    // most a window and a half for the clock.
    let mut tick = tokio::time::interval(std::time::Duration::from_micros(
        super::reorder::REORDER_WINDOW_MICROS / 2,
    ));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    if let Err(error) = file.write_all(&pcap::global_header()).await {
        tracing::warn!(target: "siphon_rtp::media", %error, path = %part_path.display(), "pcap capture: could not write the file header");
        failed = true;
    }
    let mut requested = None;
    while !failed {
        tokio::select! {
            biased;
            changed = stop.changed() => {
                // A dropped stop sender means the engine is going away: finish as a deleted call.
                requested = Some(match changed {
                    Ok(()) => (*stop.borrow()).unwrap_or(CaptureEndReason::CallDeleted),
                    Err(_) => CaptureEndReason::CallDeleted,
                });
                break;
            }
            record = receiver.recv_async() => {
                let Ok(record) = record else { break };
                reorder.push(record);
                failed = write_ready(&mut reorder, &mut file, &part_path, &mut packets, &totals).await;
            }
            _ = tick.tick() => {
                failed = write_ready(&mut reorder, &mut file, &part_path, &mut packets, &totals).await;
            }
        }
    }
    // Nothing more is queued from here on, whichever way the loop ended; what is already in the
    // queue is the last of the call and is written before the file closes.
    sink.close();
    while let Ok(record) = receiver.try_recv() {
        reorder.push(record);
    }
    while !failed {
        let Some(record) = reorder.pop() else {
            break;
        };
        failed = write_record(&mut file, &record, &part_path, &mut packets, &totals).await;
    }
    let mut reason = requested.unwrap_or(CaptureEndReason::CallDeleted);
    if failed {
        reason = CaptureEndReason::WriteError;
    }
    let closed = close_and_rename(&mut file, &part_path, &final_path).await;
    let path = match closed {
        Ok(()) => {
            totals.files_finalized.fetch_add(1, Ordering::Relaxed);
            final_path
        }
        Err(error) => {
            tracing::error!(target: "siphon_rtp::media", %error, path = %part_path.display(), "pcap capture: could not close the file");
            reason = CaptureEndReason::WriteError;
            part_path
        }
    };
    let dropped = sink.dropped();
    tracing::info!(
        target: "siphon_rtp::media",
        call_id = %identity.call_id,
        name = %identity.name,
        path = %path.display(),
        packets,
        dropped,
        late = reorder.late(),
        ?reason,
        "pcap capture finalized"
    );
    // Only now, after the rename: a consumer that acts on the event never sees a `.part`.
    if let Some(events) = events {
        let _ = events.try_send(Event::PcapFinalized(siphon_rtp_proto::PcapFinalized {
            call_id: identity.call_id,
            from_tag: identity.from_tag,
            coverage: identity.coverage,
            name: identity.name,
            path: path.to_string_lossy().into_owned(),
            packets,
            dropped,
            reason,
        }));
    }
    WriterOutcome {
        packets,
        reason,
        path,
    }
}

/// Write every record the buffer is ready to let go of; `true` when a write failed.
async fn write_ready(
    reorder: &mut ReorderBuffer,
    file: &mut tokio::fs::File,
    path: &Path,
    packets: &mut u64,
    totals: &PcapTotals,
) -> bool {
    let now_micros = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| {
            u64::try_from(since.as_micros()).unwrap_or(u64::MAX)
        });
    while let Some(record) = reorder.pop_ready(now_micros) {
        if write_record(file, &record, path, packets, totals).await {
            return true;
        }
    }
    false
}

/// Write one record; `true` when the write failed.
async fn write_record(
    file: &mut tokio::fs::File,
    record: &CapturedPacket,
    path: &Path,
    packets: &mut u64,
    totals: &PcapTotals,
) -> bool {
    #[cfg(test)]
    if injected_failure(path) {
        return true;
    }
    match file.write_all(&pcap::frame(record)).await {
        Ok(()) => {
            *packets += 1;
            totals.packets_written.fetch_add(1, Ordering::Relaxed);
            false
        }
        Err(error) => {
            tracing::warn!(target: "siphon_rtp::media", %error, path = %path.display(), "pcap capture: write failed, closing the file");
            true
        }
    }
}

/// Test seam: a write to a file whose path contains one of these markers fails, as a full disk would.
#[cfg(test)]
pub(crate) static FAILING_PATHS: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

#[cfg(test)]
fn injected_failure(path: &Path) -> bool {
    let path = path.to_string_lossy();
    FAILING_PATHS
        .lock()
        .is_ok_and(|markers| markers.iter().any(|marker| path.contains(marker.as_str())))
}

/// Flush, sync and rename the finished file, then sync its folder so the rename survives a crash.
async fn close_and_rename(
    file: &mut tokio::fs::File,
    part_path: &Path,
    final_path: &Path,
) -> std::io::Result<()> {
    file.flush().await?;
    file.sync_all().await?;
    tokio::fs::rename(part_path, final_path).await?;
    if let Some(folder) = final_path.parent() {
        // Best effort: not every filesystem lets a directory be synced.
        if let Ok(folder) = tokio::fs::File::open(folder).await {
            let _ = folder.sync_all().await;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use siphon_rtp_proto::CapturePayloadPolicy;

    fn record(sequence: u16) -> CapturedPacket {
        let mut payload = vec![0x80, 0x00];
        payload.extend_from_slice(&sequence.to_be_bytes());
        payload.extend_from_slice(&[0, 0, 0, 160, 0xde, 0xad, 0xbe, 0xef]);
        payload.extend_from_slice(&[0x55; 160]);
        CapturedPacket::new(
            "203.0.113.5:40000".parse().expect("addr"),
            "198.51.100.1:20000".parse().expect("addr"),
            bytes::Bytes::from(payload),
            1_700_000_000_000_000 + u64::from(sequence) * 20_000,
        )
    }

    struct Rig {
        directory: tempfile::TempDir,
        sender: flume::Sender<CapturedPacket>,
        stop: tokio::sync::watch::Sender<Option<CaptureEndReason>>,
        events: flume::Receiver<Event>,
        sink: Arc<CaptureSink>,
        totals: Arc<PcapTotals>,
        task: tokio::task::JoinHandle<WriterOutcome>,
    }

    async fn rig() -> Rig {
        let directory = tempfile::tempdir().expect("tempdir");
        let part_path = directory.path().join("c1.node-1.media.pcap.part");
        let final_path = directory.path().join("c1.node-1.media.pcap");
        let file = tokio::fs::File::create(&part_path).await.expect("create");
        let (sender, receiver) = flume::bounded(64);
        let totals = Arc::new(PcapTotals::default());
        let sink = CaptureSink::new(
            sender.clone(),
            CapturePayloadPolicy::default(),
            totals.clone(),
        );
        let (stop, stop_receiver) = tokio::sync::watch::channel(None);
        let (event_sender, events) = flume::bounded(8);
        let task = tokio::spawn(run_writer(WriterJob {
            file,
            part_path,
            final_path,
            receiver,
            sink: sink.clone(),
            stop: stop_receiver,
            identity: CaptureIdentity {
                call_id: "c1".into(),
                from_tag: "a".into(),
                coverage: siphon_rtp_proto::CaptureCoverage::Leg,
                name: "c1".into(),
            },
            events: Some(event_sender),
            totals: totals.clone(),
        }));
        Rig {
            directory,
            sender,
            stop,
            events,
            sink,
            totals,
            task,
        }
    }

    #[tokio::test]
    async fn the_file_is_a_part_until_stopped_then_renamed_and_reported() {
        let rig = rig().await;
        for sequence in 0..5 {
            rig.sender
                .send_async(record(sequence))
                .await
                .expect("queued");
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        let part = rig.directory.path().join("c1.node-1.media.pcap.part");
        assert!(part.exists(), "being written under the .part name");
        assert!(!rig.directory.path().join("c1.node-1.media.pcap").exists());
        assert!(
            rig.events.try_recv().is_err(),
            "nothing is reported while it is open"
        );

        rig.stop
            .send(Some(CaptureEndReason::Stopped))
            .expect("stop");
        let outcome = rig.task.await.expect("writer");
        assert_eq!(outcome.packets, 5);
        assert_eq!(outcome.reason, CaptureEndReason::Stopped);
        assert!(!part.exists(), "the .part name is gone");
        let finished = std::fs::read(&outcome.path).expect("final file");
        assert_eq!(&finished[..4], &[0xd4, 0xc3, 0xb2, 0xa1], "libpcap magic");
        let Event::PcapFinalized(report) = rig.events.try_recv().expect("event") else {
            panic!("a pcap_finalized event");
        };
        assert_eq!(
            (report.packets, report.dropped, report.reason),
            (5, 0, CaptureEndReason::Stopped)
        );
        assert_eq!(report.path, outcome.path.to_string_lossy());
        assert_eq!(rig.totals.packets_written.load(Ordering::Relaxed), 5);
        assert_eq!(rig.totals.files_finalized.load(Ordering::Relaxed), 1);
        assert!(rig.sink.is_closed());
    }

    #[tokio::test]
    async fn what_was_queued_before_the_stop_is_written_before_the_file_closes() {
        let rig = rig().await;
        for sequence in 0..20 {
            rig.sender.send(record(sequence)).expect("queued");
        }
        rig.stop
            .send(Some(CaptureEndReason::CallDeleted))
            .expect("stop");
        let outcome = rig.task.await.expect("writer");
        assert_eq!(outcome.packets, 20);
        assert_eq!(outcome.reason, CaptureEndReason::CallDeleted);
    }

    fn stamped(sequence: u16, timestamp_micros: u64) -> CapturedPacket {
        let base = record(sequence);
        CapturedPacket::new(
            base.source,
            base.destination,
            base.payload.clone(),
            timestamp_micros,
        )
    }

    fn now_micros() -> u64 {
        u64::try_from(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("after the epoch")
                .as_micros(),
        )
        .expect("fits")
    }

    /// The (timestamp, RTP sequence) of every record in a finished file, in file order.
    fn file_records(path: &Path) -> Vec<(u64, u16)> {
        let bytes = std::fs::read(path).expect("final file");
        let mut offset = 24;
        let mut out = Vec::new();
        while offset + 16 <= bytes.len() {
            let word =
                |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().expect("four bytes"));
            let micros = u64::from(word(offset)) * 1_000_000 + u64::from(word(offset + 4));
            let included = word(offset + 8) as usize;
            let frame = &bytes[offset + 16..offset + 16 + included];
            // Ethernet 14 + IPv4 20 + UDP 8, then the RTP sequence number at RTP offset 2
            let sequence = u16::from_be_bytes([frame[44], frame[45]]);
            out.push((micros, sequence));
            offset += 16 + included;
        }
        out
    }

    #[tokio::test]
    async fn records_queued_out_of_timestamp_order_are_written_in_timestamp_order() {
        // Two media actors feed one capture: one stamps a packet a couple of milliseconds before the
        // other but gets it into the queue after it. The file must still go forward in time.
        let rig = rig().await;
        // stamps ten seconds ahead of the clock: only newer records can release them here
        let base = now_micros() + 10_000_000;
        let arrivals = [
            (1, base + 2_000),
            (0, base),
            (3, base + 21_900),
            (2, base + 20_000),
            (4, base + 40_000),
        ];
        for (sequence, timestamp) in arrivals {
            rig.sender
                .send_async(stamped(sequence, timestamp))
                .await
                .expect("queued");
        }
        rig.stop
            .send(Some(CaptureEndReason::Stopped))
            .expect("stop");
        let outcome = rig.task.await.expect("writer");
        assert_eq!(outcome.packets, 5);
        let written = file_records(&outcome.path);
        assert_eq!(
            written
                .iter()
                .map(|(_, sequence)| *sequence)
                .collect::<Vec<_>>(),
            vec![0, 1, 2, 3, 4],
            "file order is timestamp order: {written:?}"
        );
        assert!(written.windows(2).all(|pair| pair[0].0 <= pair[1].0));
    }

    #[tokio::test]
    async fn a_record_is_written_once_a_record_a_window_newer_has_arrived() {
        // The buffer holds only what may still be overtaken: a long call's .part keeps growing.
        let rig = rig().await;
        // stamps ten seconds ahead of the clock: only newer records can release them here
        let base = now_micros() + 10_000_000;
        let window = super::super::reorder::REORDER_WINDOW_MICROS;
        rig.sender
            .send_async(stamped(0, base))
            .await
            .expect("queued");
        rig.sender
            .send_async(stamped(1, base + window))
            .await
            .expect("queued");
        let part = rig.directory.path().join("c1.node-1.media.pcap.part");
        let header_and_one = 24 + 16 + 14 + 20 + 8 + 172;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::fs::metadata(&part).map(|meta| meta.len()).unwrap_or(0) < header_and_one as u64 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the older record was never written"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(
            std::fs::metadata(&part).expect("part").len(),
            header_and_one as u64,
            "only the record a full window older than the newest is out; the newest is held"
        );
        rig.stop
            .send(Some(CaptureEndReason::Stopped))
            .expect("stop");
        assert_eq!(rig.task.await.expect("writer").packets, 2);
    }

    #[tokio::test]
    async fn a_quiet_call_has_its_last_record_on_disk_without_anything_newer() {
        // On hold or one-way, nothing newer comes to release the last packet: the clock does.
        let rig = rig().await;
        rig.sender
            .send_async(stamped(0, now_micros()))
            .await
            .expect("queued");
        let part = rig.directory.path().join("c1.node-1.media.pcap.part");
        let header_and_one = (24 + 16 + 14 + 20 + 8 + 172) as u64;
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while std::fs::metadata(&part).map(|meta| meta.len()).unwrap_or(0) < header_and_one {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the record of a quiet call was never written while the call was up"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        rig.stop
            .send(Some(CaptureEndReason::Stopped))
            .expect("stop");
        assert_eq!(rig.task.await.expect("writer").packets, 1);
    }

    #[tokio::test]
    async fn an_engine_that_goes_away_still_closes_the_file() {
        let rig = rig().await;
        rig.sender.send(record(0)).expect("queued");
        drop(rig.stop);
        let outcome = rig.task.await.expect("writer");
        assert_eq!(outcome.packets, 1);
        assert!(outcome.path.to_string_lossy().ends_with(".media.pcap"));
    }

    #[tokio::test]
    async fn a_failed_close_is_reported_as_a_write_error_on_the_part_file() {
        let directory = tempfile::tempdir().expect("tempdir");
        let part_path = directory.path().join("c1.part");
        // The final name is in a folder that does not exist, so the rename fails.
        let final_path = directory.path().join("missing").join("c1.pcap");
        let file = tokio::fs::File::create(&part_path).await.expect("create");
        let (sender, receiver) = flume::bounded(4);
        let totals = Arc::new(PcapTotals::default());
        let sink = CaptureSink::new(
            sender.clone(),
            CapturePayloadPolicy::default(),
            totals.clone(),
        );
        let (stop, stop_receiver) = tokio::sync::watch::channel(None);
        let (event_sender, events) = flume::bounded(4);
        let task = tokio::spawn(run_writer(WriterJob {
            file,
            part_path: part_path.clone(),
            final_path,
            receiver,
            sink,
            stop: stop_receiver,
            identity: CaptureIdentity {
                call_id: "c1".into(),
                from_tag: "a".into(),
                coverage: siphon_rtp_proto::CaptureCoverage::Leg,
                name: "c1".into(),
            },
            events: Some(event_sender),
            totals,
        }));
        stop.send(Some(CaptureEndReason::Stopped)).expect("stop");
        let outcome = task.await.expect("writer");
        assert_eq!(outcome.reason, CaptureEndReason::WriteError);
        assert_eq!(outcome.path, part_path);
        let Event::PcapFinalized(report) = events.try_recv().expect("event") else {
            panic!("a pcap_finalized event");
        };
        assert_eq!(report.reason, CaptureEndReason::WriteError);
    }
}
