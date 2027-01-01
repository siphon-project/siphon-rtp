//! The stub Mediation Function's reads end at a deadline even while the delivery connection keeps
//! streaming, so a PDU that never comes fails the test instead of spinning until the job is
//! cancelled: the gap between two PDUs is bounded on its own, but on a call whose other direction
//! streams that gap never opens.

#![allow(clippy::expect_used, reason = "test harness: a panic reports failure")]

mod common;

use std::time::Duration;

use common::x3_mdf::{
    from_target, rtp_from, to_target, Mdf, PduStream, CORRELATION_ID, READ_UNTIL_DEADLINE, SHORT,
};
use siphon_rtp_li::attributes::AttributeWriter;
use siphon_rtp_li::{PayloadDirection, PduHeader};
use tokio::io::{AsyncWriteExt, DuplexStream};

/// A delivery connection that streams `to_target` PDUs every 20 ms, numbered the way the engine
/// numbers them, until the reading side goes away.
fn streaming_peer() -> Mdf<DuplexStream> {
    let (mut writer, reader) = tokio::io::duplex(64 * 1024);
    tokio::spawn(async move {
        let mut attributes = Vec::new();
        let mut pdu = Vec::new();
        for sequence in 0u32.. {
            AttributeWriter::new(&mut attributes).sequence_number(sequence);
            siphon_rtp_li::encode(
                &PduHeader::x3_rtp([0; 16], CORRELATION_ID, PayloadDirection::ToTarget),
                &attributes,
                &rtp_from(0x0B0B_0B0B, sequence as u16),
                &mut pdu,
            )
            .expect("encode");
            if writer.write_all(&pdu).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    Mdf {
        stream: PduStream::new(reader),
        next_sequence: 0,
        seen: Vec::new(),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_for_a_pdu_that_never_comes_fails_at_its_deadline_while_the_peer_streams() {
    // The peer streams faster than the gap bound, so only the deadline can end this read.
    const WITHIN: Duration = Duration::from_secs(1);
    const _: () = assert!(WITHIN.as_millis() < SHORT.as_millis());
    let mut mdf = streaming_peer();
    let started = tokio::time::Instant::now();
    let short = mdf
        .try_read_until(WITHIN, |read| {
            read.iter()
                .any(|(direction, _)| *direction == from_target())
        })
        .await
        .expect_err("nothing from the target ever arrives");
    let took = started.elapsed();
    assert!(
        took >= WITHIN && took < SHORT,
        "ended by the deadline, not the gap bound: {took:?}"
    );
    assert_eq!(short.from_target, 0, "{short}");
    assert!(short.to_target > 10, "the peer kept streaming: {short}");
    let message = short.to_string();
    assert!(
        message.contains("from_target=0") && message.contains("to_target="),
        "the failure names what was read per direction: {message}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_read_whose_pdus_arrive_returns_well_before_its_deadline() {
    let mut mdf = streaming_peer();
    let started = tokio::time::Instant::now();
    mdf.try_read_until(READ_UNTIL_DEADLINE, |read| {
        read.iter()
            .filter(|(direction, _)| *direction == to_target())
            .count()
            >= 5
    })
    .await
    .expect("five PDUs arrive");
    assert!(
        started.elapsed() < SHORT,
        "returned when done: {:?}",
        started.elapsed()
    );
    assert_eq!(mdf.seen.len(), 5, "read exactly what it needed");
}

#[tokio::test(start_paused = true)]
#[should_panic(expected = "did not all arrive within 30s: read from_target=0")]
async fn read_until_panics_with_the_counts_instead_of_spinning() {
    // `read_until` is `try_read_until` at READ_UNTIL_DEADLINE, panicking; under a paused clock the
    // deadline passes without the test waiting for it. The outer timeout only bounds a regression.
    let mut mdf = streaming_peer();
    tokio::time::timeout(READ_UNTIL_DEADLINE * 2, async {
        mdf.read_until(|read| {
            read.iter()
                .any(|(direction, _)| *direction == from_target())
        })
        .await;
    })
    .await
    .expect("read_until ends by its own deadline, not this one");
}
