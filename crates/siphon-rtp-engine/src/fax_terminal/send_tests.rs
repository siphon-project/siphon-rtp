//! [`SendCore`] against the engine's own receiving core: the plumbing between datagrams, the
//! terminal, the page coding off the reactor and the events. Both terminals are checked against
//! spandsp's sessions in the fax crate; here the point is what the engine wraps around them.

use std::net::IpAddr;

use bytes::Bytes;
use siphon_rtp_fax::t30::{ReceiverConfig, TransmitterConfig};
use siphon_rtp_fax::terminal::{LinkConfig, ReceivingConfig};

use super::*;
use crate::fax_terminal::{FaxReceiveConfig, ReceiveCore};

const SOURCE_TIF: &[u8] = include_bytes!("../../../siphon-rtp-fax/tests/fixtures/t38/source.tif");
const SENDER: &str = "192.0.2.20:6004";
const RECEIVER: &str = "192.0.2.10:5004";
const SIP_CALL_ID: &str = "a84b4c76e66710@pc33.example.com";

const LINK: LinkConfig = LinkConfig {
    version: 2,
    redundancy: 2,
    max_datagram: 400,
};

fn address(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

fn ip(text: &str) -> IpAddr {
    address(text).ip()
}

fn source_pages() -> u32 {
    u32::try_from(Document::parse(SOURCE_TIF).unwrap().pages().len()).unwrap()
}

fn send_config(document: &[u8], ecm: bool) -> FaxSendConfig {
    let pages = u32::try_from(Document::parse(document).unwrap().pages().len()).unwrap();
    FaxSendConfig {
        call_id: "fax-call".into(),
        from_tag: "caller".into(),
        fax_id: "fax-2".into(),
        sip_call_id: Some(SIP_CALL_ID.into()),
        endpoint: EndpointId(8),
        accepted_source: SourceFilter::Exact(ip(RECEIVER)),
        learns: true,
        egress_dst: address(RECEIVER),
        terminal: SendingConfig {
            link: LINK,
            transmitter: TransmitterConfig {
                local_ident: "0001".into(),
                pages,
                ecm,
                ..TransmitterConfig::default()
            },
        },
        path: PathBuf::from("/var/spool/fax/out.tif"),
        document: Arc::from(document),
        events: None,
    }
}

fn receiver(ecm: bool, fine: bool) -> ReceiveCore {
    ReceiveCore::new(&FaxReceiveConfig {
        call_id: "far".into(),
        from_tag: "far".into(),
        fax_id: "fax-1".into(),
        sip_call_id: None,
        endpoint: EndpointId(7),
        accepted_source: SourceFilter::Exact(ip(SENDER)),
        learns: true,
        egress_dst: address(SENDER),
        terminal: ReceivingConfig {
            link: LINK,
            receiver: ReceiverConfig {
                local_ident: "0002".into(),
                ecm,
                fine,
                ..ReceiverConfig::default()
            },
        },
        path: PathBuf::from("/nonexistent/in.tif"),
        partial: PathBuf::from("/nonexistent/in.tif.partial"),
        events: None,
    })
    .unwrap()
}

fn packet(endpoint: u64, data: &[u8], source: &str) -> RxPacket {
    RxPacket {
        endpoint: EndpointId(endpoint),
        source: address(source),
        arrival: 0,
        data: Bytes::copy_from_slice(data),
    }
}

/// What a run between the two cores left.
struct Outcome {
    sent: Vec<Event>,
    sender_ending: Option<Ending>,
    receiver_ending: Option<Ending>,
}

/// Run both cores until `until` or until both have ended. `hold` keeps the sender's page work from
/// running until the terminal has asked for the page it codes, to see a page wanted before it is
/// ready.
fn run(sender: &mut SendCore, far: &mut ReceiveCore, until: u64, hold: bool) -> Outcome {
    let mut sent = Vec::new();
    let mut sender_ending = None;
    let mut receiver_ending = None;
    let mut out = Vec::new();
    let mut now = 0;
    let mut held: Option<PrepareWork> = None;
    loop {
        if let Some(work) = sender.take_work() {
            held = Some(work);
        }
        if let Some(work) = held.take() {
            if hold && sender.wanted != Some(work.page) {
                held = Some(work);
            } else {
                sender.prepare_done(work.run(), now);
            }
        }
        if let Some(work) = far.take_work() {
            far.page_done(work.run(), now);
        }
        sent.extend(sender.take_events());
        far.take_events().for_each(drop);
        if sender_ending.is_none() {
            sender_ending = sender.ending();
        }
        if receiver_ending.is_none() {
            receiver_ending = far.ending();
        }
        if sender_ending.is_some() && receiver_ending.is_some() {
            break;
        }
        let next = [sender.next_deadline(), far.next_deadline()]
            .into_iter()
            .flatten()
            .min();
        let Some(next) = next else {
            break;
        };
        now = now.max(next);
        if now > until {
            break;
        }
        sender.tick(now);
        far.tick(now);
        loop {
            out.clear();
            let Some(destination) = sender.poll_transmit(now, &mut out) else {
                break;
            };
            assert_eq!(destination, address(RECEIVER));
            far.datagram(&packet(7, &out, SENDER), now);
        }
        loop {
            out.clear();
            let Some(destination) = far.poll_transmit(now, &mut out) else {
                break;
            };
            assert_eq!(destination, address(SENDER));
            assert_eq!(
                sender.datagram(&packet(8, &out, RECEIVER), now),
                Ingress::Accepted
            );
        }
    }
    Outcome {
        sent,
        sender_ending,
        receiver_ending,
    }
}

fn pages_reported(events: &[Event]) -> Vec<&FaxPageReport> {
    events
        .iter()
        .filter_map(|event| match event {
            Event::FaxPage {
                page, direction, ..
            } => {
                assert_eq!(*direction, FaxDirection::Send);
                Some(page)
            }
            _ => None,
        })
        .collect()
}

fn send(ecm: bool, hold: bool) {
    let mut sender = SendCore::new(&send_config(SOURCE_TIF, ecm)).unwrap();
    let mut far = receiver(ecm, true);
    sender.start(0);
    far.start(0);
    let outcome = run(&mut sender, &mut far, 600_000, hold);
    let source = Document::parse(SOURCE_TIF).unwrap();
    // The receiver got every page, whole, with the source's lines.
    let received = outcome.receiver_ending.expect("the receiver finished");
    assert_eq!(received.failure, None);
    let written = Document::parse(&received.file).unwrap();
    assert_eq!(written.pages().len(), source.pages().len());
    for (written, source) in written.pages().iter().zip(source.pages()) {
        assert_eq!(written.lines, source.lines);
    }
    // One confirmed page report per page, as the receiver answered it.
    let reported = pages_reported(&outcome.sent);
    assert_eq!(reported.len(), source.pages().len());
    for (number, (report, page)) in reported.iter().zip(source.pages()).enumerate() {
        assert_eq!(report.page, u32::try_from(number + 1).unwrap());
        assert_eq!(report.result, FaxPageResult::Confirmed);
        assert_eq!(report.lines, page.lines);
        assert_eq!(report.y_resolution, 196);
        assert_eq!(report.bad_lines, 0);
    }
    let expected = if ecm {
        FaxCompression::Mmr
    } else {
        FaxCompression::Mr
    };
    assert_eq!(reported[0].compression, expected);
    let ending = outcome.sender_ending.expect("the sender finished");
    assert_eq!(ending.pages, source_pages());
    match sender.final_event(&ending, Ok(None)) {
        Event::FaxCompleted {
            direction,
            path,
            pages,
            remote_station_id,
            rate_bps,
            ecm: ran_ecm,
            sip_call_id,
            ..
        } => {
            assert_eq!(direction, FaxDirection::Send);
            assert_eq!(path, "/var/spool/fax/out.tif");
            assert_eq!(pages.len(), source.pages().len());
            assert_eq!(remote_station_id.as_deref(), Some("0002"));
            assert_eq!(rate_bps, 14_400);
            assert_eq!(ran_ecm, ecm);
            assert_eq!(sip_call_id.as_deref(), Some(SIP_CALL_ID));
        }
        other => panic!("expected completion, got {other:?}"),
    }
}

#[test]
fn a_document_goes_out_with_ecm_each_page_coded_for_the_dcs() {
    send(true, false);
}

#[test]
fn a_document_goes_out_without_ecm_each_page_coded_for_the_dcs() {
    send(false, false);
}

#[test]
fn a_page_wanted_before_its_coding_is_back_waits_for_it() {
    send(true, true);
    send(false, true);
}

#[test]
fn the_first_page_is_coded_as_soon_as_the_dcs_goes_out() {
    let mut sender = SendCore::new(&send_config(SOURCE_TIF, true)).unwrap();
    let mut far = receiver(true, true);
    sender.start(0);
    far.start(0);
    let mut out = Vec::new();
    let mut now = 0;
    loop {
        if sender.negotiated.is_some() {
            break;
        }
        let next = [sender.next_deadline(), far.next_deadline()]
            .into_iter()
            .flatten()
            .min()
            .expect("a deadline");
        now = now.max(next);
        assert!(now < 60_000, "no DCS");
        sender.tick(now);
        far.tick(now);
        while let Some(_destination) = sender.poll_transmit(now, &mut out) {
            far.datagram(&packet(7, &out, SENDER), now);
            out.clear();
        }
        while let Some(_destination) = far.poll_transmit(now, &mut out) {
            sender.datagram(&packet(8, &out, RECEIVER), now);
            out.clear();
        }
    }
    // The DCS is out; the training check still has to run, and page 1 is already being coded.
    assert_eq!(sender.wanted, None);
    let work = sender.take_work().expect("page 1 coding");
    assert_eq!(work.page, 1);
}

#[test]
fn a_receiver_without_fine_gets_every_second_line() {
    let mut sender = SendCore::new(&send_config(SOURCE_TIF, true)).unwrap();
    let mut far = receiver(true, false);
    sender.start(0);
    far.start(0);
    let outcome = run(&mut sender, &mut far, 600_000, false);
    let source = Document::parse(SOURCE_TIF).unwrap();
    let reported = pages_reported(&outcome.sent);
    assert_eq!(reported.len(), source.pages().len());
    for (report, page) in reported.iter().zip(source.pages()) {
        assert!(page.fine);
        assert_eq!(report.y_resolution, 98);
        assert_eq!(report.lines, page.lines.div_ceil(2));
    }
    assert_eq!(outcome.receiver_ending.unwrap().failure, None);
}

#[test]
fn a_stop_mid_document_ends_with_dcn_and_counts_the_confirmed_pages() {
    let mut sender = SendCore::new(&send_config(SOURCE_TIF, true)).unwrap();
    let mut far = receiver(true, true);
    sender.start(0);
    far.start(0);
    // Long enough to negotiate, not to finish.
    let outcome = run(&mut sender, &mut far, 8_000, false);
    assert!(outcome.sender_ending.is_none());
    let confirmed = sender.pages();
    sender.stop(FaxFailReason::Stopped, 8_000);
    let outcome = run(&mut sender, &mut far, 60_000, false);
    let ending = outcome.sender_ending.expect("the sender finished");
    assert_eq!(ending.pages, confirmed);
    match sender.final_event(&ending, Ok(None)) {
        Event::FaxFailed {
            reason,
            direction,
            pages_transferred,
            partial_path,
            ..
        } => {
            assert_eq!(reason, FaxFailReason::Stopped);
            assert_eq!(direction, FaxDirection::Send);
            assert_eq!(pages_transferred, confirmed);
            assert_eq!(partial_path, None);
        }
        other => panic!("expected the failure, got {other:?}"),
    }
    // The receiver heard the DCN: it did not time out.
    let far_ending = outcome.receiver_ending.expect("the receiver finished");
    assert_eq!(
        far_ending.failure.map(|(reason, _)| reason),
        Some(FaxFailReason::RemoteDisconnect)
    );
}

#[test]
fn a_call_that_ended_settles_at_once_and_sends_nothing() {
    let mut sender = SendCore::new(&send_config(SOURCE_TIF, true)).unwrap();
    sender.start(0);
    let mut out = Vec::new();
    assert!(sender.poll_transmit(0, &mut out).is_some());
    sender.end(FaxFailReason::CallEnded, true, 10);
    out.clear();
    assert_eq!(sender.poll_transmit(10, &mut out), None);
    assert_eq!(sender.next_deadline(), None);
    let ending = sender.ending().expect("settled at once");
    assert_eq!(
        ending.failure.map(|(reason, _)| reason),
        Some(FaxFailReason::CallEnded)
    );
}

#[test]
fn datagrams_from_elsewhere_or_another_endpoint_are_refused() {
    let mut sender = SendCore::new(&send_config(SOURCE_TIF, true)).unwrap();
    sender.start(0);
    // Any UDPTL datagram: the gate looks at where it came from, not what it says.
    let mut out = Vec::new();
    assert!(sender.poll_transmit(0, &mut out).is_some());
    assert_eq!(
        sender.datagram(&packet(8, &out, "198.51.100.9:5004"), 0),
        Ingress::Refused
    );
    assert_eq!(
        sender.datagram(&packet(9, &out, RECEIVER), 0),
        Ingress::Refused
    );
    assert_eq!(
        sender.datagram(&packet(8, &out, RECEIVER), 0),
        Ingress::Accepted
    );
    // Latched: the same address from another port is a new source.
    assert_eq!(
        sender.datagram(&packet(8, &out, "192.0.2.10:5006"), 0),
        Ingress::Refused
    );
}

#[test]
fn a_page_that_does_not_decode_fails_the_send_as_a_file_error() {
    // The file parses, but page 1's strip is damaged.
    let document = Document::parse(SOURCE_TIF).unwrap();
    let strip = document.strip(&document.pages()[0]);
    let offset = strip.as_ptr() as usize - SOURCE_TIF.as_ptr() as usize;
    let mut damaged = SOURCE_TIF.to_vec();
    for octet in &mut damaged[offset..offset + strip.len() / 2] {
        *octet = 0;
    }
    let mut sender = SendCore::new(&send_config(&damaged, true)).unwrap();
    let mut far = receiver(true, true);
    sender.start(0);
    far.start(0);
    let outcome = run(&mut sender, &mut far, 120_000, false);
    let ending = outcome.sender_ending.expect("the sender finished");
    match sender.final_event(&ending, Ok(None)) {
        Event::FaxFailed {
            reason,
            detail,
            pages_transferred,
            ..
        } => {
            assert_eq!(reason, FaxFailReason::FileError);
            assert!(detail.unwrap().starts_with("page 1 cannot be sent"));
            assert_eq!(pages_transferred, 0);
        }
        other => panic!("expected the failure, got {other:?}"),
    }
}

#[test]
fn a_document_the_config_does_not_match_is_refused() {
    let mut config = send_config(SOURCE_TIF, true);
    config.terminal.transmitter.pages += 1;
    assert!(SendCore::new(&config).is_err());
    let mut config = send_config(SOURCE_TIF, true);
    config.document = Arc::from(&b"not a tiff"[..]);
    assert!(SendCore::new(&config).is_err());
    let mut config = send_config(SOURCE_TIF, true);
    config.terminal.transmitter.local_ident = "not digits".into();
    assert!(SendCore::new(&config).is_err());
}

#[test]
fn a_page_coded_for_a_negotiation_that_has_since_changed_is_coded_again() {
    let mut sender = SendCore::new(&send_config(SOURCE_TIF, false)).unwrap();
    let mut far = receiver(false, true);
    sender.start(0);
    far.start(0);
    // Run until the DCS is out and page 1 is being coded.
    let mut out = Vec::new();
    let mut now = 0;
    let work = loop {
        if let Some(work) = sender.take_work() {
            break work;
        }
        now = [sender.next_deadline(), far.next_deadline()]
            .into_iter()
            .flatten()
            .min()
            .expect("a deadline")
            .max(now);
        assert!(now < 60_000, "no DCS");
        sender.tick(now);
        far.tick(now);
        while sender.poll_transmit(now, &mut out).is_some() {
            far.datagram(&packet(7, &out, SENDER), now);
            out.clear();
        }
        while far.poll_transmit(now, &mut out).is_some() {
            sender.datagram(&packet(8, &out, RECEIVER), now);
            out.clear();
        }
    };
    // A fallback lands while it is away: the rate, and so the fill, is not what it was coded for.
    let mut fallback = sender.negotiated.clone().unwrap();
    fallback.rate = siphon_rtp_fax::t30::SignallingRate::V29At7200;
    sender.negotiated = Some(fallback.clone());
    sender.wanted = Some(1);
    sender.prepare_done(work.run(), now);
    assert!(sender.prepared.is_none());
    let again = sender.take_work().expect("page 1 coded again");
    assert_eq!(again.page, 1);
    assert_eq!(again.negotiated, fallback);
}
