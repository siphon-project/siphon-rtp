//! [`ReceiveCore`] driven by the fax crate's own sending terminal: the plumbing between datagrams,
//! the terminal, the page collector and the file. Whether the terminal itself interoperates is
//! checked against spandsp's sessions in the crate and in `tests/fax_receive.rs`.

use std::net::{IpAddr, Ipv4Addr};

use bytes::Bytes;
use siphon_rtp_fax::t30::{ReceiverConfig, TransmitterConfig, TransmitterEvent};
use siphon_rtp_fax::terminal::{LinkConfig, SendingConfig, SendingEvent, SendingTerminal};
use siphon_rtp_fax::tiff::{Document, PagePreparer};

use super::*;

const SOURCE_TIF: &[u8] = include_bytes!("../../../siphon-rtp-fax/tests/fixtures/t38/source.tif");
const CALLER: &str = "192.0.2.10:5004";

fn address(text: &str) -> SocketAddr {
    text.parse().unwrap()
}

const LINK: LinkConfig = LinkConfig {
    version: 2,
    redundancy: 2,
    max_datagram: 400,
};

fn config(ecm: bool) -> FaxReceiveConfig {
    FaxReceiveConfig {
        call_id: "fax-call".into(),
        from_tag: "caller".into(),
        fax_id: "fax-1".into(),
        sip_call_id: Some("a84b4c76e66710@pc33.example.com".into()),
        endpoint: EndpointId(7),
        accepted_source: SourceFilter::Exact(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
        learns: true,
        egress_dst: address(CALLER),
        terminal: ReceivingConfig {
            link: LINK,
            receiver: ReceiverConfig {
                local_ident: "0002".into(),
                ecm,
                ..ReceiverConfig::default()
            },
        },
        path: PathBuf::from("/nonexistent/fax.tif"),
        partial: PathBuf::from("/nonexistent/fax.tif.partial"),
        events: None,
    }
}

fn packet(data: &[u8], source: &str) -> RxPacket {
    RxPacket {
        endpoint: EndpointId(7),
        source: address(source),
        arrival: 0,
        data: Bytes::copy_from_slice(data),
    }
}

/// The caller's fax machine: our sending terminal with the source document.
struct Caller {
    terminal: SendingTerminal,
    preparer: PagePreparer,
    page: Vec<u8>,
    events: Vec<TransmitterEvent>,
}

impl Caller {
    fn new(ecm: bool) -> Self {
        let pages = u32::try_from(Document::parse(SOURCE_TIF).unwrap().pages().len()).unwrap();
        Self {
            terminal: SendingTerminal::new(SendingConfig {
                link: LINK,
                transmitter: TransmitterConfig {
                    local_ident: "0001".into(),
                    pages,
                    ecm,
                    ..TransmitterConfig::default()
                },
            })
            .unwrap(),
            preparer: PagePreparer::new().unwrap(),
            page: Vec::new(),
            events: Vec::new(),
        }
    }

    fn events(&mut self, now: u64) {
        while let Some(event) = self.terminal.poll_event() {
            match event {
                SendingEvent::PageWanted(number) => {
                    let document = Document::parse(SOURCE_TIF).unwrap();
                    let page = &document.pages()[usize::try_from(number - 1).unwrap()];
                    let negotiated = self.terminal.negotiated().unwrap().clone();
                    self.preparer
                        .prepare(&document, page, &negotiated, &mut self.page)
                        .unwrap();
                    assert!(self.terminal.supply_page(number, &self.page, now));
                }
                SendingEvent::Session(event) => self.events.push(event),
            }
        }
    }
}

/// Run the call until `until` or until the core has ended; every event the core sent.
fn run(core: &mut ReceiveCore, caller: &mut Caller, until: u64) -> (Vec<Event>, Option<Ending>) {
    let mut events = Vec::new();
    let mut out = Vec::new();
    let mut now = 0;
    loop {
        if let Some(work) = core.take_work() {
            core.page_done(work.run(), now);
        }
        events.extend(core.take_events());
        if let Some(ending) = core.ending() {
            return (events, Some(ending));
        }
        let next = [core.next_deadline(), caller.terminal.next_deadline()]
            .into_iter()
            .flatten()
            .min();
        let Some(next) = next else {
            return (events, None);
        };
        now = now.max(next);
        if now > until {
            return (events, None);
        }
        core.tick(now);
        loop {
            out.clear();
            let Some(destination) = core.poll_transmit(now, &mut out) else {
                break;
            };
            assert_eq!(destination, address(CALLER));
            caller.terminal.receive(&out, now).unwrap();
        }
        caller.terminal.tick(now);
        caller.events(now);
        loop {
            out.clear();
            if !caller.terminal.poll_transmit(now, &mut out).unwrap() {
                break;
            }
            assert_eq!(core.datagram(&packet(&out, CALLER), now), Ingress::Accepted);
        }
        caller.events(now);
    }
}

fn receive(ecm: bool) {
    let mut core = ReceiveCore::new(&config(ecm)).unwrap();
    let mut caller = Caller::new(ecm);
    core.start(0);
    caller.terminal.start(0);
    let (events, ending) = run(&mut core, &mut caller, 600_000);
    let ending = ending.expect("the session ends");
    assert_eq!(ending.failure, None, "{events:?}");
    let source = Document::parse(SOURCE_TIF).unwrap();
    assert_eq!(ending.pages, u32::try_from(source.pages().len()).unwrap());
    // The file reads back under the strict profile with every page's line count.
    let written = Document::parse(&ending.file).unwrap();
    assert_eq!(written.pages().len(), source.pages().len());
    for (written, source) in written.pages().iter().zip(source.pages()) {
        assert_eq!(written.lines, source.lines);
    }
    let pages: Vec<&FaxPageReport> = events
        .iter()
        .filter_map(|event| match event {
            Event::FaxPage { page, .. } => Some(page),
            _ => None,
        })
        .collect();
    assert_eq!(pages.len(), source.pages().len());
    assert_eq!(pages[0].page, 1);
    assert_eq!(pages[0].result, FaxPageResult::Confirmed);
    assert_eq!(pages[0].width_px, 1728);
    assert_eq!(pages[0].x_resolution, 204);
    assert_eq!(pages[0].y_resolution, 196);
    assert_eq!(pages[0].bad_lines, 0);
    let expected = if ecm {
        FaxCompression::Mmr
    } else {
        FaxCompression::Mr
    };
    assert_eq!(pages[0].compression, expected);
    let completed = core.final_event(&ending, Ok(Some(PathBuf::from("/nonexistent/fax.tif"))));
    match completed {
        Event::FaxCompleted {
            pages,
            remote_station_id,
            rate_bps,
            ecm: ran_ecm,
            transport,
            path,
            sip_call_id,
            ..
        } => {
            assert_eq!(
                sip_call_id.as_deref(),
                Some("a84b4c76e66710@pc33.example.com")
            );
            assert_eq!(pages.len(), source.pages().len());
            assert_eq!(remote_station_id.as_deref(), Some("0001"));
            assert_eq!(rate_bps, 14_400);
            assert_eq!(ran_ecm, ecm);
            assert_eq!(transport, FaxTransport::T38);
            assert_eq!(path, "/nonexistent/fax.tif");
        }
        other => panic!("expected FaxCompleted, got {other:?}"),
    }
}

#[test]
fn a_document_sent_without_ecm_is_received_into_the_file() {
    receive(false);
}

#[test]
fn a_document_sent_with_ecm_is_received_into_the_file() {
    receive(true);
}

#[test]
fn datagrams_from_an_unsignalled_source_or_a_second_source_are_refused() {
    let mut core = ReceiveCore::new(&config(true)).unwrap();
    core.start(0);
    // A UDPTL datagram carrying `no-signal` (T.38 Annex D).
    let datagram = [0x00, 0x01, 0x01, 0x00, 0x00, 0x00];
    assert_eq!(
        core.datagram(&packet(&datagram, "203.0.113.5:5004"), 10),
        Ingress::Refused,
        "not the signalled address"
    );
    assert_eq!(
        core.datagram(&packet(&datagram, CALLER), 10),
        Ingress::Accepted
    );
    assert_eq!(
        core.datagram(&packet(&datagram, "192.0.2.10:6000"), 10),
        Ingress::Refused,
        "the latch never moves"
    );
    let mut other_endpoint = packet(&datagram, CALLER);
    other_endpoint.endpoint = EndpointId(8);
    assert_eq!(core.datagram(&other_endpoint, 10), Ingress::Refused);
}

#[test]
fn answers_go_to_the_latched_source() {
    let mut config = config(true);
    config.accepted_source = SourceFilter::Any;
    let mut core = ReceiveCore::new(&config).unwrap();
    core.start(0);
    let datagram = [0x00, 0x01, 0x01, 0x00, 0x00, 0x00];
    core.datagram(&packet(&datagram, "198.51.100.20:7000"), 10);
    let mut out = Vec::new();
    let mut destinations = Vec::new();
    for now in [0, 200, 3_300, 5_000] {
        core.tick(now);
        while let Some(destination) = core.poll_transmit(now, &mut out) {
            destinations.push(destination);
            out.clear();
        }
    }
    assert!(!destinations.is_empty());
    assert!(destinations
        .iter()
        .all(|destination| *destination == address("198.51.100.20:7000")));
}

#[test]
fn a_stop_mid_document_sends_dcn_and_keeps_the_pages_received() {
    let mut core = ReceiveCore::new(&config(false)).unwrap();
    let mut caller = Caller::new(false);
    core.start(0);
    caller.terminal.start(0);
    // Into the first page: far enough for training and some data.
    let (_, ending) = run(&mut core, &mut caller, 9_000);
    assert!(ending.is_none());
    core.stop(FaxFailReason::Stopped, 9_000);
    assert!(core.ending().is_none(), "DCN goes out first");
    let (_, ending) = run(&mut core, &mut caller, 60_000);
    let ending = ending.expect("ends once DCN is out");
    assert_eq!(ending.failure, Some((FaxFailReason::Stopped, None)));
    assert_eq!(ending.pages, 0);
    assert!(caller.terminal.is_done(), "the sender heard DCN");
    assert!(matches!(
        caller.events.last(),
        Some(TransmitterEvent::Failed {
            reason: FailReason::RemoteDisconnect,
            ..
        })
    ));
}

#[test]
fn a_call_that_ended_settles_at_once_and_sends_nothing_more() {
    let mut core = ReceiveCore::new(&config(true)).unwrap();
    core.start(0);
    core.stop(FaxFailReason::CallEnded, 100);
    assert_eq!(core.next_deadline(), None);
    let mut out = Vec::new();
    assert_eq!(core.poll_transmit(10_000, &mut out), None);
    let ending = core.ending().expect("settled at once");
    assert_eq!(ending.failure, Some((FaxFailReason::CallEnded, None)));
    let event = core.final_event(&ending, Ok(None));
    assert!(matches!(
        event,
        Event::FaxFailed {
            reason: FaxFailReason::CallEnded,
            pages_transferred: 0,
            partial_path: None,
            ..
        }
    ));
}

#[test]
fn a_file_that_cannot_be_written_fails_the_fax_as_a_file_error() {
    let mut core = ReceiveCore::new(&config(true)).unwrap();
    core.start(0);
    core.stop(FaxFailReason::CallEnded, 0);
    let ending = core.ending().unwrap();
    let event = core.final_event(&ending, Err("disk full".into()));
    match event {
        Event::FaxFailed { reason, detail, .. } => {
            assert_eq!(reason, FaxFailReason::FileError);
            assert_eq!(detail.as_deref(), Some("disk full"));
        }
        other => panic!("expected FaxFailed, got {other:?}"),
    }
}

#[test]
fn the_terminals_reasons_map_onto_the_controllers() {
    assert_eq!(
        fail_reason(FailReason::T1Expired),
        (FaxFailReason::T1Expired, None)
    );
    assert_eq!(
        fail_reason(FailReason::Incompatible("no modem in common")),
        (
            FaxFailReason::Incompatible,
            Some("incompatible: no modem in common".into())
        )
    );
    assert_eq!(
        fail_reason(FailReason::PageRejected(2)).0,
        FaxFailReason::PageRejected
    );
    assert_eq!(
        fail_reason(FailReason::Stopped),
        (FaxFailReason::Stopped, None)
    );
}

#[test]
fn a_bad_station_id_is_refused_when_the_terminal_is_built() {
    let mut config = config(true);
    config.terminal.receiver.local_ident = "not a number".into();
    assert!(ReceiveCore::new(&config).is_err());
}

/// [`run`] with every page's decode held back, as a busy blocking pool would: the session goes on
/// and the pages queue behind the one away.
fn run_holding_work(core: &mut ReceiveCore, caller: &mut Caller, until: u64) {
    let mut out = Vec::new();
    let mut now = 0;
    while !core.completed {
        let next = [core.next_deadline(), caller.terminal.next_deadline()]
            .into_iter()
            .flatten()
            .min()
            .expect("the session goes on");
        now = now.max(next);
        assert!(now <= until, "the session never completed");
        core.tick(now);
        while let Some(destination) = core.poll_transmit(now, &mut out) {
            assert_eq!(destination, address(CALLER));
            caller.terminal.receive(&out, now).unwrap();
            out.clear();
        }
        caller.terminal.tick(now);
        caller.events(now);
        loop {
            out.clear();
            if !caller.terminal.poll_transmit(now, &mut out).unwrap() {
                break;
            }
            core.datagram(&packet(&out, CALLER), now);
        }
        caller.events(now);
    }
}

#[test]
fn ecm_pages_that_end_while_a_decode_is_away_are_each_kept_and_a_call_end_keeps_the_document() {
    let mut core = ReceiveCore::new(&config(true)).unwrap();
    let mut caller = Caller::new(true);
    core.start(0);
    caller.terminal.start(0);
    // Every page ends while the first one is still away: the boundaries queue behind it.
    let held = core.take_work();
    run_holding_work(&mut core, &mut caller, 600_000);
    assert!(held.is_none());
    let mut work = core.take_work().expect("the first page is away");
    // The call ends before the decodes are back: the document is complete all the same.
    core.stop(FaxFailReason::CallEnded, 600_000);
    assert!(core.ending().is_none(), "the file is away with the page");
    loop {
        core.page_done(work.run(), 600_000);
        match core.take_work() {
            Some(next) => work = next,
            None => break,
        }
    }
    let ending = core.ending().expect("settled once the pages are back");
    assert_eq!(ending.failure, None, "a complete document stays complete");
    let source = Document::parse(SOURCE_TIF).unwrap();
    assert_eq!(ending.pages, u32::try_from(source.pages().len()).unwrap());
    let written = Document::parse(&ending.file).unwrap();
    for (written, source) in written.pages().iter().zip(source.pages()) {
        assert_eq!(written.lines, source.lines);
    }
    assert_eq!(written.pages().len(), source.pages().len());
}

#[test]
fn a_page_without_ecm_whose_response_never_went_out_is_not_in_the_file() {
    let mut core = ReceiveCore::new(&config(false)).unwrap();
    let mut caller = Caller::new(false);
    core.start(0);
    caller.terminal.start(0);
    // Until the first page has been collected and stored, its post-message response not yet out.
    let mut until = 0;
    while core.uncommitted.is_none() {
        until += 20;
        let (_, ending) = run(&mut core, &mut caller, until);
        assert!(
            ending.is_none(),
            "the page was answered before the window was seen"
        );
        assert!(until < 600_000, "no page was collected");
    }
    assert!(core.pages.is_empty());
    core.stop(FaxFailReason::CallEnded, until);
    let ending = core.ending().expect("settled at once");
    assert_eq!(ending.pages, 0);
    assert!(
        Document::parse(&ending.file).is_err()
            || Document::parse(&ending.file).unwrap().pages().is_empty()
    );
}
