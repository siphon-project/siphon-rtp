//! The engine as a fax terminal: a T.30 receiver or transmitter over T.38 on a single-leg call's
//! image stream.
//!
//! [`crate::udptl_pipeline`] relays a T.38 stream between two parties and never parses it. Here the
//! engine *is* the remote fax machine's peer: the UDPTL datagrams the remote sends feed a
//! [`ReceivingTerminal`] or a `SendingTerminal` (`siphon-rtp-fax`), whose answers go back on the
//! same endpoint. Received pages are collected into a TIFF Class F file (RFC 2306); pages to send
//! come from one ([`SendCore`]).
//!
//! The datagram path is the relay's: `FlowAction::Redirect` (UDPTL is not RTP, so the datapath's
//! RTP-only fast path would mis-demux it), the call's own signalled-source gate and a learn-once
//! `OpaqueLatch` (docs/security-and-nat.md §4 layer 5g-ii), and `Ingress::record` for liveness.
//!
//! Split in two so the procedure is testable without a runtime: a [`FaxRole`] ([`ReceiveCore`] or
//! [`SendCore`]) takes datagrams, timer ticks and stop requests and hands out datagrams, events and
//! [`FaxWork`]; the actor (`run_fax`) owns the mailbox and the timer, runs the work on the blocking
//! pool (a received page's decode, repair and TIFF append, or a page to send coded for the DCS: a
//! few milliseconds, too long for a reactor thread), and for a reception writes the file with
//! `tokio::fs` at the end: to `<path>.partial`, synced, then renamed.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::path::PathBuf;

use dashmap::DashMap;
use siphon_rtp_datapath::{Datapath, EndpointId, RxPacket, SourceFilter};
use siphon_rtp_fax::t30::{Coding, FailReason, Negotiated, PageQuality, ReceiverEvent};
use siphon_rtp_fax::terminal::{PageData, ReceivingConfig, ReceivingTerminal};
use siphon_rtp_fax::tiff::{PageCollector, TiffWriter, PAGE_WIDTH};
use siphon_rtp_fax::T30Error;
use siphon_rtp_proto::{
    Event, FaxCompression, FaxDirection, FaxFailReason, FaxPageReport, FaxPageResult, FaxTransport,
};
use tokio::sync::watch;

use crate::ingress::{Ingress, Refusal, RefusalContext, RefusalLog};
use crate::reply_latch::{OpaqueLatch, ReplyLatch};

mod send;
pub use send::{FaxSendConfig, PrepareWork, SendCore};

/// Horizontal resolution of every page, as TIFF Class F records T.4's 8 pels/mm (RFC 2306 §4).
const X_DPI: u32 = 204;
/// Vertical resolution of a standard (3.85 lines/mm) and a fine (7.7 lines/mm) page.
const STANDARD_DPI: u32 = 98;
const FINE_DPI: u32 = 196;
/// Mailbox depth: datagrams arrive every 20 to 30 ms at most, so this is seconds of backlog.
const MAILBOX: usize = 256;
/// How long the closing event may wait for room in the controller's queue.
const FINAL_EVENT_WAIT: std::time::Duration = std::time::Duration::from_secs(2);

/// How to run one fax reception.
pub struct FaxReceiveConfig {
    /// The call, its caller's tag and the fax's id, for every event.
    pub call_id: String,
    pub from_tag: String,
    pub fax_id: String,
    /// The SIP `Call-ID` every event carries, if the controller gave one.
    pub sip_call_id: Option<String>,
    /// The image endpoint the caller's T.38 stream arrives on and the answers leave from.
    pub endpoint: EndpointId,
    /// The layer-2 signalled-source gate for that stream.
    pub accepted_source: SourceFilter,
    /// Whether the stream's source is learned (false for an `asymmetric` caller, answered at its
    /// signalled address only).
    pub learns: bool,
    /// Where to send until the caller's own datagrams move the latch: its signalled image address.
    pub egress_dst: SocketAddr,
    /// The terminal: the T.38 link negotiated in SDP and the receiver's DIS.
    pub terminal: ReceivingConfig,
    /// The finished file's path, and the temporary one beside it the pages are written to first.
    pub path: PathBuf,
    pub partial: PathBuf,
    /// Where events go; `None` drops them (a client that went away).
    pub events: Option<flume::Sender<Event>>,
}

/// Where a fax stands, for the `query` answer, published by the actor.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FaxProgress {
    /// Pages kept so far.
    pub pages: u32,
    /// The session is over (its last event has been sent).
    pub finished: bool,
}

/// The gate of one terminated T.38 stream: the layer-2 signalled-source filter, the layer-3
/// learn-once latch (docs/security-and-nat.md §4 layer 5g-ii), and where answers go.
pub(crate) struct StreamGate {
    endpoint: EndpointId,
    accepted_source: SourceFilter,
    /// Whether the stream's source is learned (false for an `asymmetric` party, answered at its
    /// signalled address only).
    learns: bool,
    source_latch: OpaqueLatch,
    /// The signalled address until the peer's own datagrams move the latch.
    egress_dst: SocketAddr,
    refusals: RefusalLog,
}

impl StreamGate {
    fn new(
        endpoint: EndpointId,
        accepted_source: SourceFilter,
        learns: bool,
        egress_dst: SocketAddr,
    ) -> Self {
        Self {
            endpoint,
            accepted_source,
            learns,
            source_latch: OpaqueLatch::default(),
            egress_dst,
            refusals: RefusalLog::default(),
        }
    }

    /// Whether `packet` may reach the terminal. Only one that clears the gate and the latch does,
    /// and only that one counts as activity.
    fn admit(&mut self, packet: &RxPacket, call_id: &str) -> bool {
        if packet.endpoint != self.endpoint {
            return false;
        }
        let context = RefusalContext {
            component: "fax-terminal",
            call_id,
            endpoint: packet.endpoint,
            source: packet.source,
            expected: self.accepted_source,
        };
        // Layer 2: the signalled-source gate (docs/security-and-nat.md §4 layer 2).
        if !self.accepted_source.accepts(packet.source.ip()) {
            self.refusals.log(Refusal::UnsignalledSource, context);
            return false;
        }
        // Layer 3: learn once, never move (an opaque stream cannot prove a new source is the same
        // stream; §4 layer 3).
        if self.learns {
            if self.source_latch.admit(packet.source) == ReplyLatch::Reject {
                self.refusals.log(Refusal::NewSource, context);
                return false;
            }
            if let Some(source) = self.source_latch.latched() {
                self.egress_dst = source;
            }
        }
        true
    }
}

/// Finishing a page's data off the reactor: a received page's decode and file append, or the
/// coding of a page to send.
pub enum FaxWork {
    Page(Box<PageWork>),
    Prepare(Box<PrepareWork>),
}

impl FaxWork {
    /// Run the work (a few milliseconds of CPU: on the blocking pool).
    #[must_use]
    pub fn run(self) -> Self {
        match self {
            Self::Page(work) => Self::Page(Box::new(work.run())),
            Self::Prepare(work) => Self::Prepare(Box::new(work.run())),
        }
    }
}

/// One side of a fax session over T.38, without I/O: [`ReceiveCore`] or [`SendCore`]. The actor
/// drives either the same way.
pub trait FaxRole: Send + Sync + 'static {
    /// The call is on T.38: the session starts.
    fn start(&mut self, now: u64);
    /// Take one redirected datagram; only one the stream's gate admits reaches the terminal.
    fn datagram(&mut self, packet: &RxPacket, now: u64) -> Ingress;
    /// Run the terminal's timers due at `now`.
    fn tick(&mut self, now: u64);
    /// When [`Self::tick`] or [`Self::poll_transmit`] is next needed.
    #[must_use]
    fn next_deadline(&self) -> Option<u64>;
    /// The next datagram due at `now` into `out`, and where to send it.
    fn poll_transmit(&mut self, now: u64, out: &mut Vec<u8>) -> Option<SocketAddr>;
    /// End the session for `reason`; `abandon` when its endpoint is going away: nothing more is
    /// sent. A stop already under way keeps its reason, and an abandon still cuts its DCN short.
    fn end(&mut self, reason: FaxFailReason, abandon: bool, now: u64);
    /// End the session for `reason`: DCN for a stop, nothing more for a call that ended.
    fn stop(&mut self, reason: FaxFailReason, now: u64) {
        self.end(reason, reason == FaxFailReason::CallEnded, now);
    }
    /// Events for the controller, in order.
    fn take_events(&mut self) -> std::vec::Drain<'_, Event>;
    /// Pages kept (receive) or confirmed (send) so far.
    #[must_use]
    fn pages(&self) -> u32;
    /// How the session ended, once it has and nothing more is owed.
    fn ending(&mut self) -> Option<Ending>;
    /// The event that closes the session: `written` is where a received document's pages are, or
    /// why writing them failed (always `Ok(None)` for a document sent).
    #[must_use]
    fn final_event(&self, ending: &Ending, written: Result<Option<PathBuf>, String>) -> Event;
    /// The image endpoint the session runs on.
    #[must_use]
    fn endpoint(&self) -> EndpointId;
    /// The call, for logs.
    #[must_use]
    fn call_id(&self) -> &str;
    /// Work to run off the reactor, if any is due.
    fn take_job(&mut self) -> Option<FaxWork>;
    /// Work comes back from [`FaxWork::run`].
    fn job_done(&mut self, work: FaxWork, now: u64);
}

/// Why a page could not be collected.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PageFailure {
    /// The page data does not decode (T.4/T.6), or ended short.
    Page(String),
    /// The page decoded but could not be added to the file.
    File(String),
}

/// What arrived for the collector while it was away.
enum Pending {
    Data(Vec<u8>),
    Restart(Coding, bool),
    PageEnd(Option<PageQuality>),
}

/// What became of a finished page.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CollectedInfo {
    lines: u32,
    bad_lines: u32,
    coding: Coding,
    fine: bool,
    quality: PageQuality,
    /// Whether it went into the file: every page but one refused for its copy quality.
    stored: bool,
}

/// A finished page to decode, repair and append, off the reactor: the collector that gathered it,
/// the file it goes into, and what to start collecting next.
pub struct PageWork {
    collector: PageCollector,
    writer: TiffWriter,
    file: Vec<u8>,
    /// A decode error met while the data arrived: the page is bad whatever `finish` says.
    early_failure: Option<String>,
    /// With ECM the receiver has already confirmed the page; its quality is that verdict.
    ecm_quality: Option<PageQuality>,
    /// The coding and resolution of the page that follows.
    next: (Coding, bool),
    outcome: Option<Result<CollectedInfo, PageFailure>>,
    /// Without ECM: the file as it was before this page went in. The page is not the receiver's
    /// until its post-message response is out (T.30 §5.3.6.1.7), so a session that ends before then
    /// puts this back and the file never holds a page `pages_transferred` does not count.
    before: Option<(Vec<u8>, TiffWriter)>,
}

impl PageWork {
    /// Decode the page, repair its bad lines, and append it to the file unless its copy quality is
    /// refused (a page answered RTN is sent again and is not kept). Then start the next page.
    pub fn run(mut self) -> Self {
        let outcome = self.collect();
        self.collector.start(self.next.0, self.next.1);
        self.outcome = Some(outcome);
        self
    }

    fn collect(&mut self) -> Result<CollectedInfo, PageFailure> {
        if let Some(failure) = self.early_failure.take() {
            return Err(PageFailure::Page(failure));
        }
        let page = self
            .collector
            .finish()
            .map_err(|error| PageFailure::Page(error.to_string()))?;
        let quality = self.ecm_quality.unwrap_or(page.quality);
        let stored = quality != PageQuality::Bad;
        if stored {
            if self.ecm_quality.is_none() {
                self.before = Some((self.file.clone(), self.writer.clone()));
            }
            self.writer
                .add_page(&mut self.file, &page.page)
                .map_err(|error| PageFailure::File(error.to_string()))?;
        }
        Ok(CollectedInfo {
            lines: page.stats.lines,
            bad_lines: page.stats.bad_lines,
            coding: page.page.coding,
            fine: page.page.fine,
            quality,
            stored,
        })
    }
}

/// How the session ended, once its file can be settled.
pub struct Ending {
    /// The file as built so far: whole pages only.
    pub file: Vec<u8>,
    /// Pages in it.
    pub pages: u32,
    /// `None` for a complete document, else why and in words.
    pub failure: Option<(FaxFailReason, Option<String>)>,
}

/// The receiving terminal of one call, without I/O. See the module documentation.
pub struct ReceiveCore {
    call_id: String,
    from_tag: String,
    fax_id: String,
    sip_call_id: Option<String>,
    path: PathBuf,
    gate: StreamGate,
    terminal: ReceivingTerminal,
    /// The collector, writer and file, home unless a page is being finished off the reactor.
    collector: Option<PageCollector>,
    writer: Option<TiffWriter>,
    file: Option<Vec<u8>>,
    /// What arrived while the collector was away finishing a page, in order: page data, a new
    /// coding, and the end of a further page (with ECM the next page can end before the last one's
    /// decode is back). Replayed into the collector when it returns.
    pending: VecDeque<Pending>,
    /// A page in the file whose post-message response is not out yet: the file without it.
    uncommitted: Option<(Vec<u8>, TiffWriter)>,
    /// A decode error met while the current page arrived.
    early_failure: Option<String>,
    /// The current page's data has ended (non-ECM `t4-non-ecm-sig-end`).
    page_ended: bool,
    /// The coding and resolution the latest DCS selected.
    coding: (Coding, bool),
    /// A page handed out to be finished, and its verdict once back, until its response is out.
    work: Option<PageWork>,
    collected: Option<CollectedInfo>,
    /// Every page kept, in order.
    pages: Vec<FaxPageReport>,
    /// Events for the controller.
    events: Vec<Event>,
    /// How the session ended, once it has; `stop_reason` overrides the terminal's own.
    ended: Option<(FaxFailReason, Option<String>)>,
    completed: bool,
    stop_reason: Option<FaxFailReason>,
    /// Stopped because the call ended: nothing more is sent, the file is settled at once.
    abandoned: bool,
}

impl ReceiveCore {
    /// A terminal for `config`, not answering yet.
    ///
    /// # Errors
    /// The terminal's own refusal of its configuration (a bad station id, a rate cap below
    /// 2400 bit/s), and a page width the collector cannot take.
    pub fn new(config: &FaxReceiveConfig) -> Result<Self, String> {
        let terminal = ReceivingTerminal::new(config.terminal.clone())
            .map_err(|error: T30Error| error.to_string())?;
        let collector = PageCollector::new(PAGE_WIDTH).map_err(|error| error.to_string())?;
        let mut file = Vec::new();
        let writer = TiffWriter::new(&mut file);
        Ok(Self {
            call_id: config.call_id.clone(),
            from_tag: config.from_tag.clone(),
            fax_id: config.fax_id.clone(),
            sip_call_id: config.sip_call_id.clone(),
            path: config.path.clone(),
            gate: StreamGate::new(
                config.endpoint,
                config.accepted_source,
                config.learns,
                config.egress_dst,
            ),
            terminal,
            collector: Some(collector),
            writer: Some(writer),
            file: Some(file),
            pending: VecDeque::new(),
            uncommitted: None,
            early_failure: None,
            page_ended: false,
            coding: (Coding::Mh, false),
            work: None,
            collected: None,
            pages: Vec::new(),
            events: Vec::new(),
            ended: None,
            completed: false,
            stop_reason: None,
            abandoned: false,
        })
    }

    /// The page work to run off the reactor, if a page has just ended.
    pub fn take_work(&mut self) -> Option<PageWork> {
        self.work.take().filter(|work| work.outcome.is_none())
    }

    /// A page comes back from [`PageWork::run`].
    pub fn page_done(&mut self, mut work: PageWork, now: u64) {
        let outcome = work.outcome.take();
        let ecm = work.ecm_quality.is_some();
        let before = work.before.take();
        self.collector = Some(work.collector);
        self.writer = Some(work.writer);
        self.file = Some(work.file);
        match outcome {
            Some(Ok(info)) if ecm => self.report_page(info, info.quality),
            Some(Ok(info)) => {
                self.uncommitted = before;
                self.collected = Some(info);
                self.terminal.page_complete(info.quality, now);
            }
            Some(Err(PageFailure::Page(detail))) if !ecm => {
                tracing::info!(target: "siphon_rtp::fax", call_id = %self.call_id, %detail, "received page does not decode; asking for it again");
                self.collected = None;
                self.terminal.page_complete(PageQuality::Bad, now);
            }
            Some(Err(PageFailure::Page(detail))) => {
                self.fail_now(
                    FaxFailReason::Incompatible,
                    format!("an error-corrected page does not decode: {detail}"),
                    now,
                );
            }
            Some(Err(PageFailure::File(detail))) => {
                self.fail_now(FaxFailReason::FileError, detail, now);
            }
            None => {}
        }
        self.replay_pending();
        self.after(now);
    }

    /// Feed the collector what arrived while it was away, up to the end of a further page, which
    /// goes straight out to be finished in turn.
    fn replay_pending(&mut self) {
        while let Some(item) = self.pending.pop_front() {
            let Some(collector) = self.collector.as_mut() else {
                self.pending.push_front(item);
                return;
            };
            match item {
                Pending::Data(data) => {
                    if let Err(error) = collector.push(&data) {
                        self.early_failure.get_or_insert_with(|| error.to_string());
                    }
                }
                Pending::Restart(coding, fine) => {
                    collector.start(coding, fine);
                    self.early_failure = None;
                }
                Pending::PageEnd(quality) => {
                    self.hand_out_page(quality);
                    return;
                }
            }
        }
    }

    /// After any input: hand out an ended page, take the terminal's events.
    fn after(&mut self, now: u64) {
        if std::mem::take(&mut self.page_ended) {
            self.hand_out_page(None);
        }
        while let Some(event) = self.terminal.poll_event() {
            match event {
                ReceiverEvent::Negotiated(negotiated) => self.negotiated(&negotiated),
                ReceiverEvent::PageResponse { quality, .. } => {
                    if self.ecm() {
                        // The receiver has answered the page from its blocks; only now is its data
                        // whole (an ECM page has no end of signal of its own).
                        self.hand_out_page(Some(quality));
                    } else if let Some(info) = self.collected.take() {
                        self.report_page(info, quality);
                    }
                }
                ReceiverEvent::Completed { .. } => self.completed = true,
                // A stop after the document completed ends the call, not the document.
                ReceiverEvent::Failed { .. } if self.completed => {}
                ReceiverEvent::Failed { reason, .. } => {
                    let reason_detail = fail_reason(reason);
                    self.ended.get_or_insert_with(|| {
                        let (reason, detail) = reason_detail;
                        (self.stop_reason.unwrap_or(reason), detail)
                    });
                }
                ReceiverEvent::TrainingFailed(_)
                | ReceiverEvent::PageStarted(_)
                | ReceiverEvent::BlockReceived { .. }
                | ReceiverEvent::ContinueToCorrect(_) => {}
            }
        }
        let _ = now;
    }

    fn ecm(&self) -> bool {
        self.terminal
            .negotiated()
            .is_some_and(|negotiated| negotiated.ecm_frame_size.is_some())
    }

    fn negotiated(&mut self, negotiated: &Negotiated) {
        self.coding = (negotiated.coding, negotiated.fine);
        match &mut self.collector {
            Some(collector) => collector.start(negotiated.coding, negotiated.fine),
            // Applied in order when it comes back ([`Self::replay_pending`]).
            None => self
                .pending
                .push_back(Pending::Restart(negotiated.coding, negotiated.fine)),
        }
        if self.collector.is_some() {
            self.early_failure = None;
        }
    }

    /// Hand the current page out to be finished.
    fn hand_out_page(&mut self, ecm_quality: Option<PageQuality>) {
        if self.collector.is_none() {
            // The last page is still being finished: this one goes out when it is back.
            self.pending.push_back(Pending::PageEnd(ecm_quality));
            return;
        }
        let (Some(collector), Some(writer), Some(file)) =
            (self.collector.take(), self.writer.take(), self.file.take())
        else {
            return;
        };
        self.work = Some(PageWork {
            collector,
            writer,
            file,
            early_failure: self.early_failure.take(),
            ecm_quality,
            next: self.coding,
            outcome: None,
            before: None,
        });
    }

    fn report_page(&mut self, info: CollectedInfo, quality: PageQuality) {
        // The response is out: the page in the file is committed.
        self.uncommitted = None;
        let result = match quality {
            PageQuality::Good => FaxPageResult::Confirmed,
            PageQuality::Degraded => FaxPageResult::Degraded,
            PageQuality::Bad => FaxPageResult::Rejected,
        };
        let report = FaxPageReport {
            page: self.pages() + 1,
            width_px: u32::from(PAGE_WIDTH),
            x_resolution: X_DPI,
            y_resolution: if info.fine { FINE_DPI } else { STANDARD_DPI },
            compression: match info.coding {
                Coding::Mh => FaxCompression::Mh,
                Coding::Mr => FaxCompression::Mr,
                Coding::Mmr => FaxCompression::Mmr,
            },
            lines: info.lines,
            bad_lines: info.bad_lines,
            result,
        };
        if info.stored && result != FaxPageResult::Rejected {
            self.pages.push(report.clone());
        }
        self.events.push(Event::FaxPage {
            call_id: self.call_id.clone(),
            from_tag: self.from_tag.clone(),
            fax_id: self.fax_id.clone(),
            sip_call_id: self.sip_call_id.clone(),
            direction: FaxDirection::Receive,
            page: report,
        });
    }

    fn fail_now(&mut self, reason: FaxFailReason, detail: String, now: u64) {
        tracing::warn!(target: "siphon_rtp::fax", call_id = %self.call_id, ?reason, %detail, "fax reception failed");
        self.ended.get_or_insert((reason, Some(detail)));
        self.stop_reason.get_or_insert(reason);
        self.terminal.stop(now);
    }
}

impl FaxRole for ReceiveCore {
    /// Answer the call: CED, then CSI and DIS (T.30 §5.2).
    fn start(&mut self, now: u64) {
        self.terminal.start(now);
        self.after(now);
    }

    /// Take one redirected datagram. Only one that clears the gate and the latch reaches the
    /// terminal, and only that one counts as activity.
    fn datagram(&mut self, packet: &RxPacket, now: u64) -> Ingress {
        if !self.gate.admit(packet, &self.call_id) {
            return Ingress::Refused;
        }
        if self.ended.is_none() {
            let Self {
                terminal,
                collector,
                pending,
                early_failure,
                page_ended,
                ..
            } = self;
            let received = terminal.receive(&packet.data, now, |data| match data {
                PageData::Data(bytes) => match collector {
                    Some(collector) => {
                        if let Err(error) = collector.push(bytes) {
                            early_failure.get_or_insert_with(|| error.to_string());
                        }
                    }
                    None => pending.push_back(Pending::Data(bytes.to_vec())),
                },
                PageData::PageEnded => *page_ended = true,
            });
            if let Err(error) = received {
                tracing::debug!(target: "siphon_rtp::fax", call_id = %self.call_id, %error, "undecodable UDPTL datagram dropped");
            }
            self.after(now);
        }
        Ingress::Accepted
    }

    /// Run the terminal's timers due at `now`.
    fn tick(&mut self, now: u64) {
        if self.ended.is_none() || !self.terminal.is_done() {
            self.terminal.tick(now);
            self.after(now);
        }
    }

    /// When [`Self::tick`] or [`Self::poll_transmit`] is next needed.
    fn next_deadline(&self) -> Option<u64> {
        if self.abandoned {
            return None;
        }
        self.terminal.next_deadline()
    }

    /// The next datagram due at `now` into `out`, and where to send it. Nothing goes out after the
    /// call ended.
    fn poll_transmit(&mut self, now: u64, out: &mut Vec<u8>) -> Option<SocketAddr> {
        if self.abandoned {
            return None;
        }
        match self.terminal.poll_transmit(now, out) {
            Ok(true) => Some(self.gate.egress_dst),
            Ok(false) => None,
            Err(error) => {
                tracing::debug!(target: "siphon_rtp::fax", call_id = %self.call_id, %error, "T.38 packet over the peer's T38FaxMaxDatagram dropped");
                // The link drops that packet and goes on; the next one may fit.
                out.clear();
                self.poll_transmit(now, out)
            }
        }
    }

    /// End the session for `reason`; `abandon` when its endpoint is going away: nothing more is
    /// sent and the file is settled at once. A stop already under way keeps its reason, and an
    /// abandon still cuts its DCN short.
    fn end(&mut self, reason: FaxFailReason, abandon: bool, now: u64) {
        self.abandoned |= abandon;
        if self.stop_reason.is_some() {
            return;
        }
        self.stop_reason = Some(reason);
        self.terminal.stop(now);
        self.after(now);
        if self.ended.is_none() && !self.completed {
            // A session already over keeps its own ending: a document received in full stays
            // complete even if the stop lands while its DCN is still going out.
            self.ended = Some((reason, None));
        }
    }

    /// Events for the controller, in order.
    fn take_events(&mut self) -> std::vec::Drain<'_, Event> {
        self.events.drain(..)
    }

    /// Pages kept so far.
    fn pages(&self) -> u32 {
        u32::try_from(self.pages.len()).unwrap_or(u32::MAX)
    }

    /// How the session ended, once it has and nothing more is owed: every datagram out (unless the
    /// call ended) and no page off the reactor. The file is handed over.
    fn ending(&mut self) -> Option<Ending> {
        if self.ended.is_none() && !self.completed {
            return None;
        }
        if !self.abandoned && !self.terminal.is_done() {
            return None;
        }
        // A page still being finished comes back before the file is settled.
        let mut file = self.file.take()?;
        // A page whose response never went out is not the receiver's, so not the file's.
        if let Some((before, _)) = self.uncommitted.take() {
            file = before;
        }
        let pages = self.pages();
        let failure = if self.completed && self.ended.is_none() {
            (pages == 0).then(|| {
                (
                    FaxFailReason::Unexpected,
                    Some("the session ended without a page".to_string()),
                )
            })
        } else {
            self.ended.clone()
        };
        Some(Ending {
            file,
            pages,
            failure,
        })
    }

    /// The event that closes the session once its file is settled: `written` is the path the pages
    /// are at, or why writing them failed.
    fn final_event(&self, ending: &Ending, written: Result<Option<PathBuf>, String>) -> Event {
        let negotiated = self.terminal.negotiated();
        let (failure, partial_path) = match (&ending.failure, written) {
            (_, Err(detail)) => (Some((FaxFailReason::FileError, Some(detail))), None),
            (None, Ok(_)) => (None, None),
            (Some(failure), Ok(path)) => (Some(failure.clone()), path),
        };
        match failure {
            None => Event::FaxCompleted {
                call_id: self.call_id.clone(),
                from_tag: self.from_tag.clone(),
                fax_id: self.fax_id.clone(),
                sip_call_id: self.sip_call_id.clone(),
                direction: FaxDirection::Receive,
                path: self.path.display().to_string(),
                pages: self.pages.clone(),
                remote_station_id: negotiated
                    .and_then(|negotiated| negotiated.remote_ident.clone()),
                transport: FaxTransport::T38,
                rate_bps: negotiated.map_or(0, |negotiated| negotiated.rate.bit_rate()),
                ecm: negotiated.is_some_and(|negotiated| negotiated.ecm_frame_size.is_some()),
            },
            Some((reason, detail)) => Event::FaxFailed {
                call_id: self.call_id.clone(),
                from_tag: self.from_tag.clone(),
                fax_id: self.fax_id.clone(),
                sip_call_id: self.sip_call_id.clone(),
                direction: FaxDirection::Receive,
                reason,
                detail,
                pages_transferred: ending.pages,
                partial_path: partial_path.map(|path| path.display().to_string()),
            },
        }
    }

    fn endpoint(&self) -> EndpointId {
        self.gate.endpoint
    }

    fn call_id(&self) -> &str {
        &self.call_id
    }

    fn take_job(&mut self) -> Option<FaxWork> {
        self.take_work().map(|work| FaxWork::Page(Box::new(work)))
    }

    fn job_done(&mut self, work: FaxWork, now: u64) {
        if let FaxWork::Page(work) = work {
            self.page_done(*work, now);
        }
    }
}

/// The controller's reason and detail for the terminal's own.
fn fail_reason(reason: FailReason) -> (FaxFailReason, Option<String>) {
    let mapped = match reason {
        FailReason::T1Expired => FaxFailReason::T1Expired,
        FailReason::Timeout => FaxFailReason::Timeout,
        FailReason::RemoteDisconnect => FaxFailReason::RemoteDisconnect,
        FailReason::Incompatible(_) => FaxFailReason::Incompatible,
        FailReason::Unexpected(_) => FaxFailReason::Unexpected,
        FailReason::TrainingFailed => FaxFailReason::TrainingFailed,
        FailReason::PageRejected(_) => FaxFailReason::PageRejected,
        FailReason::Stopped => FaxFailReason::Stopped,
    };
    let detail = matches!(
        reason,
        FailReason::Incompatible(_) | FailReason::Unexpected(_) | FailReason::PageRejected(_)
    )
    .then(|| reason.to_string());
    (mapped, detail)
}

/// What a running fax actor accepts.
pub enum FaxInput {
    Packet(RxPacket),
    /// Work back from the blocking pool.
    Done(FaxWork),
    /// End the session; `abandon` when its endpoint is going away (see [`FaxRole::end`]).
    Stop {
        reason: FaxFailReason,
        abandon: bool,
    },
}

/// The dispatcher's routing table for terminated fax streams, and the handles teardown needs.
#[derive(Default)]
pub struct FaxRegistry {
    /// Image endpoint → the owning actor's mailbox.
    routes: DashMap<EndpointId, flume::Sender<FaxInput>>,
    /// Call-id → the running actor.
    calls: DashMap<String, FaxHandle>,
}

struct FaxHandle {
    mailbox: flume::Sender<FaxInput>,
    endpoint: EndpointId,
}

impl FaxRegistry {
    /// Whether this registry routes datagrams for `endpoint` (the dispatcher's predicate).
    #[must_use]
    pub fn owns(&self, endpoint: EndpointId) -> bool {
        self.routes.contains_key(&endpoint)
    }

    /// Whether `call_id` has a fax terminal registered.
    #[must_use]
    pub fn runs(&self, call_id: &str) -> bool {
        self.calls.contains_key(call_id)
    }

    /// Calls with a fax terminal registered (the leak soak's drain check).
    #[must_use]
    pub fn len(&self) -> usize {
        self.calls.len()
    }

    /// Whether no fax terminal is registered.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.calls.is_empty()
    }

    /// Route a redirected datagram to its actor. A full or closed mailbox drops it, as the relay
    /// does: a bounded mailbox is what stops a spray from growing a queue.
    pub fn dispatch(&self, packet: RxPacket) {
        if let Some(mailbox) = self.routes.get(&packet.endpoint) {
            if mailbox.try_send(FaxInput::Packet(packet)).is_err() {
                tracing::trace!(target: "siphon_rtp::fax", "fax-terminal mailbox full or closed; dropping redirected datagram");
            }
        }
    }

    /// Start receiving for `config` over `datapath`. Its progress is published on the returned
    /// channel.
    ///
    /// # Errors
    /// The terminal's refusal of its configuration.
    pub fn register<D>(
        &self,
        config: FaxReceiveConfig,
        datapath: D,
    ) -> Result<watch::Receiver<FaxProgress>, String>
    where
        D: Datapath + Clone + Send + 'static,
    {
        let core = ReceiveCore::new(&config)?;
        Ok(self.spawn(
            core,
            config.call_id,
            config.events,
            Some((config.partial, config.path)),
            datapath,
        ))
    }

    /// Start sending for `config` over `datapath`, as [`Self::register`].
    ///
    /// # Errors
    /// The terminal's refusal of its configuration, or a document it cannot send.
    pub fn register_send<D>(
        &self,
        config: FaxSendConfig,
        datapath: D,
    ) -> Result<watch::Receiver<FaxProgress>, String>
    where
        D: Datapath + Clone + Send + 'static,
    {
        let core = SendCore::new(&config)?;
        Ok(self.spawn(core, config.call_id, config.events, None, datapath))
    }

    fn spawn<C, D>(
        &self,
        core: C,
        call_id: String,
        events: Option<flume::Sender<Event>>,
        file: Option<(PathBuf, PathBuf)>,
        datapath: D,
    ) -> watch::Receiver<FaxProgress>
    where
        C: FaxRole,
        D: Datapath + Clone + Send + 'static,
    {
        let endpoint = core.endpoint();
        let (mailbox, inbox) = flume::bounded(MAILBOX);
        let (progress, watcher) = watch::channel(FaxProgress::default());
        self.routes.insert(endpoint, mailbox.clone());
        let task = tokio::spawn(run_fax(
            core,
            ActorIo {
                inbox,
                mailbox: mailbox.clone(),
                datapath,
                events,
                progress,
                file,
            },
        ));
        if let Some(previous) = self.calls.insert(call_id, FaxHandle { mailbox, endpoint }) {
            // One terminal per call: a replaced one is abandoned as if its call had ended.
            self.routes.remove(&previous.endpoint);
            send_stop(&previous.mailbox, FaxFailReason::CallEnded, true);
        }
        drop(task);
        watcher
    }

    /// Stop the call's terminal for `reason`: it sends DCN, settles its file and sends its last
    /// event. It stays registered (its endpoint still routes to it) until [`Self::release`].
    pub fn stop(&self, call_id: &str, reason: FaxFailReason) {
        if let Some(handle) = self.calls.get(call_id) {
            send_stop(&handle.mailbox, reason, false);
        }
    }

    /// The call's terminal is done with: drop its routes and abandon it (nothing more is sent, the
    /// file is settled at once). Called before its endpoint is freed. A terminal already stopping
    /// keeps its reason; one already finished is only forgotten.
    pub fn release(&self, call_id: &str, reason: FaxFailReason) {
        if let Some((_, handle)) = self.calls.remove(call_id) {
            self.routes.remove(&handle.endpoint);
            send_stop(&handle.mailbox, reason, true);
        }
    }
}

/// Deliver a stop. A full mailbox must not lose it, so past `try_send` it is sent from a task of its
/// own; a closed one means the actor has already finished.
fn send_stop(mailbox: &flume::Sender<FaxInput>, reason: FaxFailReason, abandon: bool) {
    let stop = FaxInput::Stop { reason, abandon };
    if let Err(flume::TrySendError::Full(stop)) = mailbox.try_send(stop) {
        let mailbox = mailbox.clone();
        tokio::spawn(async move {
            let _ = mailbox.send_async(stop).await;
        });
    }
}

/// The actor's side of the world.
struct ActorIo<D> {
    inbox: flume::Receiver<FaxInput>,
    /// Its own mailbox, for page work coming back from the blocking pool.
    mailbox: flume::Sender<FaxInput>,
    datapath: D,
    events: Option<flume::Sender<Event>>,
    progress: watch::Sender<FaxProgress>,
    /// For a reception: the temporary file and the finished one.
    file: Option<(PathBuf, PathBuf)>,
}

/// The async actor of one fax session.
async fn run_fax<C, D>(mut core: C, io: ActorIo<D>)
where
    C: FaxRole,
    D: Datapath + Send + Sync + 'static,
{
    let start = tokio::time::Instant::now();
    let now = |start: tokio::time::Instant| {
        u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX)
    };
    let mut datagram = Vec::with_capacity(512);
    core.start(now(start));
    loop {
        flush(&mut core, &io, now(start), &mut datagram).await;
        if let Some(ending) = core.ending() {
            settle(&core, ending, &io).await;
            return;
        }
        let deadline = core
            .next_deadline()
            .map(|at| start + std::time::Duration::from_millis(at));
        let input = match deadline {
            Some(deadline) => tokio::select! {
                input = io.inbox.recv_async() => input.ok(),
                () = tokio::time::sleep_until(deadline) => {
                    core.tick(now(start));
                    continue;
                }
            },
            None => io.inbox.recv_async().await.ok(),
        };
        let Some(input) = input else {
            return;
        };
        let at = now(start);
        match input {
            FaxInput::Packet(packet) => {
                core.datagram(&packet, at)
                    .record(&io.datapath, packet.endpoint);
            }
            FaxInput::Done(work) => core.job_done(work, at),
            FaxInput::Stop { reason, abandon } => core.end(reason, abandon, at),
        }
    }
}

/// Send what is due, publish events and progress, and hand due work to the blocking pool.
async fn flush<C, D>(core: &mut C, io: &ActorIo<D>, now: u64, datagram: &mut Vec<u8>)
where
    C: FaxRole,
    D: Datapath,
{
    loop {
        datagram.clear();
        let Some(destination) = core.poll_transmit(now, datagram) else {
            break;
        };
        if let Err(error) = io
            .datapath
            .send(core.endpoint(), destination, datagram)
            .await
        {
            tracing::debug!(target: "siphon_rtp::fax", %error, "fax-terminal send failed");
        }
    }
    for event in core.take_events() {
        if let Some(events) = &io.events {
            let _ = events.try_send(event);
        }
    }
    let pages = core.pages();
    io.progress.send_if_modified(|progress| {
        let changed = progress.pages != pages;
        progress.pages = pages;
        changed
    });
    if let Some(work) = core.take_job() {
        let mailbox = io.mailbox.clone();
        tokio::task::spawn_blocking(move || {
            let done = work.run();
            let _ = mailbox.send(FaxInput::Done(done));
        });
    }
}

/// A reception's pages to `<path>.partial`, synced and renamed into place (none kept leaves no
/// file), then the last event.
async fn settle<C: FaxRole, D>(core: &C, ending: Ending, io: &ActorIo<D>) {
    let written = match &io.file {
        None => Ok(None),
        Some((partial, _)) if ending.pages == 0 => {
            if let Err(error) = tokio::fs::remove_file(partial).await {
                tracing::debug!(target: "siphon_rtp::fax", %error, "no temporary fax file to remove");
            }
            Ok(None)
        }
        Some((partial, path)) => {
            let written = write_file(partial, path, &ending.file)
                .await
                .map(|()| Some(path.clone()));
            if let Err(detail) = &written {
                tracing::warn!(target: "siphon_rtp::fax", call_id = %core.call_id(), %detail, "could not write the received fax");
                let _ = tokio::fs::remove_file(partial).await;
            }
            written
        }
    };
    let event = core.final_event(&ending, written);
    // The fax's one closing event: worth a short wait on a full queue, unlike the per-page ones, but
    // never an unbounded one on a controller that stopped reading.
    if let Some(events) = &io.events {
        if tokio::time::timeout(FINAL_EVENT_WAIT, events.send_async(event))
            .await
            .is_err()
        {
            tracing::warn!(target: "siphon_rtp::fax", call_id = %core.call_id(), "the controller's event queue stayed full; the fax's closing event was dropped");
        }
    }
    io.progress.send_modify(|progress| {
        progress.pages = ending.pages;
        progress.finished = true;
    });
}

/// `file` at `partial`, synced, then renamed to `path`: the file at `path` is whole or absent.
async fn write_file(partial: &PathBuf, path: &PathBuf, file: &[u8]) -> Result<(), String> {
    use tokio::io::AsyncWriteExt;
    let mut out = tokio::fs::File::create(partial)
        .await
        .map_err(|error| format!("create {}: {error}", partial.display()))?;
    out.write_all(file)
        .await
        .map_err(|error| format!("write {}: {error}", partial.display()))?;
    out.sync_all()
        .await
        .map_err(|error| format!("sync {}: {error}", partial.display()))?;
    drop(out);
    tokio::fs::rename(partial, path).await.map_err(|error| {
        format!(
            "rename {} to {}: {error}",
            partial.display(),
            path.display()
        )
    })
}

#[cfg(test)]
#[path = "fax_terminal/tests.rs"]
mod tests;
