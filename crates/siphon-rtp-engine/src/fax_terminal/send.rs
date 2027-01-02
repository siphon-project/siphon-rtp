//! The engine as the calling fax terminal when it sends: a [`SendingTerminal`] over the call's
//! image stream, fed pages from a TIFF Class F file.
//!
//! The file was read and checked when the fax was armed; here it is only read. Each page is coded
//! the way the latest DCS settled on (T.30 §5.3.6.2.2: the transmitter picks from the receiver's
//! DIS) by a [`PagePreparer`], off the reactor: coding a page is milliseconds of CPU. The first page
//! starts coding as soon as the DCS goes out, so it is ready before the training check has ended
//! (at least 1.5 s, T.30 §5.3.6.1.5); every later page starts as the one before it is handed over.
//! A page the terminal asks for before its coding is back waits for it, and a negotiation that
//! changes throws away what was coded for the old one: even a slower rate after FTT does, since a
//! page without ECM carries fill for the minimum scan line time at the rate (T.4 §4.1.3).

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use siphon_rtp_datapath::{EndpointId, RxPacket, SourceFilter};
use siphon_rtp_fax::t30::{Fcf, Negotiated, TransmitterEvent};
use siphon_rtp_fax::terminal::{SendingConfig, SendingEvent, SendingTerminal};
use siphon_rtp_fax::tiff::{Document, PagePreparer};
use siphon_rtp_fax::T30Error;
use siphon_rtp_proto::{
    Event, FaxCompression, FaxDirection, FaxFailReason, FaxPageReport, FaxPageResult, FaxTransport,
};

use super::{fail_reason, Ending, FaxRole, FaxWork, StreamGate, FINE_DPI, STANDARD_DPI, X_DPI};
use crate::ingress::Ingress;

/// How to run one fax transmission.
pub struct FaxSendConfig {
    /// The call, its caller's tag and the fax's id, for every event.
    pub call_id: String,
    pub from_tag: String,
    pub fax_id: String,
    /// The SIP `Call-ID` every event carries, if the controller gave one.
    pub sip_call_id: Option<String>,
    /// The image endpoint the remote's T.38 stream arrives on and ours leaves from.
    pub endpoint: EndpointId,
    /// The layer-2 signalled-source gate for that stream.
    pub accepted_source: SourceFilter,
    /// Whether the stream's source is learned (false for an `asymmetric` party).
    pub learns: bool,
    /// Where to send until the remote's own datagrams move the latch: its signalled image address.
    pub egress_dst: SocketAddr,
    /// The terminal: the T.38 link negotiated in SDP and the transmitter. Its page count and
    /// resolution must be the document's.
    pub terminal: SendingConfig,
    /// The file the document came from, for the completion event.
    pub path: PathBuf,
    /// The file's bytes, already checked against the profile the engine sends.
    pub document: Arc<[u8]>,
    /// Where events go; `None` drops them (a client that went away).
    pub events: Option<flume::Sender<Event>>,
}

/// A page being coded off the reactor, with the preparer that codes it.
pub struct PrepareWork {
    preparer: PagePreparer,
    document: Arc<[u8]>,
    /// The page, from 1.
    page: u32,
    negotiated: Negotiated,
    data: Vec<u8>,
    /// Lines coded, or why the page could not be.
    outcome: Option<Result<u32, String>>,
}

impl PrepareWork {
    /// Code the page.
    #[must_use]
    pub fn run(mut self) -> Self {
        self.outcome = Some(self.prepare());
        self
    }

    fn prepare(&mut self) -> Result<u32, String> {
        let document = Document::parse(&self.document).map_err(|error| error.to_string())?;
        let page = usize::try_from(self.page)
            .ok()
            .and_then(|page| page.checked_sub(1))
            .and_then(|index| document.pages().get(index))
            .ok_or_else(|| format!("the document has no page {}", self.page))?;
        self.preparer
            .prepare(&document, page, &self.negotiated, &mut self.data)
            .map(|prepared| prepared.lines)
            .map_err(|error| error.to_string())
    }
}

/// A page coded for a negotiation, ready to hand over.
struct Prepared {
    page: u32,
    negotiated: Negotiated,
    data: Vec<u8>,
    lines: u32,
}

/// The page last handed to the terminal: what its report says.
#[derive(Clone, Copy)]
struct Supplied {
    page: u32,
    lines: u32,
}

/// The sending terminal of one call, without I/O. See the module documentation.
pub struct SendCore {
    call_id: String,
    from_tag: String,
    fax_id: String,
    sip_call_id: Option<String>,
    path: PathBuf,
    gate: StreamGate,
    terminal: SendingTerminal,
    document: Arc<[u8]>,
    /// Pages in the document.
    page_count: u32,
    /// The preparer, home unless a page is being coded off the reactor.
    preparer: Option<PagePreparer>,
    /// A page being coded, to hand out to the blocking pool.
    work: Option<PrepareWork>,
    prepared: Option<Prepared>,
    /// A buffer to code the next page into, reused.
    spare: Vec<u8>,
    /// The page the terminal waits for.
    wanted: Option<u32>,
    supplied: Option<Supplied>,
    /// What the latest DCS selected.
    negotiated: Option<Negotiated>,
    /// Every page the receiver confirmed, in order.
    confirmed: Vec<FaxPageReport>,
    events: Vec<Event>,
    /// How the session ended, once it has; `stop_reason` overrides the terminal's own.
    ended: Option<(FaxFailReason, Option<String>)>,
    completed: bool,
    stop_reason: Option<FaxFailReason>,
    /// Stopped because the call ended: nothing more is sent.
    abandoned: bool,
}

impl SendCore {
    /// A terminal for `config`, not calling yet.
    ///
    /// # Errors
    /// The terminal's refusal of its configuration (a bad station id, a rate cap below 2400 bit/s),
    /// a document that does not parse, or a page count that is not the document's.
    pub fn new(config: &FaxSendConfig) -> Result<Self, String> {
        let pages = Document::parse(&config.document)
            .map_err(|error| error.to_string())?
            .pages()
            .len();
        let page_count = u32::try_from(pages).map_err(|_| "too many pages".to_string())?;
        if page_count != config.terminal.transmitter.pages {
            return Err(format!(
                "the transmitter is set for {} pages, the document has {page_count}",
                config.terminal.transmitter.pages
            ));
        }
        let terminal = SendingTerminal::new(config.terminal.clone())
            .map_err(|error: T30Error| error.to_string())?;
        let preparer = PagePreparer::new().map_err(|error| error.to_string())?;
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
            document: Arc::clone(&config.document),
            page_count,
            preparer: Some(preparer),
            work: None,
            prepared: None,
            spare: Vec::new(),
            wanted: None,
            supplied: None,
            negotiated: None,
            confirmed: Vec::new(),
            events: Vec::new(),
            ended: None,
            completed: false,
            stop_reason: None,
            abandoned: false,
        })
    }

    /// The page work to run off the reactor, if a page is to be coded.
    pub fn take_work(&mut self) -> Option<PrepareWork> {
        self.work.take()
    }

    /// A page comes back from [`PrepareWork::run`].
    pub fn prepare_done(&mut self, mut work: PrepareWork, now: u64) {
        let outcome = work.outcome.take();
        self.preparer = Some(work.preparer);
        match outcome {
            // Coded for a negotiation that has since changed: of no use.
            Some(Ok(_)) if self.negotiated.as_ref() != Some(&work.negotiated) => {
                self.spare = work.data;
            }
            Some(Ok(lines)) => {
                if let Some(old) = self.prepared.replace(Prepared {
                    page: work.page,
                    negotiated: work.negotiated,
                    data: work.data,
                    lines,
                }) {
                    self.spare = old.data;
                }
            }
            Some(Err(detail)) => {
                self.fail_now(
                    FaxFailReason::FileError,
                    format!("page {} cannot be sent: {detail}", work.page),
                    now,
                );
            }
            None => {}
        }
        self.supply(now);
        self.after(now);
    }

    /// Hand the wanted page over if it is coded, else have it coded; once it is handed over, start
    /// on the next one.
    fn supply(&mut self, now: u64) {
        if self.ended.is_some() {
            return;
        }
        let Some(wanted) = self.wanted else {
            return;
        };
        let ready = self.prepared.as_ref().is_some_and(|prepared| {
            prepared.page == wanted && self.negotiated.as_ref() == Some(&prepared.negotiated)
        });
        if !ready {
            self.start_coding(wanted);
            return;
        }
        let Some(prepared) = self.prepared.take() else {
            return;
        };
        if self.terminal.supply_page(wanted, &prepared.data, now) {
            self.wanted = None;
            self.supplied = Some(Supplied {
                page: wanted,
                lines: prepared.lines,
            });
            // The terminal keeps its own copy: the buffer codes the next page.
            self.spare = prepared.data;
            if wanted < self.page_count {
                self.start_coding(wanted + 1);
            }
        } else {
            self.prepared = Some(prepared);
        }
    }

    /// Start coding `page` for the current negotiation, unless the preparer is away (it comes back
    /// and [`Self::supply`] looks again) or it is already coded.
    fn start_coding(&mut self, page: u32) {
        let Some(negotiated) = self.negotiated.clone() else {
            return;
        };
        if self
            .prepared
            .as_ref()
            .is_some_and(|prepared| prepared.page == page && prepared.negotiated == negotiated)
        {
            return;
        }
        let Some(preparer) = self.preparer.take() else {
            return;
        };
        self.work = Some(PrepareWork {
            preparer,
            document: Arc::clone(&self.document),
            page,
            negotiated,
            data: std::mem::take(&mut self.spare),
            outcome: None,
        });
    }

    /// After any input: take the terminal's events.
    fn after(&mut self, now: u64) {
        while let Some(event) = self.terminal.poll_event() {
            match event {
                SendingEvent::PageWanted(page) => {
                    self.wanted = Some(page);
                    self.supply(now);
                }
                SendingEvent::Session(TransmitterEvent::Negotiated(negotiated)) => {
                    let first = self.supplied.map_or(1, |supplied| supplied.page + 1);
                    self.negotiated = Some(negotiated);
                    // Start on the page the transmitter will want, so it is coded by the end of
                    // the training check.
                    let page = self.wanted.unwrap_or(first.min(self.page_count));
                    self.start_coding(page);
                }
                SendingEvent::Session(TransmitterEvent::PageResponse { page, response }) => {
                    self.report_page(page, response);
                }
                SendingEvent::Session(TransmitterEvent::Completed { .. }) => self.completed = true,
                // A stop after the document completed ends the call, not the document.
                SendingEvent::Session(TransmitterEvent::Failed { .. }) if self.completed => {}
                SendingEvent::Session(TransmitterEvent::Failed { reason, .. }) => {
                    let reason_detail = fail_reason(reason);
                    self.ended.get_or_insert_with(|| {
                        let (reason, detail) = reason_detail;
                        (self.stop_reason.unwrap_or(reason), detail)
                    });
                }
                SendingEvent::Session(TransmitterEvent::TrainingFailed(_)) => {}
            }
        }
    }

    /// The receiver's answer to a page: MCF and PIP confirm it, RTP confirms it and asks for a
    /// retrain, RTN and PIN refuse it (it is sent again), ERR gives up an ECM block of it
    /// (T.30 §5.3.6.1.7, Annex A).
    fn report_page(&mut self, page: u32, response: Fcf) {
        let result = match response {
            Fcf::Mcf | Fcf::Pip => FaxPageResult::Confirmed,
            Fcf::Rtp => FaxPageResult::Degraded,
            _ => FaxPageResult::Rejected,
        };
        let lines = self
            .supplied
            .filter(|supplied| supplied.page == page)
            .map_or(0, |supplied| supplied.lines);
        let (coding, fine) = self
            .negotiated
            .as_ref()
            .map_or((siphon_rtp_fax::t30::Coding::Mh, false), |negotiated| {
                (negotiated.coding, negotiated.fine)
            });
        let report = FaxPageReport {
            page,
            width_px: u32::from(siphon_rtp_fax::tiff::PAGE_WIDTH),
            x_resolution: X_DPI,
            y_resolution: if fine { FINE_DPI } else { STANDARD_DPI },
            compression: match coding {
                siphon_rtp_fax::t30::Coding::Mh => FaxCompression::Mh,
                siphon_rtp_fax::t30::Coding::Mr => FaxCompression::Mr,
                siphon_rtp_fax::t30::Coding::Mmr => FaxCompression::Mmr,
            },
            lines,
            // The sender repairs nothing: every line it sends is whole.
            bad_lines: 0,
            result,
        };
        if result != FaxPageResult::Rejected {
            self.confirmed.push(report.clone());
        }
        self.events.push(Event::FaxPage {
            call_id: self.call_id.clone(),
            from_tag: self.from_tag.clone(),
            fax_id: self.fax_id.clone(),
            sip_call_id: self.sip_call_id.clone(),
            direction: FaxDirection::Send,
            page: report,
        });
    }

    fn fail_now(&mut self, reason: FaxFailReason, detail: String, now: u64) {
        tracing::warn!(target: "siphon_rtp::fax", call_id = %self.call_id, ?reason, %detail, "fax transmission failed");
        self.ended.get_or_insert((reason, Some(detail)));
        self.stop_reason.get_or_insert(reason);
        self.terminal.stop(now);
    }
}

impl FaxRole for SendCore {
    /// The call is on T.38: CNG, then wait for the receiver's DIS (T.30 §5.2).
    fn start(&mut self, now: u64) {
        self.terminal.start(now);
        self.after(now);
    }

    fn datagram(&mut self, packet: &RxPacket, now: u64) -> Ingress {
        if !self.gate.admit(packet, &self.call_id) {
            return Ingress::Refused;
        }
        if let Err(error) = self.terminal.receive(&packet.data, now) {
            tracing::debug!(target: "siphon_rtp::fax", call_id = %self.call_id, %error, "undecodable UDPTL datagram dropped");
        }
        self.after(now);
        Ingress::Accepted
    }

    fn tick(&mut self, now: u64) {
        self.terminal.tick(now);
        self.after(now);
    }

    fn next_deadline(&self) -> Option<u64> {
        if self.abandoned {
            return None;
        }
        self.terminal.next_deadline()
    }

    fn poll_transmit(&mut self, now: u64, out: &mut Vec<u8>) -> Option<SocketAddr> {
        if self.abandoned {
            return None;
        }
        loop {
            match self.terminal.poll_transmit(now, out) {
                Ok(true) => {
                    // A datagram that ends a signal moves the transmitter on.
                    self.after(now);
                    return Some(self.gate.egress_dst);
                }
                Ok(false) => return None,
                Err(error) => {
                    tracing::debug!(target: "siphon_rtp::fax", call_id = %self.call_id, %error, "T.38 packet over the peer's T38FaxMaxDatagram dropped");
                    // The link drops that packet and goes on; the next one may fit.
                    out.clear();
                }
            }
        }
    }

    fn end(&mut self, reason: FaxFailReason, abandon: bool, now: u64) {
        self.abandoned |= abandon;
        if self.stop_reason.is_some() {
            return;
        }
        self.stop_reason = Some(reason);
        self.terminal.stop(now);
        self.after(now);
        if self.ended.is_none() && !self.completed {
            self.ended = Some((reason, None));
        }
    }

    fn take_events(&mut self) -> std::vec::Drain<'_, Event> {
        self.events.drain(..)
    }

    fn pages(&self) -> u32 {
        u32::try_from(self.confirmed.len()).unwrap_or(u32::MAX)
    }

    /// Once the session is over and everything has gone out (unless the call ended). A page being
    /// coded is not waited for: nothing of it is owed.
    fn ending(&mut self) -> Option<Ending> {
        if self.ended.is_none() && !self.completed {
            return None;
        }
        if !self.abandoned && !self.terminal.is_done() {
            return None;
        }
        let pages = self.pages();
        let failure = if self.completed && self.ended.is_none() {
            // DCN went out, but a page given up with ERR was never confirmed.
            (pages < self.page_count).then(|| {
                (
                    FaxFailReason::PageRejected,
                    Some(format!(
                        "the receiver confirmed {pages} of {} pages",
                        self.page_count
                    )),
                )
            })
        } else {
            self.ended.clone()
        };
        Some(Ending {
            file: Vec::new(),
            pages,
            failure,
        })
    }

    fn final_event(&self, ending: &Ending, _written: Result<Option<PathBuf>, String>) -> Event {
        let negotiated = self.terminal.negotiated();
        match &ending.failure {
            None => Event::FaxCompleted {
                call_id: self.call_id.clone(),
                from_tag: self.from_tag.clone(),
                fax_id: self.fax_id.clone(),
                sip_call_id: self.sip_call_id.clone(),
                direction: FaxDirection::Send,
                path: self.path.display().to_string(),
                pages: self.confirmed.clone(),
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
                direction: FaxDirection::Send,
                reason: *reason,
                detail: detail.clone(),
                pages_transferred: ending.pages,
                partial_path: None,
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
        self.take_work()
            .map(|work| FaxWork::Prepare(Box::new(work)))
    }

    fn job_done(&mut self, work: FaxWork, now: u64) {
        if let FaxWork::Prepare(work) = work {
            self.prepare_done(*work, now);
        }
    }
}

#[cfg(test)]
#[path = "send_tests.rs"]
mod tests;
