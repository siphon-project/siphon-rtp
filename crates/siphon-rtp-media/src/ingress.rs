//! Per-source receiver-side reception statistics (RFC 3550 §6.4.1 / Appendix A) — the SSRC latch,
//! extended-sequence + received count, interarrival-jitter recurrence, per-interval / cumulative
//! packet loss, and round-trip time derived from an inbound reception report.
//!
//! This is the estimator behind a leg's call-quality report. It is intentionally **decoupled from
//! any jitter buffer**: loss is computed the canonical RFC 3550 way — `lost = expected − received`
//! over the sequence space — so it works for a packet-driven transcode/relay direction that has no
//! playout buffer, as well as for a buffered [`crate::leg::MediaLeg`] (which embeds one of these for
//! its jitter/seq/RTT tracking and overlays its own buffer-derived loss).
//!
//! **State is per SSRC.** An RTP session may carry several sources (RFC 3550 §8), and the sequence
//! number space, the extended highest sequence, `expected`/`lost` and the interarrival jitter are
//! all kept per source (§6.4.1, Appendix A.1, A.3, A.8): a packet from another SSRC is never a gap
//! in, a wrap of, or a transit sample for the source before it. The figures a leg reports (its
//! CDR line, its MOS, its reception report) describe **one** source, the one that carried the most
//! packets, so a leg with a single source (every ordinary call) reports exactly what it always did.
//! The sources are bounded ([`MAX_RECEIVE_SOURCES`]) and a quiet one makes room for a new one
//! ([`SOURCE_QUIET_MICROS`]), so a sender cannot grow the state by spraying SSRCs.
//!
//! Pure integer / `f64` arithmetic, zero allocation on the per-packet path (the one allocation is
//! the growth of the source table when a further SSRC first appears, bounded by the cap),
//! deterministic — every clock reading (`observe_arrival`, `record_sent_report`,
//! `record_reception_report`) is a caller-supplied logical microsecond value, never
//! `Instant::now()`, so tests stay reproducible.

use siphon_rtp_codec::{CodecError, Decoder};

use crate::rtcp::ReportBlock;
use crate::rtp::RtpPacket;

/// Entries kept in the per-source sent-Sender-Report ring. A reception report echoes the LSR of the
/// *last* SR its sender received, so only recent history is ever looked up (RFC 3550 §6.4.1).
const SENT_REPORT_TABLE_LEN: usize = 8;

/// The SSRC of the stream a decoder last decoded a payload of.
///
/// RFC 3550 §8.2: a new SSRC is a new stream, whose timestamps have nothing to do with the last
/// one's, so the decoder drops the position it keeps to tell a repeated frame (RFC 4867 §4.3.2) from
/// a new one.
#[derive(Debug, Default, Clone, Copy)]
pub struct SsrcWatch(Option<u32>);

impl SsrcWatch {
    /// Note that `decoder` is about to decode a payload of `ssrc`.
    pub fn observe(&mut self, ssrc: u32, decoder: &mut dyn Decoder) {
        if self.0.is_some_and(|last| last != ssrc) {
            decoder.restart_repeat_tracking();
        }
        self.0 = Some(ssrc);
    }
}

/// The most sources one stream tracks. RFC 3550 §8 puts no ceiling on the sources in a session, so
/// the ceiling is ours: it matches the control contract's `MAX_RECORDING_SOURCES` (one stream is
/// never more parties than a recording takes), keeps the per-packet source lookup a short scan, and
/// bounds the state a sender spraying fresh SSRCs can make us hold.
pub const MAX_RECEIVE_SOURCES: usize = 8;

/// How long a source may send nothing before a new SSRC may take its place when the table is full
/// (microseconds). RFC 3550 §6.3.5 times a member out after five report intervals, and the interval
/// is never under 5 s (§6.2), so 25 s is the earliest a source is certainly gone; 30 s keeps clear.
pub const SOURCE_QUIET_MICROS: u64 = 30_000_000;

/// Consecutive sequence numbers a new source must send before its figures count (RFC 3550 A.1
/// `MIN_SEQUENTIAL`), so a single stray or forged packet never becomes the leg's reported source.
const MIN_SEQUENTIAL: u8 = 2;

/// Where [`IngressStats::observe_arrival`] files the arrival of the packet [`IngressStats::on_rtp`]
/// just took.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Current {
    /// No packet taken yet, or the last one was refused (the table was full of live sources).
    None,
    /// Slot index: `0` is the first source, `n` is `others[n - 1]`.
    Slot(usize),
}

/// One source's reception state: everything RFC 3550 Appendix A keeps per SSRC.
#[derive(Debug, Clone)]
struct Source {
    ssrc: u32,
    /// Highest inbound RTP sequence seen + the wrap count, for the extended-highest-seq field
    /// (RFC 3550 Appendix A.1).
    max_sequence: u16,
    cycles: u16,
    /// First inbound sequence number seen, the base for `expected = highest − base + 1`
    /// (RFC 3550 Appendix A.3).
    base_sequence: u16,
    /// Count of packets actually received (RFC 3550 Appendix A.3 `received`), including duplicates —
    /// the counterpart to `expected` for the canonical `lost = expected − received`.
    received: u64,
    /// Sequential packets still owed before this source counts (RFC 3550 A.1 probation). `0` once
    /// it does; the first source of a stream starts at `0`.
    probation: u8,
    /// RTP timestamp of the most recent packet, captured so [`IngressStats::observe_arrival`] can
    /// form the transit time without re-parsing the header.
    last_rtp_timestamp: u32,
    /// Previous packet's transit (arrival − RTP timestamp, in RTP-clock units); `None` until the
    /// second packet — the running input to the interarrival-jitter recurrence (RFC 3550 §A.8).
    last_transit: Option<i32>,
    /// Smoothed interarrival jitter, in RTP-clock units (RFC 3550 §6.4.1 / §A.8: the
    /// `J += (|D| − J)/16` recurrence in floating point, reported truncated to a `u32`).
    jitter: f64,
    /// Cumulative `expected` at the previous [`IngressStats::fraction_lost_since_last_report`]
    /// call, so the fraction describes just the interval since (RFC 3550 §6.4.1 / Appendix A.3).
    fraction_lost_expected_prior: u32,
    /// Cumulative `received` at the previous report (the counterpart snapshot).
    fraction_lost_received_prior: u64,
    /// Arrival of the source's most recent packet (the caller's logical clock, µs), for expiry.
    last_arrival_micros: u64,
}

impl Source {
    fn new(ssrc: u32, sequence: u16, probation: u8) -> Self {
        Self {
            ssrc,
            max_sequence: sequence,
            cycles: 0,
            base_sequence: sequence,
            received: 1,
            probation,
            last_rtp_timestamp: 0,
            last_transit: None,
            jitter: 0.0,
            fraction_lost_expected_prior: 0,
            fraction_lost_received_prior: 0,
            last_arrival_micros: 0,
        }
    }

    /// Fold one packet's sequence number in (RFC 3550 Appendix A.1).
    fn on_sequence(&mut self, sequence: u16) {
        self.received = self.received.wrapping_add(1);
        if self.probation > 0 {
            if sequence == self.max_sequence.wrapping_add(1) {
                self.probation -= 1;
                // A source may start just below the wrap (65535, 0, ...): the count of cycles has to
                // follow it through probation, as it does afterwards (A.1).
                if sequence < self.max_sequence {
                    self.cycles = self.cycles.wrapping_add(1);
                }
            } else {
                // Not in sequence: start the probation over from this packet (A.1).
                self.probation = MIN_SEQUENTIAL - 1;
                self.base_sequence = sequence;
                self.cycles = 0;
                self.received = 1;
                self.last_transit = None;
                self.jitter = 0.0;
            }
            self.max_sequence = sequence;
        } else if sequence.wrapping_sub(self.max_sequence) < 0x8000 {
            // `sequence` is ahead of the current max (RFC 1982 serial order); bump the wrap count
            // when it rolled over.
            if sequence < self.max_sequence {
                self.cycles = self.cycles.wrapping_add(1);
            }
            self.max_sequence = sequence;
        }
    }

    fn extended_highest_sequence(&self) -> u32 {
        (u32::from(self.cycles) << 16) | u32::from(self.max_sequence)
    }

    /// `highest − base + 1` (RFC 3550 Appendix A.3).
    fn expected(&self) -> u32 {
        self.extended_highest_sequence()
            .wrapping_sub(u32::from(self.base_sequence))
            .wrapping_add(1)
    }

    /// `expected − received`, clamped at `0` (A.3: a negative count, when duplicates outrun loss,
    /// is reported as no loss).
    fn cumulative_lost(&self) -> u32 {
        u64::from(self.expected()).saturating_sub(self.received) as u32
    }

    fn loss_percent(&self) -> f64 {
        let expected = self.expected();
        if expected == 0 {
            return 0.0;
        }
        (f64::from(self.cumulative_lost()) / f64::from(expected) * 100.0).clamp(0.0, 100.0)
    }

    /// Whether this source's figures count: it is through probation.
    fn is_valid(&self) -> bool {
        self.probation == 0
    }
}

/// One source's reception figures, as [`IngressStats::source_reports`] lists them.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct SourceReport {
    /// The source's SSRC (RFC 3550 §5.1).
    pub ssrc: u32,
    /// Packets received from it.
    pub received: u64,
    /// Packets expected from it: `highest − base + 1` over its own sequence space.
    pub expected: u32,
    /// Packets lost: `expected − received`, never negative.
    pub lost: u32,
    /// `lost` over `expected`, as a percentage.
    pub loss_percent: f64,
    /// Its interarrival jitter in milliseconds (RFC 3550 §A.8), over its own transit times.
    pub jitter_ms: f64,
}

/// Receiver-side reception statistics for one inbound RTP stream (RFC 3550 §6.4.1), kept per source.
#[derive(Debug, Clone)]
pub struct IngressStats {
    /// The stream the decoder last decoded (see [`Self::decode_at`]).
    decoded: SsrcWatch,
    /// Ingress RTP clock rate (Hz) — the unit inbound RTP timestamps (and the interarrival jitter)
    /// advance in (RFC 3550 §6.4.1). Fixed for the stream's codec.
    clock_rate_hz: u32,
    /// The first source seen, inline so the one-source stream (every ordinary call) never allocates.
    first: Option<Source>,
    /// Every further source, at most [`MAX_RECEIVE_SOURCES`] − 1. Empty (and unallocated) until a
    /// second SSRC appears.
    others: Vec<Source>,
    /// The source a quiet newcomer displaced that had carried the most packets so far, kept so a
    /// stream that moved from one SSRC to another still reports the one that carried the call.
    retired: Option<Source>,
    /// Where the packet last taken belongs, for [`Self::observe_arrival`].
    current: Current,
    /// Packets refused because the table was full of live sources.
    ignored_packets: u64,
    /// The packet [`Self::on_rtp`] just refused, tried again by [`Self::observe_arrival`] once that
    /// packet's own arrival has moved the clock the quiet-source expiry reads.
    refused: Option<(u32, u16, u32)>,
    /// Arrival of the newest packet seen (the caller's logical clock, µs).
    latest_arrival_micros: u64,
    /// Fixed-size ring of the Sender Reports the owning leg has **sent**: each entry maps a report's
    /// NTP middle-32 (the value a peer echoes back as LSR) to the logical send time (µs). Bounded —
    /// the oldest entry is overwritten — so it never grows; lookups are O(len) (RFC 3550 §6.4.1 RTT).
    sent_reports: [Option<(u32, u64)>; SENT_REPORT_TABLE_LEN],
    /// Next write slot in `sent_reports` (ring cursor).
    sent_reports_next: usize,
    /// The most recent round-trip time measured from an inbound reception report (µs), or `None`
    /// until one is derived (RFC 3550 §6.4.1).
    last_rtt_micros: Option<u64>,
}

impl IngressStats {
    /// A fresh estimator for a source whose RTP clock runs at `clock_rate_hz` (the ingress codec's
    /// RTP clock rate, e.g. 8000 for G.711, 16000 for AMR-WB).
    #[must_use]
    pub fn new(clock_rate_hz: u32) -> Self {
        Self {
            clock_rate_hz,
            decoded: SsrcWatch::default(),
            first: None,
            others: Vec::new(),
            retired: None,
            current: Current::None,
            ignored_packets: 0,
            refused: None,
            latest_arrival_micros: 0,
            sent_reports: [None; SENT_REPORT_TABLE_LEN],
            sent_reports_next: 0,
            last_rtt_micros: None,
        }
    }

    /// [`Decoder::decode_at`] of `packet`'s payload by this source's `decoder`, which is told when
    /// the packet starts a new SSRC (RFC 3550 §8.2) so a restarted timestamp is not read as a frame
    /// sent again.
    ///
    /// # Errors
    /// As [`Decoder::decode_at`].
    pub fn decode_at(
        &mut self,
        decoder: &mut dyn Decoder,
        packet: &RtpPacket<'_>,
        out: &mut [i16],
    ) -> Result<usize, CodecError> {
        self.decoded.observe(packet.ssrc, decoder);
        decoder.decode_at(packet.timestamp, packet.payload, out)
    }

    fn slot(&self, index: usize) -> Option<&Source> {
        match index {
            0 => self.first.as_ref(),
            n => self.others.get(n - 1),
        }
    }

    fn slot_mut(&mut self, index: usize) -> Option<&mut Source> {
        match index {
            0 => self.first.as_mut(),
            n => self.others.get_mut(n - 1),
        }
    }

    /// The slot holding `ssrc`, the source of the previous packet checked first: a stream that
    /// sends one source, or runs in bursts of one, never scans.
    fn find(&self, ssrc: u32) -> Option<usize> {
        if let Current::Slot(index) = self.current {
            if self.slot(index).is_some_and(|source| source.ssrc == ssrc) {
                return Some(index);
            }
        }
        if self
            .first
            .as_ref()
            .is_some_and(|source| source.ssrc == ssrc)
        {
            return Some(0);
        }
        self.others
            .iter()
            .position(|source| source.ssrc == ssrc)
            .map(|position| position + 1)
    }

    /// Start tracking a source never seen before, or `None` when the table is full of live ones.
    /// The first source of a stream counts at once; any later one is on probation (RFC 3550 A.1).
    fn admit(&mut self, ssrc: u32, sequence: u16) -> Option<usize> {
        if self.first.is_none() {
            self.first = Some(Source::new(ssrc, sequence, 0));
            return Some(0);
        }
        let source = Source::new(ssrc, sequence, MIN_SEQUENTIAL - 1);
        if self.others.len() + 1 < MAX_RECEIVE_SOURCES {
            self.others.push(source);
            return Some(self.others.len());
        }
        // Full: a source quiet for [`SOURCE_QUIET_MICROS`] is gone (RFC 3550 §6.3.5); the quietest
        // one makes room, and the newcomer is refused when none is.
        let now = self.latest_arrival_micros;
        let victim = (0..MAX_RECEIVE_SOURCES)
            .filter_map(|index| {
                self.slot(index)
                    .map(|slot| (index, slot.last_arrival_micros))
            })
            .filter(|(_, last)| now.saturating_sub(*last) > SOURCE_QUIET_MICROS)
            .min_by_key(|(_, last)| *last)
            .map(|(index, _)| index)?;
        let evicted = self
            .slot_mut(victim)
            .map(|slot| std::mem::replace(slot, source))?;
        if evicted.is_valid()
            && self
                .retired
                .as_ref()
                .is_none_or(|kept| evicted.received > kept.received)
        {
            self.retired = Some(evicted);
        }
        Some(victim)
    }

    /// Fold one accepted inbound RTP packet into its source's statistics: find or start the source
    /// by SSRC (RFC 3550 §8, A.1), advance its extended highest sequence (A.1), count it toward its
    /// `received`, and remember its RTP timestamp for the next [`Self::observe_arrival`]. O(1) for a
    /// stream of one source or one that sends in runs, a scan of at most [`MAX_RECEIVE_SOURCES`]
    /// otherwise; no allocation once the source is known. Call once per accepted ingress packet
    /// (audio *and* RFC 4733 telephone-events, which share the audio SSRC + sequence space).
    pub fn on_rtp(&mut self, ssrc: u32, sequence: u16, rtp_timestamp: u32) {
        let index = match self.find(ssrc) {
            Some(index) => {
                if let Some(source) = self.slot_mut(index) {
                    source.on_sequence(sequence);
                }
                index
            }
            None => match self.admit(ssrc, sequence) {
                Some(index) => index,
                None => {
                    self.ignored_packets = self.ignored_packets.wrapping_add(1);
                    self.refused = Some((ssrc, sequence, rtp_timestamp));
                    self.current = Current::None;
                    return;
                }
            },
        };
        if let Some(source) = self.slot_mut(index) {
            source.last_rtp_timestamp = rtp_timestamp;
        }
        self.current = Current::Slot(index);
    }

    /// Fold one inbound packet's arrival into its source's interarrival-jitter estimate (RFC 3550
    /// §6.4.1 / §A.8). Call once per accepted ingress packet, right after [`Self::on_rtp`] (which
    /// records the packet's source and RTP timestamp); a packet [`Self::on_rtp`] refused is skipped.
    /// `arrival_micros` is the receive-time clock reading the datapath stamped on the datagram —
    /// *not* an actor-ingest time, so it reflects network timing.
    pub fn observe_arrival(&mut self, arrival_micros: u64) {
        // The clock moves with every packet, refused ones included: a table full of sources that
        // have all gone quiet only learns that from the packet that wants a slot.
        self.latest_arrival_micros = self.latest_arrival_micros.max(arrival_micros);
        if let Some((ssrc, sequence, timestamp)) = self.refused.take() {
            if let Some(index) = self.admit(ssrc, sequence) {
                self.ignored_packets = self.ignored_packets.saturating_sub(1);
                if let Some(source) = self.slot_mut(index) {
                    source.last_rtp_timestamp = timestamp;
                }
                self.current = Current::Slot(index);
            }
        }
        let Current::Slot(index) = self.current else {
            return;
        };
        // Arrival sampled at the RTP clock rate as a wrapping u32 (§A.8 `arrival`). The u128
        // intermediate keeps the rate multiply from overflowing on long-running streams.
        let arrival_rtp =
            ((u128::from(arrival_micros) * u128::from(self.clock_rate_hz)) / 1_000_000) as u32;
        let Some(source) = self.slot_mut(index) else {
            return;
        };
        source.last_arrival_micros = arrival_micros;
        let transit = arrival_rtp.wrapping_sub(source.last_rtp_timestamp) as i32;
        if let Some(previous) = source.last_transit {
            let delta = (i64::from(transit) - i64::from(previous)).unsigned_abs() as f64;
            source.jitter += (delta - source.jitter) / 16.0;
        }
        source.last_transit = Some(transit);
    }

    /// Every source whose figures count, the live ones then the one kept from those displaced.
    fn valid_sources(&self) -> impl Iterator<Item = &Source> {
        self.first
            .iter()
            .chain(self.others.iter())
            .chain(self.retired.iter())
            .filter(|source| source.is_valid())
    }

    /// The source the stream's figures describe: the one that carried the most packets, the earlier
    /// seen on a tie (so a stream of one source, or a second that has not outrun the first, reports
    /// the first, as it always did).
    fn primary(&self) -> Option<&Source> {
        let mut best: Option<&Source> = None;
        for source in self.valid_sources() {
            if best.is_none_or(|kept| source.received > kept.received) {
                best = Some(source);
            }
        }
        best
    }

    /// SSRC of the stream's primary source (RFC 3550 §5.1), or `None` before the first packet.
    #[must_use]
    pub fn ssrc(&self) -> Option<u32> {
        self.primary().map(|source| source.ssrc)
    }

    /// Extended highest inbound sequence received on the primary source: `cycles << 16 |
    /// highest_seq` (RFC 3550 Appendix A.1) — the reception report's "extended highest sequence
    /// number" field.
    #[must_use]
    pub fn extended_highest_sequence(&self) -> u32 {
        self.primary().map_or(0, Source::extended_highest_sequence)
    }

    /// Packets expected on the primary source so far: `highest − base + 1` over its own sequence
    /// space (RFC 3550 Appendix A.3), or `0` before the first packet.
    #[must_use]
    pub fn expected(&self) -> u32 {
        self.primary().map_or(0, Source::expected)
    }

    /// Packets actually received on the primary source so far (RFC 3550 Appendix A.3 `received`).
    #[must_use]
    pub fn received(&self) -> u64 {
        self.primary().map_or(0, |source| source.received)
    }

    /// Cumulative packets lost on the primary source: `expected − received`, clamped at `0` (RFC
    /// 3550 Appendix A.3 — a negative count, when duplicates outrun loss, is reported as no loss).
    #[must_use]
    pub fn cumulative_lost(&self) -> u32 {
        self.primary().map_or(0, Source::cumulative_lost)
    }

    /// Residual inbound packet loss of the primary source as a percentage — cumulative lost over
    /// packets expected so far (RFC 3550 Appendix A.3), the loss input to the G.107 MOS estimate.
    /// `0` before any packet, and clamped to `0..=100`.
    #[must_use]
    pub fn loss_percent(&self) -> f64 {
        self.primary().map_or(0.0, Source::loss_percent)
    }

    /// The fraction of the primary source's packets lost **since the previous call** as the RTCP
    /// reception report's 8-bit fixed-point field (RFC 3550 §6.4.1 / Appendix A.3):
    /// `(lost_interval << 8) / expected_interval`, saturating at 255. Snapshots the cumulative
    /// `(expected, received)` on every call, so successive reports each describe their own
    /// interval — the value resets per interval, it is **not** cumulative. Returns `0` before the
    /// first inbound packet, or for an interval that expected no packets / saw no net loss.
    /// Deterministic: it reads only sequence / receive counters, never a clock.
    #[must_use]
    pub fn fraction_lost_since_last_report(&mut self) -> u8 {
        let Some(ssrc) = self.ssrc() else {
            return 0;
        };
        let Some(source) = self.source_by_ssrc_mut(ssrc) else {
            return 0;
        };
        let expected = source.expected();
        let received = source.received;
        let expected_interval = expected.wrapping_sub(source.fraction_lost_expected_prior);
        let received_interval = received.wrapping_sub(source.fraction_lost_received_prior);
        source.fraction_lost_expected_prior = expected;
        source.fraction_lost_received_prior = received;
        // RFC 3550 A.3: no packets expected this interval ⇒ fraction 0. `received` never exceeds
        // `expected` within an interval except through duplicates, which we treat as no loss.
        if expected_interval == 0 || received_interval >= u64::from(expected_interval) {
            return 0;
        }
        let lost_interval = u64::from(expected_interval) - received_interval;
        ((lost_interval << 8) / u64::from(expected_interval)).min(255) as u8
    }

    /// The valid source with `ssrc`, wherever it is kept (a displaced one included).
    fn source_by_ssrc_mut(&mut self, ssrc: u32) -> Option<&mut Source> {
        let first = self.first.as_mut().filter(|source| source.ssrc == ssrc);
        if first.is_some() {
            return first;
        }
        if let Some(position) = self.others.iter().position(|source| source.ssrc == ssrc) {
            return self.others.get_mut(position);
        }
        self.retired.as_mut().filter(|source| source.ssrc == ssrc)
    }

    /// The primary source's interarrival-jitter estimate in RTP-clock units (RFC 3550 §6.4.1),
    /// truncated to the `u32` a reception report carries.
    #[must_use]
    pub fn jitter_rtp_units(&self) -> u32 {
        self.primary().map_or(0, |source| source.jitter as u32)
    }

    /// The interarrival-jitter estimate in **milliseconds** — the form the G.107 MOS estimator folds
    /// into one-way delay. Converts the RTP-clock-unit jitter by the ingress codec's clock rate;
    /// derived from the same truncated value the reception report carries, so ms and RR agree.
    #[must_use]
    pub fn jitter_ms(&self) -> f64 {
        Self::units_to_ms(self.jitter_rtp_units(), self.clock_rate_hz)
    }

    fn units_to_ms(units: u32, clock_rate_hz: u32) -> f64 {
        if clock_rate_hz == 0 {
            return 0.0;
        }
        f64::from(units) * 1000.0 / f64::from(clock_rate_hz)
    }

    /// How many sources the stream has shown whose figures count (RFC 3550 §8): `1` for an ordinary
    /// call, more when several senders share the stream.
    #[must_use]
    pub fn source_count(&self) -> usize {
        self.valid_sources().count()
    }

    /// Packets refused because [`MAX_RECEIVE_SOURCES`] live sources were already tracked.
    #[must_use]
    pub fn ignored_packets(&self) -> u64 {
        self.ignored_packets
    }

    /// Each counted source's own figures, most packets first. Allocates: for the end-of-call report,
    /// never the per-packet path.
    #[must_use]
    pub fn source_reports(&self) -> Vec<SourceReport> {
        let mut reports: Vec<SourceReport> = self
            .valid_sources()
            .map(|source| SourceReport {
                ssrc: source.ssrc,
                received: source.received,
                expected: source.expected(),
                lost: source.cumulative_lost(),
                loss_percent: source.loss_percent(),
                jitter_ms: Self::units_to_ms(source.jitter as u32, self.clock_rate_hz),
            })
            .collect();
        reports.sort_by_key(|report| std::cmp::Reverse(report.received));
        reports
    }

    /// Record a Sender Report the owning leg has **sent**: map its NTP timestamp's middle 32 bits (the
    /// value a peer echoes back as LSR, RFC 3550 §6.4.1) to `send_micros`, the logical send time, in a
    /// fixed-size ring (oldest entry overwritten). A later inbound reception report looks this send
    /// time up by its LSR to derive round-trip time. `send_micros` is a logical-clock reading (never
    /// `Instant::now()`), so the RTT it feeds stays deterministic in tests.
    pub fn record_sent_report(&mut self, ntp_timestamp: u64, send_micros: u64) {
        let ntp_middle = ((ntp_timestamp >> 16) & 0xFFFF_FFFF) as u32;
        self.sent_reports[self.sent_reports_next] = Some((ntp_middle, send_micros));
        self.sent_reports_next = (self.sent_reports_next + 1) % SENT_REPORT_TABLE_LEN;
    }

    /// Consume an inbound reception report block that reports on the owning leg's egress stream
    /// (`egress_ssrc`) and derive the round-trip time (RFC 3550 §6.4.1): `rtt = arrival − DLSR − LSR`,
    /// where LSR selects the Sender Report we sent (via [`Self::record_sent_report`]) and DLSR is the
    /// peer's processing delay. Returns the RTT in microseconds (also stored for [`Self::rtt_ms`]), or
    /// `None` when the block reports a different SSRC, carries no LSR, references an SR we do not
    /// recognise, or the arithmetic underflows (a stale / clock-skewed report). `arrival_micros` is a
    /// logical-clock reading, so the RTT is deterministic.
    pub fn record_reception_report(
        &mut self,
        egress_ssrc: u32,
        block: &ReportBlock,
        arrival_micros: u64,
    ) -> Option<u64> {
        // The block must report on the stream the leg sends (its SSRC field, RFC 3550 §6.4.1).
        if block.ssrc != egress_ssrc {
            return None;
        }
        let last_sender_report = block.last_sender_report;
        if last_sender_report == 0 {
            return None; // no SR echoed back ⇒ RTT not computable (RFC 3550 §6.4.1)
        }
        let send_micros = self
            .sent_reports
            .iter()
            .flatten()
            .find(|(ntp_middle, _)| *ntp_middle == last_sender_report)
            .map(|(_, send_micros)| *send_micros)?;
        // DLSR is in units of 1/65536 s; convert to microseconds.
        let delay_micros = (u64::from(block.delay_since_last_sr) * 1_000_000) / 65_536;
        let round_trip_micros = arrival_micros
            .checked_sub(delay_micros)?
            .checked_sub(send_micros)?;
        self.last_rtt_micros = Some(round_trip_micros);
        Some(round_trip_micros)
    }

    /// The most recent round-trip time measured from an inbound reception report (µs), or `None` until
    /// one is derived (RFC 3550 §6.4.1).
    #[must_use]
    pub fn rtt_micros(&self) -> Option<u64> {
        self.last_rtt_micros
    }

    /// The most recent measured round-trip time in **milliseconds** — the form the G.107 MOS estimator
    /// halves into one-way mouth-to-ear delay. `None` until an RTT is measured.
    #[must_use]
    pub fn rtt_ms(&self) -> Option<f64> {
        self.last_rtt_micros.map(|micros| micros as f64 / 1000.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn latches_ssrc_and_base_on_the_first_packet() {
        let mut stats = IngressStats::new(8000);
        assert_eq!(stats.ssrc(), None);
        stats.on_rtp(0xDEAD_BEEF, 100, 0);
        assert_eq!(stats.ssrc(), Some(0xDEAD_BEEF));
        assert_eq!(stats.extended_highest_sequence(), 100);
        assert_eq!(stats.expected(), 1);
        assert_eq!(stats.received(), 1);
        // The SSRC latch holds — a later packet does not change the reported source.
        stats.on_rtp(0x1111_2222, 101, 160);
        assert_eq!(stats.ssrc(), Some(0xDEAD_BEEF));
    }

    #[test]
    fn counts_expected_and_received_across_a_sequence_gap() {
        let mut stats = IngressStats::new(8000);
        // Seq 0,1,3,4 — packet 2 is lost. expected = 5 (0..=4), received = 4 ⇒ 1 lost.
        for sequence in [0u16, 1, 3, 4] {
            stats.on_rtp(1, sequence, u32::from(sequence) * 160);
        }
        assert_eq!(stats.extended_highest_sequence(), 4);
        assert_eq!(stats.expected(), 5);
        assert_eq!(stats.received(), 4);
        assert_eq!(stats.cumulative_lost(), 1);
        assert!((stats.loss_percent() - 20.0).abs() < 1e-9, "1/5 = 20%");
    }

    #[test]
    fn no_loss_for_an_in_order_stream() {
        let mut stats = IngressStats::new(8000);
        for sequence in 0..10u16 {
            stats.on_rtp(1, sequence, u32::from(sequence) * 160);
        }
        assert_eq!(stats.cumulative_lost(), 0);
        assert_eq!(stats.loss_percent(), 0.0);
    }

    #[test]
    fn tracks_a_sequence_wrap() {
        let mut stats = IngressStats::new(8000);
        stats.on_rtp(1, 0xFFFE, 0);
        stats.on_rtp(1, 0xFFFF, 160);
        stats.on_rtp(1, 0x0000, 320); // wrapped
        stats.on_rtp(1, 0x0001, 480);
        assert_eq!(stats.extended_highest_sequence(), (1 << 16) | 1);
        // base 0xFFFE ⇒ expected = 0x1_0001 − 0xFFFE + 1 = 4, received = 4 ⇒ no loss.
        assert_eq!(stats.expected(), 4);
        assert_eq!(stats.cumulative_lost(), 0);
    }

    #[test]
    fn duplicates_do_not_manufacture_negative_loss() {
        let mut stats = IngressStats::new(8000);
        stats.on_rtp(1, 0, 0);
        stats.on_rtp(1, 0, 0); // duplicate: received 2, expected 1
        assert_eq!(stats.received(), 2);
        assert_eq!(stats.expected(), 1);
        assert_eq!(stats.cumulative_lost(), 0, "clamped, never negative");
        assert_eq!(stats.loss_percent(), 0.0);
    }

    #[test]
    fn interarrival_jitter_rises_with_drifting_arrivals() {
        // RFC 3550 §A.8: equally-spaced RTP timestamps but drifting arrivals build jitter.
        let mut stats = IngressStats::new(8000);
        for (sequence, &arrival) in [0u64, 20_000, 60_000, 80_000].iter().enumerate() {
            stats.on_rtp(1, sequence as u16, sequence as u32 * 160);
            stats.observe_arrival(arrival);
        }
        assert!(stats.jitter_rtp_units() > 0, "drifting arrivals ⇒ jitter");
        assert!(stats.jitter_ms() > 0.0);
    }

    #[test]
    fn perfectly_paced_arrivals_have_zero_jitter() {
        let mut stats = IngressStats::new(8000);
        // Arrival advances exactly one 20 ms frame per packet, matching the RTP timestamp step.
        for sequence in 0..5u64 {
            stats.on_rtp(1, sequence as u16, sequence as u32 * 160);
            stats.observe_arrival(sequence * 20_000);
        }
        assert_eq!(stats.jitter_rtp_units(), 0, "constant transit ⇒ no jitter");
    }

    #[test]
    fn fraction_lost_is_per_interval_not_cumulative() {
        let mut stats = IngressStats::new(8000);
        // Interval 1: seq 0,1,2,3 all present ⇒ fraction 0.
        for sequence in 0..4u16 {
            stats.on_rtp(1, sequence, u32::from(sequence) * 160);
        }
        assert_eq!(stats.fraction_lost_since_last_report(), 0);
        // Interval 2: seq 4,6,7 — one of {4,5,6,7} lost ⇒ expected_interval 4, lost 1 ⇒ 1/4 = 64/256.
        for sequence in [4u16, 6, 7] {
            stats.on_rtp(1, sequence, u32::from(sequence) * 160);
        }
        assert_eq!(stats.fraction_lost_since_last_report(), 64);
        // Interval 3: seq 8,9 clean ⇒ back to 0 (not cumulative).
        for sequence in [8u16, 9] {
            stats.on_rtp(1, sequence, u32::from(sequence) * 160);
        }
        assert_eq!(stats.fraction_lost_since_last_report(), 0);
    }

    /// Two sources on one stream, each with its own contiguous sequence space and the bases far
    /// apart, packets interleaved 1:1 (RFC 3550 §8: several sources share a session).
    fn feed_interleaved(stats: &mut IngressStats, packets_each: u16) {
        const FIRST: u32 = 0xAAAA_0001;
        const SECOND: u32 = 0xBBBB_0002;
        for index in 0..packets_each {
            let arrival = u64::from(index) * 20_000;
            let timestamp = u32::from(index) * 160;
            stats.on_rtp(FIRST, 1_000 + index, 5_000_000 + timestamp);
            stats.observe_arrival(arrival);
            stats.on_rtp(SECOND, 40_000 + index, 9_000_000 + timestamp);
            stats.observe_arrival(arrival + 1_000);
        }
    }

    #[test]
    fn two_interleaved_sources_each_with_a_contiguous_sequence_lose_nothing() {
        // RFC 3550 §6.4.1 / A.1 / A.3: expected and lost are per source. Folding both into one
        // sequence space reads every switch between them as a wrap or a gap.
        let mut stats = IngressStats::new(8000);
        feed_interleaved(&mut stats, 200);
        assert_eq!(stats.cumulative_lost(), 0);
        assert_eq!(stats.loss_percent(), 0.0);
        assert_eq!(stats.received(), 200, "the primary source's own count");
        assert_eq!(stats.expected(), 200);
    }

    #[test]
    fn a_real_gap_in_one_source_is_still_reported_as_that_sources_loss() {
        let mut stats = IngressStats::new(8000);
        // 100 packets from the first source with sequences 10..=109 missing 50..=59, interleaved
        // with a clean second source.
        let mut sent = 0u16;
        for sequence in 10..110u16 {
            if (50..60).contains(&sequence) {
                continue;
            }
            stats.on_rtp(1, sequence, u32::from(sequence) * 160);
            stats.on_rtp(2, 30_000 + sent, u32::from(sent) * 160);
            sent += 1;
        }
        // The first source got 90 of 100, the second got 90 of 90: the first has the most packets
        // only by tie-break, and either way the primary's loss is its own.
        let reports = stats.source_reports();
        let first = reports
            .iter()
            .find(|report| report.ssrc == 1)
            .expect("first");
        let second = reports
            .iter()
            .find(|report| report.ssrc == 2)
            .expect("second");
        assert_eq!((first.expected, first.received, first.lost), (100, 90, 10));
        assert_eq!((second.expected, second.received, second.lost), (90, 90, 0));
    }

    #[test]
    fn a_new_ssrc_after_the_old_one_stopped_is_not_a_gap() {
        // The sender restarts under a new SSRC with an unrelated sequence base (RFC 3550 §8.2).
        let mut stats = IngressStats::new(8000);
        for sequence in 100..200u16 {
            stats.on_rtp(1, sequence, u32::from(sequence) * 160);
        }
        for sequence in 5_000..5_150u16 {
            stats.on_rtp(2, sequence, u32::from(sequence) * 160);
        }
        assert_eq!(stats.cumulative_lost(), 0);
        assert_eq!(stats.loss_percent(), 0.0);
        // The CDR keeps meaning one source: the one that carried most of the packets.
        assert_eq!(stats.ssrc(), Some(2));
        assert_eq!(stats.received(), 150);
    }

    #[test]
    fn jitter_is_kept_per_source() {
        // RFC 3550 A.8: the transit of one source is never differenced against another's. The first
        // source arrives with a steady 20 ms spacing, the second one with a wildly uneven one.
        let mut alone = IngressStats::new(8000);
        let mut mixed = IngressStats::new(8000);
        for index in 0..100u16 {
            let timestamp = u32::from(index) * 160;
            let arrival = u64::from(index) * 20_000;
            alone.on_rtp(1, index, timestamp);
            alone.observe_arrival(arrival);

            mixed.on_rtp(1, index, timestamp);
            mixed.observe_arrival(arrival);
            // A second source whose transit is nowhere near the first's.
            mixed.on_rtp(2, 7_000 + index, 77_000_000 + timestamp);
            mixed.observe_arrival(arrival + u64::from(index % 7) * 9_000);
        }
        assert_eq!(alone.jitter_rtp_units(), 0);
        assert_eq!(
            mixed.jitter_rtp_units(),
            alone.jitter_rtp_units(),
            "the first source's jitter does not see the second"
        );
    }

    #[test]
    fn a_source_past_the_cap_is_ignored_and_counted() {
        let mut stats = IngressStats::new(8000);
        // `MAX_RECEIVE_SOURCES` sources, every one through probation and sending right now.
        for source in 0..MAX_RECEIVE_SOURCES as u32 {
            for sequence in 0..4u16 {
                stats.on_rtp(100 + source, sequence, u32::from(sequence) * 160);
                stats.observe_arrival(u64::from(sequence) * 20_000);
            }
        }
        assert_eq!(stats.source_count(), MAX_RECEIVE_SOURCES);
        // The N+1th is refused: it neither displaces a live source nor joins the figures.
        for sequence in 0..5u16 {
            stats.on_rtp(999, sequence, u32::from(sequence) * 160);
            stats.observe_arrival(70_000 + u64::from(sequence) * 20_000);
        }
        assert_eq!(stats.source_count(), MAX_RECEIVE_SOURCES);
        assert_eq!(stats.ignored_packets(), 5);
        assert!(stats
            .source_reports()
            .iter()
            .all(|report| report.ssrc != 999));
    }

    #[test]
    fn a_quiet_source_makes_room_for_a_new_one_and_keeps_its_figures_if_it_carried_the_call() {
        let mut stats = IngressStats::new(8000);
        // Source 100 carries 50 packets and then goes silent; seven others send 3 packets each.
        for sequence in 0..50u16 {
            stats.on_rtp(100, sequence, u32::from(sequence) * 160);
            stats.observe_arrival(u64::from(sequence) * 20_000);
        }
        for source in 1..MAX_RECEIVE_SOURCES as u32 {
            for sequence in 0..3u16 {
                stats.on_rtp(100 + source, sequence, u32::from(sequence) * 160);
                // Sending long after source 100's last packet.
                stats.observe_arrival(
                    SOURCE_QUIET_MICROS + 5_000_000 + u64::from(sequence) * 20_000,
                );
            }
        }
        assert_eq!(stats.source_count(), MAX_RECEIVE_SOURCES);
        // A newcomer finds source 100 quiet for longer than the timeout and takes its slot.
        for sequence in 0..3u16 {
            stats.on_rtp(777, sequence, u32::from(sequence) * 160);
            stats.observe_arrival(SOURCE_QUIET_MICROS + 6_000_000 + u64::from(sequence) * 20_000);
        }
        assert_eq!(stats.ignored_packets(), 0, "room was made");
        let reports = stats.source_reports();
        assert!(reports.iter().any(|report| report.ssrc == 777));
        // The displaced source carried the most packets, so the CDR still describes it.
        assert_eq!(stats.ssrc(), Some(100));
        assert_eq!(stats.received(), 50);
        assert_eq!(stats.cumulative_lost(), 0);
    }

    #[test]
    fn a_single_stray_packet_from_a_new_ssrc_does_not_become_the_reported_source() {
        // RFC 3550 A.1: a new source is on probation until it has sent MIN_SEQUENTIAL in order.
        let mut stats = IngressStats::new(8000);
        stats.on_rtp(1, 10, 0);
        stats.on_rtp(2, 9_999, 0);
        assert_eq!(stats.source_count(), 1, "the stray is on probation");
        assert_eq!(stats.ssrc(), Some(1));
        stats.on_rtp(2, 10_000, 160);
        assert_eq!(stats.source_count(), 2, "two in order and it counts");
    }

    #[test]
    fn each_sources_report_is_its_own() {
        let mut stats = IngressStats::new(8000);
        feed_interleaved(&mut stats, 50);
        let reports = stats.source_reports();
        assert_eq!(reports.len(), 2);
        for report in &reports {
            assert_eq!(report.received, 50);
            assert_eq!(report.expected, 50);
            assert_eq!(report.lost, 0);
            assert_eq!(report.loss_percent, 0.0);
        }
    }

    #[test]
    fn the_reception_report_fraction_follows_the_primary_source() {
        let mut stats = IngressStats::new(8000);
        for sequence in 0..8u16 {
            stats.on_rtp(1, sequence, u32::from(sequence) * 160);
            stats.on_rtp(2, 5_000 + sequence, u32::from(sequence) * 160);
        }
        assert_eq!(stats.fraction_lost_since_last_report(), 0);
        // One of the primary's next four packets is lost.
        for sequence in [8u16, 9, 11] {
            stats.on_rtp(1, sequence, u32::from(sequence) * 160);
        }
        assert_eq!(stats.fraction_lost_since_last_report(), 64);
    }

    #[test]
    fn a_new_source_whose_sequence_wraps_during_probation_loses_nothing() {
        // RFC 3550 A.1: a source starting at 65535, 0, 1, ... is one contiguous stream.
        let mut stats = IngressStats::new(8000);
        for sequence in 0..20u16 {
            stats.on_rtp(1, sequence, u32::from(sequence) * 160);
        }
        for index in 0..60u32 {
            stats.on_rtp(2, 65_535u16.wrapping_add(index as u16), index * 160);
        }
        let reports = stats.source_reports();
        let wrapped = reports
            .iter()
            .find(|report| report.ssrc == 2)
            .expect("source");
        assert_eq!((wrapped.expected, wrapped.lost), (60, 0), "{wrapped:?}");
    }

    #[test]
    fn a_new_source_is_admitted_once_every_tracked_source_has_gone_quiet() {
        let mut stats = IngressStats::new(8000);
        for source in 0..MAX_RECEIVE_SOURCES as u32 {
            for sequence in 0..4u16 {
                stats.on_rtp(100 + source, sequence, u32::from(sequence) * 160);
                stats.observe_arrival(u64::from(sequence) * 20_000);
            }
        }
        // All eight stop; a new SSRC starts 31 s later.
        let later = SOURCE_QUIET_MICROS + 1_000_000 + 80_000;
        for sequence in 0..6u16 {
            stats.on_rtp(999, sequence, u32::from(sequence) * 160);
            stats.observe_arrival(later + u64::from(sequence) * 20_000);
        }
        assert_eq!(stats.ignored_packets(), 0, "admitted on its first packet");
        let reports = stats.source_reports();
        let admitted = reports
            .iter()
            .find(|report| report.ssrc == 999)
            .expect("admitted");
        assert_eq!(admitted.received, 6);
    }

    #[test]
    fn round_trip_time_from_a_reception_report() {
        // RFC 3550 §6.4.1: the leg sends an SR at t=100 ms recording NTP middle-32; the peer replies
        // (arriving at t=1.0 s) with a reception block echoing that LSR and DLSR=0.5 s.
        let mut stats = IngressStats::new(8000);
        let egress_ssrc = 0xC000_0000;
        let engine_ntp = 0x0000_1234_5678_0000u64;
        stats.record_sent_report(engine_ntp, 100_000);
        let block = ReportBlock {
            ssrc: egress_ssrc,
            fraction_lost: 0,
            cumulative_lost: 0,
            highest_sequence: 0,
            jitter: 0,
            last_sender_report: 0x1234_5678,
            delay_since_last_sr: 32_768, // 0.5 s in 1/65536 s units
        };
        let rtt = stats
            .record_reception_report(egress_ssrc, &block, 1_000_000)
            .expect("rtt derived");
        // rtt = 1_000_000 − 500_000 − 100_000 = 400 ms.
        assert_eq!(rtt, 400_000);
        assert_eq!(stats.rtt_micros(), Some(400_000));
        assert!((stats.rtt_ms().expect("ms") - 400.0).abs() < 1e-9);
    }

    #[test]
    fn reception_report_for_a_foreign_ssrc_is_ignored() {
        let mut stats = IngressStats::new(8000);
        stats.record_sent_report(0x0000_1234_5678_0000, 100_000);
        let block = ReportBlock {
            ssrc: 0x9999_9999, // not our egress SSRC
            fraction_lost: 0,
            cumulative_lost: 0,
            highest_sequence: 0,
            jitter: 0,
            last_sender_report: 0x1234_5678,
            delay_since_last_sr: 0,
        };
        assert_eq!(
            stats.record_reception_report(0xC000_0000, &block, 1_000_000),
            None
        );
        assert_eq!(stats.rtt_micros(), None);
    }

    #[test]
    fn reception_report_without_a_matching_sent_sr_yields_no_rtt() {
        let mut stats = IngressStats::new(8000);
        let block = ReportBlock {
            ssrc: 0xC000_0000,
            fraction_lost: 0,
            cumulative_lost: 0,
            highest_sequence: 0,
            jitter: 0,
            last_sender_report: 0xDEAD_BEEF, // never recorded
            delay_since_last_sr: 0,
        };
        assert_eq!(
            stats.record_reception_report(0xC000_0000, &block, 1_000_000),
            None
        );
    }
}
