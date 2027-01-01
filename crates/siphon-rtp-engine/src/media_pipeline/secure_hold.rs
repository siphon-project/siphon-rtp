//! Holding a crypto-bridged call in the decoding actor, and giving it back.
//!
//! A call on an SRTP or DTLS-SRTP crypto bridge relays ciphertext it never decodes. Holding it in
//! userspace means a [`MediaCall`] takes over the two legs' media: the same [`SecureLeg`]s (master
//! keys, rollover counters, replay windows and SRTCP index untouched), and, on each egress, the same
//! RTP stream the bridge was forwarding, so the party receiving it sees one stream throughout
//! (RFC 3711 §3.3.1, RFC 3550 §5.1). This module is the actor's half: continuing a stream, taking
//! over the taps a bridge flow carried, and reporting the same on the way back.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

use siphon_rtp_datapath::{EndpointId, SourceFilter};

use crate::egress_track::{
    continuation_timestamp, translate_report_in_place, EgressTrack, LastForwarded, ReportCommit,
    SenderTotals, StreamPosition,
};

use crate::plain_tap::PlainTaps;
use crate::reply_latch::SymmetricLatch;
use crate::x3::X3Taps;

use super::{is_rtcp_datagram, Direction, Ingress, MediaCall, Outbound};
use crate::ingress::{Refusal, RefusalContext};
use siphon_rtp_datapath::RxPacket;

/// What a direction of a held call keeps of its party's reports ([`Direction::place_report`]).
#[derive(Default)]
pub(super) enum HeldReports {
    /// The call is not held: the direction sends what it always did.
    #[default]
    NotHeld,
    /// Held, and no track has been handed over: what the receiver has read under the SSRC the
    /// direction sends by is not known here. Counts the compounds it withheld for that.
    Untracked(AtomicU64),
    /// Held, with the track the party's reports go through.
    Tracked(Box<TrackedReports>),
}

pub(super) struct TrackedReports {
    track: EgressTrack,
    /// What the Sender Reports of the compound queued last record once the datapath has taken
    /// it, and its place in what [`MediaCall::process`] queued.
    queued: Option<(usize, ReportCommit)>,
}

/// The direction a held call relays a compound beside, for a party that keeps RTCP on a port of
/// its own (RFC 5761 §5.1.1): where the compound is renamed and placed ([`Self::place`]).
pub(crate) struct HeldRelay<'a> {
    direction: &'a Direction,
    renamed: &'a mut Vec<u8>,
    commit: &'a mut Option<ReportCommit>,
}

impl HeldRelay<'_> {
    /// `compound` under the SSRC the receiver reads the party's stream by, which is the stream the
    /// totals are of (RFC 3550 §6.4.1), placed as [`Direction::place_report`] does: `None` when
    /// it is to be withheld. The copy goes into the buffer the direction keeps.
    ///
    /// Before the hold has handed the party's track over, the direction can place no Sender
    /// Report, here as on the muxed port: a compound with one is withheld (§6.4.1, §7.2), and any
    /// other goes on as it was received.
    pub(super) fn place<'b>(&'b mut self, compound: &'b [u8]) -> Option<&'b [u8]> {
        if let HeldReports::Untracked(withheld) = &self.direction.reports {
            if has_sender_report(compound) {
                withheld.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(
                    target: "siphon_rtp::media",
                    "withheld an RTCP compound of a held party whose sender report cannot be \
                     placed before its track is handed over"
                );
                return None;
            }
            return Some(compound);
        }
        self.renamed.clear();
        self.renamed.extend_from_slice(compound);
        siphon_rtp_media::rtcp::rewrite_report_sender_ssrc(
            self.renamed,
            self.direction.egress_ssrc,
        );
        *self.commit = self.direction.place_report(self.renamed)?;
        Some(self.renamed)
    }
}

/// Whether `compound` has a Sender Report (RFC 3550 §6.4.1), read as far as its lengths allow.
fn has_sender_report(compound: &[u8]) -> bool {
    let mut offset = 0;
    while let Some(header) = compound.get(offset..offset + 4) {
        if header[1] == siphon_rtp_media::rtcp::packet_type::SENDER_REPORT {
            return true;
        }
        offset += (usize::from(u16::from_be_bytes([header[2], header[3]])) + 1) * 4;
    }
    false
}

/// What a party's egress continues from: the last packet the bridge flow forwarded toward it and the
/// address its flow was sending to when it did.
#[derive(Clone, Copy, Debug, Default)]
pub struct HeldEgress {
    /// The stream the bridge was sending the party. `None` when it had sent nothing yet, in which
    /// case the actor numbers its own.
    pub last: Option<LastForwarded>,
    /// Where the party is now, when the bridge has learned an address newer than the signalled one.
    pub destination: Option<SocketAddr>,
    /// The position the stream's next packet is to carry, when the previous owner reports one outright
    /// (an actor handing its stream to its replacement) rather than as a last packet.
    pub next: Option<StreamPosition>,
    /// Where RTCP toward this party goes when it keeps RTCP on a port of its own (RFC 5761 §5.1.1).
    pub rtcp: Option<(EndpointId, SocketAddr)>,
}

/// The taps a bridge flow carried on one party's plaintext ingress, which move with the party.
#[derive(Clone, Default)]
pub struct HeldTaps {
    /// Lawful-interception content taps (ETSI TS 103 221-2 X3).
    pub x3: X3Taps,
    /// The plaintext RTP taps a tee or a decoded recording rides on a bridged call.
    pub plain: PlainTaps,
    /// The reply latch of the party's ingress: the source and SSRC the flow had learned. Carried so
    /// that on a symmetric leg (open gate, `SourceFilter::Any`) a stranger who sends first after a
    /// hand-over meets an established latch and is refused, not adopted as the reply destination
    /// (RTPBleed, docs/security-and-nat.md §4 layer 3).
    pub latch: SymmetricLatch,
    /// The totals the party's Sender Reports had shown the other party (RFC 3550 §6.4.1), which the
    /// flow that takes the party's stream back carries on from.
    pub sender_totals: SenderTotals,
}

/// Everything [`MediaControl::ResumeHeld`](super::MediaControl::ResumeHeld) hands the actor once the
/// bridge has let go of the call.
pub struct HeldResume {
    /// The stream toward A (the `b_to_a` direction's egress).
    pub toward_a: HeldEgress,
    /// The stream toward B (the `a_to_b` direction's egress).
    pub toward_b: HeldEgress,
    /// A's ingress taps (the `a_to_b` direction).
    pub taps_a: HeldTaps,
    /// B's ingress taps (the `b_to_a` direction).
    pub taps_b: HeldTaps,
    /// Lift the gate the actor was registered under. `false` when a DTLS key still has to arrive,
    /// which lifts it itself.
    pub ungate: bool,
}

#[derive(Clone)]
/// What the actor reports of one direction when its call goes back to a bridge: where its egress
/// stream stands and where it was sending, and the taps it was carrying.
pub struct HeldBack {
    /// The position the direction's next egress packet would have had.
    pub next: StreamPosition,
    /// Where the direction was sending.
    pub destination: SocketAddr,
    /// The ingress endpoint of the direction, and the gate in force on it.
    pub ingress: (EndpointId, SourceFilter),
    /// The direction's ingress taps.
    pub taps: HeldTaps,
    /// Where RTCP toward the party goes when it keeps RTCP on a port of its own, as it stood.
    pub rtcp: Option<(EndpointId, SocketAddr)>,
}

impl Direction {
    /// Move to the next egress sequence number, counting a wrap as a new cycle (RFC 3550 A.1).
    pub(super) fn advance_egress_sequence(&mut self) {
        let (next, wrapped) = self.egress_sequence.overflowing_add(1);
        self.egress_sequence = next;
        self.egress_cycles = self.egress_cycles.wrapping_add(u16::from(wrapped));
    }

    /// The RTP clock of the egress stream and the timestamp step of one packet, in RTP ticks.
    /// Derived rather than stored: the clock is not the sample rate for every codec (G.722 samples
    /// at 16 kHz and clocks RTP at 8 kHz, RFC 3551 §4.5.2), but the step and the frame size say it.
    fn egress_ticks(&self) -> (u32, u32) {
        let frame_ticks = self.egress_timestamp_increment;
        let per_second = if self.egress_frame_samples == 0 {
            0
        } else {
            u64::from(frame_ticks) * u64::from(self.egress_sample_rate)
                / u64::from(self.egress_frame_samples)
        };
        (u32::try_from(per_second).unwrap_or(u32::MAX), frame_ticks)
    }

    /// Continue the stream a bridge was sending: the same SSRC, the next sequence number, and a
    /// timestamp advanced by the time that has passed since its last packet (RFC 3550 §5.1).
    fn continue_egress(&mut self, held: &HeldEgress, now: Instant) {
        if let Some(next) = held.next {
            self.egress_ssrc = next.ssrc;
            self.egress_sequence = next.sequence;
            self.egress_cycles = next.cycles;
            self.egress_timestamp = next.timestamp;
        } else if let Some(last) = held.last {
            let (per_second, frame_ticks) = self.egress_ticks();
            self.egress_ssrc = last.position.ssrc;
            (self.egress_sequence, self.egress_cycles) = (
                last.position.sequence.wrapping_add(1),
                last.position
                    .cycles
                    .wrapping_add(u16::from(last.position.sequence == u16::MAX)),
            );
            self.egress_timestamp = continuation_timestamp(
                last.position.timestamp,
                now.saturating_duration_since(last.at),
                per_second,
                frame_ticks,
            );
        }
        if let Some(destination) = held.destination {
            self.egress_dst = destination;
        }
        if held.rtcp.is_some() {
            self.rtcp_out = held.rtcp;
        }
    }

    /// RFC 4961 symmetric RTCP: the party this direction sends to keeps its RTCP port at `source`,
    /// where an RTCP datagram of its own came from. The caller has checked the proof. Learned once
    /// for as long as the party's RTP stays on the address it had then (`rtp_source`, the address its
    /// RTP latched on; the RTCP source's own when RTP has not latched): a later source moves nothing,
    /// and an RTP latch that moved to another address (a NAT rebind of the IP or only of the port,
    /// which the RTP latch followed on the same SSRC) frees the port to be learned again under the
    /// same proof (docs/security-and-nat.md §4 layer 3). A
    /// direction with no RTCP port of its own to send to keeps none, and a source that names no
    /// place moves nothing.
    pub(super) fn follow_rtcp_source(
        &mut self,
        source: SocketAddr,
        rtp_source: Option<SocketAddr>,
    ) {
        if self.rtcp_learned_for.is_some() || !is_real_address(&source) {
            return;
        }
        if let Some((_, destination)) = self.rtcp_out.as_mut() {
            *destination = source;
            self.rtcp_learned_for = Some(rtp_source.unwrap_or(source));
        }
    }

    /// Whether `plaintext` is RTCP for a party that keeps RTCP on a port of its own whose address
    /// names no place: a hold's `0.0.0.0` (RFC 3264 §8.4) or one not learned yet. Such RTCP goes
    /// nowhere, and never to the party's RTP port (RFC 5761 §5.1.1).
    pub(super) fn rtcp_has_no_place(&self, plaintext: &[u8]) -> bool {
        self.rtcp_out.is_some_and(|(_, destination)| {
            (64..=95).contains(&(plaintext[1] & 0x7f)) && !is_real_address(&destination)
        })
    }

    /// Place the RTCP compound of this direction's party, which leaves under the SSRC the bridge
    /// was sending, as the bridge flow did: on a held call its Sender Reports are held to the
    /// totals that flow had relayed, by the same track and so the same rule (RFC 3550 §6.4.1).
    /// `None` when the compound is to be withheld (§7.2): a report that would take the receiver's
    /// totals back, or that cannot be placed. Otherwise what its Sender Reports record, which
    /// moves nothing until the compound was sent ([`Self::queue_report`]).
    ///
    /// A held direction that was handed no track cannot place a Sender Report at all: the totals
    /// the receiver has read under this SSRC are with the bridge flow, so every compound with one
    /// is withheld (§6.4.1, §7.2) until a release hands the stream to a flow that has a track.
    /// Receiver Reports and every other packet are not affected.
    pub(super) fn place_report(&self, compound: &mut Vec<u8>) -> Option<Option<ReportCommit>> {
        let track = match &self.reports {
            HeldReports::NotHeld => return Some(None),
            HeldReports::Untracked(_) if !has_sender_report(compound) => return Some(None),
            HeldReports::Untracked(withheld) => {
                withheld.fetch_add(1, Ordering::Relaxed);
                None
            }
            HeldReports::Tracked(tracked) => Some(&tracked.track),
        };
        let placed = track.and_then(|track| translate_report_in_place(Some(track), None, compound));
        if placed.is_none() {
            tracing::debug!(
                target: "siphon_rtp::media",
                ssrc = self.egress_ssrc,
                tracked = track.is_some(),
                "withheld an RTCP compound of a held party whose sender report cannot be placed \
                 after the totals its receiver has read"
            );
        }
        placed
    }

    /// The compound [`Self::place_report`] placed was queued at `index` of what the call sends:
    /// what it records waits for the datapath to take it ([`MediaCall::datagram_outcome`]).
    pub(super) fn queue_report(&mut self, index: usize, commit: Option<ReportCommit>) {
        if let HeldReports::Tracked(tracked) = &mut self.reports {
            tracked.queued = commit.map(|commit| (index, commit));
        }
    }

    /// RFC 3550 §6.4.1: the totals are of what was sent, so they move when the datapath took the
    /// compound, and a compound it refused has moved nothing.
    fn report_outcome(&mut self, index: usize, sent: bool) {
        let HeldReports::Tracked(tracked) = &mut self.reports else {
            return;
        };
        if let Some((_, commit)) = tracked.queued.take_if(|(queued, _)| *queued == index) {
            if sent {
                tracked.track.commit_report(Some(commit));
            }
        }
    }

    /// How many RTCP compounds this held direction withheld before it had a track.
    #[cfg(test)]
    pub(super) fn rtcp_withheld(&self) -> u64 {
        match &self.reports {
            HeldReports::NotHeld => 0,
            HeldReports::Untracked(withheld) => withheld.load(Ordering::Relaxed),
            HeldReports::Tracked(tracked) => tracked.track.rtcp_withheld(),
        }
    }

    fn adopt_taps(&mut self, taps: HeldTaps) {
        self.x3 = taps.x3;
        // Without the taps removed while they were in transit (src/plain_tap.rs).
        self.plain_taps = taps.plain.live();
        self.source_latch = taps.latch;
        // The reports of a held party go through a track of their own from here, whatever the
        // bridge had to hand on: what is relayed during the hold is handed back with the stream.
        let track = EgressTrack::guarded();
        track.adopt_sender_totals(&taps.sender_totals);
        // What was withheld while there was no track is counted with what the track withholds.
        if let HeldReports::Untracked(withheld) = &self.reports {
            track.count_rtcp_withheld(withheld.load(Ordering::Relaxed));
        }
        let queued = None;
        self.reports = HeldReports::Tracked(Box::new(TrackedReports { track, queued }));
    }

    fn held_back(&mut self) -> HeldBack {
        HeldBack {
            next: StreamPosition {
                ssrc: self.egress_ssrc,
                sequence: self.egress_sequence,
                timestamp: self.egress_timestamp,
                cycles: self.egress_cycles,
            },
            destination: self.egress_dst,
            rtcp: self.rtcp_out,
            ingress: (self.ingress_endpoint, self.accepted_source),
            taps: HeldTaps {
                x3: std::mem::take(&mut self.x3),
                plain: std::mem::take(&mut self.plain_taps),
                latch: std::mem::take(&mut self.source_latch),
                // Still held, and without a track from here.
                sender_totals: match std::mem::replace(
                    &mut self.reports,
                    HeldReports::Untracked(AtomicU64::new(0)),
                ) {
                    HeldReports::Tracked(tracked) => {
                        tracked.track.sender_totals().before_a_restart()
                    }
                    _ => SenderTotals::default(),
                },
            },
        }
    }
}

impl MediaCall {
    /// Register this call inert: both directions drop what reaches them until
    /// [`MediaCall::resume_held`] (or a DTLS key) lifts the gate. The bridge is still forwarding when
    /// the actor is registered, and the first packet the actor takes must already be sent under the
    /// stream the bridge was sending, which only the bridge's final position can say.
    #[must_use]
    pub fn gated_for_hold(mut self) -> Self {
        self.a_to_b.secure_pending = true;
        self.b_to_a.secure_pending = true;
        self.a_to_b.reports = HeldReports::Untracked(AtomicU64::new(0));
        self.b_to_a.reports = HeldReports::Untracked(AtomicU64::new(0));
        self
    }

    /// Register this call inert for a hold that DTLS keys open: [`Self::gated_for_hold`], and each
    /// named party's leg still to come, so the call opens on the last key and not on the first. Each
    /// direction faces both parties (RFC 3711: decrypted under one leg, encrypted under the other),
    /// and a party's key is delivered by its own control after the resume (RFC 5764 §4.2).
    #[must_use]
    pub fn gated_for_held_keys(mut self, caller: bool, callee: bool) -> Self {
        self = self.gated_for_hold();
        self.awaited_keys.caller = caller;
        self.awaited_keys.callee = callee;
        self
    }

    /// Whether each direction, A→B then B→A, still drops what reaches it.
    #[cfg(test)]
    pub(crate) fn gated(&self) -> (bool, bool) {
        (self.a_to_b.secure_pending, self.b_to_a.secure_pending)
    }

    /// The datapath took (`sent`) or refused the datagram at `index` of what the last
    /// [`MediaCall::process`] queued: what a relayed compound records moves only now.
    pub fn datagram_outcome(&mut self, index: usize, sent: bool) {
        self.a_to_b.report_outcome(index, sent);
        self.b_to_a.report_outcome(index, sent);
    }

    /// Relay a datagram that arrived on the companion RTCP endpoint of relay `relay`: gated,
    /// (de)crypted and sent toward the peer's RTCP port. On a held call the compound of a party
    /// goes through the track of the direction that carries the same party's RTP, as the reports
    /// on the muxed port do ([`Direction::place_report`]).
    pub(super) fn relay_companion(
        &mut self,
        relay: usize,
        packet: &RxPacket,
        out: &mut Vec<Outbound>,
    ) -> Ingress {
        let Some(relay) = self.rtcp.get(relay) else {
            return Ingress::Refused;
        };
        let from_caller = relay.from_caller;
        let (direction, mut toward, learns) = match from_caller {
            Some(true) => (Some(&mut self.a_to_b), Some(&mut self.b_to_a), self.latch.0),
            Some(false) => (Some(&mut self.b_to_a), Some(&mut self.a_to_b), self.latch.1),
            None => (None, None, false),
        };
        // The RTP of the party this RTCP is of: where it may come from (see `RtpLock`).
        let lock = direction.as_ref().map(|direction| RtpLock {
            gate: direction.accepted_source,
            locked: direction.source_latch.source().map(|source| source.ip()),
        });
        let refused = |gate, relay: &super::RtcpRelay| {
            relay.refusals.log(
                Refusal::UnsignalledSource,
                RefusalContext {
                    component: "media-pipeline rtcp",
                    call_id: &self.call_id,
                    endpoint: relay.ingress_endpoint,
                    source: packet.source,
                    expected: gate,
                },
            );
            Ingress::Refused
        };
        // The gates first: a source that has not passed them is refused, which is no sign of life,
        // whatever it sends (a spray of strangers must not hold an idle call open).
        if let Some(lock) = lock.filter(|lock| !lock.admits(packet.source.ip())) {
            return refused(lock.gate, relay);
        }
        if !relay.accepted_source.accepts(packet.source.ip()) {
            return refused(relay.accepted_source, relay);
        }
        // Only RTCP goes through here (RFC 5761 §4, RFC 7983): an RTP-shaped datagram from a source
        // the gates admit is dropped, counted, never sealed under a key that vouches for the engine.
        if !is_rtcp_datagram(&packet.data) {
            return Ingress::DroppedFromPeer;
        }
        // A party learned at one RTP address and since moved to another by the RTP latch (same SSRC:
        // a NAT rebind of the IP or of the port) may have its RTCP port learned again.
        let rtp_source = direction
            .as_ref()
            .and_then(|direction| direction.source_latch.source());
        if let (Some(toward), Some(rtp_source)) = (toward.as_deref_mut(), rtp_source) {
            if toward
                .rtcp_learned_for
                .is_some_and(|learned| learned != rtp_source)
            {
                toward.rtcp_learned_for = None;
            }
        }
        // What proves a datagram is the party's own RTCP: the SRTCP authentication of a keyed party,
        // else the sender SSRC of its first report being the SSRC its RTP latched on (RFC 3550
        // §6.4.1). The datagram that proves it is the one that teaches the port (RFC 4961), and once
        // taught a plain party's RTCP comes from that address only, as its RTP does past the latch.
        // A party that does not learn (`asymmetric`) keeps the gate alone, and a port the relay
        // does not learn (no RTCP port of its own to send to) is gated as before.
        let keyed = relay.secure_ingress.is_some()
            || matches!(relay.secure_pending, Some(super::SecureSide::Ingress));
        let teaches = learns
            && toward
                .as_ref()
                .is_some_and(|toward| toward.rtcp_out.is_some());
        let ssrc_proof = direction.as_ref().is_some_and(|direction| {
            direction
                .source_latch
                .ssrc()
                .zip(first_report_sender(&packet.data))
                .is_some_and(|(latched, sender)| latched == sender)
        });
        if teaches && !keyed {
            let learned = toward.as_ref().and_then(|toward| {
                toward
                    .rtcp_learned_for
                    .and(toward.rtcp_out.map(|(_, address)| address))
            });
            // A party that has sent no RTP has no SSRC to prove (it only receives, and its receiver
            // reports are its RTCP): it is heard on the gates, and cannot teach its port.
            let sent_rtp = direction
                .as_ref()
                .is_some_and(|direction| direction.source_latch.ssrc().is_some());
            let admitted = match learned {
                Some(address) => address == packet.source,
                None => ssrc_proof || !sent_rtp,
            };
            if !admitted {
                relay.refusals.log(
                    Refusal::NewSource,
                    RefusalContext {
                        component: "media-pipeline rtcp",
                        call_id: &self.call_id,
                        endpoint: relay.ingress_endpoint,
                        source: packet.source,
                        expected: relay.accepted_source,
                    },
                );
                return Ingress::Refused;
            }
        }
        let proven = teaches && (keyed || ssrc_proof);
        // A held direction places its reports under the totals the bridge had relayed; a direction
        // that re-originates the stream (a transcode, as the muxed port's own path) sends them under
        // its egress SSRC, which the receiver reads the stream by (RFC 3550 §6.4.1). A direction that
        // forwards the stream verbatim (`relay_only`) leaves the report as it came. Only the sender
        // SSRC is renamed: a translator that transcodes should also rewrite a sender report's RTP
        // timestamp and packet/octet counts to the stream it sends (RFC 3550 §7.2), which the muxed
        // port's own non-held path does not do either, so this path matches it and leaves them as
        // received.
        let renames = |direction: &&mut Direction| {
            !matches!(direction.reports, HeldReports::NotHeld) || !direction.relay_only
        };
        let verdict = match direction.filter(renames) {
            None => relay.relay_gated(relay.egress_dst, packet, &self.call_id, out, None),
            Some(direction) => {
                let mut renamed = std::mem::take(&mut direction.rtcp_scratch);
                let mut commit = None;
                let index = out.len();
                let held = HeldRelay {
                    direction: &*direction,
                    renamed: &mut renamed,
                    commit: &mut commit,
                };
                let verdict =
                    relay.relay_gated(relay.egress_dst, packet, &self.call_id, out, Some(held));
                direction.rtcp_scratch = renamed;
                if out.len() > index {
                    direction.queue_report(index, commit);
                }
                verdict
            }
        };
        // Symmetric RTCP (RFC 4961): the party's own RTCP, admitted and proven above, says where its
        // RTCP port is. The reverse direction's RTCP follows it, on the port the party keeps it on.
        if verdict == Ingress::Accepted && proven {
            if let Some(toward) = toward {
                toward.follow_rtcp_source(packet.source, rtp_source);
            }
        }
        verdict
    }

    /// Take over what the bridge held: continue each egress stream, adopt each party's taps, and,
    /// unless a DTLS key is still to come, start taking media.
    pub fn resume_held(&mut self, resume: HeldResume) {
        let now = Instant::now();
        self.b_to_a.continue_egress(&resume.toward_a, now);
        self.a_to_b.continue_egress(&resume.toward_b, now);
        self.a_to_b.adopt_taps(resume.taps_a);
        self.b_to_a.adopt_taps(resume.taps_b);
        self.derive_x3_toward();
        if resume.ungate {
            self.a_to_b.secure_pending = false;
            self.b_to_a.secure_pending = false;
        }
    }

    /// Send the RTCP the DTLS party multiplexes onto its RTP port to the plain party's own RTCP port,
    /// for a plain party that does not multiplex (RFC 5761 §5.1.1): B's port when `toward_b` (the
    /// caller is the DTLS party), else A's. The same destination a held call's resume sets, applied
    /// at build.
    #[must_use]
    pub fn with_plain_rtcp_port(
        mut self,
        toward_b: bool,
        port: Option<(EndpointId, SocketAddr)>,
    ) -> Self {
        if toward_b {
            self.a_to_b.rtcp_out = port;
        } else {
            self.b_to_a.rtcp_out = port;
        }
        self
    }

    /// Remove the plaintext taps labelled `tag` from both parties' ingress.
    ///
    /// A tee or a decoded recording puts its tap on a bridge flow, and a hold moves the flow's taps
    /// here ([`Self::resume_held`]), so ending one while the call is held has to remove it here too:
    /// its decoder ends only once its last sender is gone. Removed here, the tap is also not handed
    /// back to the bridge by [`Self::held_back`] on release. Idempotent.
    pub fn remove_plain_tap(&mut self, tag: &str) {
        self.a_to_b.plain_taps.remove(tag);
        self.b_to_a.plain_taps.remove(tag);
    }

    /// What goes back to a bridge: A's side (the `a_to_b` direction) and B's (the `b_to_a`).
    pub fn held_back(&mut self) -> [HeldBack; 2] {
        let held = [self.a_to_b.held_back(), self.b_to_a.held_back()];
        self.derive_x3_toward();
        held
    }
}

/// Where the RTP of the party an RTCP port belongs to is, which an open gate holds its RTCP to.
///
/// RTCP never latches a source of its own at the RTP latch (RFC 3550 §8: the reply follows the
/// stream); it is read against where the RTP is locked. A leg whose RTP gate is open
/// (`SourceFilter::Any`, a symmetric leg) admits RTCP only from the IP its RTP has locked to, and
/// from nowhere before it has: a stranger who sprays the port beside the media would otherwise be
/// relayed, sealed under a key that vouches for the engine and not for him
/// (docs/security-and-nat.md §4 layers 2 and 3). Every other gate (the signalled `Exact` address, a
/// subnet for a carrier that splits RTP and RTCP across nearby addresses, the pair an ICE agent
/// selected) applies to RTCP as it does to RTP.
#[derive(Clone, Copy, Debug)]
pub(crate) struct RtpLock {
    /// The gate in force on the party's RTP ingress.
    pub(crate) gate: SourceFilter,
    /// The IP the party's RTP ingress latched, once it has.
    pub(crate) locked: Option<std::net::IpAddr>,
}

impl RtpLock {
    /// Whether RTCP from `source` is from where the party's RTP is.
    pub(crate) fn admits(self, source: std::net::IpAddr) -> bool {
        match self.gate {
            SourceFilter::Any => self.locked == Some(source),
            gate => gate.accepts(source),
        }
    }
}

/// The sender SSRC of the first report (SR or RR) of an RTCP compound (RFC 3550 §6.4.1), the SSRC
/// the party's RTP is read by.
fn first_report_sender(compound: &[u8]) -> Option<u32> {
    let header = compound.get(..8)?;
    matches!(header[1], 200 | 201)
        .then(|| u32::from_be_bytes([header[4], header[5], header[6], header[7]]))
}

/// Whether `address` names a place (not `0.0.0.0` or port 0, the old-style hold of RFC 3264 §8.4).
pub(crate) fn is_real_address(address: &SocketAddr) -> bool {
    !address.ip().is_unspecified() && address.port() != 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gating_a_call_for_hold_drops_media_until_resumed() {
        let mut call = super::super::tests::ulaw_alaw_call();
        assert!(!call.a_to_b.secure_pending);
        call = call.gated_for_hold();
        assert!(call.a_to_b.secure_pending && call.b_to_a.secure_pending);
        call.resume_held(HeldResume {
            toward_a: HeldEgress::default(),
            toward_b: HeldEgress::default(),
            taps_a: HeldTaps::default(),
            taps_b: HeldTaps::default(),
            ungate: true,
        });
        assert!(!call.a_to_b.secure_pending && !call.b_to_a.secure_pending);
    }

    #[test]
    fn resuming_continues_each_stream_where_the_bridge_left_it() {
        let mut call = super::super::tests::ulaw_alaw_call().gated_for_hold();
        let at = Instant::now();
        let destination: SocketAddr = "198.51.100.7:4000".parse().expect("addr");
        call.resume_held(HeldResume {
            toward_a: HeldEgress {
                last: Some(LastForwarded {
                    position: StreamPosition {
                        ssrc: 0x1111_1111,
                        sequence: 65_535,
                        timestamp: 4_000_000_000,
                        cycles: 0,
                    },
                    at,
                }),
                destination: Some(destination),
                ..HeldEgress::default()
            },
            toward_b: HeldEgress::default(),
            taps_a: HeldTaps::default(),
            taps_b: HeldTaps::default(),
            ungate: false,
        });
        assert_eq!(call.b_to_a.egress_ssrc, 0x1111_1111);
        assert_eq!(call.b_to_a.egress_sequence, 0, "65535 + 1 wraps");
        assert_eq!(call.b_to_a.egress_cycles, 1, "the wrap is a new cycle");
        assert_eq!(
            call.b_to_a.egress_timestamp,
            4_000_000_000u32.wrapping_add(call.b_to_a.egress_timestamp_increment),
            "one frame on, as no time has passed"
        );
        assert_eq!(call.b_to_a.egress_dst, destination);
        assert_ne!(
            call.a_to_b.egress_ssrc, 0x1111_1111,
            "a stream the bridge had not started keeps the actor's own SSRC"
        );
        assert!(
            call.a_to_b.secure_pending,
            "the gate stays until a key lands"
        );
    }

    /// RFC 3550 §6.4.1: the totals a bridge flow's Sender Reports had shown go back to the bridge
    /// with the party they belong to, whatever the actor did in between.
    #[test]
    fn the_sender_totals_of_a_held_party_are_handed_back_with_it() {
        use crate::egress_track::EgressTrack;
        let report = |ssrc: u32, packets: u32| {
            let mut out = [0u8; 28];
            let length = siphon_rtp_media::rtcp::write_sender_report(
                ssrc,
                1 << 40,
                0,
                packets,
                0,
                &[],
                &mut out,
            )
            .expect("fits");
            out[..length].to_vec()
        };
        // Two guarded bridge flows, each having relayed one Sender Report of its party.
        let totals_of = |ssrc: u32| {
            let track = EgressTrack::guarded();
            let mut packet = vec![0x80, 0, 0, 1, 0, 0, 0, 160];
            packet.extend_from_slice(&ssrc.to_be_bytes());
            packet.extend_from_slice(&[0xFF; 160]);
            let _ = track.admit(&packet);
            track.commit();
            let mut scratch = Vec::new();
            let sent = report(ssrc, 100);
            let (_, commit) =
                crate::egress_track::translate_report(Some(&track), None, &sent, &mut scratch)
                    .expect("relayed");
            // The compound has left: its counts are recorded.
            track.commit_report(commit);
            assert_eq!(track.sender_totals().streams_named(), vec![ssrc]);
            track.sender_totals()
        };
        let mut call = super::super::tests::ulaw_alaw_call().gated_for_hold();
        call.resume_held(HeldResume {
            toward_a: HeldEgress::default(),
            toward_b: HeldEgress::default(),
            taps_a: HeldTaps {
                sender_totals: totals_of(0xA),
                ..HeldTaps::default()
            },
            taps_b: HeldTaps {
                sender_totals: totals_of(0xB),
                ..HeldTaps::default()
            },
            ungate: true,
        });
        let [a_side, b_side] = call.held_back();
        // Each side's totals come back on its own side: a flow that adopts them holds a report
        // that restarts the counts to what the receiver read.
        for (back, ssrc) in [(a_side, 0xAu32), (b_side, 0xB)] {
            let track = EgressTrack::guarded();
            track.adopt_sender_totals(&back.taps.sender_totals);
            assert_eq!(track.sender_totals().streams_named(), vec![ssrc]);
        }
    }

    #[test]
    fn a_plain_tap_removed_while_held_is_dropped_and_not_handed_back() {
        let mut call = super::super::tests::ulaw_alaw_call().gated_for_hold();
        let (recording_a, recording_a_received) = flume::bounded(4);
        let (recording_b, recording_b_received) = flume::bounded(4);
        let (tee, tee_received) = flume::bounded(4);
        let mut taps_a = HeldTaps::default();
        taps_a.plain.add("rec-1", recording_a);
        taps_a.plain.add("tee-1", tee);
        let mut taps_b = HeldTaps::default();
        taps_b.plain.add("rec-1", recording_b);
        call.resume_held(HeldResume {
            toward_a: HeldEgress::default(),
            toward_b: HeldEgress::default(),
            taps_a,
            taps_b,
            ungate: true,
        });

        call.remove_plain_tap("rec-1");
        assert!(
            recording_a_received.is_disconnected() && recording_b_received.is_disconnected(),
            "the actor held the last sender of each party's tap, so its decoder now ends"
        );
        let [a, b] = call.held_back();
        assert!(b.taps.plain.is_empty(), "nothing goes back to B's flow");
        a.taps.plain.offer(&[0x80]);
        assert!(
            tee_received.try_recv().is_ok(),
            "another consumer's tap is left in place and handed back"
        );
        call.remove_plain_tap("rec-1");
    }

    #[test]
    fn handing_back_reports_the_next_position_and_takes_the_taps() {
        let mut call = super::super::tests::ulaw_alaw_call();
        let before = call.b_to_a.egress_sequence;
        let [a, b] = call.held_back();
        assert_eq!(b.next.sequence, before);
        assert_eq!(b.next.ssrc, call.b_to_a.egress_ssrc);
        assert_eq!(a.destination, call.a_to_b.egress_dst);
        assert_eq!(a.ingress.0, call.a_to_b.ingress_endpoint);
    }
}
