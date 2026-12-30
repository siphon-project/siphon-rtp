//! The actor's half of a **joined bot**: a third source summed into what a party hears.
//!
//! A join, or a whisper, isolates nothing. Both parties keep hearing each other on the relay they
//! already have; the bot is added on top, on the egress of every direction whose party is meant to
//! hear it (a join: both; a whisper: the one facing `whisper_to`). Each such direction holds a
//! [`JoinSlot`]: a [`JoinBed`], a small ring at the direction's egress rate that the transport task
//! fills through [`JoinPlayoutWriter`](siphon_rtp_media::bridge::join::JoinPlayoutWriter), and the
//! generation the join belongs to.
//!
//! The mix point is [`Direction::blend_overlays`], which every frame the direction encodes passes,
//! before the egress taps, the echo reference and the wire: what a recording, a lawful-interception
//! delivery or the party's own echo canceller sees is what the party hears, the bot included. The
//! echo reference is fed on every encoded frame, bot-only ones included. The bed advances one frame
//! per frame sent, like an overlay, so the bot rides the stream it joins.
//!
//! # The bot while the party is silent
//!
//! Two regimes, told apart by how long it has been since a packet of the party reached the
//! direction (a decoded frame or a relayed telephone-event), counted in actor ticks:
//!
//! * **Party active.** Fewer than [`Direction::join_margin_ticks`] ticks: the party's own frames
//!   carry the bot and the tick sends nothing. The margin is the longest the party can be late by a
//!   whole tick of jitter, plus the phase a packet can fall in between ticks, so a stream that is
//!   still arriving is never given a second frame in the same ptime.
//! * **Bot only.** The margin passed with a whole egress frame buffered: the tick sends bot-only
//!   frames on a logical clock in egress samples, exactly one frame per ptime in wall time however
//!   the ptime falls against the 20 ms tick (several frames in a tick at 10 ms, none in some ticks
//!   at 30 ms). A packet of the party ends the regime on the spot.
//!
//! The egress timestamp keeps wall time through both: the silence skipped on entering the regime,
//! the time a quiet bot leaves unspent and every bot-only (or overlay-only) frame are added to
//! [`JoinState::spent_ticks`], which the next party frame takes off the gap its own ingress clock
//! carries (media_pipeline/per_ssrc.rs), so nothing is counted twice.
//!
//! # A party in discontinuous transmission
//!
//! A phone in DTX (AMR and AMR-WB SID and NO_DATA frames, RFC 3389 comfort noise on the payload type
//! the call negotiated for it, the G.729 Annex B
//! descriptor, the Opus DTX packet) is silent by design, not stalled, and it is told apart by what
//! its packets carry, never by when they come ([`Direction::note_party_ingress`]). Such a packet is
//! not party activity: it does not end the bot-only regime. While the regime is on, its frame slot
//! is already covered by the bot-only frames, so it is dropped (it would be one frame more than one
//! per ptime); otherwise it is transcoded like any frame, which is what the party does with no bot
//! joined, and the bot is mixed into the frame it decodes to. The engine's AMR decoders render a SID
//! as silence (the EVS decoder renders its comfort noise), so during the other party's DTX the
//! hearer gets the bot-only frames over silence, which is what they would hear anyway. The party's
//! speech, or a telephone-event, ends the regime, and so does a bed that cannot fill a frame (the bot
//! has stopped talking): descriptors are transcoded again at one frame each, exactly as with no bot,
//! and the regime is entered again when the bot next has a frame.
//!
//! Comfort noise on a negotiated payload type is told from speech by that type before anything else
//! is looked at. Where the direction's audio payload type is pinned
//! (`Direction::ingress_audio_payload_type`), the negotiated comfort-noise type is a type the decoder
//! does not take: outside the bot-only regime `refuses_payload_type` refuses it and counts it, as it
//! does with no join, so such a call sends no frame for a descriptor with or without a bot.
//!
//! # The packet interval
//!
//! The margin is the longer of the nominal ptime and the spacing the party's packets keep: a running
//! estimate of the ticks between its packets (a spacing past [`OBSERVED_INTERVAL_CAP_TICKS`] is a
//! pause and is left out), so a sender of 100 to 120 ms packets is not taken for silent between them.
//!
//! # Known limits
//!
//! * A join attached while the repacketizer holds a half frame is not live until the boundary, up to a
//!   margin after the party goes quiet: the bot's audio waits in the bed meanwhile, and what the bed
//!   cannot hold is dropped oldest first and counted.
//! * A tick the actor misses (a stalled reactor) is not made up: the bot-only frames of that tick are
//!   not sent, so the bot is short by that much. The stream stays on time.
//! * The stretch between the last bot-only frame and the first descriptor after the bot has gone quiet
//!   for more than the ingress clock can measure (10 s) is not carried: the egress clock is behind
//!   wall time by up to one descriptor interval from then on.
//! * A frame of 40 ms or more that arrives more than one tick late can still get one bot-only frame
//!   ahead of it: the margin is a bound on jitter, and a packet later than the margin looks like a
//!   pause. The frame is sent when it comes, on the egress clock, so the stream stays continuous and
//!   on time; the hearer is sent one extra frame of the bot ahead of it, no more.
//!
//! # Lawful interception
//!
//! The delivery of what a target hears moves from the other party's ingress to this direction's
//! egress when the join does, and only at a frame boundary (the repacketizer empty): audio waiting
//! in the repacketizer is delivered by exactly one of the two. A join attached mid-frame starts
//! mixing at that boundary too, so the frame that crosses it is a party frame on both sides of the
//! tap. A party that stops in the middle of a frame (a leg re-framing 20 ms packets into 40 ms) is
//! not waited for while a join or detach waits for the boundary: once the margin passes the half
//! frame is padded with silence and sent ([`Direction::flush_stranded_frame`]), the silence of the
//! padding on the tick's account, and the boundary is there. An established join with a quiet bot
//! has nothing waiting and flushes nothing.
//!
//! A bot that is gone (its transport task dropped the writer) drops its bed here, in the same step
//! that notices it: the audio is a plain relay again at once.

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

use siphon_rtp_media::bridge::join::JoinBed;

use siphon_rtp_media::rtp::RtpPacket;

use super::split::DetachOutcome;
use super::{Direction, MediaCall, Outbound, INJECT_TICK};

/// Ticks of margin a party gets beyond its packet interval before the bot is sent alone: one for the
/// tick of jitter a late packet may have, and one for the phase a packet falls in between ticks
/// (the count after a packet is the ticks seen, so the time elapsed is only known to a tick).
const MARGIN_SLACK_TICKS: u32 = 2;

/// The longest spacing of a party's packets, in ticks, that counts towards the observed packet
/// interval ([`JoinState::observed_interval_sixteenths`]): a longer one is a pause, not the cadence.
const OBSERVED_INTERVAL_CAP_TICKS: u32 = 12;

/// One direction's join.
pub(super) struct JoinSlot {
    bed: JoinBed,
    epoch: Arc<AtomicU64>,
    /// Whether the bot is mixed yet: a join starts at a frame boundary (see the module docs).
    live: bool,
    /// Whether the tick is sending bot-only frames.
    bot_only: bool,
    /// Egress samples of wall time the bot-only regime has not yet spent on a frame.
    credit_samples: usize,
}

/// A direction's join state: the slot, the delivery source of lawful interception and the egress
/// clock the tick spent.
#[derive(Default)]
pub(super) struct JoinState {
    slot: Option<Box<JoinSlot>>,
    /// Whether lawful interception takes what the target hears from this direction's egress for a
    /// join (see the module docs); flips only at a frame boundary.
    pub(super) x3_egress: bool,
    /// Ticks since a packet of the party reached this direction, this tick included.
    ticks_since_party: u32,
    /// Ticks since a decoded frame of the party reached this direction (a telephone-event keeps the
    /// party active but is no audio), for the silence skipped on entering the bot-only regime.
    ticks_since_audio: u32,
    /// Egress RTP ticks the tick has put on the egress clock since the last party frame (bot-only
    /// and overlay-only frames, and the silence skipped before them).
    spent_ticks: u32,
    /// How far the egress clock is ahead of the party's timeline: the last bot-only frame before a
    /// party frame covers a little past it. Not spent twice: it shortens the next silence skipped
    /// and the next gap carried.
    lead_ticks: u32,
    /// The spacing of the party's packets as observed, in sixteenths of a tick (a running estimate,
    /// 0 until one is seen): a sender whose packets are longer than the nominal ptime (a 100 to 120 ms
    /// sender against 20 ms) is not silent between them.
    observed_interval_sixteenths: u32,
    /// The bed's sub-frame tail (see [`Direction::tick_join`]): its length and the ticks it has
    /// sat unchanged.
    tail_samples: usize,
    tail_ticks: u32,
}

/// What a [`MediaControl::JoinAttach`](super::MediaControl::JoinAttach) hands the actor: the bed for
/// each direction that carries the bot.
pub struct JoinAttach {
    /// The bed for the direction whose egress faces A, the offerer (`b_to_a`); `None` where A does
    /// not hear the bot.
    pub toward_a: Option<JoinBed>,
    /// The bed for the direction whose egress faces B, the answerer (`a_to_b`).
    pub toward_b: Option<JoinBed>,
    /// The join's generation, bumped by the engine when it gives up on a control.
    pub epoch: Arc<AtomicU64>,
    /// The generation this attach was issued under; an attach that arrives after the engine moved
    /// on is ignored.
    pub issued: u64,
    /// Set by the actor when the join was refused (a relay-only direction, a bed built for another
    /// rate or too small for the direction's frame): nothing is installed, so the engine can refuse
    /// the attach rather than report a join that is not.
    pub rejected: Arc<AtomicBool>,
}

impl Direction {
    /// Whether a bot is mixed into this direction's egress.
    pub(super) fn has_join(&self) -> bool {
        self.join.slot.is_some()
    }

    /// Whether the join on this direction is the generation `issued`.
    pub(super) fn join_is_current(&self, issued: u64) -> bool {
        self.join
            .slot
            .as_ref()
            .is_some_and(|slot| slot.epoch.load(Ordering::Acquire) == issued)
    }

    /// Whether `bed` can be installed on this direction, logging why not.
    fn join_bed_fits(&self, bed: &JoinBed) -> bool {
        if self.split.is_some() || self.join.slot.is_some() {
            tracing::error!(
                target: "siphon_rtp::media",
                split = self.split.is_some(),
                "a direction that is isolated or already carries a bot takes no other; the join is refused"
            );
            return false;
        }
        if self.relay_only {
            tracing::error!(
                target: "siphon_rtp::media",
                "a relay-only direction cannot mix a joined bot; the join is refused"
            );
            return false;
        }
        if bed.egress_rate_hz() != self.egress_sample_rate {
            tracing::error!(
                target: "siphon_rtp::media",
                bed_rate_hz = bed.egress_rate_hz(),
                egress_rate_hz = self.egress_sample_rate,
                "a joined bot's audio is not at the rate the leg encodes; the join is refused"
            );
            return false;
        }
        if !bed.serves_frame(self.egress_frame_samples as usize) {
            tracing::error!(
                target: "siphon_rtp::media",
                frame_samples = self.egress_frame_samples,
                bed_capacity_samples = bed.capacity_samples(),
                "a joined bot's bed is too small for the frame this leg sends; the join is refused"
            );
            return false;
        }
        true
    }

    /// Install `bed` (already checked by [`Self::join_bed_fits`]).
    fn install_join(&mut self, bed: JoinBed, epoch: Arc<AtomicU64>) {
        self.join.slot = Some(Box::new(JoinSlot {
            bed,
            epoch,
            live: false,
            bot_only: false,
            credit_samples: 0,
        }));
        self.settle_join_boundary();
    }

    /// Take the bot off this direction, dropping what it had buffered. The delivery source of
    /// lawful interception follows at the next frame boundary.
    pub(super) fn end_join(&mut self) {
        if let Some(mut slot) = self.join.slot.take() {
            slot.bed.clear();
        }
        // What stood in for a channel while the bot was heard goes with it: the plaintext tap or fork
        // of the same label is offered the party's own audio again, and nothing stays muted.
        self.drop_heard_taps();
        self.settle_join_boundary();
    }

    /// Whether a frame boundary is here: nothing waits in the repacketizer.
    fn at_frame_boundary(&self) -> bool {
        self.repacketizer.buffered() == 0
    }

    /// Send the frame a party left half full when it went quiet, padded with silence, once the
    /// whole margin has passed without it. Until then audio waits in the repacketizer for the rest
    /// of its frame, and a delivery source of lawful interception that changed meanwhile would
    /// deliver it twice or never; after, the boundary is clean and the party's audio has not sat
    /// seconds for a frame that may never come. Only a direction with a join to settle does this: a join
    /// not yet live, or one whose delivery source of lawful interception has not yet moved. An
    /// established join with a quiet bot leaves the half frame a silence descriptor left where it is.
    fn flush_stranded_frame(&mut self, out: &mut Vec<Outbound>) {
        let frame = self.egress_frame_samples as usize;
        if self.repacketizer.buffered() == 0
            || frame == 0
            || !self.boundary_flip_pending()
            || self.blocked
            || self.injection.is_some()
            || self.split.is_some()
            || self.join.ticks_since_party < self.join_margin_ticks()
        {
            return;
        }
        let mut pcm = std::mem::take(&mut self.egress_scratch);
        if pcm.len() >= frame {
            let count = self.repacketizer.drain_tail(&mut pcm[..frame]);
            if count > 0 {
                pcm[count..frame].fill(0);
                let marker = std::mem::take(&mut self.pending_marker);
                self.emit_pcm(&pcm[..frame], marker, out);
                // The silence the frame was padded with is wall time of the pause, on the tick's
                // account like the frames sent in it (see the module docs).
                let padded = (frame - count) as u64 * u64::from(self.egress_timestamp_increment)
                    / frame as u64;
                self.join.spent_ticks = self.join.spent_ticks.saturating_add(padded as u32);
                // This frame is the tick's own, not a packet's: it must not hold back the next tick.
                self.transcode_frames_since_tick = 0;
            }
        }
        self.egress_scratch = pcm;
    }

    /// Whether a join boundary flip waits for a frame boundary: a bot not yet live, or the delivery
    /// source of lawful interception not yet where the join is. An established join with a quiet bot
    /// has none, and a half frame a silence descriptor leaves waits for the next packet as it does with
    /// no join.
    fn boundary_flip_pending(&self) -> bool {
        self.join.slot.as_ref().is_some_and(|slot| !slot.live)
            || self.join.x3_egress != self.has_join()
    }

    /// Whether the join still has a step to take at a frame boundary: a bot to start mixing, or the
    /// delivery source of lawful interception to move. Keeps the tick running meanwhile.
    pub(super) fn join_pending(&self) -> bool {
        self.has_join() || self.join.x3_egress
    }

    /// Start mixing a freshly installed bot, and move the delivery source of lawful interception to
    /// where the join is, at a frame boundary. Called wherever the join changes and where a frame
    /// boundary can arrive (a packet, a tick).
    pub(super) fn settle_join_boundary(&mut self) {
        let wanted = self.has_join();
        let starting = self.join.slot.as_ref().is_some_and(|slot| !slot.live);
        if (self.join.x3_egress == wanted && !starting) || !self.at_frame_boundary() {
            return;
        }
        self.join.x3_egress = wanted;
        if let Some(slot) = self.join.slot.as_mut() {
            slot.live = true;
        }
    }

    /// The ticks a party may go without a packet before the bot is sent alone (see the module docs).
    fn join_margin_ticks(&self) -> u32 {
        let interval_ms = self
            .egress_ptime_ms()
            .max(u32::from(self.decoder.params().ptime_ms));
        let tick_ms = INJECT_TICK.as_millis() as u32;
        // The longer of the nominal interval and the one the party's packets keep.
        let observed_ticks = (self.join.observed_interval_sixteenths + 8) / 16;
        (interval_ms / tick_ms).max(observed_ticks) + MARGIN_SLACK_TICKS + 1
    }

    /// A packet of the party reached this direction. Returns whether it is dropped: a silence
    /// descriptor (see [`Self::is_silence_packet`]) while the bot-only regime is on, because its
    /// frame slot is already covered by the bot-only frames and a frame of its own would be one more
    /// than one per ptime. A descriptor otherwise passes like any frame (the party in DTX behaves as
    /// it does with no bot, the bot mixed into the frame it decodes to) and, being no speech, does
    /// not count as the party being active.
    pub(super) fn note_party_ingress(&mut self, packet: &RtpPacket<'_>) -> bool {
        if self.join.slot.is_none() {
            self.note_party_packet();
            return false;
        }
        if !self.is_silence_packet(packet) {
            self.note_party_interval();
            self.note_party_packet();
            return false;
        }
        self.join.slot.as_ref().is_some_and(|slot| slot.bot_only)
    }

    /// Whether `packet` is a pause of a party in discontinuous transmission and no speech, told by
    /// what the packet carries and never by when it came: a stream that stalled sends nothing.
    ///
    /// * RFC 3389 comfort noise on the payload type the call negotiated for it: static 13 (RFC 3551
    ///   §6) or the dynamic one of its `CN` rtpmap (RFC 3389 §3). A CN-shaped packet on a type that
    ///   was not negotiated is not comfort noise: it counts as speech, ends the regime and is never
    ///   dropped, so a second speech format or RED carrying small frames is safe;
    /// * the silence descriptors the decoder knows its codec by (`Decoder::is_silence_payload`):
    ///   AMR and AMR-WB SID and NO_DATA frames (RFC 4867 §4.3.2), the G.729 Annex B descriptor and
    ///   the Opus DTX packet (libopus convention) and EVS SID and NO_DATA frames (TS 26.445 A.2).
    ///
    /// A telephone-event (RFC 4733) is activity and is not one.
    fn is_silence_packet(&self, packet: &RtpPacket<'_>) -> bool {
        if Some(packet.payload_type) == self.telephone_event_in {
            return false;
        }
        Some(packet.payload_type) == self.comfort_noise_in
            || self.decoder.is_silence_payload(packet.payload)
    }

    /// A packet of the party (no silence descriptor) reached a joined direction: its spacing from the
    /// one before, when it is a cadence and not a pause, moves the running estimate a quarter of the
    /// way (the first one sets it). Counted in ticks, so the estimate is the one the margin is in.
    fn note_party_interval(&mut self) {
        let ticks = self.join.ticks_since_party;
        if !(1..=OBSERVED_INTERVAL_CAP_TICKS).contains(&ticks) {
            return;
        }
        let sample = ticks * 16;
        let estimate = self.join.observed_interval_sixteenths;
        self.join.observed_interval_sixteenths = if estimate == 0 {
            sample
        } else {
            (estimate * 3 + sample + 2) / 4
        };
    }

    /// A packet of the party reached this direction: the bot-only regime, if on, ends.
    pub(super) fn note_party_packet(&mut self) {
        self.join.ticks_since_party = 0;
        if let Some(slot) = self.join.slot.as_mut() {
            slot.bot_only = false;
            slot.credit_samples = 0;
        }
    }

    /// The gap to carry on the egress clock for a party frame whose own clock saw `carried_gap`
    /// ticks of silence before it: what the tick already put on the clock since the last party frame
    /// (and the lead it left) is taken off, so nothing is counted twice. What is left over past the
    /// gap stays as the lead.
    ///
    /// A gap the ingress clock could not measure (`None`: the first frame, a new SSRC, a stretch past
    /// its limit) leaves nothing to set the tick's clock against: what the tick spent is discarded,
    /// never kept as lead, or it would swallow the gaps of the packets after it. The lead is at most
    /// the frame the last bot-only frame can run ahead by.
    pub(super) fn net_carried_gap(&mut self, carried_gap: Option<u32>) -> u32 {
        self.join.ticks_since_audio = 0;
        let owed = std::mem::take(&mut self.join.spent_ticks).saturating_add(self.join.lead_ticks);
        let Some(carried_gap) = carried_gap else {
            self.join.lead_ticks = 0;
            return 0;
        };
        self.join.lead_ticks = owed
            .saturating_sub(carried_gap)
            .min(self.egress_timestamp_increment);
        carried_gap.saturating_sub(owed)
    }

    /// Note an egress clock advance made on the tick, for [`Self::net_carried_gap`].
    pub(super) fn note_spent_ticks(&mut self, before: u32) {
        let spent = self.egress_timestamp.wrapping_sub(before);
        self.join.spent_ticks = self.join.spent_ticks.saturating_add(spent);
    }

    /// Move the egress clock on by `ticks` of silence nobody sends a frame for, on the tick's account.
    fn skip_egress_ticks(&mut self, ticks: u32) {
        let before = self.egress_timestamp;
        self.egress_timestamp = before.wrapping_add(ticks);
        self.note_spent_ticks(before);
    }

    /// Whether the bed has audio for the next frame, which is mixed only once the join is live.
    pub(super) fn join_has_audio(&self) -> bool {
        self.join
            .slot
            .as_ref()
            .is_some_and(|slot| slot.live && slot.bed.has_audio())
    }

    /// Add the bot's next `frame.len()` samples into `frame`, the frame about to be encoded.
    pub(super) fn mix_join(&mut self, frame: &mut [i16]) {
        if let Some(slot) = self.join.slot.as_mut().filter(|slot| slot.live) {
            slot.bed.mix_into(frame);
        }
    }

    /// The per-tick step of a joined direction: drop a bed whose bot is gone, age the party clock and
    /// refill the ring from the bot's queue. Does nothing for a direction with no join.
    pub(super) fn tick_join(&mut self, out: &mut Vec<Outbound>) {
        self.join.ticks_since_party = self.join.ticks_since_party.saturating_add(1);
        self.join.ticks_since_audio = self.join.ticks_since_audio.saturating_add(1);
        self.flush_stranded_frame(out);
        self.settle_join_boundary();
        let (margin, frame) = (self.join_margin_ticks(), self.egress_frame_samples as usize);
        let Some(slot) = self.join.slot.as_mut() else {
            return;
        };
        if slot.bed.writer_gone() {
            tracing::info!(
                target: "siphon_rtp::media",
                "the joined bot is gone; the direction is a plain relay again"
            );
            self.end_join();
            return;
        }
        slot.bed.refill();
        // A tail of the bot's speech too short for a frame, which has sat for more than a margin,
        // is stale: the bot has stopped, and mixing it into the party's speech later would play it
        // seconds late. A tail still changing is a bot that is talking.
        let tail = slot.bed.buffered_samples();
        if tail == 0 || tail >= frame || tail != self.join.tail_samples {
            self.join.tail_samples = tail;
            self.join.tail_ticks = 0;
        } else {
            self.join.tail_ticks += 1;
            if self.join.tail_ticks > margin {
                slot.bed.discard_buffered();
                self.join.tail_samples = 0;
                self.join.tail_ticks = 0;
            }
        }
    }

    /// Send the bot alone when the party is silent (see the module docs): bot-only frames at one per
    /// egress ptime of wall time once the party has been quiet for the margin.
    pub(super) fn emit_join_frames(&mut self, out: &mut Vec<Outbound>) {
        let frame = self.egress_frame_samples as usize;
        let margin = self.join_margin_ticks();
        let tick_ms = INJECT_TICK.as_millis() as u32;
        let tick_samples = (self.egress_sample_rate / 1000 * tick_ms) as usize;
        let (increment, ptime_ms) = (self.egress_timestamp_increment, self.egress_ptime_ms());
        let (ticks_since_party, ticks_since_audio) =
            (self.join.ticks_since_party, self.join.ticks_since_audio);
        let Some(slot) = self.join.slot.as_mut().filter(|slot| slot.live) else {
            return;
        };
        if frame == 0 {
            return;
        }
        if slot.bot_only {
            slot.credit_samples += tick_samples;
        } else if ticks_since_party >= margin && slot.bed.buffered_samples() >= frame {
            // Enter. The last party frame covers its own ptime; the silence since then is skipped on
            // the egress clock so the first bot frame is stamped where wall time is. The elapsed
            // time is known to a tick, so the middle of it is taken.
            slot.bot_only = true;
            slot.credit_samples = frame;
            let elapsed_ms = ticks_since_audio
                .saturating_mul(tick_ms)
                .saturating_sub(tick_ms / 2);
            let silent_ms = elapsed_ms.saturating_sub(ptime_ms);
            let skipped = u64::from(increment) * u64::from(silent_ms) / u64::from(ptime_ms.max(1));
            // What the tick already put on the clock since the last party frame (a prompt, an overlay,
            // an earlier bot-only stretch) is part of that silence and is not skipped again.
            let owed = self.join.lead_ticks.saturating_add(self.join.spent_ticks);
            self.skip_egress_ticks(
                u32::try_from(skipped)
                    .unwrap_or(u32::MAX)
                    .saturating_sub(owed),
            );
        } else {
            return;
        }
        while let Some(slot) = self.join.slot.as_mut() {
            if slot.credit_samples < frame {
                break;
            }
            if slot.bed.buffered_samples() < frame {
                // The bed cannot fill a frame: the regime ends, so a descriptor of a party in
                // discontinuous transmission is transcoded again like with no bot and is no longer
                // dropped for a frame nobody sends. The wall time the bot could not fill is skipped
                // on the egress clock, so the next frame is stamped where wall time is.
                let lost_frames = slot.credit_samples / frame;
                slot.bot_only = false;
                slot.credit_samples = 0;
                self.skip_egress_ticks(increment.wrapping_mul(lost_frames as u32));
                break;
            }
            slot.credit_samples -= frame;
            self.emit_overlay_only(out);
        }
    }
}

impl MediaCall {
    /// Mix a bot into what the parties hear ([`MediaControl::JoinAttach`](super::MediaControl)),
    /// unless the attach was issued under a generation the engine has since left. Isolates nothing:
    /// the parties go on hearing each other. All or nothing: a bed that does not fit refuses the
    /// whole attach.
    pub fn attach_join(&mut self, attach: JoinAttach) {
        let JoinAttach {
            toward_a,
            toward_b,
            epoch,
            issued,
            rejected,
        } = attach;
        if epoch.load(Ordering::Acquire) != issued {
            return;
        }
        // The direction facing A is `b_to_a`, the one facing B is `a_to_b`.
        let fits = |direction: &Direction, bed: &Option<JoinBed>| {
            bed.as_ref().is_none_or(|bed| direction.join_bed_fits(bed))
        };
        if !(fits(&self.b_to_a, &toward_a) && fits(&self.a_to_b, &toward_b)) {
            rejected.store(true, Ordering::Release);
            return;
        }
        if let Some(bed) = toward_a {
            self.b_to_a.install_join(bed, epoch.clone());
        }
        if let Some(bed) = toward_b {
            self.a_to_b.install_join(bed, epoch);
        }
    }

    /// Take the bot off both directions ([`MediaControl::JoinDetach`](super::MediaControl)) if the
    /// join is still the generation `issued`; a detach the engine gave up on, applied late, is
    /// ignored. A call with no join has nothing to lift.
    pub fn end_join(&mut self, issued: u64) -> DetachOutcome {
        if !(self.a_to_b.has_join() || self.b_to_a.has_join()) {
            return DetachOutcome::AlreadyOpen;
        }
        if !(self.a_to_b.join_is_current(issued) || self.b_to_a.join_is_current(issued)) {
            tracing::warn!(
                target: "siphon_rtp::media",
                call_id = %self.call_id,
                issued,
                "a stale join detach was ignored: the join has moved on since it was issued"
            );
            return DetachOutcome::Stale;
        }
        self.a_to_b.end_join();
        self.b_to_a.end_join();
        DetachOutcome::Lifted
    }

    /// Samples the beds dropped (oldest first) because the bot ran ahead of the call, both directions.
    #[must_use]
    pub fn joined_dropped_samples(&self) -> u64 {
        [&self.a_to_b, &self.b_to_a]
            .into_iter()
            .filter_map(|direction| direction.join.slot.as_ref())
            .map(|slot| slot.bed.dropped_samples())
            .sum()
    }

    /// Whether a bot is mixed into either direction.
    #[must_use]
    pub fn is_joined(&self) -> bool {
        self.a_to_b.has_join() || self.b_to_a.has_join()
    }
}

/// The rate and frame length (samples) of the egress of a direction that encodes `codec`, sized the
/// way the actor sizes its egress frame (the encoder's own frame, bounded by the media path's frame
/// ceiling): what a [`JoinBed`] for that direction has to be built for, or the actor refuses it.
///
/// # Errors
/// The reason no encoder can be built for `codec`.
pub fn egress_frame_shape(
    codec: &siphon_rtp_codec::factory::CodecSpec,
) -> Result<(u32, usize), String> {
    let encoder = siphon_rtp_codec::factory::encoder_for(codec)
        .map_err(|error| format!("no encoder for {}: {error}", codec.encoding_name))?;
    let params = encoder.params();
    Ok((
        params.sample_rate_hz,
        params.frame_samples().min(super::MAX_FRAME_SAMPLES),
    ))
}

impl super::MediaRegistry {
    /// Ask a call's actor to take a join's bot off ([`MediaControl::JoinDetach`](super::MediaControl))
    /// under the generation `epoch` and return what it did. The actor answers on the control itself,
    /// so a timeout means the answer was not heard, not that nothing happened: a retry asks again
    /// ([`DetachOutcome::AlreadyOpen`] says it had).
    ///
    /// # Errors
    /// The call has no actor, its mailbox is gone, or it did not answer within
    /// [`super::split::CONTROL_CONFIRM_TIMEOUT`].
    pub async fn join_detach(
        &self,
        call_id: &str,
        epoch: u64,
    ) -> Result<DetachOutcome, super::split::ConfirmError> {
        use super::split::{ConfirmError, CONTROL_CONFIRM_TIMEOUT};
        let mailbox = self
            .calls
            .get(call_id)
            .map(|handle| handle.mailbox.clone())
            .ok_or(ConfirmError::NoActor)?;
        let (reply, answered) = tokio::sync::oneshot::channel();
        let control = super::MediaControl::JoinDetach {
            epoch,
            reply: Some(reply),
        };
        let delivery = async {
            mailbox
                .send_async(super::MediaInput::Control(control))
                .await
                .map_err(|_| ConfirmError::Gone)?;
            answered.await.map_err(|_| ConfirmError::Gone)
        };
        tokio::time::timeout(CONTROL_CONFIRM_TIMEOUT, delivery)
            .await
            .map_err(|_| ConfirmError::TimedOut)?
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;

    use super::super::tests::{relay_call, ulaw_alaw_call, ulaw_to_alaw_egress_ptime};
    use super::*;
    use crate::media_pipeline::{DirectionConfig, SourceFilter};
    use bytes::Bytes;
    use siphon_rtp_codec::g711::G711;
    use siphon_rtp_codec::g722::G722;
    use siphon_rtp_codec::{Decoder, Encoder};
    use siphon_rtp_datapath::{EndpointId, RxPacket};
    use siphon_rtp_media::bridge::join::JoinPlayoutWriter;
    use siphon_rtp_media::bridge::split::playout_chunk_samples;

    const A_SOURCE: &str = "127.0.0.2:5000";
    const B_SOURCE: &str = "127.0.0.3:6000";
    const TELEPHONE_EVENT: u8 = 101;

    fn epoch(value: u64) -> Arc<AtomicU64> {
        Arc::new(AtomicU64::new(value))
    }

    /// A 20 ms µ-law packet of one repeated byte, stamped `timestamp` by the sender's clock.
    fn ulaw_rtp_frame_at(sequence: u16, byte: u8, timestamp: u32) -> Vec<u8> {
        let header = siphon_rtp_media::rtp::RtpHeader {
            marker: false,
            payload_type: 0,
            sequence,
            timestamp,
            ssrc: 0x1234_5678,
        };
        let mut buffer = vec![0u8; 12 + 160];
        let len =
            siphon_rtp_media::rtp::write_packet(&header, &[byte; 160], &mut buffer).expect("write");
        buffer.truncate(len);
        buffer
    }

    /// One 20 ms packet from the party at A (µ-law, payload type 0) at RTP timestamp `timestamp`.
    fn voice(sequence: u16, byte: u8) -> Vec<u8> {
        ulaw_rtp_frame_at(sequence, byte, u32::from(sequence) * 160)
    }

    /// One 20 ms A-law packet (B's side of `ulaw_alaw_call`).
    fn alaw_voice(sequence: u16, byte: u8) -> Vec<u8> {
        let mut packet = voice(sequence, byte);
        packet[1] = 0x08;
        packet
    }

    fn send(call: &mut MediaCall, endpoint: u64, source: &str, data: Vec<u8>) -> Vec<Outbound> {
        let mut out = Vec::new();
        call.process(
            &RxPacket {
                endpoint: EndpointId(endpoint),
                source: source.parse().expect("address"),
                arrival: 0,
                data: Bytes::from(data),
            },
            &mut out,
            &mut Vec::new(),
        );
        out
    }

    fn tick(call: &mut MediaCall) -> Vec<Outbound> {
        let mut out = Vec::new();
        call.tick(&mut out, &mut Vec::new());
        out
    }

    /// The bot joined to both parties of an 8 kHz call: the writer to feed and the controls applied.
    fn join_both(call: &mut MediaCall, wire_rate_hz: u32) -> JoinPlayoutWriter {
        let toward_a_rate = call.b_to_a.egress_sample_rate;
        let toward_b_rate = call.a_to_b.egress_sample_rate;
        let (writer, reader_a, reader_b) =
            JoinPlayoutWriter::new(wire_rate_hz, toward_a_rate, Some(toward_b_rate))
                .expect("serviceable rates");
        let bed = |direction: &Direction, rate, reader| {
            JoinBed::for_frame(rate, direction.egress_frame_samples as usize, reader)
        };
        call.attach_join(JoinAttach {
            toward_a: Some(bed(&call.b_to_a, toward_a_rate, reader_a)),
            toward_b: reader_b.map(|reader| bed(&call.a_to_b, toward_b_rate, reader)),
            epoch: epoch(0),
            issued: 0,
            rejected: Arc::default(),
        });
        writer
    }

    /// The bot joined to B only (a whisper to the answerer), sized for the direction's frame.
    fn join_toward_b(call: &mut MediaCall) -> JoinPlayoutWriter {
        join_toward_b_at(call, 8_000)
    }

    /// The same for a bot that streams at `rate_hz`, which is also the rate B is sent.
    fn join_toward_b_at(call: &mut MediaCall, rate_hz: u32) -> JoinPlayoutWriter {
        let frame = call.a_to_b.egress_frame_samples as usize;
        let (writer, reader, _) = JoinPlayoutWriter::new(rate_hz, rate_hz, None).expect("rate");
        call.attach_join(JoinAttach {
            toward_a: None,
            toward_b: Some(JoinBed::for_frame(rate_hz, frame, reader)),
            epoch: epoch(0),
            issued: 0,
            rejected: Arc::default(),
        });
        writer
    }

    fn bot(rate_hz: u32, value: i16, chunks: usize) -> Vec<i16> {
        vec![value; playout_chunk_samples(rate_hz) * chunks]
    }

    fn payload(packet: &Outbound) -> &[u8] {
        &packet.data[12..]
    }

    fn decode_g711(decoder: &mut G711, packet: &Outbound) -> Vec<i16> {
        let mut pcm = vec![0i16; 1_920];
        let count = decoder.decode(payload(packet), &mut pcm).expect("decode");
        pcm.truncate(count);
        pcm
    }

    fn mean(samples: &[i16]) -> i64 {
        samples.iter().map(|&sample| i64::from(sample)).sum::<i64>() / samples.len() as i64
    }

    #[test]
    fn a_join_mixes_the_bot_into_what_both_parties_hear() {
        let mut reference = ulaw_alaw_call();
        let mut joined = ulaw_alaw_call();
        let mut writer = join_both(&mut joined, 8_000);
        writer.push_frame(&bot(8_000, 4_000, 1));
        let _ = tick(&mut joined);

        let plain_to_b = send(&mut reference, 1, A_SOURCE, voice(1, 0xD5));
        let plain_to_a = send(&mut reference, 2, B_SOURCE, alaw_voice(1, 0x55));
        // The bot is queued for both hearers; each direction consumes its own copy.
        let mixed_to_b = send(&mut joined, 1, A_SOURCE, voice(1, 0xD5));
        let mixed_to_a = send(&mut joined, 2, B_SOURCE, alaw_voice(1, 0x55));

        let mut alaw = G711::alaw();
        let mut ulaw = G711::ulaw();
        let heard_by_b = decode_g711(&mut alaw, &mixed_to_b[0]);
        let baseline_b = decode_g711(&mut alaw, &plain_to_b[0]);
        let heard_by_a = decode_g711(&mut ulaw, &mixed_to_a[0]);
        let baseline_a = decode_g711(&mut ulaw, &plain_to_a[0]);
        // G.711 quantises at about 2.5 percent of the level, so allow a step either way.
        for (heard, baseline) in [(heard_by_b, baseline_b), (heard_by_a, baseline_a)] {
            let added = mean(&heard) - mean(&baseline);
            assert!(
                (added - 4_000).abs() < 300,
                "the bot adds about its own level, added {added}"
            );
        }
    }

    #[test]
    fn a_whisper_never_reaches_the_other_party() {
        let mut reference = ulaw_alaw_call();
        let mut whispered = ulaw_alaw_call();
        // Whisper to A: the bed is only on the direction facing A.
        let (mut writer, reader, _) = JoinPlayoutWriter::new(8_000, 8_000, None).expect("rate");
        whispered.attach_join(JoinAttach {
            toward_a: Some(JoinBed::new(8_000, reader)),
            toward_b: None,
            epoch: epoch(0),
            issued: 0,
            rejected: Arc::default(),
        });
        for sequence in 1..=5u16 {
            writer.push_frame(&bot(8_000, 6_000, 1));
            let ticked = tick(&mut whispered);
            let _ = tick(&mut reference);
            assert!(
                ticked.iter().all(|packet| packet.endpoint != EndpointId(2)),
                "a tick sends nothing to B"
            );
            let plain_to_b = send(&mut reference, 1, A_SOURCE, voice(sequence, 0xD5));
            let plain_to_a = send(&mut reference, 2, B_SOURCE, alaw_voice(sequence, 0x55));
            let to_b = send(&mut whispered, 1, A_SOURCE, voice(sequence, 0xD5));
            let to_a = send(&mut whispered, 2, B_SOURCE, alaw_voice(sequence, 0x55));
            assert_eq!(
                to_b[0].data, plain_to_b[0].data,
                "B hears exactly what the plain relay sends, sample for sample"
            );
            assert_ne!(to_a[0].data, plain_to_a[0].data, "A hears the bot");
        }
        // Then both parties go quiet and the bot talks on: A is sent the bot alone, B never a packet.
        let mut to_a = 0;
        for _ in 0..60 {
            writer.push_frame(&bot(8_000, 6_000, 1));
            for packet in tick(&mut whispered) {
                assert_ne!(
                    packet.endpoint,
                    EndpointId(2),
                    "no bot-only frame or tick output reaches the party not whispered to"
                );
                to_a += 1;
            }
        }
        assert!(to_a >= 30, "A is sent the bot alone: {to_a} frames");
    }

    // ---- The clocked scenarios -----------------------------------------------------------------

    /// One datagram the call sent, and the wall time (ms) it was sent at.
    struct Sent {
        at_ms: u64,
        endpoint: u64,
        data: Bytes,
    }

    impl Sent {
        fn payload_type(&self) -> u8 {
            self.data[1] & 0x7f
        }
        fn timestamp(&self) -> u32 {
            u32::from_be_bytes([self.data[4], self.data[5], self.data[6], self.data[7]])
        }
    }

    /// A call driven on a 1 ms wall clock: the actor's 20 ms tick at `phase`, the party's packets
    /// at the times they are scheduled for, and the bot's queue fed one chunk per tick while it talks.
    struct Sim {
        call: MediaCall,
        now_ms: u64,
        phase: u64,
        packets: VecDeque<(u64, u64, &'static str, Vec<u8>)>,
        writer: Option<JoinPlayoutWriter>,
        bot_window: (u64, u64),
        /// The sample rate the bot streams at, and the RTP clock of the party's codec in kHz.
        bot_rate_hz: u32,
        clock_khz: i64,
        sent: Vec<Sent>,
    }

    impl Sim {
        fn new(call: MediaCall, writer: Option<JoinPlayoutWriter>, phase: u64) -> Self {
            Self {
                call,
                now_ms: 0,
                phase,
                packets: VecDeque::new(),
                writer,
                bot_window: (0, 0),
                bot_rate_hz: 8_000,
                clock_khz: 8,
                sent: Vec::new(),
            }
        }

        /// The party at A sends 20 ms audio packets numbered `first..last`, packet `k` stamped
        /// `k * 160` by the sender's clock and arriving at `k * 20` ms plus up to `jitter_ms` either
        /// way (a seeded sequence).
        fn party_sends(&mut self, ks: impl Iterator<Item = u32>, jitter_ms: i64, seed: u64) {
            // The jitter walks (steps of up to 8 ms, bounded by `jitter_ms`) so packets are late or
            // early by up to a tick but never overtake each other.
            let mut state = seed;
            let mut jitter = 0i64;
            for k in ks {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                if jitter_ms > 0 {
                    jitter += ((state >> 33) % 17) as i64 - 8;
                    jitter = jitter.clamp(-jitter_ms, jitter_ms);
                }
                let at = (i64::from(k) * 20 + jitter).max(0) as u64;
                let mut packet = ulaw_rtp_frame_at(k as u16, 0x80 | (k as u8 & 0x3f), k * 160);
                packet[2..4].copy_from_slice(&(k as u16).to_be_bytes());
                self.packets.push_back((at, 1, A_SOURCE, packet));
            }
            self.packets.make_contiguous().sort_by_key(|entry| entry.0);
        }

        fn run_until(&mut self, end_ms: u64) {
            while self.now_ms < end_ms {
                while self
                    .packets
                    .front()
                    .is_some_and(|entry| entry.0 <= self.now_ms)
                {
                    let (_, endpoint, source, data) = self.packets.pop_front().expect("front");
                    let out = send(&mut self.call, endpoint, source, data);
                    self.log(out);
                }
                if self.now_ms % 20 == self.phase {
                    let talking = (self.bot_window.0..self.bot_window.1).contains(&self.now_ms);
                    if let (true, Some(writer)) = (talking, self.writer.as_mut()) {
                        writer.push_frame(&bot(self.bot_rate_hz, 3_000, 1));
                    }
                    let out = tick(&mut self.call);
                    self.log(out);
                }
                self.now_ms += 1;
            }
        }

        fn log(&mut self, out: Vec<Outbound>) {
            for packet in out {
                self.sent.push(Sent {
                    at_ms: self.now_ms,
                    endpoint: packet.endpoint.0,
                    data: packet.data,
                });
            }
        }

        /// The audio frames sent to B between `from` and `to` ms (telephone-events left out).
        fn audio_frames_to_b(&self, from: u64, to: u64) -> usize {
            self.sent
                .iter()
                .filter(|sent| sent.endpoint == 2 && sent.payload_type() != TELEPHONE_EVENT)
                .filter(|sent| (from..to).contains(&sent.at_ms))
                .count()
        }

        /// The worst distance, in ms, between an audio frame's egress timestamp and wall time, with
        /// both measured from the first frame.
        fn worst_clock_error_ms(&self) -> i64 {
            self.worst_clock_error_since_ms(0)
        }

        /// The same for the frames sent from `from_ms` on, measured from the first of them: the
        /// egress clock after a stretch it could not follow (a long prompt, a pause past the ingress
        /// clock's limit) is judged on its own.
        fn worst_clock_error_since_ms(&self, from_ms: u64) -> i64 {
            let frames: Vec<&Sent> = self
                .sent
                .iter()
                .filter(|sent| sent.endpoint == 2 && sent.payload_type() != TELEPHONE_EVENT)
                .filter(|sent| sent.at_ms >= from_ms)
                .collect();
            let Some(first) = frames.first() else {
                return 0;
            };
            frames
                .iter()
                .map(|sent| {
                    let media_ms = i64::from(sent.timestamp().wrapping_sub(first.timestamp()))
                        / self.clock_khz;
                    let wall_ms = sent.at_ms as i64 - first.at_ms as i64;
                    (media_ms - wall_ms).abs()
                })
                .max()
                .unwrap_or(0)
        }
    }

    /// A 20 ms party at A, the bot joined toward B, which is sent frames of `ptime_ms`.
    fn whisper_sim(ptime_ms: u8, phase: u64) -> Sim {
        let mut call = ulaw_to_alaw_egress_ptime(ptime_ms);
        let writer = join_toward_b(&mut call);
        Sim::new(call, Some(writer), phase)
    }

    /// Frames per wall time equal one per ptime in both regimes, for every ptime and however the
    /// party's packets fall against the tick, with a tick of jitter on them.
    #[test]
    fn frames_go_out_at_one_per_ptime_with_the_party_talking_alone_and_talking_again() {
        for ptime_ms in [10u8, 20, 30, 40, 60, 80, 120] {
            for (phase, seed) in [(0u64, 1u64), (7, 2), (13, 3), (19, 4)] {
                let mut sim = whisper_sim(ptime_ms, phase);
                sim.bot_window = (0, 7_400);
                // Talking: packets 0..100, then a pause, then packets 270..370, with a tick of jitter.
                // The odd counts of the longer ptimes leave a half frame stranded at each stop.
                let odd = u32::from(ptime_ms >= 40);
                sim.party_sends((0..100 + odd).chain(270..370 + odd), 18, seed);
                sim.run_until(7_500);
                let ptime = u64::from(ptime_ms);
                let tolerance = if ptime_ms % 20 == 0 { 1 } else { 2 };
                let window = |from: u64, to: u64, what: &str| {
                    let expected = (to - from) / ptime;
                    let got = sim.audio_frames_to_b(from, to) as u64;
                    assert!(
                        got + tolerance >= expected && got <= expected + tolerance,
                        "ptime {ptime_ms} phase {phase}: {what} sent {got} frames in {} ms, \
                         one per ptime is {expected}",
                        to - from
                    );
                };
                window(600, 1_800, "the party talking");
                window(2_900, 5_300, "the bot alone");
                window(5_900, 7_300, "the party talking again");
                assert!(
                    // The frame a stop leaves half full is sent a margin after it began, with its own
                    // stamp: a tick more than the jitter alone.
                    sim.worst_clock_error_ms() <= i64::from(ptime_ms) + 45 + 25 * i64::from(odd),
                    "ptime {ptime_ms} phase {phase}: the egress clock is {} ms off wall time",
                    sim.worst_clock_error_ms()
                );
            }
        }
    }

    #[test]
    fn a_quiet_bot_sends_nothing_whatever_the_party_does() {
        let mut sim = whisper_sim(20, 5);
        sim.party_sends((0..50).chain(200..250), 0, 9);
        sim.bot_window = (0, 0);
        let mut reference = Sim::new(ulaw_to_alaw_egress_ptime(20), None, 5);
        reference.party_sends((0..50).chain(200..250), 0, 9);
        sim.run_until(5_100);
        reference.run_until(5_100);
        assert_eq!(sim.sent.len(), reference.sent.len(), "no frame is added");
        for (joined, plain) in sim.sent.iter().zip(&reference.sent) {
            assert_eq!(joined.data, plain.data, "and none is changed");
        }
    }

    #[test]
    fn the_egress_clock_follows_wall_time_across_a_long_pause() {
        let mut sim = whisper_sim(20, 3);
        sim.bot_window = (0, 9_000);
        sim.party_sends((0..100).chain(450..500), 3, 5);
        sim.run_until(10_100);
        assert!(
            sim.worst_clock_error_ms() <= 35,
            "a 5 s pause moved the egress clock {} ms off wall time",
            sim.worst_clock_error_ms()
        );
    }

    #[test]
    fn the_egress_clock_follows_wall_time_across_a_sid_cadence() {
        // A phone in discontinuous transmission sends one packet in eight (a SID every 160 ms) while
        // the bot talks the whole time.
        let mut sim = whisper_sim(20, 11);
        sim.bot_window = (0, 6_000);
        sim.party_sends((0..60).chain((60..300).filter(|k| k % 8 == 0)), 3, 6);
        sim.run_until(6_200);
        assert!(
            sim.worst_clock_error_ms() <= 35,
            "the SID cadence put the egress clock {} ms off wall time",
            sim.worst_clock_error_ms()
        );
        assert!(
            sim.audio_frames_to_b(2_000, 5_000) <= 3_000 / 20 + 2,
            "never more than one frame per ptime"
        );
    }

    /// A prompt of `frames` 20 ms frames, constant level, for the tests that play one toward B.
    fn prompt_toward_b(frames: usize) -> siphon_rtp_media::player::PcmPlayer {
        use siphon_rtp_media::fanout::MediaSink as _;
        use siphon_rtp_media::player::{PcmPlayer, PcmRepeat, WavSource};
        let mut recorder = siphon_rtp_media::wav::WavRecorder::new(8000, 1);
        recorder.write_pcm(&vec![2000i16; 160 * frames]);
        let wav = recorder.into_wav();
        let source = WavSource::parse(&wav).expect("wav");
        PcmPlayer::new(&source, PcmRepeat::Times(1), 0)
    }

    /// A party that speaks through a 5 s prompt played to B, pauses 2 s, then speaks again: the
    /// egress clock stays on wall time in either phase of the tick against the party's packets.
    #[test]
    fn the_egress_clock_follows_wall_time_through_a_prompt_the_party_talks_over() {
        for phase in [0u64, 1, 5, 10, 15, 19] {
            let mut sim = Sim::new(ulaw_to_alaw_egress_ptime(20), None, phase);
            sim.party_sends((0..300).chain(400..500), 0, 3);
            sim.run_until(1_000);
            sim.call
                .start_prompt(false, prompt_toward_b(250), 1, &mut Vec::new());
            sim.run_until(10_300);
            assert!(!sim.call.has_injection(), "the prompt drained");
            assert!(
                sim.worst_clock_error_ms() <= 20,
                "phase {phase}: the egress clock is {} ms off wall time",
                sim.worst_clock_error_ms()
            );
        }
    }

    /// The same for a DTMF burst, with the party sending through it and silent through it.
    #[test]
    fn the_egress_clock_follows_wall_time_through_a_dtmf_burst() {
        for (phase, party_talks) in [
            (0u64, true),
            (7, true),
            (19, true),
            (0, false),
            (7, false),
            (19, false),
        ] {
            let mut sim = Sim::new(ulaw_to_alaw_egress_ptime(20), None, phase);
            sim.call.a_to_b.telephone_event_out = Some(TELEPHONE_EVENT);
            if party_talks {
                sim.party_sends((0..400).chain(450..500), 0, 3);
            } else {
                sim.party_sends((0..50).chain(200..400), 0, 3);
            }
            sim.run_until(1_000);
            assert_eq!(
                sim.call
                    .start_play_dtmf(false, "1234", 200, 10, 100, &mut Vec::new()),
                crate::media_pipeline::PlayDtmfOutcome::Started
            );
            sim.run_until(8_300);
            assert!(!sim.call.has_injection(), "the burst drained");
            assert!(
                sim.worst_clock_error_ms() <= 20,
                "phase {phase} talking {party_talks}: the egress clock is {} ms off wall time",
                sim.worst_clock_error_ms()
            );
        }
    }

    #[test]
    fn the_egress_clock_follows_wall_time_across_a_single_loss() {
        let mut sim = whisper_sim(20, 9);
        sim.bot_window = (0, 3_000);
        sim.party_sends((0..150).filter(|k| *k != 60), 3, 8);
        sim.run_until(3_200);
        assert!(
            sim.worst_clock_error_ms() <= 35,
            "a lost packet put the egress clock {} ms off wall time",
            sim.worst_clock_error_ms()
        );
        assert_eq!(
            sim.audio_frames_to_b(0, 3_000),
            149,
            "a lost packet is not filled with the bot's frame"
        );
    }

    /// A relayed telephone-event is party activity and its stretch is on the egress clock too.
    #[test]
    fn a_telephone_event_stops_the_bot_only_frames_and_keeps_the_clock() {
        let mut call = ulaw_alaw_call();
        let (writer, reader, _) = JoinPlayoutWriter::new(8_000, 8_000, None).expect("rate");
        call.attach_join(JoinAttach {
            toward_a: None,
            toward_b: Some(JoinBed::new(8_000, reader)),
            epoch: epoch(0),
            issued: 0,
            rejected: Arc::default(),
        });
        let mut sim = Sim::new(call, Some(writer), 4);
        sim.bot_window = (0, 4_000);
        sim.party_sends((0..100).chain(150..200), 0, 3);
        // Packets 100..130 are an event: a 4-byte payload on payload type 101 at one timestamp.
        for k in 100..130u32 {
            let mut packet = ulaw_rtp_frame_at(k as u16, 0, 100 * 160);
            packet[1] = TELEPHONE_EVENT;
            packet.truncate(12);
            packet.extend_from_slice(&[1, 10, 0, 160]);
            sim.packets
                .push_back((u64::from(k) * 20, 1, A_SOURCE, packet));
        }
        sim.packets.make_contiguous().sort_by_key(|entry| entry.0);
        sim.run_until(4_200);
        assert_eq!(
            sim.audio_frames_to_b(2_000, 2_600),
            0,
            "no bot-only frame while the party's event is relayed"
        );
        assert!(
            sim.sent
                .iter()
                .any(|sent| sent.endpoint == 2 && sent.payload_type() == TELEPHONE_EVENT),
            "the event was relayed"
        );
        assert!(
            sim.worst_clock_error_ms() <= 35,
            "the event left the egress clock {} ms off wall time",
            sim.worst_clock_error_ms()
        );
    }

    /// The overlay-only frame of a prompt rides the tick too; the party coming back must not move the
    /// clock on by the time the prompt already spent.
    #[test]
    fn a_prompt_playing_over_a_silent_party_keeps_the_egress_clock() {
        use siphon_rtp_media::playback::Gain;
        use siphon_rtp_media::tone::ToneSpec;
        let mut call = ulaw_alaw_call();
        call.start_play_overlay(
            false,
            crate::media_pipeline::PlayRequest::Tone(
                ToneSpec::resolve("ringback_eu").expect("tone"),
            ),
            Gain::from_decibels(0),
            Some(3_000),
            1,
        )
        .expect("a slot is free");
        let mut sim = Sim::new(call, None, 6);
        sim.party_sends((0..50).chain(250..300), 3, 4);
        sim.run_until(6_100);
        assert!(
            sim.worst_clock_error_ms() <= 35,
            "the prompt left the egress clock {} ms off wall time",
            sim.worst_clock_error_ms()
        );
    }

    /// A prompt injected toward the hearer while a join is up rides the tick as well: the party coming
    /// back after it must not move the clock on by the time the prompt already spent.
    #[test]
    fn a_prompt_injected_during_a_join_keeps_the_egress_clock() {
        use siphon_rtp_media::fanout::MediaSink as _;
        use siphon_rtp_media::player::{PcmPlayer, PcmRepeat, WavSource};
        use siphon_rtp_media::wav::WavRecorder;
        let mut sim = whisper_sim(20, 6);
        sim.bot_window = (0, 0);
        sim.party_sends((0..50).chain(250..300), 3, 4);
        // The prompt starts as the party goes quiet: a prompt does not skip the silence before it.
        sim.run_until(1_001);
        let mut recorder = WavRecorder::new(8_000, 1);
        recorder.write_pcm(&[2_000i16; 16_000]);
        let source = WavSource::parse(&recorder.into_wav()).expect("wav");
        let player = PcmPlayer::new(&source, PcmRepeat::Times(1), 0);
        sim.call.start_prompt(false, player, 1, &mut Vec::new());
        sim.run_until(6_100);
        assert!(
            sim.worst_clock_error_ms() <= 35,
            "the prompt left the egress clock {} ms off wall time",
            sim.worst_clock_error_ms()
        );
    }

    // ---- A party in discontinuous transmission ------------------------------------------------------

    /// What a phone in DTX puts on the wire: speech, then a silence descriptor right after the last
    /// speech frame and one every 160 ms, optionally a NO_DATA packet in every other frame slot.
    struct DtxParty {
        /// The payload types of the speech and of the descriptors (and NO_DATA); the same for AMR,
        /// apart for RFC 3389 comfort noise.
        speech_type: u8,
        descriptor_type: u8,
        ticks_per_frame: u32,
        speech: Vec<u8>,
        descriptor: Vec<u8>,
        between: Option<Vec<u8>>,
    }

    impl Sim {
        /// The party sends speech in frame slots `0..pause`, is silent by design in `pause..resume`
        /// and sends speech again in `resume..end`, one packet per slot but for the DTX gaps.
        fn party_in_dtx(
            &mut self,
            party: &DtxParty,
            (pause, resume, end): (u32, u32, u32),
            seed: u64,
        ) {
            let mut sequence = 0u16;
            let mut jitter = 0i64;
            let mut state = seed;
            for slot in 0..end {
                let speaking = slot < pause || slot >= resume;
                let payload = if speaking {
                    Some(&party.speech)
                } else if (slot - pause) % 8 == 0 {
                    Some(&party.descriptor)
                } else {
                    party.between.as_ref()
                };
                let Some(payload) = payload else { continue };
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                jitter = (jitter + ((state >> 33) % 17) as i64 - 8).clamp(-18, 18);
                let at = (i64::from(slot) * 20 + jitter).max(0) as u64;
                let header = siphon_rtp_media::rtp::RtpHeader {
                    marker: false,
                    payload_type: if speaking {
                        party.speech_type
                    } else {
                        party.descriptor_type
                    },
                    sequence,
                    timestamp: slot * party.ticks_per_frame,
                    ssrc: 0x1234_5678,
                };
                let mut buffer = vec![0u8; 12 + payload.len()];
                let len = siphon_rtp_media::rtp::write_packet(&header, payload, &mut buffer)
                    .expect("write");
                buffer.truncate(len);
                self.packets.push_back((at, 1, A_SOURCE, buffer));
                sequence = sequence.wrapping_add(1);
            }
            self.packets.make_contiguous().sort_by_key(|entry| entry.0);
        }

        /// Run a call whose party is in DTX from 1 s to 5 s and check the bot is heard at full rate
        /// the whole time: one frame per ptime, nothing dropped from the bed once it is running, the
        /// clock on wall time.
        fn check_the_bot_is_heard_continuously_through_dtx(&mut self, what: &str) {
            self.run_until(2_000);
            let dropped = self.call.joined_dropped_samples();
            self.run_until(4_400);
            let got = self.audio_frames_to_b(2_000, 4_400);
            assert!(
                (118..=122).contains(&got),
                "{what}: {got} frames in 2.4 s of DTX, one per ptime is 120"
            );
            assert_eq!(
                self.call.joined_dropped_samples(),
                dropped,
                "{what}: the bed dropped bot audio while the party was in DTX"
            );
            self.run_until(7_000);
            // A ptime and the 36 ms the packets' jitter can put between the last frame before the
            // pause and the first after it.
            assert!(
                self.worst_clock_error_ms() <= 65,
                "{what}: the egress clock is {} ms off wall time",
                self.worst_clock_error_ms()
            );
            assert!(
                self.audio_frames_to_b(5_400, 6_900) >= 70,
                "{what}: the party talking again is carried at one frame per ptime"
            );
        }
    }

    #[cfg(feature = "amr")]
    /// An AMR-WB call, octet-aligned, A to B at 16 kHz and back.
    fn amr_wb_call() -> MediaCall {
        use siphon_rtp_codec::amr::AmrWb;
        MediaCall::new(
            "call-amr-wb",
            "tag-a",
            Some("tag-b".into()),
            direction_between(
                (1, 2),
                (A_SOURCE, B_SOURCE),
                (Box::new(AmrWb::new()), Box::new(AmrWb::new())),
                (0xB000_0002, 96),
            ),
            direction_between(
                (2, 1),
                (B_SOURCE, A_SOURCE),
                (Box::new(AmrWb::new()), Box::new(AmrWb::new())),
                (0xA000_0002, 96),
            ),
            true,
        )
    }

    #[cfg(feature = "amr")]
    /// An AMR-NB call, octet-aligned.
    fn amr_nb_call() -> MediaCall {
        use siphon_rtp_codec::amr::AmrNb;
        MediaCall::new(
            "call-amr-nb",
            "tag-a",
            Some("tag-b".into()),
            direction_between(
                (1, 2),
                (A_SOURCE, B_SOURCE),
                (Box::new(AmrNb::new()), Box::new(AmrNb::new())),
                (0xB000_0003, 96),
            ),
            direction_between(
                (2, 1),
                (B_SOURCE, A_SOURCE),
                (Box::new(AmrNb::new()), Box::new(AmrNb::new())),
                (0xA000_0003, 96),
            ),
            true,
        )
    }

    #[cfg(feature = "amr")]
    /// A real speech payload of `encoder` for a tone of `rate_hz`.
    fn encoded_tone(encoder: &mut dyn Encoder, rate_hz: u32) -> Vec<u8> {
        let samples = (rate_hz / 50) as usize;
        let tone: Vec<i16> = (0..samples)
            .map(|index| {
                let phase = index as f32 * 440.0 * std::f32::consts::TAU / rate_hz as f32;
                (phase.sin() * 6_000.0) as i16
            })
            .collect();
        let mut out = vec![0u8; 128];
        let len = encoder.encode(&tone, &mut out).expect("encode");
        out.truncate(len);
        out
    }

    #[cfg(feature = "amr")]
    fn dtx_amr_run(
        mut call: MediaCall,
        rate_hz: u32,
        descriptor: Vec<u8>,
        between: bool,
        what: &str,
    ) {
        use siphon_rtp_codec::amr::{AmrNb, AmrWb};
        let speech = if rate_hz == 16_000 {
            encoded_tone(&mut AmrWb::new(), rate_hz)
        } else {
            encoded_tone(&mut AmrNb::new(), rate_hz)
        };
        let party = DtxParty {
            speech_type: 96,
            descriptor_type: 96,
            ticks_per_frame: rate_hz / 50,
            speech,
            descriptor,
            between: between.then(|| vec![0xF0, 0x7C]),
        };
        let writer = join_toward_b_at(&mut call, rate_hz);
        let mut sim = Sim::new(call, Some(writer), 7);
        sim.bot_rate_hz = rate_hz;
        sim.clock_khz = i64::from(rate_hz / 1_000);
        sim.bot_window = (0, 6_900);
        sim.party_in_dtx(&party, (50, 250, 300), 9);
        sim.check_the_bot_is_heard_continuously_through_dtx(what);
    }

    /// AMR-WB DTX (RFC 4867, 3GPP TS 26.201): a SID frame (type 9) every 160 ms, and either nothing
    /// or NO_DATA (type 15) in the slots between. The bot is heard at one frame per ptime throughout.
    #[cfg(feature = "amr")]
    #[test]
    fn amr_wb_dtx_keeps_the_bot_heard_continuously() {
        let sid = vec![0xF0, 0x4C, 0, 0, 0, 0, 0];
        dtx_amr_run(
            amr_wb_call(),
            16_000,
            sid.clone(),
            false,
            "AMR-WB, SID only",
        );
        dtx_amr_run(amr_wb_call(), 16_000, sid, true, "AMR-WB, SID and NO_DATA");
    }

    /// Without a bot nothing about the party's DTX changes: every packet, descriptors and NO_DATA
    /// included, is transcoded to one frame, and a joined bot that is quiet changes none of it.
    #[cfg(feature = "amr")]
    #[test]
    fn a_party_in_dtx_with_no_bot_is_transcoded_packet_for_packet() {
        use siphon_rtp_codec::amr::AmrWb;
        let party = DtxParty {
            speech_type: 96,
            descriptor_type: 96,
            ticks_per_frame: 320,
            speech: encoded_tone(&mut AmrWb::new(), 16_000),
            descriptor: vec![0xF0, 0x4C, 0, 0, 0, 0, 0],
            between: Some(vec![0xF0, 0x7C]),
        };
        for joined in [false, true] {
            let mut call = amr_wb_call();
            let writer = joined.then(|| join_toward_b_at(&mut call, 16_000));
            let mut sim = Sim::new(call, writer, 7);
            sim.party_in_dtx(&party, (50, 250, 300), 9);
            sim.run_until(6_100);
            let from_party = 300;
            assert_eq!(
                sim.audio_frames_to_b(0, 6_100),
                from_party,
                "joined: {joined}: one frame for each packet the party sent"
            );
        }
    }

    /// The same for AMR-NB (3GPP TS 26.101): SID is frame type 8.
    #[cfg(feature = "amr")]
    #[test]
    fn amr_nb_dtx_keeps_the_bot_heard_continuously() {
        let sid = vec![0xF0, 0x44, 0, 0, 0, 0, 0];
        dtx_amr_run(amr_nb_call(), 8_000, sid.clone(), false, "AMR-NB, SID only");
        dtx_amr_run(amr_nb_call(), 8_000, sid, true, "AMR-NB, SID and NO_DATA");
    }

    /// G.711 with RFC 3389 comfort noise on payload type 13 (RFC 3551 §6), and on a dynamic payload
    /// type, a one-octet noise level every 160 ms.
    #[test]
    fn g711_comfort_noise_keeps_the_bot_heard_continuously() {
        for payload_type in [13u8, 99] {
            let mut call = ulaw_alaw_call();
            // The call negotiated this comfort-noise payload type (RFC 3389, RFC 3551 §6).
            call.a_to_b.comfort_noise_in = Some(payload_type);
            let writer = join_toward_b(&mut call);
            let mut sim = Sim::new(call, Some(writer), 7);
            sim.bot_window = (0, 6_900);
            let party = DtxParty {
                speech_type: 0,
                descriptor_type: payload_type,
                ticks_per_frame: 160,
                speech: vec![0x80; 160],
                descriptor: vec![0x20],
                between: None,
            };
            sim.party_in_dtx(&party, (50, 250, 300), 9);
            sim.check_the_bot_is_heard_continuously_through_dtx(&format!(
                "G.711 CN on PT {payload_type}"
            ));
        }
    }

    /// A whisper call whose party spoke and then went quiet, with the bot alone for 2 s, so the
    /// direction facing B is in the bot-only regime.
    fn bot_only_sim(negotiated_comfort_noise: Option<u8>) -> Sim {
        let mut call = ulaw_alaw_call();
        call.a_to_b.comfort_noise_in = negotiated_comfort_noise;
        let writer = join_toward_b(&mut call);
        let mut sim = Sim::new(call, Some(writer), 7);
        sim.bot_window = (0, 9_000);
        sim.party_sends(0..50, 0, 1);
        sim.run_until(3_000);
        assert!(
            sim.call
                .a_to_b
                .join
                .slot
                .as_ref()
                .is_some_and(|slot| slot.bot_only),
            "the bot is sent alone"
        );
        sim
    }

    /// A ten-octet packet on `payload_type` reaches the direction facing B.
    fn small_packet(sim: &mut Sim, payload_type: u8) {
        let header = siphon_rtp_media::rtp::RtpHeader {
            marker: false,
            payload_type,
            sequence: 60,
            timestamp: 60 * 160,
            ssrc: 0x1234_5678,
        };
        let mut buffer = vec![0u8; 12 + 10];
        let len =
            siphon_rtp_media::rtp::write_packet(&header, &[0x55; 10], &mut buffer).expect("write");
        buffer.truncate(len);
        let _ = send(&mut sim.call, 1, A_SOURCE, buffer);
    }

    /// Comfort noise is told by the payload type the call negotiated for it (RFC 3389 §3, RFC 3551
    /// §6), nothing else: the same packet on a payload type that was not negotiated is party audio,
    /// which ends the bot-only regime and is never dropped.
    #[test]
    fn only_the_negotiated_comfort_noise_payload_type_is_a_pause() {
        let mut sim = bot_only_sim(Some(99));
        small_packet(&mut sim, 99);
        assert!(
            sim.call
                .a_to_b
                .join
                .slot
                .as_ref()
                .is_some_and(|slot| slot.bot_only),
            "the negotiated dynamic CN type is a pause and does not end the regime"
        );
        let mut sim = bot_only_sim(None);
        small_packet(&mut sim, 99);
        assert!(
            sim.call
                .a_to_b
                .join
                .slot
                .as_ref()
                .is_some_and(|slot| !slot.bot_only),
            "a CN-shaped packet on a type that was not negotiated ends the regime"
        );
        assert_eq!(sim.call.a_to_b.join.ticks_since_party, 0);
        // Not even static 13 is comfort noise unless the call negotiated it.
        let mut sim = bot_only_sim(None);
        small_packet(&mut sim, 13);
        assert!(sim
            .call
            .a_to_b
            .join
            .slot
            .as_ref()
            .is_some_and(|slot| !slot.bot_only));
    }

    /// A second speech format of the call (a codec switch, RED) carrying small frames is never
    /// mistaken for comfort noise.
    #[test]
    fn a_second_speech_payload_type_with_small_frames_is_never_dropped() {
        let mut sim = bot_only_sim(Some(13));
        small_packet(&mut sim, 8);
        assert!(
            sim.call
                .a_to_b
                .join
                .slot
                .as_ref()
                .is_some_and(|slot| !slot.bot_only),
            "party audio on the call's other speech type ends the regime"
        );
        assert_eq!(sim.call.a_to_b.join.ticks_since_party, 0);
    }

    // ---- The join's own rules ---------------------------------------------------------------------

    #[test]
    fn a_stale_detach_is_ignored_and_the_current_one_lifts() {
        let mut call = ulaw_alaw_call();
        let generation = epoch(5);
        let (_writer, reader, _) = JoinPlayoutWriter::new(8_000, 8_000, None).expect("rate");
        call.attach_join(JoinAttach {
            toward_a: Some(JoinBed::new(8_000, reader)),
            toward_b: None,
            epoch: generation,
            issued: 5,
            rejected: Arc::default(),
        });
        assert!(call.is_joined());
        assert_eq!(call.end_join(4), DetachOutcome::Stale);
        assert!(call.is_joined(), "a stale detach changes nothing");
        assert_eq!(call.end_join(5), DetachOutcome::Lifted);
        assert!(!call.is_joined());
        assert_eq!(call.end_join(5), DetachOutcome::AlreadyOpen);
    }

    #[test]
    fn an_attach_from_an_earlier_generation_is_ignored() {
        let mut call = ulaw_alaw_call();
        let (_writer, reader, _) = JoinPlayoutWriter::new(8_000, 8_000, None).expect("rate");
        call.attach_join(JoinAttach {
            toward_a: Some(JoinBed::new(8_000, reader)),
            toward_b: None,
            epoch: epoch(2),
            issued: 1,
            rejected: Arc::default(),
        });
        assert!(!call.is_joined());
    }

    #[test]
    fn a_detach_clears_the_bot_at_once() {
        let mut reference = ulaw_alaw_call();
        let mut call = ulaw_alaw_call();
        let mut writer = join_both(&mut call, 8_000);
        writer.push_frame(&bot(8_000, 9_000, 3));
        let _ = tick(&mut call);
        assert_eq!(call.end_join(0), DetachOutcome::Lifted);
        let after = send(&mut call, 1, A_SOURCE, voice(1, 0xD5));
        let plain = send(&mut reference, 1, A_SOURCE, voice(1, 0xD5));
        assert_eq!(
            after[0].data, plain[0].data,
            "audio is the plain relay again"
        );
        for _ in 0..10 {
            assert!(tick(&mut call).is_empty(), "and no bot-only frame follows");
        }
    }

    #[test]
    fn a_bot_whose_writer_is_gone_is_dropped_by_the_actor() {
        let mut reference = ulaw_alaw_call();
        let mut call = ulaw_alaw_call();
        let mut writer = join_both(&mut call, 8_000);
        writer.push_frame(&bot(8_000, 9_000, 3));
        drop(writer);
        let out = tick(&mut call);
        assert!(!call.is_joined(), "the bed went in the step that saw it");
        assert!(out.is_empty(), "and what it still held was not played");
        let after = send(&mut call, 1, A_SOURCE, voice(1, 0xD5));
        let plain = send(&mut reference, 1, A_SOURCE, voice(1, 0xD5));
        assert_eq!(after[0].data, plain[0].data);
    }

    /// The reverse of the attach refusal: a direction with a bot is not isolated, and no state of
    /// the join or the direction changes.
    #[test]
    fn a_split_on_a_direction_that_carries_a_bot_is_refused() {
        let mut call = ulaw_alaw_call();
        let _writer = join_toward_b(&mut call);
        call.begin_split(epoch(0));
        assert!(call.a_to_b.has_join(), "the join stands");
        assert!(
            call.a_to_b.split.is_none(),
            "and the direction is not isolated"
        );
        assert!(call.b_to_a.split.is_some(), "the direction with no bot is");
    }

    #[test]
    fn a_bed_at_the_wrong_rate_is_refused() {
        let mut call = ulaw_alaw_call();
        let (_writer, reader, _) = JoinPlayoutWriter::new(16_000, 16_000, None).expect("rate");
        let rejected = Arc::new(AtomicBool::new(false));
        call.attach_join(JoinAttach {
            toward_a: Some(JoinBed::new(16_000, reader)),
            toward_b: None,
            epoch: epoch(0),
            issued: 0,
            rejected: rejected.clone(),
        });
        assert!(rejected.load(Ordering::Acquire));
        assert!(!call.is_joined());
    }

    #[test]
    fn a_bed_too_small_for_the_legs_frame_is_refused_and_so_is_the_whole_attach() {
        // B's leg sends 40 ms frames, which a bed built for a 20 ms chunk cannot serve; A's bed is
        // fine, and must not be installed either.
        let mut call = ulaw_to_alaw_egress_ptime(40);
        let (_writer, reader_a, reader_b) =
            JoinPlayoutWriter::new(8_000, 8_000, Some(8_000)).expect("rates");
        let rejected = Arc::new(AtomicBool::new(false));
        call.attach_join(JoinAttach {
            toward_a: Some(JoinBed::new(8_000, reader_a)),
            toward_b: reader_b.map(|reader| JoinBed::new(8_000, reader)),
            epoch: epoch(0),
            issued: 0,
            rejected: rejected.clone(),
        });
        assert!(rejected.load(Ordering::Acquire), "never played wrongly");
        assert!(!call.is_joined(), "nothing was installed on either side");
    }

    #[test]
    fn a_bed_for_the_legs_frame_serves_long_and_multi_frame_ptimes() {
        for ptime_ms in [10u8, 20, 30, 40, 60, 80, 120] {
            let mut call = ulaw_to_alaw_egress_ptime(ptime_ms);
            let rejected = Arc::new(AtomicBool::new(false));
            let frame = call.a_to_b.egress_frame_samples as usize;
            let (_writer, reader, _) = JoinPlayoutWriter::new(8_000, 8_000, None).expect("rate");
            call.attach_join(JoinAttach {
                toward_a: None,
                toward_b: Some(JoinBed::for_frame(8_000, frame, reader)),
                epoch: epoch(0),
                issued: 0,
                rejected: rejected.clone(),
            });
            assert!(!rejected.load(Ordering::Acquire), "ptime {ptime_ms}");
            assert!(call.is_joined(), "ptime {ptime_ms}");
        }
    }

    /// One direction of a two-party call between `A_SOURCE` and `B_SOURCE`, on the engine sockets
    /// `ingress` and `egress`.
    fn direction_between(
        (ingress, egress): (u64, u64),
        (source, destination): (&str, &str),
        (decoder, encoder): (Box<dyn Decoder>, Box<dyn Encoder>),
        (ssrc, payload_type): (u32, u8),
    ) -> DirectionConfig {
        DirectionConfig {
            ingress_endpoint: EndpointId(ingress),
            accepted_source: SourceFilter::Exact(
                source
                    .parse::<std::net::SocketAddr>()
                    .expect("address")
                    .ip(),
            ),
            egress_endpoint: EndpointId(egress),
            egress_dst: destination.parse().expect("address"),
            decoder,
            encoder,
            egress_ssrc: ssrc,
            egress_payload_type: payload_type,
            telephone_event_in: None,
            comfort_noise_in: None,
            telephone_event_out: None,
            noise_suppression: false,
            echo: Default::default(),
            beep_detection: false,
            beep_cadence_guard_ms: None,
            produce_echo_reference: false,
            ingress_mos_codec: siphon_rtp_hep::mos::Codec::G711,
            ingress_codec: None,
        }
    }

    /// A call whose two directions run at different rates: B speaks A-law at 8 kHz, A speaks G.722
    /// at 16 kHz, so the direction facing A encodes at 16 kHz and the one facing B at 8 kHz.
    fn mixed_rate_call() -> MediaCall {
        MediaCall::new(
            "call-rates",
            "tag-a",
            Some("tag-b".into()),
            direction_between(
                (1, 2),
                (A_SOURCE, B_SOURCE),
                (Box::new(G722::new(20)), Box::new(G711::alaw())),
                (0xB000_0001, 8),
            ),
            direction_between(
                (2, 1),
                (B_SOURCE, A_SOURCE),
                (Box::new(G711::alaw()), Box::new(G722::new(20))),
                (0xA000_0001, 9),
            ),
            true,
        )
    }

    #[test]
    fn each_direction_mixes_the_bot_at_its_own_egress_rate() {
        let mut call = mixed_rate_call();
        assert_eq!(call.b_to_a.egress_sample_rate, 16_000);
        assert_eq!(call.a_to_b.egress_sample_rate, 8_000);
        // The bot streams at 16 kHz: A takes it as is, B's copy was resampled once by the writer.
        // G.722 is ADPCM, so the decoder must follow the stream from its first frame.
        let mut writer = join_both(&mut call, 16_000);
        let mut toward_a = Vec::new();
        let mut toward_b = Vec::new();
        for _ in 0..40 {
            writer.push_frame(&bot(16_000, 3_000, 1));
            for packet in tick(&mut call) {
                if packet.endpoint == EndpointId(1) {
                    toward_a.push(packet);
                } else {
                    toward_b.push(packet);
                }
            }
        }
        assert!(!toward_a.is_empty() && !toward_b.is_empty());
        assert_eq!(payload(&toward_a[0]).len(), 160, "20 ms of G.722");
        assert_eq!(payload(&toward_b[0]).len(), 160, "20 ms of A-law at 8 kHz");
        let last_b = decode_g711(&mut G711::alaw(), toward_b.last().expect("a frame"));
        assert!(
            (mean(&last_b[40..]) - 3_000).abs() < 400,
            "B hears the bot at its own level, got {}",
            mean(&last_b[40..])
        );
        let mut decoder = G722::new(20);
        let mut pcm = vec![0i16; 640];
        let mut count = 0;
        for packet in &toward_a {
            count = decoder.decode(payload(packet), &mut pcm).expect("decode");
        }
        assert_eq!(count, 320, "20 ms at 16 kHz");
        assert!(
            (mean(&pcm[100..count]) - 3_000).abs() < 600,
            "A hears the bot at its own level, got {}",
            mean(&pcm[100..count])
        );
    }

    // ---- Round 5: the regime ends when the bed runs dry, and a stretch the tick spent is not lead ----

    /// A prompt of `seconds` of a constant starts toward B on `sim`'s call.
    fn start_prompt_toward_b(sim: &mut Sim, seconds: usize) {
        use siphon_rtp_media::fanout::MediaSink as _;
        use siphon_rtp_media::player::{PcmPlayer, PcmRepeat, WavSource};
        use siphon_rtp_media::wav::WavRecorder;
        let mut recorder = WavRecorder::new(8_000, 1);
        recorder.write_pcm(&vec![2_000i16; 8_000 * seconds]);
        let source = WavSource::parse(&recorder.into_wav()).expect("wav");
        let player = PcmPlayer::new(&source, PcmRepeat::Times(1), 0);
        sim.call.start_prompt(false, player, 1, &mut Vec::new());
    }

    #[cfg(feature = "amr")]
    fn amr_wb_dtx_party() -> DtxParty {
        use siphon_rtp_codec::amr::AmrWb;
        DtxParty {
            speech_type: 96,
            descriptor_type: 96,
            ticks_per_frame: 320,
            speech: encoded_tone(&mut AmrWb::new(), 16_000),
            descriptor: vec![0xF0, 0x4C, 0, 0, 0, 0, 0],
            between: None,
        }
    }

    /// The bot speaks for a while and goes quiet while the party stays in DTX for 14 s: every SID the
    /// party sends is transcoded to a frame as it is with no bot, once the bed cannot fill a frame.
    #[cfg(feature = "amr")]
    #[test]
    fn a_bot_that_goes_quiet_under_amr_dtx_hands_the_sids_back() {
        let mut plain = Sim::new(amr_wb_call(), None, 7);
        plain.party_in_dtx(&amr_wb_dtx_party(), (50, 700, 750), 9);
        let mut call = amr_wb_call();
        let writer = join_toward_b_at(&mut call, 16_000);
        let mut sim = Sim::new(call, Some(writer), 7);
        sim.bot_rate_hz = 16_000;
        sim.clock_khz = 16;
        sim.bot_window = (1_100, 3_000);
        sim.party_in_dtx(&amr_wb_dtx_party(), (50, 700, 750), 9);
        plain.run_until(15_500);
        sim.run_until(15_500);
        let expected = plain.audio_frames_to_b(6_000, 12_000);
        let got = sim.audio_frames_to_b(6_000, 12_000);
        assert!(
            expected >= 36,
            "the baseline has a frame per SID: {expected}"
        );
        assert!(
            got + 1 >= expected && got <= expected + 1,
            "the quiet bot left {got} frames in 6 s of SIDs, with no bot there are {expected}"
        );
    }

    /// A party that sends nothing for a stretch past the ingress clock's limit while a prompt (or the
    /// bot) spent the egress clock on it: what comes after is stamped on wall time, the stretch the
    /// clock could not measure is not turned into lead that swallows the gaps after it.
    #[test]
    fn a_long_prompt_then_a_sid_cadence_keeps_the_egress_clock_with_no_join() {
        let mut sim = Sim::new(ulaw_to_alaw_egress_ptime(20), None, 5);
        sim.party_sends(
            (0..50)
                .chain(3_100..3_150)
                .chain((3_150..3_450).filter(|k| k % 8 == 0))
                .chain(3_450..3_500),
            3,
            4,
        );
        sim.run_until(1_001);
        start_prompt_toward_b(&mut sim, 60);
        sim.run_until(71_000);
        assert!(
            sim.audio_frames_to_b(62_000, 69_000) >= 80,
            "the prompt is over and the party is heard"
        );
        assert!(
            sim.worst_clock_error_since_ms(61_900) <= 40,
            "after a 60 s prompt the egress clock is {} ms off wall time",
            sim.worst_clock_error_since_ms(61_900)
        );
    }

    /// The bot talks for 12 s over a party in DTX (the SIDs dropped meanwhile), then stops: the SIDs
    /// that pass after it are stamped on wall time, 160 ms apart, not 20 ms.
    #[cfg(feature = "amr")]
    #[test]
    fn a_bot_monologue_over_a_dtx_party_then_a_quiet_bot_keeps_the_egress_clock() {
        let mut call = amr_wb_call();
        let writer = join_toward_b_at(&mut call, 16_000);
        let mut sim = Sim::new(call, Some(writer), 7);
        sim.bot_rate_hz = 16_000;
        sim.clock_khz = 16;
        sim.bot_window = (1_100, 13_000);
        sim.party_in_dtx(&amr_wb_dtx_party(), (50, 800, 850), 9);
        sim.run_until(18_000);
        assert!(
            sim.audio_frames_to_b(13_500, 16_000) >= 14,
            "the SIDs pass once the bot is quiet"
        );
        // The stretch between the last bot-only frame and the first SID after it cannot be measured
        // (the ingress clock lost it): at most one SID interval and a tick of jitter.
        assert!(
            sim.worst_clock_error_ms() <= 250,
            "the egress clock is {} ms off wall time",
            sim.worst_clock_error_ms()
        );
    }

    /// A pause of the party past the ingress clock's limit while the bot talks, then a SID-like
    /// cadence: the same, with no DTX codec involved.
    #[test]
    fn a_pause_past_the_ingress_clock_limit_keeps_the_egress_clock() {
        let mut sim = whisper_sim(20, 3);
        sim.bot_window = (0, 13_000);
        sim.party_sends(
            (0..50)
                .chain(700..750)
                .chain((750..1_000).filter(|k| k % 8 == 0))
                .chain(1_000..1_050),
            3,
            5,
        );
        sim.run_until(21_100);
        assert!(
            sim.worst_clock_error_since_ms(13_900) <= 40,
            "after a pause past 10 s the egress clock is {} ms off wall time",
            sim.worst_clock_error_since_ms(13_900)
        );
    }

    /// A prompt toward the hearer while the bot talks under it: when the prompt ends and the bot is
    /// sent alone, the entry does not skip again the silence the prompt already spent.
    #[test]
    fn entering_the_bot_only_regime_after_a_prompt_does_not_advance_the_clock_twice() {
        let mut sim = whisper_sim(20, 6);
        sim.bot_window = (0, 7_500);
        sim.party_sends((0..50).chain(400..450), 3, 4);
        sim.run_until(1_001);
        start_prompt_toward_b(&mut sim, 5);
        sim.run_until(9_200);
        assert!(
            sim.audio_frames_to_b(6_100, 7_400) >= 55,
            "the bot is sent alone once the prompt is over"
        );
        assert!(
            sim.worst_clock_error_ms() <= 45,
            "the prompt and the bot-only entry left the egress clock {} ms off wall time",
            sim.worst_clock_error_ms()
        );
    }

    /// A leg that re-frames 20 ms packets into 40 ms ones, a party in DTX and a bot that never speaks:
    /// the join changes nothing, a half frame a SID leaves waits for the next SID as it does with no
    /// join.
    #[test]
    fn a_quiet_bot_on_a_repacketizing_leg_changes_no_frame_in_a_sid_pause() {
        let party = DtxParty {
            speech_type: 0,
            descriptor_type: 13,
            ticks_per_frame: 160,
            speech: vec![0x80; 160],
            descriptor: vec![0x20; 160],
            between: None,
        };
        let mut plain_call = ulaw_to_alaw_egress_ptime(40);
        plain_call.a_to_b.comfort_noise_in = Some(13);
        let mut plain = Sim::new(plain_call, None, 7);
        let mut call = ulaw_to_alaw_egress_ptime(40);
        call.a_to_b.comfort_noise_in = Some(13);
        let writer = join_toward_b(&mut call);
        let mut sim = Sim::new(call, Some(writer), 7);
        sim.bot_window = (0, 0);
        plain.party_in_dtx(&party, (50, 250, 300), 9);
        sim.party_in_dtx(&party, (50, 250, 300), 9);
        plain.run_until(6_300);
        sim.run_until(6_300);
        assert_eq!(
            sim.audio_frames_to_b(0, 6_300),
            plain.audio_frames_to_b(0, 6_300),
            "a quiet bot adds no frame"
        );
        for (joined, reference) in sim.sent.iter().zip(&plain.sent) {
            assert_eq!(joined.data, reference.data, "and changes none");
        }
    }

    /// A sender of 110 ms packets against a nominal 20 ms: the party is not silent between its
    /// packets, so the bot is not sent alone between them.
    #[test]
    fn a_slow_sender_gets_no_bot_only_frames_between_its_packets() {
        let mut sim = whisper_sim(20, 5);
        sim.bot_window = (0, 7_000);
        for k in 0u32..60 {
            let mut packet = ulaw_rtp_frame_at(k as u16, 0, k * 880);
            packet.truncate(12);
            packet.extend_from_slice(&[0x80 | (k as u8 & 0x3f); 880]);
            sim.packets
                .push_back((u64::from(k) * 110, 1, A_SOURCE, packet));
        }
        sim.run_until(7_000);
        // 110 ms of audio is 5.5 frames of 20 ms, so one frame per 20 ms is 200 in 4 s.
        let got = sim.audio_frames_to_b(2_000, 6_000);
        assert!(
            (196..=204).contains(&got),
            "{got} frames in 4 s, the sender's own is 200"
        );
    }

    /// A bot's tail too short for the frame this leg sends does not sit in the bed to be mixed into
    /// the party's speech seconds later: it is dropped, and counted.
    #[test]
    fn a_sub_frame_tail_of_the_bot_is_dropped_after_a_margin() {
        let mut call = ulaw_to_alaw_egress_ptime(30);
        let mut writer = join_toward_b(&mut call);
        writer.push_frame(&bot(8_000, 5_000, 1));
        for _ in 0..3 {
            let _ = tick(&mut call);
        }
        assert_eq!(
            call.joined_dropped_samples(),
            0,
            "not yet: it may be completed"
        );
        for _ in 0..50 {
            let _ = tick(&mut call);
        }
        assert_eq!(
            call.joined_dropped_samples(),
            160,
            "a stale tail is dropped"
        );
    }

    /// A direction that is isolated, or already carries a bot, refuses another bed.
    #[test]
    fn an_attach_on_a_split_or_a_joined_direction_is_refused() {
        let mut call = ulaw_alaw_call();
        call.begin_split(epoch(0));
        let rejected = Arc::new(AtomicBool::new(false));
        let (_writer, reader, _) = JoinPlayoutWriter::new(8_000, 8_000, None).expect("rate");
        call.attach_join(JoinAttach {
            toward_a: None,
            toward_b: Some(JoinBed::new(8_000, reader)),
            epoch: epoch(0),
            issued: 0,
            rejected: rejected.clone(),
        });
        assert!(
            rejected.load(Ordering::Acquire),
            "a split call takes no bot"
        );
        assert!(!call.is_joined());

        let mut call = ulaw_alaw_call();
        let _first = join_toward_b(&mut call);
        let rejected = Arc::new(AtomicBool::new(false));
        let (_writer, reader, _) = JoinPlayoutWriter::new(8_000, 8_000, None).expect("rate");
        call.attach_join(JoinAttach {
            toward_a: None,
            toward_b: Some(JoinBed::new(8_000, reader)),
            epoch: epoch(1),
            issued: 1,
            rejected: rejected.clone(),
        });
        assert!(
            rejected.load(Ordering::Acquire),
            "a direction that carries a bot is not given another"
        );
        assert!(
            call.a_to_b.join_is_current(0),
            "and the first join stands, nothing was replaced"
        );
    }

    // ---- The echo reference ----------------------------------------------------------------------

    #[test]
    fn a_bot_only_frame_is_in_the_echo_reference_of_the_other_direction() {
        let mut call = ulaw_alaw_call();
        call.a_to_b.echo_reference = Some(crate::media_pipeline::EchoReference::new(1_920, 8_000));
        let mut writer = join_toward_b(&mut call);
        let mut frames = 0;
        for _ in 0..12 {
            writer.push_frame(&bot(8_000, 5_000, 1));
            frames += tick(&mut call)
                .iter()
                .filter(|packet| packet.endpoint == EndpointId(2))
                .count();
        }
        assert!(frames >= 5, "the bot was sent alone: {frames}");
        let reference = call.a_to_b.echo_reference.as_mut().expect("reference");
        assert_eq!(
            reference.length,
            (frames * 160).min(1_920),
            "every frame sent is in the reference, so its timeline has no hole"
        );
        let mut read = vec![0i16; 160];
        reference.read_into(&mut read);
        assert!(
            read.iter().all(|&sample| sample == 5_000),
            "and it holds what was played: the bot"
        );
    }

    /// A prompt frame is what the party hears too: on a call with no join and an echo canceller
    /// armed, it lands in the far-end reference of the other direction.
    #[test]
    fn a_prompt_frame_lands_in_the_far_end_echo_reference() {
        let mut call = ulaw_alaw_call();
        call.a_to_b.echo_reference = Some(crate::media_pipeline::EchoReference::new(1_920, 8_000));
        let mut sim = Sim::new(call, None, 5);
        start_prompt_toward_b(&mut sim, 2);
        sim.run_until(400);
        let reference = sim.call.a_to_b.echo_reference.as_mut().expect("reference");
        assert!(reference.length >= 160 * 10, "the prompt frames are in it");
        let mut read = vec![0i16; 160];
        reference.read_into(&mut read);
        assert!(
            read.iter().all(|&sample| (sample - 2_000).abs() < 100),
            "and it holds what was played: the prompt"
        );
    }

    // ---- The heard view -------------------------------------------------------------------------

    struct LabelledSink(&'static str);

    impl siphon_rtp_media::fanout::MediaSink for LabelledSink {
        fn write_pcm(&mut self, _pcm: &[i16]) {}
        fn tag(&self) -> Option<&str> {
            Some(self.0)
        }
    }

    /// A sink standing in for a recording channel, with a label.
    fn heard_sink(tag: &'static str) -> crate::media_pipeline::HeardSinks {
        vec![(
            tag.to_string(),
            Box::new(LabelledSink(tag)) as Box<dyn siphon_rtp_media::fanout::MediaSink>,
        )]
    }

    #[test]
    fn a_direction_with_a_bot_takes_a_heard_sink_under_the_joins_generation_only() {
        let mut call = ulaw_alaw_call();
        let _writer = join_both(&mut call, 8_000);
        assert!(
            !call.add_heard(7, true, heard_sink("tee")),
            "a sink issued under another generation is refused"
        );
        assert!(call.b_to_a.heard_taps().is_empty());
        assert!(call.add_heard(0, true, heard_sink("tee")), "the join's own");
        assert_eq!(call.b_to_a.heard_taps(), ["tee"], "muted toward A");
        assert!(
            call.a_to_b.heard_taps().is_empty(),
            "the bot is on the hearer's channel once, never on the other party's"
        );
    }

    #[test]
    fn a_whisper_takes_a_heard_sink_only_toward_its_hearer() {
        let mut call = ulaw_alaw_call();
        let _writer = join_toward_b(&mut call);
        assert!(
            !call.add_heard(0, true, heard_sink("tee")),
            "nobody hears the bot toward A, so nothing stands in for A's channel"
        );
        assert!(call.add_heard(0, false, heard_sink("tee")));
        assert_eq!(call.a_to_b.heard_taps(), ["tee"]);
        assert!(call.b_to_a.heard_taps().is_empty());
    }

    #[test]
    fn ending_a_join_takes_the_heard_view_and_its_egress_taps_off() {
        let mut call = ulaw_alaw_call();
        let _writer = join_both(&mut call, 8_000);
        assert!(call.add_heard(0, true, heard_sink("tee")));
        assert_eq!(call.b_to_a.egress_taps.len(), 1);
        assert_eq!(call.end_join(0), DetachOutcome::Lifted);
        assert!(
            call.b_to_a.heard_taps().is_empty() && call.a_to_b.heard_taps().is_empty(),
            "no tag stays muted: the party's own audio is offered to the tap again"
        );
        assert!(
            call.b_to_a.egress_taps.is_empty(),
            "the sink that stood in for the channel is gone"
        );
    }

    #[test]
    fn a_refused_takeover_attach_on_a_relay_leg_mutes_no_tap() {
        use siphon_rtp_media::bridge::split::playout_mono;
        let mut call = relay_call();
        let (_writer, reader) = playout_mono(8_000, 4);
        let attach = crate::media_pipeline::SplitAttach::takeover(true, reader, 8_000, epoch(0))
            .with_heard(vec![(
                "tee".to_string(),
                Box::new(LabelledSink("tee")) as Box<dyn siphon_rtp_media::fanout::MediaSink>,
            )]);
        call.attach_split(attach);
        assert!(!call.is_split(), "a relay-only direction is not isolated");
        assert!(
            call.b_to_a.heard_taps().is_empty() && call.a_to_b.heard_taps().is_empty(),
            "so nothing stands in for the party's channel, and no tap is muted for good"
        );
    }
}
