//! RTCP translation for a relay that renumbers RTP (RFC 3550 §7.1, §7.2).
//!
//! A bridge that moves a stream's sequence number and timestamp by a constant, or sends it under a
//! different SSRC, is an RTP *translator* (RFC 3550 §7.1): the receiver must see a coherent stream,
//! and so must the RTCP that describes it. [`translate_compound`] walks a compound packet (RFC 3550
//! §6.1) and moves every field that names the renumbered stream, in place, without allocating:
//!
//! - **Sender Report** (§6.4.1): the sender SSRC is the relayed one and the RTP timestamp moves with
//!   the stream's timestamp offset; the NTP timestamp, which is wall-clock time and not a property of
//!   the stream's numbering, stays. The packet and octet counts are the sender's own and stay too,
//!   unless the map carries them across a restart ([`StreamMap::sender_counts`]).
//! - **Report blocks** of an SR or RR (§6.4.1, §6.4.2) are sent by the receiver *about* the relayed
//!   stream: SSRC_n goes back to the original sender's SSRC and the extended highest sequence number
//!   goes back into the sender's numbering. Fraction lost, cumulative lost, jitter, LSR and DLSR are
//!   the receiver's measurements of the stream it got and are not touched.
//! - **SDES** (§6.5) and **BYE** (§6.6): the SSRC or CSRC of a masked source is the relayed one.
//! - **Feedback** (RFC 4585 §6.1): sender and media source SSRC; a Generic NACK's packet ids
//!   (§6.2.1) are the sender's sequence numbers again; PLI (§6.3.1) carries nothing more; FIR
//!   (RFC 5104 §4.3.1) names its target in the FCI; REMB (draft-alvestrand-rmcat-remb) names the
//!   streams it estimates for. An **APP** packet (§6.7) names its sender. Any other packet type (XR,
//!   unknown) and any other feedback format (TMMBR, transport-wide feedback) is **cut out whole**
//!   and counted, and the rest of the compound goes on translated: a translator may omit what it
//!   cannot translate (§7.2), and a packet that is not sent puts no untranslated SSRC or number on
//!   the wire. Withholding the whole compound instead would blind a peer that carries an extended
//!   report or transport-wide feedback in every compound. The packets that stay keep their order
//!   and structure: nothing inside a packet is cut, and a compound left with nothing is withheld.
//!   A relay that renumbers nothing does not call this at all.
//!
//! Two maps drive it, one per direction of the call. A packet travels from X to Y, so the stream it
//! *sends* (SR sender info, SDES, BYE, the feedback originator) is X's stream as relayed to Y: the
//! `forward` map. The streams it *reports on* (report blocks, the feedback's media source) are Y's
//! streams as relayed to X: the `reverse` map, read backwards.
//!
//! **When the translator cannot be sure it withholds the whole compound.** A translator may omit
//! what it cannot translate (RFC 3550 §7.2), and RTCP is periodic (§6.2), so the next compound
//! carries what a withheld one would have. The map says per SSRC ([`Reference`]) when a field cannot
//! be translated with certainty: a stream whose numbering the relay has not fixed yet
//! ([`Reference::Pending`], for the fields that are sequence numbers or timestamps), a stream whose
//! sequence cycle it cannot tell ([`Reference::Unsettled`]), a source whose mapping it gave up
//! ([`Reference::Missing`]: forwarding it unchanged would name an SSRC the receiver never saw), two
//! maps that disagree ([`Reference::Conflict`]), or counts that cannot be placed in an epoch. That
//! is for every field of a packet this code keeps; a packet it cuts out (above) has none. Then
//! **nothing** of the compound is sent: no report block is dropped, no Sender Report is turned into
//! a Receiver Report, no SDES chunk is cut out, so a receiver never reads a partial compound, and
//! the relay's state moves only for a compound it sent. The withholding is counted once.

use crate::rtcp::{packet_type, RtcpError, PSFB, RTPFB};

/// RTPFB format of a Generic NACK (RFC 4585 §6.2.1).
const FORMAT_GENERIC_NACK: u8 = 1;
/// PSFB format of a Picture Loss Indication (RFC 4585 §6.3.1).
const FORMAT_PLI: u8 = 1;
/// PSFB format of a Full Intra Request (RFC 5104 §4.3.1).
const FORMAT_FIR: u8 = 4;
/// PSFB format of application-layer feedback (RFC 4585 §6.4); REMB (draft-alvestrand-rmcat-remb)
/// is one, told by its unique identifier.
const FORMAT_APPLICATION_FEEDBACK: u8 = 15;
/// The unique identifier of REMB in the application-layer feedback FCI.
const REMB_IDENTIFIER: &[u8; 4] = b"REMB";
/// Octets of one reception report block (RFC 3550 §6.4.1).
const BLOCK_LEN: usize = 24;

/// How one stream is renumbered between the party that sends it and the party that receives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamMapping {
    /// The SSRC the sender uses.
    pub source_ssrc: u32,
    /// The SSRC the receiver sees.
    pub relayed_ssrc: u32,
    /// What the relay added to each sequence number (modulo 2^16).
    pub sequence_offset: u16,
    /// What the relay added to each *extended* sequence number (RFC 3550 §6.4.1: the receiver's
    /// cycle count above the sequence number), modulo 2^32. Its low 16 bits are `sequence_offset`;
    /// the bits above anchor the cycle count of the relayed stream to the sender's, so a report in
    /// one numbering returns to the other with the right cycle (an offset that carries across the
    /// 16-bit wrap, a hold continuation mapping 50000 to 1000, is `-49000`, not `16536`).
    pub extended_sequence_offset: u32,
    /// What the relay added to each RTP timestamp (modulo 2^32).
    pub timestamp_offset: u32,
}

/// What a map knows of the stream an SSRC in RTCP names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reference {
    /// The stream is renumbered this way.
    Mapped(StreamMapping),
    /// The relay will renumber the stream but has not fixed how (no packet of it has been relayed
    /// since a hand-over): its SSRC is as the sender uses it, its sequence numbers and timestamps are
    /// not known yet.
    Pending,
    /// The stream is one the relay carries and relays as it is.
    Owned,
    /// The relay renames the SSRCs it carries but does not know this one, so it is not one the
    /// receiver was ever shown under this name: forwarding it as it is would be wrong.
    Missing,
    /// Two maps both claim the SSRC and disagree.
    Conflict,
    /// The relay knows the stream but cannot be certain of how it is numbered (for instance the
    /// sequence cycle after a gap it cannot measure): any field naming it, even its SSRC, is not
    /// translated with certainty.
    Unsettled,
    /// Not a stream of this relay's, or one it relays as it is: nothing to translate.
    Unknown,
}

/// The renumbering of the streams one direction of a call relays, as the RTP path applies it now.
pub trait StreamMap {
    /// The mapping of the stream a sender numbers with `ssrc`, if the relay renumbers it.
    fn by_source(&self, ssrc: u32) -> Option<StreamMapping>;

    /// The mapping of the stream a receiver sees under `ssrc`, if the relay renumbers it.
    fn by_relayed(&self, ssrc: u32) -> Option<StreamMapping>;

    /// The packet and octet counts of a Sender Report as the receiver should read them (RFC 3550
    /// §6.4.1: cumulative for as long as the SSRC is sent). A sender that restarts its counts while
    /// the relayed SSRC carries on would make them run backwards for the receiver, so a map that
    /// knows of a restart carries the earlier total over; `ntp_timestamp` orders the reports of one
    /// sender, whatever order they arrive in, and with `rtp_timestamp` it tells reports of one sender
    /// apart (two of a compound can share the rest). `None` when the map cannot say (it has no room for this
    /// sender), and the sender information is withheld. The default leaves them as sent.
    ///
    /// `occurrence` is which Sender Report of the compound this is, counted from zero: two reports
    /// of one compound can be the same octet for octet, and what was decided of one is not what
    /// was decided of the other.
    fn sender_counts(
        &self,
        _occurrence: usize,
        _source_ssrc: u32,
        _ntp_timestamp: u64,
        _rtp_timestamp: u32,
        packet_count: u32,
        octet_count: u32,
    ) -> Option<(u32, u32)> {
        Some((packet_count, octet_count))
    }

    /// The relay will renumber the stream `ssrc` but does not know how yet.
    fn pending(&self, _ssrc: u32) -> bool {
        false
    }

    /// What this map knows of the stream a sender numbers with `ssrc`.
    fn source_reference(&self, ssrc: u32) -> Reference {
        if self.pending(ssrc) {
            Reference::Pending
        } else {
            self.by_source(ssrc)
                .map_or(Reference::Unknown, Reference::Mapped)
        }
    }

    /// What this map knows of the stream a receiver sees under `ssrc`.
    fn relayed_reference(&self, ssrc: u32) -> Reference {
        if self.pending(ssrc) {
            Reference::Pending
        } else {
            self.by_relayed(ssrc)
                .map_or(Reference::Unknown, Reference::Mapped)
        }
    }
}

/// No renumbering at all.
impl StreamMap for () {
    fn by_source(&self, _ssrc: u32) -> Option<StreamMapping> {
        None
    }

    fn by_relayed(&self, _ssrc: u32) -> Option<StreamMapping> {
        None
    }
}

impl<M: StreamMap> StreamMap for Option<M> {
    fn by_source(&self, ssrc: u32) -> Option<StreamMapping> {
        self.as_ref()?.by_source(ssrc)
    }

    fn by_relayed(&self, ssrc: u32) -> Option<StreamMapping> {
        self.as_ref()?.by_relayed(ssrc)
    }

    fn sender_counts(
        &self,
        occurrence: usize,
        source_ssrc: u32,
        ntp_timestamp: u64,
        rtp_timestamp: u32,
        packet_count: u32,
        octet_count: u32,
    ) -> Option<(u32, u32)> {
        self.as_ref()
            .map_or(Some((packet_count, octet_count)), |map| {
                map.sender_counts(
                    occurrence,
                    source_ssrc,
                    ntp_timestamp,
                    rtp_timestamp,
                    packet_count,
                    octet_count,
                )
            })
    }

    fn pending(&self, ssrc: u32) -> bool {
        self.as_ref().is_some_and(|map| map.pending(ssrc))
    }

    fn source_reference(&self, ssrc: u32) -> Reference {
        self.as_ref()
            .map_or(Reference::Unknown, |map| map.source_reference(ssrc))
    }

    fn relayed_reference(&self, ssrc: u32) -> Reference {
        self.as_ref()
            .map_or(Reference::Unknown, |map| map.relayed_reference(ssrc))
    }
}

/// What two maps say together of one SSRC. A mapping beats a map that does not know the SSRC, but two
/// that differ are a [`Reference::Conflict`], not a win for the first, and so is a mapping against a
/// map that says the stream is its own unrenumbered one ([`Reference::Owned`]) or has its numbering
/// still to fix ([`Reference::Pending`]): two flows cannot both be right about one SSRC, and the
/// translator never picks.
#[must_use]
pub fn combine(first: Reference, second: Reference) -> Reference {
    use Reference::{Conflict, Mapped, Missing, Owned, Pending, Unsettled};
    match (first, second) {
        (Mapped(one), Mapped(other)) => {
            if one == other {
                Mapped(one)
            } else {
                Conflict
            }
        }
        (Conflict, _) | (_, Conflict) => Conflict,
        (Unsettled, _) | (_, Unsettled) => Unsettled,
        (Mapped(_), Owned | Pending) | (Owned | Pending, Mapped(_)) => Conflict,
        (Mapped(mapping), _) | (_, Mapped(mapping)) => Mapped(mapping),
        (Pending, _) | (_, Pending) => Pending,
        (Owned, _) | (_, Owned) => Owned,
        (Missing, _) | (_, Missing) => Missing,
        _ => Reference::Unknown,
    }
}

/// Two maps asked together, for a compound that speaks of streams of two flows (the audio and the
/// video of a bundled leg): each SSRC is told by whichever map knows it, and by neither when they
/// disagree.
impl<A: StreamMap, B: StreamMap> StreamMap for (A, B) {
    fn by_source(&self, ssrc: u32) -> Option<StreamMapping> {
        match self.source_reference(ssrc) {
            Reference::Mapped(mapping) => Some(mapping),
            _ => None,
        }
    }

    fn by_relayed(&self, ssrc: u32) -> Option<StreamMapping> {
        match self.relayed_reference(ssrc) {
            Reference::Mapped(mapping) => Some(mapping),
            _ => None,
        }
    }

    fn sender_counts(
        &self,
        occurrence: usize,
        source_ssrc: u32,
        ntp_timestamp: u64,
        rtp_timestamp: u32,
        packet_count: u32,
        octet_count: u32,
    ) -> Option<(u32, u32)> {
        let (packets, octets) = self.0.sender_counts(
            occurrence,
            source_ssrc,
            ntp_timestamp,
            rtp_timestamp,
            packet_count,
            octet_count,
        )?;
        self.1.sender_counts(
            occurrence,
            source_ssrc,
            ntp_timestamp,
            rtp_timestamp,
            packets,
            octets,
        )
    }

    fn pending(&self, ssrc: u32) -> bool {
        self.0.pending(ssrc) || self.1.pending(ssrc)
    }

    fn source_reference(&self, ssrc: u32) -> Reference {
        combine(self.0.source_reference(ssrc), self.1.source_reference(ssrc))
    }

    fn relayed_reference(&self, ssrc: u32) -> Reference {
        combine(
            self.0.relayed_reference(ssrc),
            self.1.relayed_reference(ssrc),
        )
    }
}

/// What [`translate_compound`] did.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Translation {
    /// How many octets at the start of the buffer are the compound to send, and the **only** part
    /// of the buffer that may be sent:
    ///
    /// - the whole buffer when every packet was kept;
    /// - less than the buffer, and not zero, when packets this code cannot translate were cut out:
    ///   the kept packets were moved down over them, and what lies past `length` is leftover
    ///   octets, not part of the compound;
    /// - `0` when nothing is to be sent: the compound was withheld whole, or every packet of it
    ///   was cut out.
    pub length: usize,
    /// How many fields moved (`0` for a compound withheld whole).
    pub changed: usize,
    /// What was not relayed, for the caller's counter:
    ///
    /// - `1` when the compound was withheld whole because a field of a packet it keeps could not
    ///   be translated with certainty, however many fields were unsure and whatever was cut;
    /// - otherwise the number of packets cut out (an RR with two extended reports behind it: `2`),
    ///   which is `0` when the compound went on as it came.
    pub withheld: usize,
    /// `1` when one of the reasons was two maps disagreeing on an SSRC, else `0`.
    pub conflicts: usize,
}

/// Check the compound RTCP packet in `buffer`: the structure of RFC 3550 §6.1 and §6.4 to §6.6 and of
/// the feedback formats this module translates, which is everything [`translate_compound`] relies on.
///
/// # Errors
/// [`RtcpError`] when the compound is truncated, is not version 2, a packet's length, padding or
/// contents overrun it, or a feedback packet's FCI is not whole entries.
pub fn validate(buffer: &[u8]) -> Result<(), RtcpError> {
    let mut offset = 0;
    while offset < buffer.len() {
        let bounds = Bounds::at(buffer, offset)?;
        let packet = &buffer[offset..offset + bounds.content];
        check_packet(packet[1], packet[0] & 0x1F, packet)?;
        offset += bounds.length;
    }
    Ok(())
}

/// Where one packet of a compound ends, and where its padding starts (RFC 3550 §6.4.1).
struct Bounds {
    /// Octets of the packet, header and padding included.
    length: usize,
    /// Octets before the padding.
    content: usize,
}

impl Bounds {
    fn at(buffer: &[u8], offset: usize) -> Result<Self, RtcpError> {
        let header = buffer.get(offset..offset + 4).ok_or(RtcpError::TooShort)?;
        // RFC 3550 §6.4.1: the version of every packet in a compound is 2.
        let version = header[0] >> 6;
        if version != 2 {
            return Err(RtcpError::BadVersion(version));
        }
        // RFC 3550 §6.4.1: the length is in 32-bit words, minus one, header included.
        let length = (usize::from(u16::from_be_bytes([header[2], header[3]])) + 1) * 4;
        let packet = buffer
            .get(offset..offset + length)
            .ok_or(RtcpError::BadLength)?;
        if header[0] & 0x20 == 0 {
            return Ok(Self {
                length,
                content: length,
            });
        }
        // RFC 3550 §6.1: padding, if any, is on the last packet of a compound only.
        if offset + length != buffer.len() {
            return Err(RtcpError::BadPadding);
        }
        // RFC 3550 §6.4.1: the last octet counts the padding octets, itself included: at least 1, a
        // multiple of four (the packet is a whole number of 32-bit words and so is what precedes
        // the padding), and short of the 4-octet header.
        let count = usize::from(*packet.last().ok_or(RtcpError::BadPadding)?);
        if count == 0 || !count.is_multiple_of(4) || count + 4 > length {
            return Err(RtcpError::BadPadding);
        }
        Ok(Self {
            length,
            content: length - count,
        })
    }
}

/// The structure one packet must have for [`translate_compound`] to read it.
fn check_packet(kind: u8, count: u8, packet: &[u8]) -> Result<(), RtcpError> {
    let blocks = |start: usize| {
        if packet.len() < start {
            Err(RtcpError::TooShort)
        } else if start + usize::from(count) * BLOCK_LEN > packet.len() {
            Err(RtcpError::BadLength)
        } else {
            Ok(())
        }
    };
    match kind {
        packet_type::SENDER_REPORT => blocks(28),
        packet_type::RECEIVER_REPORT => blocks(8),
        // RFC 3550 §6.5: chunks of an SSRC or CSRC and a list of items ended by a null octet and
        // padded to a word boundary.
        packet_type::SOURCE_DESCRIPTION => {
            let mut position = 4;
            for _ in 0..count {
                position += 4;
                loop {
                    let item = *packet.get(position).ok_or(RtcpError::TooShort)?;
                    if item == 0 {
                        position = (position + 1 + 3) & !3;
                        break;
                    }
                    let length = *packet.get(position + 1).ok_or(RtcpError::TooShort)?;
                    position += 2 + usize::from(length);
                }
            }
            if position > packet.len() {
                return Err(RtcpError::TooShort);
            }
            Ok(())
        }
        // RFC 3550 §6.6: `count` SSRC or CSRC identifiers, then an optional reason.
        packet_type::BYE => {
            if 4 + usize::from(count) * 4 > packet.len() {
                return Err(RtcpError::TooShort);
            }
            Ok(())
        }
        RTPFB if count == FORMAT_GENERIC_NACK => {
            if packet.len() < 12 {
                return Err(RtcpError::TooShort);
            }
            // RFC 4585 §6.2.1: the FCI is at least one 4-octet entry.
            let entries = packet.len() - 12;
            if entries == 0 || !entries.is_multiple_of(4) {
                return Err(RtcpError::BadLength);
            }
            Ok(())
        }
        PSFB if count == FORMAT_PLI => {
            if packet.len() < 12 {
                return Err(RtcpError::TooShort);
            }
            // RFC 4585 §6.3.1: no FCI.
            if packet.len() != 12 {
                return Err(RtcpError::BadLength);
            }
            Ok(())
        }
        PSFB if count == FORMAT_FIR => {
            if packet.len() < 12 {
                return Err(RtcpError::TooShort);
            }
            // RFC 5104 §4.3.1.1: at least one 8-octet entry.
            let entries = packet.len() - 12;
            if entries == 0 || !entries.is_multiple_of(8) {
                return Err(RtcpError::BadLength);
            }
            Ok(())
        }
        // RFC 3550 §6.7: the header, the sender's SSRC or CSRC and the four-octet name.
        packet_type::APP => {
            if packet.len() < 12 {
                return Err(RtcpError::TooShort);
            }
            Ok(())
        }
        // REMB (draft-alvestrand-rmcat-remb §2.2): header, sender SSRC, the unused media source
        // SSRC, "REMB", the number of SSRCs and the bitrate, then that many 4-octet SSRCs.
        PSFB if is_remb(count, packet) => {
            if packet.len() < 20 {
                return Err(RtcpError::TooShort);
            }
            if 20 + usize::from(packet[16]) * 4 > packet.len() {
                return Err(RtcpError::BadLength);
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Whether a PSFB packet of format `count` is a REMB message.
fn is_remb(count: u8, packet: &[u8]) -> bool {
    count == FORMAT_APPLICATION_FEEDBACK && packet.get(12..16) == Some(REMB_IDENTIFIER.as_slice())
}

/// Translate the compound RTCP packet in `buffer`, in place, or withhold it whole. What may be sent
/// afterwards is `buffer[..length]` of the [`Translation`] returned and nothing else: packets this
/// code cannot translate are cut out, so the compound can come back shorter than it went in. This
/// is the one entry point, so no caller can translate a compound and not learn its length.
///
/// The whole compound is checked ([`validate`]) before any of it is written, so a malformed one is
/// left exactly as it arrived. A relay that cannot translate a packet must not forward it as if it
/// had (the receiver would read the sender's numbering as the relayed stream's), so the caller drops
/// what this refuses.
///
/// **Withhold when unsure.** If any field of the compound cannot be translated with certainty (see
/// [`Reference`]), the whole compound is withheld: `Translation::length` is `0`, nothing of `buffer`
/// may be sent (it may be half written), and the withholding is counted once. There is no partial
/// compound, so a receiver never reads a report that is missing the part that made it consistent.
///
/// # Errors
/// As [`validate`].
pub fn translate_compound(
    buffer: &mut [u8],
    forward: &impl StreamMap,
    reverse: &impl StreamMap,
) -> Result<Translation, RtcpError> {
    // RFC 3550 §6.1: the compound is validated whole first, so nothing is half rewritten.
    validate(buffer)?;
    let total = buffer.len();
    let mut translation = Translation::default();
    let mut unsure = false;
    let mut sender_reports = 0;
    let mut read = 0;
    // Where the next kept packet goes: packets this code cannot translate are cut out whole, and
    // the ones after them move down over them.
    let mut write = 0;
    while read < total {
        let bounds = Bounds::at(buffer, read)?;
        let end = read + bounds.length;
        let packet = &mut buffer[read..read + bounds.content];
        let kind = packet[1];
        let count = packet[0] & 0x1F;
        let mut context = Context {
            forward,
            reverse,
            translation: &mut translation,
            unsure: &mut unsure,
            sender_reports: &mut sender_reports,
        };
        match kind {
            packet_type::SENDER_REPORT => context.sender_report(packet, count)?,
            packet_type::RECEIVER_REPORT => context.receiver_report(packet, count)?,
            packet_type::SOURCE_DESCRIPTION => context.source_description(packet, count)?,
            packet_type::BYE => context.goodbye(packet, count)?,
            packet_type::APP => context.application(packet)?,
            RTPFB if count == FORMAT_GENERIC_NACK => context.nack(packet)?,
            PSFB if count == FORMAT_PLI => context.picture_loss(packet)?,
            PSFB if count == FORMAT_FIR => context.full_intra_request(packet)?,
            PSFB if is_remb(count, packet) => context.bandwidth_estimate(packet)?,
            // RFC 3550 §7.2: a translator may omit what it cannot translate. Anything else (XR,
            // feedback of a format this code does not read, a type it has never heard of) names
            // SSRCs, or carries numbers, it would send untranslated. The packet is cut out whole
            // and the rest of the compound goes on: a packet that is not sent puts no untranslated
            // number on the wire, while withholding the whole compound would blind a peer that
            // carries an extended report or transport-wide feedback in every compound. Its
            // sender repeats it in the next one (§6.2). Any field of a packet that is kept still
            // withholds the whole compound when it cannot be translated with certainty.
            _ => {
                translation.withheld += 1;
                read = end;
                continue;
            }
        }
        if write != read {
            buffer.copy_within(read..end, write);
        }
        write += bounds.length;
        read = end;
    }
    if unsure {
        translation.length = 0;
        translation.changed = 0;
        translation.withheld = 1;
    } else {
        // Nothing left to send when every packet was cut out (length 0, counted per packet).
        translation.length = write;
    }
    Ok(translation)
}

fn read_word(packet: &[u8], at: usize) -> Result<u32, RtcpError> {
    let bytes = packet.get(at..at + 4).ok_or(RtcpError::TooShort)?;
    Ok(u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn write_word(packet: &mut [u8], at: usize, value: u32) -> Result<(), RtcpError> {
    packet
        .get_mut(at..at + 4)
        .ok_or(RtcpError::TooShort)?
        .copy_from_slice(&value.to_be_bytes());
    Ok(())
}

struct Context<'a, F, R> {
    forward: &'a F,
    reverse: &'a R,
    translation: &'a mut Translation,
    /// Set when a field cannot be translated with certainty: the whole compound is then withheld.
    unsure: &'a mut bool,
    /// How many Sender Reports of the compound have been read: which one the next is.
    sender_reports: &'a mut usize,
}

impl<F: StreamMap, R: StreamMap> Context<'_, F, R> {
    fn withhold(&mut self) {
        *self.unsure = true;
    }

    /// What the packet's reference to `ssrc` (a stream it reports on) comes to: the mapping to move
    /// it by, or `None` when it is relayed as it is. Anything that cannot be told withholds the
    /// compound, for every field that names the stream, because the fields of one compound are read
    /// together (RFC 3550 §7.2).
    fn reported(&mut self, ssrc: u32, needs_numbers: bool) -> Option<StreamMapping> {
        let reference = self.reverse.relayed_reference(ssrc);
        self.decide(reference, needs_numbers)
    }

    /// As [`Self::reported`], for the stream the packet's sender sends.
    fn sent(&mut self, ssrc: u32, needs_numbers: bool) -> Option<StreamMapping> {
        let reference = self.forward.source_reference(ssrc);
        self.decide(reference, needs_numbers)
    }

    /// `needs_numbers`: the field is a sequence number or timestamp, which a stream whose numbering
    /// is not fixed yet ([`Reference::Pending`]) cannot give; a field that is only the SSRC (an
    /// identity) is translated as usual for it.
    fn decide(&mut self, reference: Reference, needs_numbers: bool) -> Option<StreamMapping> {
        match reference {
            Reference::Mapped(mapping) => Some(mapping),
            Reference::Pending if needs_numbers => {
                self.withhold();
                None
            }
            Reference::Missing | Reference::Unsettled => {
                self.withhold();
                None
            }
            Reference::Conflict => {
                self.translation.conflicts = 1;
                self.withhold();
                None
            }
            Reference::Pending | Reference::Owned | Reference::Unknown => None,
        }
    }

    /// Move the word at `at` to the relayed SSRC of the stream the packet's sender sends.
    fn sender_ssrc(&mut self, packet: &mut [u8], at: usize) -> Result<(), RtcpError> {
        let ssrc = read_word(packet, at)?;
        if let Some(mapping) = self.sent(ssrc, false) {
            if mapping.relayed_ssrc != ssrc {
                write_word(packet, at, mapping.relayed_ssrc)?;
                self.translation.changed += 1;
            }
        }
        Ok(())
    }

    /// RFC 3550 §6.4.1 / §6.4.2: `count` reception report blocks from `start` in `packet`.
    fn report_blocks(
        &mut self,
        packet: &mut [u8],
        start: usize,
        count: u8,
    ) -> Result<(), RtcpError> {
        for index in 0..usize::from(count) {
            let at = start + index * BLOCK_LEN;
            let ssrc = read_word(packet, at)?;
            let Some(mapping) = self.reported(ssrc, true) else {
                continue;
            };
            write_word(packet, at, mapping.source_ssrc)?;
            // The extended highest sequence number received: the high 16 bits count the receiver's
            // cycles of the stream. The mapping's extended offset is anchored to where the two
            // numberings started (RFC 3550 §6.4.1, Appendix A.1), so subtracting it over all 32
            // bits returns the sender's cycle count along with its sequence number.
            let extended = read_word(packet, at + 8)?;
            write_word(
                packet,
                at + 8,
                extended.wrapping_sub(mapping.extended_sequence_offset),
            )?;
            self.translation.changed += 1;
        }
        Ok(())
    }

    /// RFC 3550 §6.4.1.
    fn sender_report(&mut self, packet: &mut [u8], count: u8) -> Result<(), RtcpError> {
        let ssrc = read_word(packet, 4)?;
        let ntp = (u64::from(read_word(packet, 8)?) << 32) | u64::from(read_word(packet, 12)?);
        let timestamp = read_word(packet, 16)?;
        let packets = read_word(packet, 20)?;
        let octets = read_word(packet, 24)?;
        // The RTP timestamp needs the numbering, so a stream that has none yet withholds it.
        let mapping = self.sent(ssrc, true);
        let occurrence = *self.sender_reports;
        *self.sender_reports += 1;
        match self
            .forward
            .sender_counts(occurrence, ssrc, ntp, timestamp, packets, octets)
        {
            Some((packets, octets)) => {
                write_word(packet, 20, packets)?;
                write_word(packet, 24, octets)?;
            }
            // The counts cannot be placed in an epoch: RFC 3550 §7.2.
            None => self.withhold(),
        }
        if let Some(mapping) = mapping {
            self.sender_ssrc(packet, 4)?;
            write_word(packet, 16, timestamp.wrapping_add(mapping.timestamp_offset))?;
            self.translation.changed += 1;
        }
        self.report_blocks(packet, 28, count)
    }

    /// RFC 3550 §6.4.2.
    fn receiver_report(&mut self, packet: &mut [u8], count: u8) -> Result<(), RtcpError> {
        self.sender_ssrc(packet, 4)?;
        self.report_blocks(packet, 8, count)
    }

    /// RFC 3550 §6.5: the chunk SSRCs, as [`check_packet`] walked them.
    fn source_description(&mut self, packet: &mut [u8], count: u8) -> Result<(), RtcpError> {
        let mut position = 4;
        for _ in 0..count {
            self.sender_ssrc(packet, position)?;
            position += 4;
            loop {
                let item = *packet.get(position).ok_or(RtcpError::TooShort)?;
                if item == 0 {
                    position = (position + 1 + 3) & !3;
                    break;
                }
                let length = *packet.get(position + 1).ok_or(RtcpError::TooShort)?;
                position += 2 + usize::from(length);
            }
        }
        Ok(())
    }

    /// RFC 3550 §6.6.
    fn goodbye(&mut self, packet: &mut [u8], count: u8) -> Result<(), RtcpError> {
        for index in 0..usize::from(count) {
            self.sender_ssrc(packet, 4 + index * 4)?;
        }
        Ok(())
    }

    /// RFC 3550 §6.7: an APP packet names the SSRC or CSRC of its sender, which is a stream of the
    /// flow that relays it; the name and the application data are the application's, and stay.
    fn application(&mut self, packet: &mut [u8]) -> Result<(), RtcpError> {
        self.sender_ssrc(packet, 4)
    }

    /// REMB (draft-alvestrand-rmcat-remb §2.2): the sender is the receiver that estimates, and the
    /// SSRCs after the bitrate are the streams the estimate is for, which are streams it receives
    /// (the media source SSRC of the header is unused, 0). An identity only, no number moves.
    fn bandwidth_estimate(&mut self, packet: &mut [u8]) -> Result<(), RtcpError> {
        self.sender_ssrc(packet, 4)?;
        let entries = usize::from(*packet.get(16).ok_or(RtcpError::TooShort)?);
        for index in 0..entries {
            let at = 20 + index * 4;
            let ssrc = read_word(packet, at)?;
            if let Some(mapping) = self.reported(ssrc, false) {
                write_word(packet, at, mapping.source_ssrc)?;
                self.translation.changed += usize::from(mapping.source_ssrc != ssrc);
            }
        }
        Ok(())
    }

    /// RFC 4585 §6.3.1: a Picture Loss Indication has no FCI. It names a stream, not a sequence
    /// number, so a stream with no numbering yet is translated as any other.
    fn picture_loss(&mut self, packet: &mut [u8]) -> Result<(), RtcpError> {
        let media = read_word(packet, 8)?;
        if let Some(mapping) = self.reported(media, false) {
            write_word(packet, 8, mapping.source_ssrc)?;
            self.translation.changed += 1;
        }
        self.sender_ssrc(packet, 4)
    }

    /// RFC 4585 §6.2.1: each FCI entry is a packet id and a bitmask of the 16 packets after it, so
    /// only the packet id is a sequence number to move back; the bitmask is relative to it.
    fn nack(&mut self, packet: &mut [u8]) -> Result<(), RtcpError> {
        let media = read_word(packet, 8)?;
        let mapping = self.reported(media, true);
        self.sender_ssrc(packet, 4)?;
        let Some(mapping) = mapping else {
            return Ok(());
        };
        write_word(packet, 8, mapping.source_ssrc)?;
        self.translation.changed += usize::from(mapping.source_ssrc != mapping.relayed_ssrc);
        let mut at = 12;
        while at + 4 <= packet.len() {
            let identifier = u16::from_be_bytes([packet[at], packet[at + 1]]);
            let moved = identifier.wrapping_sub(mapping.sequence_offset);
            packet[at..at + 2].copy_from_slice(&moved.to_be_bytes());
            at += 4;
            self.translation.changed += usize::from(mapping.sequence_offset != 0);
        }
        Ok(())
    }

    /// RFC 5104 §4.3.1: the FCI entries name the media sources the request is for, 8 octets each
    /// (§4.3.1.1: SSRC, command sequence number, reserved); the header's media source SSRC is 0 and
    /// stays.
    fn full_intra_request(&mut self, packet: &mut [u8]) -> Result<(), RtcpError> {
        self.sender_ssrc(packet, 4)?;
        let entries = (packet.len() - 12) / 8;
        for index in 0..entries {
            let at = 12 + index * 8;
            let ssrc = read_word(packet, at)?;
            if let Some(mapping) = self.reported(ssrc, false) {
                write_word(packet, at, mapping.source_ssrc)?;
                self.translation.changed += usize::from(mapping.source_ssrc != ssrc);
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// [`translate_compound`] for the tests that are about the fields: how many changed. Not for a
    /// compound something is cut from, whose length is the point.
    fn translate(
        buffer: &mut [u8],
        forward: &impl StreamMap,
        reverse: &impl StreamMap,
    ) -> Result<usize, RtcpError> {
        let translation = translate_compound(buffer, forward, reverse)?;
        assert!(
            translation.length == 0 || translation.length == buffer.len(),
            "a compound that came back shorter is read by its length"
        );
        Ok(translation.changed)
    }

    /// The sender's stream 0x1111_1111 relayed as 0x2222_2222, sequence + 0x0100, timestamp + 1000.
    const SENDER_STREAM: StreamMapping = StreamMapping {
        source_ssrc: 0x1111_1111,
        relayed_ssrc: 0x2222_2222,
        sequence_offset: 0x0100,
        extended_sequence_offset: 0x0100,
        timestamp_offset: 1000,
    };

    /// One stream, with the counts a restart carries over.
    struct OneStream {
        mapping: StreamMapping,
        counts_base: Cell<(u32, u32)>,
    }

    impl OneStream {
        fn new(mapping: StreamMapping) -> Self {
            Self {
                mapping,
                counts_base: Cell::new((0, 0)),
            }
        }
    }

    impl StreamMap for OneStream {
        fn by_source(&self, ssrc: u32) -> Option<StreamMapping> {
            (ssrc == self.mapping.source_ssrc).then_some(self.mapping)
        }

        fn by_relayed(&self, ssrc: u32) -> Option<StreamMapping> {
            (ssrc == self.mapping.relayed_ssrc).then_some(self.mapping)
        }

        fn sender_counts(
            &self,
            _occurrence: usize,
            _ssrc: u32,
            _ntp: u64,
            _rtp: u32,
            packets: u32,
            octets: u32,
        ) -> Option<(u32, u32)> {
            let (base_packets, base_octets) = self.counts_base.get();
            Some((
                packets.wrapping_add(base_packets),
                octets.wrapping_add(base_octets),
            ))
        }
    }

    /// The other direction's stream: the callee's 0x3333_3333 relayed to the caller as 0x4444_4444,
    /// sequence + 0x0005.
    const CALLEE_STREAM: StreamMapping = StreamMapping {
        source_ssrc: 0x3333_3333,
        relayed_ssrc: 0x4444_4444,
        sequence_offset: 0x0005,
        extended_sequence_offset: 0x0005,
        timestamp_offset: 77,
    };

    /// A sender report (RFC 3550 §6.4.1) from the sender, with one block about the callee's
    /// stream as the sender received it.
    const SENDER_REPORT: [u8; 52] = [
        0x81, 0xC8, 0x00, 0x0C, // V=2 RC=1 SR length 12
        0x11, 0x11, 0x11, 0x11, // sender SSRC
        0xE0, 0x00, 0x00, 0x00, 0x80, 0x00, 0x00, 0x00, // NTP timestamp
        0x00, 0x01, 0x00, 0x00, // RTP timestamp
        0x00, 0x00, 0x00, 0x64, // packet count 100
        0x00, 0x00, 0x3E, 0x80, // octet count 16000
        0x44, 0x44, 0x44, 0x44, // block: SSRC_n as relayed to the sender
        0x05, 0x00, 0x00, 0x02, // fraction lost 5, cumulative lost 2
        0x00, 0x00, 0x00, 0x2A, // extended highest sequence number 0x2A
        0x00, 0x00, 0x00, 0x09, // jitter
        0x12, 0x34, 0x56, 0x78, // LSR
        0x00, 0x01, 0x00, 0x00, // DLSR
    ];

    #[test]
    fn sender_report_moves_ssrc_and_rtp_timestamp_and_keeps_the_ntp_time() {
        let mut packet = SENDER_REPORT;
        let forward = OneStream::new(SENDER_STREAM);
        let reverse = OneStream::new(CALLEE_STREAM);
        let changed = translate(&mut packet, &forward, &reverse).expect("valid compound");
        assert_eq!(changed, 3, "sender SSRC, timestamp and the block");
        assert_eq!(packet[4..8], [0x22, 0x22, 0x22, 0x22], "relayed SSRC");
        assert_eq!(packet[8..16], SENDER_REPORT[8..16], "NTP timestamp");
        // 0x00010000 + 1000
        assert_eq!(packet[16..20], [0x00, 0x01, 0x03, 0xE8]);
        assert_eq!(packet[20..28], SENDER_REPORT[20..28], "counts as sent");
        assert_eq!(
            packet[28..32],
            [0x33, 0x33, 0x33, 0x33],
            "SSRC_n back to the callee's"
        );
        // 0x2A - 5
        assert_eq!(packet[36..40], [0x00, 0x00, 0x00, 0x25]);
        assert_eq!(packet[32..36], SENDER_REPORT[32..36], "loss untouched");
        assert_eq!(
            packet[40..52],
            SENDER_REPORT[40..52],
            "jitter, LSR, DLSR untouched"
        );
    }

    #[test]
    fn sender_counts_carried_over_a_restart_come_from_the_map() {
        let mut packet = SENDER_REPORT;
        let forward = OneStream::new(SENDER_STREAM);
        forward.counts_base.set((1000, 5000));
        translate(&mut packet, &forward, &()).expect("valid compound");
        assert_eq!(packet[20..24], 1100u32.to_be_bytes());
        assert_eq!(packet[24..28], 21_000u32.to_be_bytes());
    }

    /// A receiver report from the callee with two blocks: one about the sender's stream as relayed,
    /// one about a stream the relay does not renumber.
    const RECEIVER_REPORT: [u8; 56] = [
        0x82, 0xC9, 0x00, 0x0D, // V=2 RC=2 RR length 13
        0x33, 0x33, 0x33, 0x33, // reporter SSRC
        0x22, 0x22, 0x22, 0x22, // block 1: SSRC_n (the relayed stream)
        0x10, 0x00, 0x00, 0x01, // fraction lost 16, cumulative lost 1
        0x00, 0x01, 0x00, 0x05, // extended highest sequence number: cycle 1, 5
        0x00, 0x00, 0x00, 0x07, // jitter
        0xAA, 0xBB, 0xCC, 0xDD, // LSR
        0x00, 0x00, 0x80, 0x00, // DLSR
        0x99, 0x99, 0x99, 0x99, // block 2: SSRC_n of a stream nobody renumbers
        0x00, 0x00, 0x00, 0x00, // no loss
        0x00, 0x00, 0x12, 0x34, // extended highest sequence number
        0x00, 0x00, 0x00, 0x01, // jitter
        0x00, 0x00, 0x00, 0x00, // LSR
        0x00, 0x00, 0x00, 0x00, // DLSR
    ];

    #[test]
    fn receiver_report_blocks_return_to_the_senders_numbering_across_the_cycle_boundary() {
        let mut packet = RECEIVER_REPORT;
        // The RR travels callee -> caller: its sender is the callee's stream; its blocks are about
        // the caller's stream, relayed the other way.
        let forward = OneStream::new(CALLEE_STREAM);
        let reverse = OneStream::new(SENDER_STREAM);
        translate(&mut packet, &forward, &reverse).expect("valid compound");
        assert_eq!(
            packet[4..8],
            [0x44, 0x44, 0x44, 0x44],
            "reporter as relayed"
        );
        assert_eq!(
            packet[8..12],
            [0x11, 0x11, 0x11, 0x11],
            "block 1 SSRC_n back"
        );
        // cycle 1, sequence 5, minus 0x0100: borrows into the cycle count -> cycle 0, 0xFF05
        assert_eq!(packet[16..20], [0x00, 0x00, 0xFF, 0x05]);
        assert_eq!(packet[12..16], RECEIVER_REPORT[12..16], "loss untouched");
        assert_eq!(
            packet[20..32],
            RECEIVER_REPORT[20..32],
            "jitter, LSR, DLSR untouched"
        );
        assert_eq!(packet[32..56], RECEIVER_REPORT[32..56], "block 2 untouched");
    }

    /// SR + SDES (CNAME) + BYE, the compound of RFC 3550 §6.1.
    const SR_SDES_BYE: [u8; 56] = [
        0x80, 0xC8, 0x00, 0x06, // SR, no blocks
        0x11, 0x11, 0x11, 0x11, //
        0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02, // NTP
        0x00, 0x00, 0x10, 0x00, // RTP timestamp 4096
        0x00, 0x00, 0x00, 0x03, // packets
        0x00, 0x00, 0x01, 0x20, // octets
        0x81, 0xCA, 0x00, 0x04, // SDES, 1 chunk, 16 octets
        0x11, 0x11, 0x11, 0x11, // chunk SSRC
        0x01, 0x07, b'a', b'@', b'b', b'.', b'c', b'd', b'e', // CNAME "a@b.cde"
        0x00, 0x00, 0x00, // end of items, padded
        0x81, 0xCB, 0x00, 0x01, // BYE, 1 source
        0x11, 0x11, 0x11, 0x11,
    ];

    #[test]
    fn compound_sr_sdes_bye_has_the_same_ssrc_in_all_three() {
        let mut packet = SR_SDES_BYE;
        let forward = OneStream::new(SENDER_STREAM);
        translate(&mut packet, &forward, &()).expect("valid compound");
        assert_eq!(packet[4..8], [0x22; 4]);
        assert_eq!(packet[16..20], 5096u32.to_be_bytes());
        assert_eq!(packet[32..36], [0x22; 4], "SDES chunk SSRC");
        assert_eq!(packet[36..45], SR_SDES_BYE[36..45], "CNAME untouched");
        assert_eq!(packet[52..56], [0x22; 4], "BYE source");
    }

    /// A Generic NACK (RFC 4585 §6.2.1) from the callee for the sender's relayed stream: packet id
    /// 0xFFFE with bits for the next 16, so the run crosses the sequence wrap, and a second entry.
    const NACK: [u8; 20] = [
        0x81, 0xCD, 0x00, 0x04, // V=2 FMT=1 RTPFB length 4
        0x33, 0x33, 0x33, 0x33, // packet sender
        0x22, 0x22, 0x22, 0x22, // media source (relayed)
        0xFF, 0xFE, 0x80, 0x05, // PID 0xFFFE, BLP
        0x01, 0x10, 0x00, 0x00, // PID 0x0110, BLP
    ];

    #[test]
    fn nack_names_the_sequence_numbers_the_sender_sent() {
        let mut packet = NACK;
        let forward = OneStream::new(CALLEE_STREAM);
        let reverse = OneStream::new(SENDER_STREAM);
        translate(&mut packet, &forward, &reverse).expect("valid feedback");
        assert_eq!(packet[4..8], [0x44; 4]);
        assert_eq!(packet[8..12], [0x11; 4]);
        // 0xFFFE - 0x0100
        assert_eq!(
            packet[12..16],
            [0xFE, 0xFE, 0x80, 0x05],
            "BLP stays relative"
        );
        // 0x0110 - 0x0100 across no wrap
        assert_eq!(packet[16..20], [0x00, 0x10, 0x00, 0x00]);
    }

    #[test]
    fn nack_whose_ids_wrap_below_zero_wrap_in_sixteen_bits() {
        let mut packet = NACK;
        packet[12..14].copy_from_slice(&0x0003u16.to_be_bytes());
        let forward = OneStream::new(CALLEE_STREAM);
        let reverse = OneStream::new(SENDER_STREAM);
        translate(&mut packet, &forward, &reverse).expect("valid feedback");
        assert_eq!(packet[12..14], 0xFF03u16.to_be_bytes());
    }

    #[test]
    fn picture_loss_indication_names_the_senders_stream() {
        let mut packet = [
            0x81, 0xCE, 0x00, 0x02, // FMT=1 PSFB
            0x33, 0x33, 0x33, 0x33, //
            0x22, 0x22, 0x22, 0x22,
        ];
        let forward = OneStream::new(CALLEE_STREAM);
        let reverse = OneStream::new(SENDER_STREAM);
        translate(&mut packet, &forward, &reverse).expect("valid feedback");
        assert_eq!(packet[4..8], [0x44; 4]);
        assert_eq!(packet[8..12], [0x11; 4]);
    }

    #[test]
    fn full_intra_request_maps_the_fci_ssrc_and_leaves_the_zero_media_source() {
        let mut packet = [
            0x84, 0xCE, 0x00, 0x04, // FMT=4 PSFB
            0x33, 0x33, 0x33, 0x33, //
            0x00, 0x00, 0x00, 0x00, // media source SHALL be 0 (RFC 5104 §4.3.1.2)
            0x22, 0x22, 0x22, 0x22, 0x07, 0x00, 0x00, 0x00, // FCI: SSRC, command seq 7
        ];
        let forward = OneStream::new(CALLEE_STREAM);
        let reverse = OneStream::new(SENDER_STREAM);
        translate(&mut packet, &forward, &reverse).expect("valid feedback");
        assert_eq!(packet[4..8], [0x44; 4]);
        assert_eq!(packet[8..12], [0; 4]);
        assert_eq!(packet[12..16], [0x11; 4]);
        assert_eq!(packet[16], 0x07, "command sequence number untouched");
    }

    /// The caller's (callee's) receiver report, sender 0x3333_3333, no blocks.
    const EMPTY_RECEIVER_REPORT: [u8; 8] = [0x80, 0xC9, 0x00, 0x01, 0x33, 0x33, 0x33, 0x33];
    /// REMB from the callee about the sender's relayed stream.
    const REMB: [u8; 24] = [
        0x8F, 0xCE, 0x00, 0x05, // FMT=15 PSFB (application layer feedback)
        0x33, 0x33, 0x33, 0x33, 0x00, 0x00, 0x00, 0x00, //
        b'R', b'E', b'M', b'B', 0x01, 0x12, 0x34, 0x56, // one SSRC
        0x22, 0x22, 0x22, 0x22,
    ];
    /// An APP packet of the callee.
    const APP: [u8; 12] = [
        0x80, 0xCC, 0x00, 0x02, 0x33, 0x33, 0x33, 0x33, b'T', b'E', b'S', b'T',
    ];
    /// An extended report (RFC 3611): not something this code reads.
    const EXTENDED_REPORT: [u8; 8] = [0x80, 0xCF, 0x00, 0x01, 0x33, 0x33, 0x33, 0x33];

    #[test]
    fn remb_targets_and_app_sender_are_translated() {
        let forward = OneStream::new(CALLEE_STREAM);
        let reverse = OneStream::new(SENDER_STREAM);
        let mut compound = [EMPTY_RECEIVER_REPORT.as_slice(), &REMB, &APP].concat();
        let translation = translate_compound(&mut compound, &forward, &reverse).expect("valid");
        assert_eq!(translation.length, compound.len());
        assert_eq!(translation.withheld, 0);
        let mut expected = [EMPTY_RECEIVER_REPORT.as_slice(), &REMB, &APP].concat();
        // The receiver report's sender, the REMB's sender and the APP's sender are the callee's
        // relayed SSRC; the REMB's target is the sender's own again.
        for at in [4, 12, 8 + 24 + 4] {
            expected[at..at + 4].copy_from_slice(&0x4444_4444u32.to_be_bytes());
        }
        expected[8 + 20..8 + 24].copy_from_slice(&0x1111_1111u32.to_be_bytes());
        assert_eq!(compound, expected);
    }

    #[test]
    fn packets_this_code_cannot_translate_are_dropped_whole_and_counted() {
        let forward = OneStream::new(CALLEE_STREAM);
        let reverse = OneStream::new(SENDER_STREAM);
        // An XR, a packet type nobody has heard of and a feedback format this code does not read,
        // between packets that are translated: each is cut out whole, the rest moves up.
        let unknown = [0x80, 0xD0, 0x00, 0x01, 0x22, 0x22, 0x22, 0x22];
        let transport_feedback = [0x8F, 0xCD, 0x00, 0x02, 0x33, 0x33, 0x33, 0x33, 0, 0, 0, 0];
        let mut compound = [
            EMPTY_RECEIVER_REPORT.as_slice(),
            &EXTENDED_REPORT,
            &unknown,
            &transport_feedback,
            &APP,
        ]
        .concat();
        let translation = translate_compound(&mut compound, &forward, &reverse).expect("valid");
        assert_eq!(translation.withheld, 3, "each dropped packet is counted");
        assert_eq!(translation.length, 8 + 12);
        let mut expected = [EMPTY_RECEIVER_REPORT.as_slice(), &APP].concat();
        expected[4..8].copy_from_slice(&0x4444_4444u32.to_be_bytes());
        expected[12..16].copy_from_slice(&0x4444_4444u32.to_be_bytes());
        assert_eq!(compound[..translation.length], expected[..]);
    }

    #[test]
    fn each_packet_cut_out_is_counted_and_what_is_left_is_shorter_than_what_came() {
        let forward = OneStream::new(CALLEE_STREAM);
        let reverse = OneStream::new(SENDER_STREAM);
        // A receiver report and two extended reports: the report is what is left to send, and
        // each of the two cut out is counted.
        let mut compound = [
            EMPTY_RECEIVER_REPORT.as_slice(),
            &EXTENDED_REPORT,
            &EXTENDED_REPORT,
        ]
        .concat();
        let translation = translate_compound(&mut compound, &forward, &reverse).expect("valid");
        assert_eq!(
            translation.length, 8,
            "shorter than the 24 that came, and not nothing"
        );
        assert_eq!(translation.withheld, 2);
        assert_eq!(translation.changed, 1);
        assert_eq!(compound[4..8], 0x4444_4444u32.to_be_bytes());
        // What is left is a compound of its own (RFC 3550 §6.1).
        assert_eq!(validate(&compound[..translation.length]), Ok(()));
    }

    #[test]
    fn a_compound_with_nothing_left_after_the_drops_is_withheld() {
        let forward = OneStream::new(CALLEE_STREAM);
        let reverse = OneStream::new(SENDER_STREAM);
        let mut compound = EXTENDED_REPORT;
        let translation = translate_compound(&mut compound, &forward, &reverse).expect("valid");
        assert_eq!(translation.length, 0);
        assert_eq!(translation.withheld, 1);
    }

    #[test]
    fn a_remb_whose_list_overruns_the_packet_is_malformed() {
        let mut remb = REMB;
        remb[16] = 9;
        let forward = OneStream::new(CALLEE_STREAM);
        let reverse = OneStream::new(SENDER_STREAM);
        assert_eq!(
            translate_compound(&mut remb, &forward, &reverse),
            Err(RtcpError::BadLength)
        );
    }

    #[test]
    fn a_stream_the_relay_does_not_renumber_is_left_alone() {
        let mut packet = SENDER_REPORT;
        assert_eq!(translate(&mut packet, &(), &()), Ok(0));
        assert_eq!(packet, SENDER_REPORT);
    }

    #[test]
    fn truncated_and_garbage_input_is_refused_and_left_as_it_was() {
        let forward = OneStream::new(SENDER_STREAM);
        let reverse = OneStream::new(CALLEE_STREAM);
        for length in 0..SENDER_REPORT.len() {
            let mut packet = SENDER_REPORT[..length].to_vec();
            let before = packet.clone();
            let result = translate(&mut packet, &forward, &reverse);
            if length == 0 {
                assert_eq!(result, Ok(0), "an empty datagram has nothing to translate");
            } else {
                assert!(result.is_err(), "truncated at {length}");
            }
            assert_eq!(packet, before, "left as it arrived at {length}");
        }
        let mut wrong_version = SENDER_REPORT;
        wrong_version[0] = 0x41;
        assert_eq!(
            translate(&mut wrong_version, &forward, &reverse),
            Err(RtcpError::BadVersion(1))
        );
        // A valid first packet followed by a second whose length runs past the buffer: the first
        // is not rewritten either.
        let mut compound = SR_SDES_BYE;
        compound[30] = 0x7F;
        let before = compound;
        assert!(translate(&mut compound, &forward, &reverse).is_err());
        assert_eq!(compound, before);
        // A report count that claims more blocks than the packet holds.
        let mut greedy = SENDER_REPORT;
        greedy[0] = 0x83;
        assert_eq!(
            translate(&mut greedy, &forward, &reverse),
            Err(RtcpError::BadLength)
        );
    }

    #[test]
    fn sdes_item_that_overruns_its_packet_is_refused_unchanged() {
        let mut packet = [
            0x81, 0xCA, 0x00, 0x02, 0x11, 0x11, 0x11, 0x11, 0x01, 0xFF, 0x00, 0x00,
        ];
        let before = packet;
        let forward = OneStream::new(SENDER_STREAM);
        assert!(translate(&mut packet, &forward, &()).is_err());
        assert_eq!(packet, before);
    }

    /// The extended sequence number of the receiver's report names `ssrc` 0x2222_2222 as the sender's
    /// 0x1111_1111: `source` is the sender's first sequence number and `relayed` the one the stream
    /// carried when the relay took it over, both in cycle 0.
    fn continuation(source: u16, relayed: u16) -> StreamMapping {
        StreamMapping {
            sequence_offset: relayed.wrapping_sub(source),
            extended_sequence_offset: u32::from(relayed).wrapping_sub(u32::from(source)),
            ..SENDER_STREAM
        }
    }

    /// What the sender reads in the block of a receiver report whose block says `extended`.
    fn block_extended_after(mapping: StreamMapping, extended: u32) -> u32 {
        let mut packet = RECEIVER_REPORT;
        packet[16..20].copy_from_slice(&extended.to_be_bytes());
        let forward = OneStream::new(CALLEE_STREAM);
        let reverse = OneStream::new(mapping);
        translate(&mut packet, &forward, &reverse).expect("valid compound");
        u32::from_be_bytes([packet[16], packet[17], packet[18], packet[19]])
    }

    #[test]
    fn the_extended_sequence_returns_to_the_senders_cycle_when_the_offset_wraps_the_low_half() {
        // A hold continuation maps the sender's 50000 to the receiver's 1000, both in cycle 0; the
        // 16-bit offset is 16536, which as a 32-bit subtraction would borrow a whole cycle.
        let hold = continuation(50_000, 1_000);
        assert_eq!(hold.sequence_offset, 16_536);
        assert_eq!(block_extended_after(hold, 1_001), 50_001);
        assert_eq!(block_extended_after(hold, 1_000), 50_000);
        // The receiver's own wrap (cycle 1) maps to the sender's cycle after its wrap (65536 + 1001
        // is 115537 on the sender's count: 65536 + 50001).
        assert_eq!(block_extended_after(hold, 0x0001_03E9), 0x0001_C351);
        // The sender wrapped before the receiver did: the receiver at 16535 reads the sender at 65535,
        // and one more is the sender's cycle 1, sequence 0.
        assert_eq!(block_extended_after(hold, 16_535), 65_535);
        assert_eq!(block_extended_after(hold, 16_536), 65_536);
    }

    #[test]
    fn the_extended_sequence_returns_to_the_senders_cycle_when_the_relay_moved_it_forward() {
        // The receiver's numbering started higher than the sender's: 1000 became 50000.
        let hold = continuation(1_000, 50_000);
        assert_eq!(hold.sequence_offset, 49_000);
        assert_eq!(block_extended_after(hold, 50_001), 1_001);
        // The receiver wraps first (65535 -> 0, cycle 1): the sender is still in cycle 0.
        assert_eq!(block_extended_after(hold, 65_535), 16_535);
        assert_eq!(block_extended_after(hold, 0x0001_0000), 16_536);
        // A sender that starts near its wrap and a receiver that starts low.
        let near_wrap = continuation(65_000, 100);
        assert_eq!(block_extended_after(near_wrap, 150), 65_050);
        assert_eq!(block_extended_after(near_wrap, 100 + 536), 65_536);
    }

    #[test]
    fn nack_packet_ids_return_to_the_senders_sequence_when_the_offset_wraps_the_low_half() {
        let mut packet = NACK;
        packet[12..14].copy_from_slice(&1_001u16.to_be_bytes());
        let forward = OneStream::new(CALLEE_STREAM);
        let reverse = OneStream::new(continuation(50_000, 1_000));
        translate(&mut packet, &forward, &reverse).expect("valid feedback");
        assert_eq!(packet[12..14], 50_001u16.to_be_bytes());
        packet = NACK;
        packet[12..14].copy_from_slice(&50_001u16.to_be_bytes());
        let reverse = OneStream::new(continuation(1_000, 50_000));
        translate(&mut packet, &forward, &reverse).expect("valid feedback");
        assert_eq!(packet[12..14], 1_001u16.to_be_bytes());
    }

    #[test]
    fn a_padding_count_of_zero_is_refused() {
        // RFC 3550 §6.4.1: the padding count includes its own octet, so it is at least 1.
        let mut packet = [0xA0, 0xC9, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00];
        let before = packet;
        let forward = OneStream::new(CALLEE_STREAM);
        assert_eq!(
            translate(&mut packet, &forward, &()),
            Err(RtcpError::BadPadding)
        );
        assert_eq!(packet, before);
    }

    #[test]
    fn a_padding_count_longer_than_the_packet_is_refused() {
        let mut packet = [0xA0, 0xC9, 0x00, 0x01, 0x33, 0x33, 0x33, 0x05];
        assert_eq!(translate(&mut packet, &(), &()), Err(RtcpError::BadPadding));
    }

    #[test]
    fn padding_on_a_packet_that_is_not_the_last_is_refused() {
        // RFC 3550 §6.1: only the last packet of a compound is padded.
        let mut compound = [
            0xA0, 0xC9, 0x00, 0x01, 0x33, 0x33, 0x33, 0x04, // padded RR
            0x80, 0xC9, 0x00, 0x01, 0x33, 0x33, 0x33, 0x33, // RR
        ];
        assert_eq!(
            translate(&mut compound, &(), &()),
            Err(RtcpError::BadPadding)
        );
    }

    #[test]
    fn padding_is_not_content_and_a_report_block_cannot_hide_in_it() {
        // An RR claiming one block, whose 24 octets are the packet's last 24, the last 8 of which are
        // padding: the block is truncated, so the compound is refused. Without the padding bit the
        // same octets are a whole block.
        let mut block = vec![0x81, 0xC9, 0x00, 0x07, 0x33, 0x33, 0x33, 0x33];
        block.extend_from_slice(&[0x22, 0x22, 0x22, 0x22]);
        block.extend_from_slice(&[0u8; 12]);
        block.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 8]);
        let forward = OneStream::new(CALLEE_STREAM);
        let reverse = OneStream::new(SENDER_STREAM);
        let mut whole = block.clone();
        assert!(translate(&mut whole, &forward, &reverse).is_ok());
        let mut padded = block.clone();
        padded[0] |= 0x20;
        let before = padded.clone();
        assert_eq!(
            translate(&mut padded, &forward, &reverse),
            Err(RtcpError::BadLength)
        );
        assert_eq!(padded, before);
    }

    #[test]
    fn a_padded_packet_is_translated_and_its_padding_left_alone() {
        let mut packet = [
            0xA0, 0xC9, 0x00, 0x02, // RR, padded, no blocks
            0x33, 0x33, 0x33, 0x33, //
            0xAA, 0xBB, 0xCC, 0x04, // four octets of padding
        ];
        let forward = OneStream::new(CALLEE_STREAM);
        translate(&mut packet, &forward, &()).expect("valid compound");
        assert_eq!(packet[4..8], [0x44; 4]);
        assert_eq!(packet[8..12], [0xAA, 0xBB, 0xCC, 0x04]);
    }

    #[test]
    fn feedback_whose_fci_is_not_whole_entries_is_refused_unchanged() {
        let forward = OneStream::new(CALLEE_STREAM);
        let reverse = OneStream::new(SENDER_STREAM);
        let header = |format: u8, kind: u8, words: u8| {
            vec![
                0x80 | format,
                kind,
                0x00,
                words,
                0x33,
                0x33,
                0x33,
                0x33,
                0x22,
                0x22,
                0x22,
                0x22,
            ]
        };
        // A FIR with half an entry (RFC 5104 §4.3.1.1: 8 octets each), none, and one and a half.
        for extra in [4usize, 0, 12] {
            let mut packet = header(4, 206, (2 + extra / 4) as u8);
            packet.extend(std::iter::repeat_n(0x07, extra));
            let before = packet.clone();
            assert_eq!(
                translate(&mut packet, &forward, &reverse),
                Err(RtcpError::BadLength),
                "FIR with {extra} octets of FCI"
            );
            assert_eq!(packet, before);
        }
        // A FIR of one whole entry is fine.
        let mut whole = header(4, 206, 4);
        whole.extend_from_slice(&[0x22, 0x22, 0x22, 0x22, 0x07, 0x00, 0x00, 0x00]);
        assert!(translate(&mut whole, &forward, &reverse).is_ok());
        // A Generic NACK with no entry (RFC 4585 §6.2.1: at least one).
        let mut nack = header(1, 205, 2);
        assert_eq!(
            translate(&mut nack, &forward, &reverse),
            Err(RtcpError::BadLength)
        );
        // A NACK whose padding count is not a whole word.
        let mut padded = header(1, 205, 4);
        padded[0] |= 0x20;
        padded.extend_from_slice(&[0x00, 0x10, 0x00, 0x01, 0x00, 0x00, 0x00, 0x02]);
        assert_eq!(
            translate(&mut padded, &forward, &reverse),
            Err(RtcpError::BadPadding)
        );
        // A PLI carries no FCI (RFC 4585 §6.3.1).
        let mut pli = header(1, 206, 3);
        pli.extend_from_slice(&[0, 0, 0, 0]);
        assert_eq!(
            translate(&mut pli, &forward, &reverse),
            Err(RtcpError::BadLength)
        );
    }

    /// A map that knows a stream will be renumbered, not yet how.
    struct Awaiting(u32);

    impl StreamMap for Awaiting {
        fn by_source(&self, _ssrc: u32) -> Option<StreamMapping> {
            None
        }

        fn by_relayed(&self, _ssrc: u32) -> Option<StreamMapping> {
            None
        }

        fn pending(&self, ssrc: u32) -> bool {
            ssrc == self.0
        }
    }

    /// A map of a flow that renames every SSRC it carries and carries only `0x2222_2222`.
    struct Masking;

    impl StreamMap for Masking {
        fn by_source(&self, _ssrc: u32) -> Option<StreamMapping> {
            None
        }

        fn by_relayed(&self, _ssrc: u32) -> Option<StreamMapping> {
            None
        }

        fn relayed_reference(&self, ssrc: u32) -> Reference {
            if ssrc == 0x2222_2222 {
                Reference::Owned
            } else {
                Reference::Missing
            }
        }
    }

    /// A map that once carried `0x1111_1111` and gave its mapping up: it cannot say what the receiver
    /// knows it as.
    struct Forgetful;

    impl StreamMap for Forgetful {
        fn by_source(&self, _ssrc: u32) -> Option<StreamMapping> {
            None
        }

        fn by_relayed(&self, _ssrc: u32) -> Option<StreamMapping> {
            None
        }

        fn source_reference(&self, ssrc: u32) -> Reference {
            if ssrc == 0x1111_1111 {
                Reference::Missing
            } else {
                Reference::Unknown
            }
        }
    }

    #[test]
    fn a_sender_report_of_a_pending_stream_withholds_the_whole_compound() {
        // SR + SDES + BYE of a stream whose numbering is not known: no RTP timestamp can be given,
        // so nothing of the compound is sent: no Receiver Report in its place, no half compound.
        let mut compound = Vec::new();
        compound.extend_from_slice(&SENDER_REPORT);
        compound.extend_from_slice(&SR_SDES_BYE[28..]);
        compound[0] = 0x81;
        let forward = Awaiting(0x1111_1111);
        let reverse = OneStream::new(CALLEE_STREAM);
        let translation =
            translate_compound(&mut compound, &forward, &reverse).expect("valid compound");
        assert_eq!(
            (
                translation.length,
                translation.withheld,
                translation.changed
            ),
            (0, 1, 0)
        );
    }

    #[test]
    fn a_block_about_a_pending_stream_withholds_the_whole_compound() {
        let mut packet = RECEIVER_REPORT;
        let translation = translate_compound(
            &mut packet,
            &OneStream::new(CALLEE_STREAM),
            &Awaiting(0x2222_2222),
        )
        .expect("valid compound");
        assert_eq!((translation.withheld, translation.length), (1, 0));
    }

    #[test]
    fn feedback_that_needs_no_sequence_number_is_translated_for_a_pending_stream() {
        // A PLI names the stream, not a packet: translated as usual, the SSRC being the sender's.
        let mut compound = vec![
            0x81, 0xCE, 0x00, 0x02, 0x33, 0x33, 0x33, 0x33, 0x22, 0x22, 0x22, 0x22, // PLI
            0x81, 0xCB, 0x00, 0x01, 0x33, 0x33, 0x33, 0x33, // BYE
        ];
        let forward = OneStream::new(CALLEE_STREAM);
        let reverse = Awaiting(0x2222_2222);
        let translation =
            translate_compound(&mut compound, &forward, &reverse).expect("valid compound");
        assert_eq!((translation.withheld, translation.length), (0, 20));
        assert_eq!(compound[4..8], [0x44; 4], "the PLI's sender is relayed");
        assert_eq!(compound[8..12], [0x22; 4], "its target is not renamed");
        assert_eq!(compound[16..20], [0x44; 4]);
        // A NACK names packets nobody can identify yet: the whole compound is withheld, once, however
        // many fields of it are unsure.
        let mut compound = vec![
            0x81, 0xCD, 0x00, 0x03, 0x33, 0x33, 0x33, 0x33, 0x22, 0x22, 0x22, 0x22, 0x00, 0x10,
            0x00, 0x00, // NACK
            0x81, 0xCD, 0x00, 0x03, 0x33, 0x33, 0x33, 0x33, 0x22, 0x22, 0x22, 0x22, 0x00, 0x11,
            0x00, 0x00, // NACK
        ];
        let translation =
            translate_compound(&mut compound, &forward, &reverse).expect("valid compound");
        assert_eq!((translation.withheld, translation.length), (1, 0));
    }

    #[test]
    fn a_reference_a_masking_map_does_not_know_withholds_the_whole_compound() {
        // Blocks about 0x2222_2222 (carried) and 0x9999_9999 (not): the second would name an SSRC
        // the receiver never saw under that name, so nothing is sent.
        let mut packet = RECEIVER_REPORT;
        let translation = translate_compound(&mut packet, &(), &Masking).expect("valid");
        assert_eq!((translation.withheld, translation.length), (1, 0));
        // A PLI and a FIR for a stream that is not carried: one withholding, not two.
        let mut compound = vec![
            0x81, 0xCE, 0x00, 0x02, 0x33, 0x33, 0x33, 0x33, 0x99, 0x99, 0x99, 0x99, // PLI
            0x84, 0xCE, 0x00, 0x06, 0x33, 0x33, 0x33, 0x33, 0, 0, 0, 0, // FIR header
            0x99, 0x99, 0x99, 0x99, 0x01, 0, 0, 0, // entry: missing
            0x22, 0x22, 0x22, 0x22, 0x02, 0, 0, 0, // entry: carried
        ];
        let translation = translate_compound(&mut compound, &(), &Masking).expect("valid");
        assert_eq!((translation.withheld, translation.length), (1, 0));
    }

    #[test]
    fn two_maps_that_disagree_on_an_ssrc_withhold_the_compound_and_say_so() {
        let one = OneStream::new(SENDER_STREAM);
        let other = OneStream::new(StreamMapping {
            sequence_offset: 7,
            extended_sequence_offset: 7,
            ..SENDER_STREAM
        });
        let mut packet = RECEIVER_REPORT;
        let translation = translate_compound(&mut packet, &(), &(one, other)).expect("valid");
        assert_eq!(
            (
                translation.conflicts,
                translation.withheld,
                translation.length
            ),
            (1, 1, 0)
        );
        // Two maps that agree are not a conflict.
        let mut packet = RECEIVER_REPORT;
        let one = OneStream::new(SENDER_STREAM);
        let same = OneStream::new(SENDER_STREAM);
        let translation = translate_compound(&mut packet, &(), &(one, same)).expect("valid");
        assert_eq!((translation.conflicts, translation.withheld), (0, 0));
    }

    #[test]
    fn a_mapping_against_an_owned_or_pending_claim_is_a_conflict() {
        let mapped = Reference::Mapped(SENDER_STREAM);
        assert_eq!(combine(mapped, Reference::Owned), Reference::Conflict);
        assert_eq!(combine(Reference::Owned, mapped), Reference::Conflict);
        assert_eq!(combine(mapped, Reference::Pending), Reference::Conflict);
        assert_eq!(combine(Reference::Pending, mapped), Reference::Conflict);
        // A map that does not know the stream, or lost it, does not contradict the one that does.
        assert_eq!(combine(mapped, Reference::Unknown), mapped);
        assert_eq!(combine(Reference::Missing, mapped), mapped);
        assert_eq!(
            combine(Reference::Owned, Reference::Pending),
            Reference::Pending
        );
    }

    #[test]
    fn the_identity_of_a_source_whose_mapping_was_given_up_withholds_the_whole_compound() {
        // A BYE of the forgotten source behind a report of another: nothing is sent, the report
        // included (no half compound).
        let mut compound = vec![0x80, 0xC9, 0x00, 0x01, 0x33, 0x33, 0x33, 0x33];
        compound.extend_from_slice(&[0x81, 0xCB, 0x00, 0x01, 0x11, 0x11, 0x11, 0x11]);
        let translation =
            translate_compound(&mut compound, &Forgetful, &()).expect("valid compound");
        assert_eq!((translation.length, translation.withheld), (0, 1));
        // An SDES chunk of the forgotten source next to one of another: the CNAME of the other is
        // not delivered alone either.
        let mut compound = vec![0x80, 0xC9, 0x00, 0x01, 0x33, 0x33, 0x33, 0x33];
        compound.extend_from_slice(&[0x82, 0xCA, 0x00, 0x04]);
        compound.extend_from_slice(&[0x33, 0x33, 0x33, 0x33, 0x01, 0x01, b'a', 0x00]);
        compound.extend_from_slice(&[0x11, 0x11, 0x11, 0x11, 0x01, 0x01, b'b', 0x00]);
        let translation =
            translate_compound(&mut compound, &Forgetful, &()).expect("valid compound");
        assert_eq!((translation.length, translation.withheld), (0, 1));
        // A report of the forgotten source behind a report of another.
        let mut compound = vec![0x80, 0xC9, 0x00, 0x01, 0x33, 0x33, 0x33, 0x33];
        compound.extend_from_slice(&[0x80, 0xC9, 0x00, 0x01, 0x11, 0x11, 0x11, 0x11]);
        let translation =
            translate_compound(&mut compound, &Forgetful, &()).expect("valid compound");
        assert_eq!((translation.length, translation.withheld), (0, 1));
    }

    /// A map that cannot settle the sequence cycle of `0x1111_1111`, relayed as `0x2222_2222`.
    struct Unsettled;

    impl StreamMap for Unsettled {
        fn by_source(&self, _ssrc: u32) -> Option<StreamMapping> {
            None
        }

        fn by_relayed(&self, _ssrc: u32) -> Option<StreamMapping> {
            None
        }

        fn source_reference(&self, ssrc: u32) -> Reference {
            if ssrc == 0x1111_1111 {
                Reference::Unsettled
            } else {
                Reference::Unknown
            }
        }

        fn relayed_reference(&self, ssrc: u32) -> Reference {
            if ssrc == 0x2222_2222 {
                Reference::Unsettled
            } else {
                Reference::Unknown
            }
        }
    }

    #[test]
    fn a_stream_whose_cycle_is_unsettled_withholds_the_compound_for_every_field_naming_it() {
        // Its identity (a BYE), a block about it and a PLI for it: none goes on with its SSRC
        // untouched, since the mapping that would rename it is the one that is not certain.
        let mut bye = vec![0x81, 0xCB, 0x00, 0x01, 0x11, 0x11, 0x11, 0x11];
        let translation = translate_compound(&mut bye, &Unsettled, &()).expect("valid");
        assert_eq!((translation.length, translation.withheld), (0, 1));
        let mut report = RECEIVER_REPORT;
        let translation = translate_compound(&mut report, &(), &Unsettled).expect("valid");
        assert_eq!((translation.length, translation.withheld), (0, 1));
        let mut pli = vec![
            0x81, 0xCE, 0x00, 0x02, 0x33, 0x33, 0x33, 0x33, 0x22, 0x22, 0x22, 0x22,
        ];
        let translation = translate_compound(&mut pli, &(), &Unsettled).expect("valid");
        assert_eq!((translation.length, translation.withheld), (0, 1));
    }

    #[test]
    fn a_padding_count_that_is_not_a_multiple_of_four_is_refused() {
        // RFC 3550 §6.4.1: 12 octets, an RR with no blocks (8) and 4 left for padding, of which the
        // count says 1.
        let mut packet = [
            0xA0, 0xC9, 0x00, 0x02, 0x33, 0x33, 0x33, 0x33, 0x00, 0x00, 0x00, 0x01,
        ];
        assert_eq!(translate(&mut packet, &(), &()), Err(RtcpError::BadPadding));
    }

    #[test]
    fn each_ssrc_of_a_compound_is_mapped_by_the_map_that_knows_its_stream() {
        // An audio stream and a video stream, relayed by two flows, in one report.
        let video = StreamMapping {
            source_ssrc: 0x5555_5555,
            relayed_ssrc: 0x6666_6666,
            sequence_offset: 0x0010,
            extended_sequence_offset: 0x0010,
            timestamp_offset: 0,
        };
        let mut packet = vec![0x82, 0xC9, 0x00, 0x0D, 0x33, 0x33, 0x33, 0x33];
        for (ssrc, extended) in [(0x2222_2222u32, 0x0000_0105u32), (0x6666_6666, 0x0000_0020)] {
            packet.extend_from_slice(&ssrc.to_be_bytes());
            packet.extend_from_slice(&[0, 0, 0, 0]);
            packet.extend_from_slice(&extended.to_be_bytes());
            packet.extend_from_slice(&[0u8; 12]);
        }
        let reverse = (OneStream::new(SENDER_STREAM), OneStream::new(video));
        let forward = OneStream::new(CALLEE_STREAM);
        translate(&mut packet, &forward, &reverse).expect("valid compound");
        assert_eq!(packet[8..12], [0x11; 4]);
        assert_eq!(packet[16..20], 5u32.to_be_bytes());
        assert_eq!(packet[32..36], [0x55; 4]);
        assert_eq!(packet[40..44], 0x10u32.to_be_bytes());
    }

    mod properties {
        use super::*;
        use proptest::prelude::*;

        proptest! {
            #[test]
            fn arbitrary_bytes_never_panic(bytes in proptest::collection::vec(any::<u8>(), 0..256)) {
                let forward = OneStream::new(SENDER_STREAM);
                let reverse = OneStream::new(CALLEE_STREAM);
                let mut buffer = bytes.clone();
                let result = translate(&mut buffer, &forward, &reverse);
                if result.is_err() {
                    prop_assert_eq!(buffer, bytes);
                }
            }

            /// Translating with a map and then with the map reversed gives back every field the
            /// translator touches.
            #[test]
            fn translating_then_translating_back_is_the_identity(
                source in any::<u32>(),
                relayed in any::<u32>(),
                extended_sequence_offset in any::<u32>(),
                timestamp_offset in any::<u32>(),
                reported in any::<u32>(),
                extended in any::<u32>(),
                timestamp in any::<u32>(),
                identifier in any::<u16>(),
            ) {
                prop_assume!(source != relayed && reported != source && reported != relayed);
                let there = StreamMapping {
                    source_ssrc: source,
                    relayed_ssrc: relayed,
                    sequence_offset: extended_sequence_offset as u16,
                    extended_sequence_offset,
                    timestamp_offset,
                };
                let back = StreamMapping {
                    source_ssrc: relayed,
                    relayed_ssrc: source,
                    sequence_offset: (extended_sequence_offset as u16).wrapping_neg(),
                    extended_sequence_offset: extended_sequence_offset.wrapping_neg(),
                    timestamp_offset: timestamp_offset.wrapping_neg(),
                };
                // The report blocks and the NACK name the *reverse* stream, mapped by `there` read
                // backwards, and back again by `back` read backwards.
                let mut sender_report = SENDER_REPORT;
                sender_report[4..8].copy_from_slice(&source.to_be_bytes());
                sender_report[16..20].copy_from_slice(&timestamp.to_be_bytes());
                sender_report[28..32].copy_from_slice(&relayed.to_be_bytes());
                sender_report[36..40].copy_from_slice(&extended.to_be_bytes());
                let original = sender_report;
                let go = OneStream::new(there);
                let come = OneStream::new(back);
                translate(&mut sender_report, &go, &go).expect("valid");
                translate(&mut sender_report, &come, &come).expect("valid");
                prop_assert_eq!(&sender_report[4..8], &original[4..8]);
                prop_assert_eq!(&sender_report[16..20], &original[16..20]);
                prop_assert_eq!(&sender_report[28..32], &original[28..32]);
                // The extended highest sequence number returns whole, cycle count included.
                prop_assert_eq!(&sender_report[36..40], &original[36..40]);

                let mut nack = NACK;
                nack[4..8].copy_from_slice(&source.to_be_bytes());
                nack[8..12].copy_from_slice(&relayed.to_be_bytes());
                nack[12..14].copy_from_slice(&identifier.to_be_bytes());
                let original = nack;
                translate(&mut nack, &go, &go).expect("valid");
                translate(&mut nack, &come, &come).expect("valid");
                prop_assert_eq!(nack, original);
            }
        }
    }
}
