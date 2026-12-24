//! UDPTL, the UDP transport of T.38 IFP packets (ITU-T T.38 (11/2015) clause 9.1 and Annex A).
//!
//! ```text
//! UDPTLPacket ::= SEQUENCE {
//!     seq-number          INTEGER (0..65535),
//!     primary-ifp-packet  TYPE-IDENTIFIER.&Type(IFPPacket),
//!     error-recovery CHOICE {
//!         secondary-ifp-packets SEQUENCE OF TYPE-IDENTIFIER.&Type(IFPPacket),
//!         fec-info SEQUENCE { fec-npackets INTEGER, fec-data SEQUENCE OF OCTET STRING } } }
//! ```
//!
//! The IFP packets are open types (X.691 §11.2): length-prefixed complete encodings. This module never
//! decodes them; it hands their octets to [`crate::IfpPacket::decode`], so the UDPTL layer is the same
//! for both T.38 syntaxes.
//!
//! # Error recovery
//!
//! - **Redundancy** (§9.1.4.1) is implemented both ways. [`UdptlReceiver`] delivers IFP packets in
//!   sequence order, filling a gap from the secondaries of the packet that reveals it, and
//!   [`UdptlSender`] repeats its most recent primaries within the peer's `T38FaxMaxDatagram`.
//! - **Parity FEC** (Annex C) is decoded structurally (a datagram carrying it still yields its
//!   primary) but not used for recovery. Annex C is internally inconsistent about the FEC length
//!   ("the largest message length ... plus 2 octets", C.2.1) and the span of a single FEC message
//!   (`[Seq - 1]` to `[Seq - (n + 1)]`, which is n + 1 packets for `fec-npackets` n, C.2.2), so there is
//!   no reading of the text alone that is known to interoperate. That is acceptable because FEC is
//!   optional to receive (§9.1.3: "The support of parity FEC is optional") and an answerer that does
//!   not support an offered `T38FaxUdpEC` mode "shall return a different value" (§D.2.3): we answer
//!   `t38UDPRedundancy`, after which the peer may send only redundancy (Table D.2).

use crate::error::FaxCodecError;
use crate::per::{BitReader, BitWriter, MAX_UNFRAGMENTED_LENGTH};

/// The `error-recovery` part of a decoded UDPTL datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ErrorRecovery<'a> {
    /// `secondary-ifp-packets`: earlier primaries, newest first (sequence `seq - 1`, `seq - 2`, ...).
    Redundancy(OctetStrings<'a>),
    /// `fec-info`.
    Fec {
        /// `fec-npackets`.
        packets: u32,
        /// `fec-data`, one octet string per FEC message.
        data: OctetStrings<'a>,
    },
}

/// A validated run of length-prefixed octet strings inside a datagram, yielded in wire order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OctetStrings<'a> {
    bytes: &'a [u8],
    /// Bit position of the next length determinant.
    position: usize,
    remaining: usize,
}

impl<'a> OctetStrings<'a> {
    /// The element at `index`, or `None` past the end.
    #[must_use]
    pub fn get(&self, index: usize) -> Option<&'a [u8]> {
        let mut copy = *self;
        copy.nth(index)
    }
}

impl<'a> Iterator for OctetStrings<'a> {
    type Item = &'a [u8];

    fn next(&mut self) -> Option<Self::Item> {
        if self.remaining == 0 {
            return None;
        }
        let mut reader = BitReader::at(self.bytes, self.position);
        // Validated by `UdptlPacket::decode`; stop rather than panic if that ever changed.
        let octets = reader.length_prefixed().ok()?;
        self.position = reader.position();
        self.remaining -= 1;
        Some(octets)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl ExactSizeIterator for OctetStrings<'_> {}

/// A decoded UDPTL datagram, borrowing from it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdptlPacket<'a> {
    /// `seq-number`.
    pub sequence: u16,
    /// The primary IFP packet's encoding.
    pub primary: &'a [u8],
    /// `error-recovery`.
    pub recovery: ErrorRecovery<'a>,
}

impl<'a> UdptlPacket<'a> {
    /// Decode one UDPTL datagram (the whole UDP payload).
    ///
    /// # Errors
    /// Truncation, an empty IFP open type, a fragmented length, a `fec-npackets` that is not a usable
    /// count, non-zero padding or trailing octets (see [`FaxCodecError`]).
    pub fn decode(datagram: &'a [u8]) -> Result<Self, FaxCodecError> {
        let mut reader = BitReader::new(datagram);
        // X.691 §11.5.7.3: INTEGER (0..65535) has range 64K, a two-octet aligned field.
        let sequence = reader.two_octets()?;
        let primary = open_type(&mut reader)?;
        // X.691 §23: a two-alternative CHOICE, a one-bit index.
        let recovery = if reader.bit()? {
            let packets = fec_packet_count(&mut reader)?;
            let data = octet_strings(&mut reader, datagram, false)?;
            ErrorRecovery::Fec { packets, data }
        } else {
            ErrorRecovery::Redundancy(octet_strings(&mut reader, datagram, true)?)
        };
        reader.finish()?;
        Ok(Self {
            sequence,
            primary,
            recovery,
        })
    }

    /// Encode a datagram carrying `primary` and `secondaries` (newest first), appending to `out`.
    /// An empty `secondaries` is the `t38UDPNoEC` form: redundancy with no secondary packets.
    ///
    /// On error nothing is appended.
    ///
    /// # Errors
    /// [`FaxCodecError::EmptyOpenType`] for an empty IFP encoding, and
    /// [`FaxCodecError::TooManyElements`] for a length beyond 16383.
    pub fn encode_redundancy<'b, I>(
        sequence: u16,
        primary: &[u8],
        secondaries: I,
        out: &mut Vec<u8>,
    ) -> Result<(), FaxCodecError>
    where
        I: ExactSizeIterator<Item = &'b [u8]>,
    {
        let start = out.len();
        let result = write_redundancy(sequence, primary, secondaries, out, start);
        if result.is_err() {
            out.truncate(start);
        }
        result
    }
}

fn write_redundancy<'b, I>(
    sequence: u16,
    primary: &[u8],
    secondaries: I,
    out: &mut Vec<u8>,
    start: usize,
) -> Result<(), FaxCodecError>
where
    I: ExactSizeIterator<Item = &'b [u8]>,
{
    let mut writer = BitWriter::new(out);
    writer.two_octets(sequence);
    write_open_type(&mut writer, primary)?;
    writer.bit(false);
    writer.length(secondaries.len())?;
    for secondary in secondaries {
        write_open_type(&mut writer, secondary)?;
    }
    writer.finish(start);
    Ok(())
}

fn open_type<'a>(reader: &mut BitReader<'a>) -> Result<&'a [u8], FaxCodecError> {
    let octets = reader.length_prefixed()?;
    if octets.is_empty() {
        return Err(FaxCodecError::EmptyOpenType);
    }
    Ok(octets)
}

fn write_open_type(writer: &mut BitWriter<'_>, octets: &[u8]) -> Result<(), FaxCodecError> {
    if octets.is_empty() {
        return Err(FaxCodecError::EmptyOpenType);
    }
    writer.length_prefixed(octets)
}

/// A SEQUENCE OF open types (`secondary-ifp-packets`) or of OCTET STRING (`fec-data`), validated
/// and recorded for lazy iteration. Open types may not be empty; FEC octet strings may.
fn octet_strings<'a>(
    reader: &mut BitReader<'a>,
    datagram: &'a [u8],
    open_types: bool,
) -> Result<OctetStrings<'a>, FaxCodecError> {
    let count = reader.length()?;
    let position = reader.position();
    for _ in 0..count {
        if open_types {
            open_type(reader)?;
        } else {
            reader.length_prefixed()?;
        }
    }
    Ok(OctetStrings {
        bytes: datagram,
        position,
        remaining: count,
    })
}

/// `fec-npackets INTEGER`: unconstrained, so a length determinant and a minimum-octet 2's-complement
/// integer (X.691 §11.8, §11.9). Only a positive count of at most 32 bits is usable.
fn fec_packet_count(reader: &mut BitReader<'_>) -> Result<u32, FaxCodecError> {
    let octets = reader.length_prefixed()?;
    if octets.is_empty() || octets.len() > 5 || octets[0] & 0x80 != 0 {
        return Err(FaxCodecError::InvalidFecCount);
    }
    let value = octets
        .iter()
        .fold(0u64, |value, octet| (value << 8) | u64::from(*octet));
    match u32::try_from(value) {
        Ok(count) if count > 0 => Ok(count),
        _ => Err(FaxCodecError::InvalidFecCount),
    }
}

/// What one datagram did to the receive stream.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Reception {
    /// IFP packets delivered, the primary and any recovered ones.
    pub delivered: u32,
    /// Of those, recovered from secondaries.
    pub recovered: u32,
    /// Sequence numbers skipped that no secondary covered: lost for good.
    pub lost: u32,
    /// The datagram was a duplicate or arrived after its sequence was already delivered or given up,
    /// and delivered nothing.
    pub late: bool,
}

/// Turns a stream of UDPTL datagrams into IFP packets in sequence order (T.38 §9.1.2.1, §9.1.4.1).
///
/// T.30 over T.38 is sequence-sensitive (an HDLC frame split over several IFP packets, a TCF or page
/// in many), so packets are delivered strictly in order: a datagram ahead of the expected sequence
/// first delivers what its secondaries recover of the gap, oldest first, and counts the rest as lost;
/// a datagram behind it is late and delivers nothing (its content was either delivered from a later
/// datagram's secondaries or is past being useful). Sequence comparison is serial (RFC 1982 style,
/// half the 16-bit space ahead), so the counter's wrap is seamless.
#[derive(Debug, Clone, Default)]
pub struct UdptlReceiver {
    /// The next sequence number to deliver.
    expected: u16,
    /// Whether any datagram has been accepted.
    started: bool,
}

impl UdptlReceiver {
    /// A receiver expecting sequence 0, the first primary's number (T.38 §9.1.2.1), so packets lost
    /// at the very start of the stream are still recovered from redundancy.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The next sequence number the receiver will deliver.
    #[must_use]
    pub fn expected(&self) -> u16 {
        self.expected
    }

    /// Accept one decoded datagram, calling `deliver(sequence, ifp_encoding)` for each IFP packet it
    /// makes deliverable, in sequence order.
    pub fn receive<'a>(
        &mut self,
        packet: &UdptlPacket<'a>,
        mut deliver: impl FnMut(u16, &'a [u8]),
    ) -> Reception {
        let mut ahead = packet.sequence.wrapping_sub(self.expected) as i16;
        if !self.started {
            self.started = true;
            // A stream that does not start near 0 (a peer that ignored §9.1.2.1) is joined where it
            // is, rather than discarded as half a sequence space late.
            if ahead < 0 {
                self.expected = packet.sequence;
                ahead = 0;
            }
        }
        if ahead < 0 {
            return Reception {
                late: true,
                ..Reception::default()
            };
        }
        // `ahead` is 0..=32767 here.
        let gap = ahead as u16;
        let secondaries = match packet.recovery {
            ErrorRecovery::Redundancy(secondaries) => Some(secondaries),
            ErrorRecovery::Fec { .. } => None,
        };
        // At most `gap`, so it fits u16.
        let covered =
            secondaries.map_or(0, |secondaries| secondaries.len().min(usize::from(gap))) as u16;
        let mut reception = Reception {
            lost: u32::from(gap - covered),
            ..Reception::default()
        };
        if let Some(secondaries) = secondaries {
            // Secondary k carries sequence `seq - 1 - k`; deliver the covered ones oldest first.
            for index in (0..covered).rev() {
                if let Some(ifp) = secondaries.get(usize::from(index)) {
                    deliver(packet.sequence.wrapping_sub(index + 1), ifp);
                    reception.recovered += 1;
                    reception.delivered += 1;
                }
            }
        }
        deliver(packet.sequence, packet.primary);
        reception.delivered += 1;
        self.expected = packet.sequence.wrapping_add(1);
        reception
    }
}

/// Builds the UDPTL datagrams of one sending direction, with redundancy (T.38 §9.1.4.1).
///
/// Sequence numbers start at 0 (§9.1.2.1) and increase by one per datagram. Each datagram repeats up
/// to `depth` of the most recent earlier primaries, newest first, dropping the oldest ones as needed
/// to stay within the peer's `T38FaxMaxDatagram`. The history buffers are reused, so once they have
/// grown to the largest IFP packet sent, encoding allocates nothing.
#[derive(Debug, Clone)]
pub struct UdptlSender {
    next_sequence: u16,
    depth: usize,
    max_datagram: usize,
    /// Ring of earlier primaries; the k-th most recent is at `next_slot - 1 - k` (mod `depth`).
    history: Vec<Vec<u8>>,
    /// Index of the slot the next primary goes into.
    next_slot: usize,
    /// How many slots hold a primary.
    filled: usize,
}

impl UdptlSender {
    /// A sender repeating up to `depth` earlier primaries in each datagram (0 is `t38UDPNoEC`), never
    /// exceeding `max_datagram` octets (the peer's `T38FaxMaxDatagram`).
    #[must_use]
    pub fn new(depth: usize, max_datagram: usize) -> Self {
        Self {
            next_sequence: 0,
            depth,
            max_datagram,
            history: (0..depth).map(|_| Vec::new()).collect(),
            next_slot: 0,
            filled: 0,
        }
    }

    /// The sequence number the next datagram will carry.
    #[must_use]
    pub fn next_sequence(&self) -> u16 {
        self.next_sequence
    }

    /// Encode the datagram carrying IFP packet encoding `ifp`, appending it to `out`, and return its
    /// sequence number.
    ///
    /// On error nothing is appended and no sequence number is consumed.
    ///
    /// # Errors
    /// [`FaxCodecError::DatagramTooLarge`] when even the primary alone exceeds `max_datagram`, and
    /// [`FaxCodecError::EmptyOpenType`] for an empty `ifp`.
    pub fn encode(&mut self, ifp: &[u8], out: &mut Vec<u8>) -> Result<u16, FaxCodecError> {
        // seq-number (2) + primary + the CHOICE octet + the count octet (fewer than 128 entries).
        let base = 2 + length_prefixed_size(ifp.len()) + 2;
        if base > self.max_datagram {
            return Err(FaxCodecError::DatagramTooLarge {
                size: base,
                limit: self.max_datagram,
            });
        }
        let mut size = base;
        let mut secondaries = 0;
        while secondaries < self.filled {
            let next = length_prefixed_size(self.recent(secondaries).len());
            if size + next > self.max_datagram {
                break;
            }
            size += next;
            secondaries += 1;
        }
        let sequence = self.next_sequence;
        UdptlPacket::encode_redundancy(
            sequence,
            ifp,
            (0..secondaries).map(|k| self.recent(k)),
            out,
        )?;
        if self.depth > 0 {
            let slot = &mut self.history[self.next_slot];
            slot.clear();
            slot.extend_from_slice(ifp);
            self.next_slot = (self.next_slot + 1) % self.depth;
            self.filled = (self.filled + 1).min(self.depth);
        }
        self.next_sequence = sequence.wrapping_add(1);
        Ok(sequence)
    }

    /// The k-th most recent earlier primary (0 = the previous datagram's).
    fn recent(&self, k: usize) -> &[u8] {
        let slot = (self.next_slot + self.depth - 1 - k) % self.depth;
        &self.history[slot]
    }
}

/// Octets of an unconstrained length determinant plus `length` octets (X.691 §11.9.3.6, §11.9.3.7).
/// A length that would need fragmentation can never fit a datagram limit, so it sizes as huge.
fn length_prefixed_size(length: usize) -> usize {
    if length < 128 {
        1 + length
    } else if length <= MAX_UNFRAGMENTED_LENGTH {
        2 + length
    } else {
        usize::MAX / 2
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn redundancy(sequence: u16, primary: &[u8], secondaries: &[&[u8]]) -> Vec<u8> {
        let mut out = Vec::new();
        UdptlPacket::encode_redundancy(sequence, primary, secondaries.iter().copied(), &mut out)
            .expect("encodes");
        out
    }

    // Known-answer vectors, laid out by hand from Annex A under X.691 ALIGNED PER and dissected by
    // Wireshark 4.6.4 (`text2pcap -u`, `tshark -d udp.port==5000,t38 -V`), which read back the
    // sequence number, primary, secondaries and FEC fields named in each test with no malformed or
    // warning expert info.

    #[test]
    fn no_error_correction_datagram_matches_the_relay_fixture() {
        // The exact datagram the engine's UDPTL relay tests use: seq, primary length 1, IFP no-signal,
        // CHOICE bit 0 + padding, zero secondaries.
        assert_eq!(
            redundancy(0x1234, &[0x00], &[]),
            [0x12, 0x34, 0x01, 0x00, 0x00, 0x00]
        );
    }

    #[test]
    fn redundancy_datagram_carries_secondaries_newest_first() {
        let bytes = redundancy(0x0102, &[0x06], &[&[0x02], &[0x00]]);
        assert_eq!(
            bytes,
            [0x01, 0x02, 0x01, 0x06, 0x00, 0x02, 0x01, 0x02, 0x01, 0x00]
        );
        let packet = UdptlPacket::decode(&bytes).expect("decodes");
        assert_eq!(packet.sequence, 0x0102);
        assert_eq!(packet.primary, [0x06]);
        let ErrorRecovery::Redundancy(secondaries) = packet.recovery else {
            panic!("redundancy expected");
        };
        assert!(secondaries.eq([&[0x02][..], &[0x00][..]]));
    }

    #[test]
    fn fec_datagram_decodes_structurally() {
        // seq 5, primary [0x06], CHOICE bit 1 + padding (0x80), fec-npackets: length 1, value 3;
        // fec-data: count 1, length 2, AA BB.
        let bytes = [
            0x00, 0x05, 0x01, 0x06, 0x80, 0x01, 0x03, 0x01, 0x02, 0xaa, 0xbb,
        ];
        let packet = UdptlPacket::decode(&bytes).expect("decodes");
        assert_eq!(packet.sequence, 5);
        assert_eq!(packet.primary, [0x06]);
        let ErrorRecovery::Fec { packets, data } = packet.recovery else {
            panic!("FEC expected");
        };
        assert_eq!(packets, 3);
        assert!(data.eq([&[0xaa, 0xbb][..]]));
    }

    #[test]
    fn a_large_primary_takes_a_two_octet_length() {
        let primary = vec![0xc0u8; 200];
        let bytes = redundancy(7, &primary, &[]);
        assert_eq!(&bytes[..4], [0x00, 0x07, 0x80, 200]);
        assert_eq!(
            UdptlPacket::decode(&bytes).expect("decodes").primary,
            &primary[..]
        );
    }

    #[test]
    fn truncated_and_trailing_datagrams_are_rejected() {
        let good = redundancy(9, &[0x06], &[&[0x02]]);
        for cut in 0..good.len() {
            assert!(UdptlPacket::decode(&good[..cut]).is_err(), "cut at {cut}");
        }
        let mut trailing = good.clone();
        trailing.push(0);
        assert_eq!(
            UdptlPacket::decode(&trailing),
            Err(FaxCodecError::TrailingOctets(1))
        );
    }

    #[test]
    fn an_empty_primary_open_type_is_rejected() {
        assert_eq!(
            UdptlPacket::decode(&[0x00, 0x00, 0x00, 0x00, 0x00]),
            Err(FaxCodecError::EmptyOpenType)
        );
    }

    #[test]
    fn a_set_padding_bit_after_the_choice_bit_is_rejected() {
        // CHOICE bit 0 (redundancy), then padding 0000001 before the aligned count.
        assert_eq!(
            UdptlPacket::decode(&[0x00, 0x00, 0x01, 0x06, 0x01, 0x00]),
            Err(FaxCodecError::NonZeroPadding)
        );
    }

    #[test]
    fn a_negative_zero_or_oversized_fec_count_is_rejected() {
        for count in [
            &[0x01, 0x80][..],
            &[0x01, 0x00],
            &[0x00],
            &[0x06, 0, 1, 0, 0, 0, 0],
        ] {
            let mut bytes = vec![0x00, 0x05, 0x01, 0x06, 0x80];
            bytes.extend_from_slice(count);
            bytes.push(0x00);
            assert_eq!(
                UdptlPacket::decode(&bytes),
                Err(FaxCodecError::InvalidFecCount),
                "{count:02x?}"
            );
        }
    }

    fn collect(receiver: &mut UdptlReceiver, datagram: &[u8]) -> (Vec<(u16, Vec<u8>)>, Reception) {
        let packet = UdptlPacket::decode(datagram).expect("decodes");
        let mut delivered = Vec::new();
        let reception = receiver.receive(&packet, |sequence, ifp| {
            delivered.push((sequence, ifp.to_vec()));
        });
        (delivered, reception)
    }

    #[test]
    fn in_order_datagrams_deliver_their_primaries() {
        let mut receiver = UdptlReceiver::new();
        for sequence in 0..3u8 {
            let (delivered, reception) = collect(
                &mut receiver,
                &redundancy(u16::from(sequence), &[sequence + 1], &[]),
            );
            assert_eq!(delivered, [(u16::from(sequence), vec![sequence + 1])]);
            assert_eq!(reception.delivered, 1);
            assert_eq!(reception.lost, 0);
        }
    }

    #[test]
    fn a_gap_is_filled_from_secondaries_oldest_first() {
        let mut receiver = UdptlReceiver::new();
        collect(&mut receiver, &redundancy(0, &[0x10], &[]));
        // Sequences 1 and 2 lost; 3 carries 2, 1 and 0 as secondaries.
        let (delivered, reception) = collect(
            &mut receiver,
            &redundancy(3, &[0x13], &[&[0x12], &[0x11], &[0x10]]),
        );
        assert_eq!(
            delivered,
            [(1, vec![0x11]), (2, vec![0x12]), (3, vec![0x13])],
            "the secondary for 0 is already delivered and not repeated"
        );
        assert_eq!(reception.recovered, 2);
        assert_eq!(reception.lost, 0);
    }

    #[test]
    fn a_gap_deeper_than_the_redundancy_is_counted_lost() {
        let mut receiver = UdptlReceiver::new();
        collect(&mut receiver, &redundancy(0, &[0x10], &[]));
        let (delivered, reception) = collect(&mut receiver, &redundancy(5, &[0x15], &[&[0x14]]));
        assert_eq!(delivered, [(4, vec![0x14]), (5, vec![0x15])]);
        assert_eq!(reception.lost, 3, "1, 2 and 3 are gone");
    }

    #[test]
    fn a_duplicate_or_late_datagram_delivers_nothing() {
        let mut receiver = UdptlReceiver::new();
        collect(&mut receiver, &redundancy(0, &[0x10], &[]));
        collect(&mut receiver, &redundancy(1, &[0x11], &[&[0x10]]));
        let (delivered, reception) = collect(&mut receiver, &redundancy(1, &[0x11], &[&[0x10]]));
        assert!(delivered.is_empty());
        assert!(reception.late);
        let (delivered, reception) = collect(&mut receiver, &redundancy(0, &[0x10], &[]));
        assert!(delivered.is_empty());
        assert!(reception.late);
    }

    #[test]
    fn packets_lost_at_the_very_start_are_recovered() {
        // §9.1.2.1: the first primary is sequence 0, so a receiver whose first datagram is 2 knows
        // 0 and 1 are missing and recovers them.
        let mut receiver = UdptlReceiver::new();
        let (delivered, reception) =
            collect(&mut receiver, &redundancy(2, &[0x12], &[&[0x11], &[0x10]]));
        assert_eq!(
            delivered,
            [(0, vec![0x10]), (1, vec![0x11]), (2, vec![0x12])]
        );
        assert_eq!(reception.recovered, 2);
    }

    #[test]
    fn a_stream_that_starts_far_from_zero_is_joined_where_it_is() {
        let mut receiver = UdptlReceiver::new();
        let (delivered, reception) = collect(&mut receiver, &redundancy(40_000, &[0x01], &[]));
        assert_eq!(delivered, [(40_000, vec![0x01])]);
        assert!(!reception.late);
        assert_eq!(receiver.expected(), 40_001);
    }

    #[test]
    fn the_sequence_counter_wraps_seamlessly() {
        let mut receiver = UdptlReceiver::new();
        collect(&mut receiver, &redundancy(65_534, &[0x01], &[]));
        let (delivered, reception) =
            collect(&mut receiver, &redundancy(0, &[0x03], &[&[0x02], &[0x01]]));
        assert_eq!(delivered, [(65_535, vec![0x02]), (0, vec![0x03])]);
        assert_eq!(reception.lost, 0);
    }

    #[test]
    fn an_fec_datagram_still_delivers_its_primary_and_counts_the_gap_lost() {
        let mut receiver = UdptlReceiver::new();
        collect(&mut receiver, &redundancy(0, &[0x10], &[]));
        let fec = [0x00, 0x02, 0x01, 0x06, 0x80, 0x01, 0x01, 0x01, 0x01, 0xaa];
        let (delivered, reception) = collect(&mut receiver, &fec);
        assert_eq!(delivered, [(2, vec![0x06])]);
        assert_eq!(reception.lost, 1);
    }

    #[test]
    fn sender_starts_at_zero_and_repeats_recent_primaries_newest_first() {
        let mut sender = UdptlSender::new(2, 1400);
        let mut out = Vec::new();
        assert_eq!(sender.encode(&[0x10], &mut out).expect("encodes"), 0);
        assert_eq!(out, redundancy(0, &[0x10], &[]));
        out.clear();
        sender.encode(&[0x11], &mut out).expect("encodes");
        assert_eq!(out, redundancy(1, &[0x11], &[&[0x10]]));
        out.clear();
        sender.encode(&[0x12], &mut out).expect("encodes");
        assert_eq!(out, redundancy(2, &[0x12], &[&[0x11], &[0x10]]));
        out.clear();
        sender.encode(&[0x13], &mut out).expect("encodes");
        assert_eq!(
            out,
            redundancy(3, &[0x13], &[&[0x12], &[0x11]]),
            "depth 2 caps it"
        );
    }

    #[test]
    fn sender_drops_the_oldest_secondaries_to_fit_the_peer_datagram_limit() {
        // 2 (seq) + 1 + 10 (primary) + 1 (choice) + 1 (count) = 15; each secondary adds 11.
        let mut sender = UdptlSender::new(3, 26);
        let mut out = Vec::new();
        for value in 0..3u8 {
            out.clear();
            sender.encode(&[value; 10], &mut out).expect("encodes");
        }
        out.clear();
        sender.encode(&[3; 10], &mut out).expect("encodes");
        assert_eq!(out.len(), 26);
        assert_eq!(out, redundancy(3, &[3; 10], &[&[2; 10]]));
    }

    #[test]
    fn a_primary_too_big_for_the_peer_is_refused_without_consuming_a_sequence() {
        let mut sender = UdptlSender::new(1, 10);
        let mut out = vec![0xee];
        assert_eq!(
            sender.encode(&[0; 10], &mut out),
            Err(FaxCodecError::DatagramTooLarge {
                size: 15,
                limit: 10
            })
        );
        assert_eq!(out, [0xee]);
        assert_eq!(sender.next_sequence(), 0);
    }

    #[test]
    fn sender_without_redundancy_sends_the_no_ec_form() {
        let mut sender = UdptlSender::new(0, 1400);
        let mut out = Vec::new();
        sender.encode(&[0x10], &mut out).expect("encodes");
        out.clear();
        sender.encode(&[0x11], &mut out).expect("encodes");
        assert_eq!(out, redundancy(1, &[0x11], &[]));
    }

    #[test]
    fn sender_and_receiver_survive_losing_any_single_datagram() {
        // A consistency check between our own two halves, not a conformance test: the vectors above
        // and the external decoders are the oracle.
        let mut sender = UdptlSender::new(1, 1400);
        let mut datagrams = Vec::new();
        for value in 0..6u8 {
            let mut out = Vec::new();
            sender.encode(&[value + 1], &mut out).expect("encodes");
            datagrams.push(out);
        }
        for lost in 0..datagrams.len() - 1 {
            let mut receiver = UdptlReceiver::new();
            let mut stream = Vec::new();
            for (index, datagram) in datagrams.iter().enumerate() {
                if index == lost {
                    continue;
                }
                let packet = UdptlPacket::decode(datagram).expect("decodes");
                receiver.receive(&packet, |_, ifp| stream.extend_from_slice(ifp));
            }
            assert_eq!(stream, [1, 2, 3, 4, 5, 6], "lost datagram {lost}");
        }
    }
}
