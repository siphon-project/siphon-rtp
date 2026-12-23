//! Errors of the T.38 IFP and UDPTL codecs.

use thiserror::Error;

/// Why a T.38 IFP packet or a UDPTL datagram could not be decoded or encoded.
///
/// Every variant is a property of the bytes or of the caller's input, never of codec state: a
/// datagram that fails to decode is dropped by the caller and the next one is decoded afresh.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum FaxCodecError {
    /// The encoding ended before a field it announced was complete.
    #[error("truncated: needed {needed} more bits at bit offset {offset}")]
    Truncated {
        /// Bit offset into the encoding where the read started.
        offset: usize,
        /// Bits the read needed beyond the end of the encoding.
        needed: usize,
    },
    /// A PER length determinant used the fragmented form (X.691 §11.9.3.8, a length of 16384 or
    /// more). No T.38 field or UDPTL datagram that fits a UDP payload a peer may send us
    /// (`T38FaxMaxDatagram`) needs it, so it is refused rather than reassembled.
    #[error("fragmented PER length determinant is not supported")]
    FragmentedLength,
    /// A normally small non-negative whole number in its long form (X.691 §11.6, value 64 or more).
    /// Only extension enumeration indices use that encoding in T.38, and none is defined that high.
    #[error("extension index too large for any defined T.38 value")]
    ExtensionIndexTooLarge,
    /// A UDPTL `fec-npackets` integer that is not a positive count of at most 32 bits: an empty or
    /// over-long encoding, or a negative or zero value (X.691 §11.8 encodes it as a 2's-complement
    /// integer, so a negative one is syntactically possible and meaningless).
    #[error("fec-npackets is not a usable packet count")]
    InvalidFecCount,
    /// An enumeration index in the root range that the type does not define (`t30-data` has 9 root
    /// values but a 4-bit field, so indices 9 to 15 are encodable and invalid).
    #[error("{what} index {index} is not defined")]
    InvalidIndex {
        /// Which enumeration.
        what: &'static str,
        /// The index read off the wire.
        index: u8,
    },
    /// An open type with no octets. X.691 §11.1.4 replaces an empty encoding with one zero octet,
    /// so a conforming open type is never empty, and an IFP packet is at least 7 bits anyway.
    #[error("empty open type")]
    EmptyOpenType,
    /// The UDPTL datagram would exceed the peer's `T38FaxMaxDatagram` even without any
    /// redundancy: the IFP packet itself is too big, which the T.30 layer must prevent by
    /// splitting the data it sends.
    #[error("datagram of {size} octets exceeds the peer's limit of {limit}")]
    DatagramTooLarge {
        /// Size of the smallest encoding (primary only).
        size: usize,
        /// The peer's `T38FaxMaxDatagram`.
        limit: usize,
    },
    /// Bytes remained after the outermost value was complete. A UDPTL datagram is exactly one
    /// `UDPTLPacket` and an IFP open type exactly one `IFPPacket` (X.691 §10.2): trailing octets
    /// mean the encoding is not what it claims to be.
    #[error("{0} trailing octets after the encoding")]
    TrailingOctets(usize),
    /// Trailing bits of the last octet of an open type were not zero. X.691 §10.1.3 pads with zero
    /// bits, so non-zero padding means the encoder and decoder disagree about the structure.
    #[error("non-zero padding bits after the encoding")]
    NonZeroPadding,
    /// The value has no encoding in the negotiated syntax: an extension value (V.34/V.33 indicator,
    /// `cm-message`, ...) asked of the 1998 syntax, which does not define it.
    #[error("{0} is not defined in the negotiated T.38 syntax")]
    NotInSyntax(&'static str),
    /// A `field-data` octet string outside `SIZE (1..65535)` (T.38 Annex A).
    #[error("field-data must be 1 to 65535 octets, got {0}")]
    FieldDataLength(usize),
    /// More elements than a PER length determinant can carry unfragmented (16383).
    #[error("{0} elements exceed the unfragmented PER length limit")]
    TooManyElements(usize),
}
