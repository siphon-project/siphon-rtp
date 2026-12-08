//! Rewriting the payload type of a relayed RTP packet (RFC 3264 §8.3.2).
//!
//! When the two parties of a bridged call use different numbers for one format, the relay carries
//! each packet on the number its receiver expects. The payload type is the low seven bits of the
//! second octet (RFC 3550 §5.1); the marker bit above it belongs to the sender and is kept. It is not
//! part of any SRTP-authenticated region the relay could break: every caller here holds the packet as
//! plaintext, and a crypto bridge protects it afterwards.

/// The RTCP packet types 192 to 223 read through the low seven bits of the second octet land in
/// 64..=95, which is how RFC 5761 §4 tells RTCP from RTP on a multiplexed port. Those are never
/// retagged.
const RTCP_DEMUX_RANGE: std::ops::RangeInclusive<u8> = 64..=95;

/// Rewrite `packet`'s payload type through `map` (`(number it carries, number to carry)`), keeping the
/// marker bit. A number the map does not hold, an RTCP packet and a datagram too short to be RTP are
/// left alone. Returns whether the packet was changed.
pub(crate) fn retag_payload_type(map: &[(u8, u8)], packet: &mut [u8]) -> bool {
    let Some(octet) = packet.get_mut(1) else {
        return false;
    };
    let payload_type = *octet & 0x7f;
    if RTCP_DEMUX_RANGE.contains(&payload_type) {
        return false;
    }
    let Some((_, carried)) = map.iter().find(|(from, _)| *from == payload_type) else {
        return false;
    };
    *octet = (*octet & 0x80) | (carried & 0x7f);
    true
}

/// The translation one relayed direction applies, shared by the crypto bridges: cheap to clone into
/// a datagram's handling, and empty (nothing translated) for a call whose parties agree on every
/// number.
#[derive(Debug, Clone, Default)]
pub(crate) struct RetagTable(Option<std::sync::Arc<[(u8, u8)]>>);

impl RetagTable {
    /// The table for `entries` (`(number the sender uses, number the receiver expects)`).
    pub(crate) fn new(entries: &[(u8, u8)]) -> Self {
        if entries.is_empty() {
            Self(None)
        } else {
            Self(Some(entries.into()))
        }
    }

    /// Whether `packet` carries a number this table moves.
    pub(crate) fn moves(&self, packet: &[u8]) -> bool {
        let mut probe = [0u8; 2];
        let Some(head) = packet.get(..2) else {
            return false;
        };
        probe.copy_from_slice(head);
        self.0
            .as_deref()
            .is_some_and(|entries| retag_payload_type(entries, &mut probe))
    }

    /// Rewrite `packet` in place; see [`retag_payload_type`].
    pub(crate) fn apply(&self, packet: &mut [u8]) -> bool {
        self.0
            .as_deref()
            .is_some_and(|entries| retag_payload_type(entries, packet))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(marker: bool, payload_type: u8) -> Vec<u8> {
        let mut bytes = vec![0x80, payload_type | if marker { 0x80 } else { 0 }];
        bytes.extend_from_slice(&[0, 1, 0, 0, 0, 160, 0xAA, 0xBB, 0xCC, 0xDD, 1, 2, 3]);
        bytes
    }

    #[test]
    fn a_mapped_number_is_rewritten_and_nothing_else_changes() {
        let mut bytes = packet(false, 96);
        let original = bytes.clone();
        assert!(retag_payload_type(&[(96, 101)], &mut bytes));
        assert_eq!(bytes[1], 101);
        assert_eq!(bytes[0], original[0]);
        assert_eq!(bytes[2..], original[2..]);
    }

    #[test]
    fn the_marker_bit_survives_the_rewrite() {
        let mut bytes = packet(true, 96);
        assert!(retag_payload_type(&[(96, 101)], &mut bytes));
        assert_eq!(bytes[1], 0x80 | 101);
    }

    #[test]
    fn a_number_the_map_does_not_hold_is_left_alone() {
        let mut bytes = packet(true, 0);
        assert!(!retag_payload_type(&[(96, 101)], &mut bytes));
        assert_eq!(bytes, packet(true, 0));
        assert!(!retag_payload_type(&[], &mut bytes));
    }

    #[test]
    fn rtcp_on_a_multiplexed_port_is_never_retagged() {
        // A sender report: packet type 200 reads as 72 through the low seven bits.
        let mut report = vec![0x80, 200, 0, 6, 0, 0, 0, 1];
        assert!(!retag_payload_type(&[(72, 99)], &mut report));
        assert_eq!(report[1], 200);
    }

    #[test]
    fn a_datagram_too_short_for_rtp_is_left_alone() {
        let mut short = vec![0x80];
        assert!(!retag_payload_type(&[(96, 101)], &mut short));
        assert!(!retag_payload_type(&[(96, 101)], &mut []));
    }

    #[test]
    fn two_formats_that_swapped_numbers_each_move_once() {
        let map = [(101, 96), (96, 101)];
        let mut first = packet(false, 101);
        let mut second = packet(false, 96);
        retag_payload_type(&map, &mut first);
        retag_payload_type(&map, &mut second);
        assert_eq!((first[1], second[1]), (96, 101));
    }
}
