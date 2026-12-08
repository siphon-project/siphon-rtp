//! The relay-only direction's copy of a packet, carried on the number its receiver expects
//! (RFC 3264 §8.3.2). The translation is [`crate::payload_type_retag`].

use bytes::Bytes;

use super::Direction;
use crate::payload_type_retag::retag_payload_type;

impl Direction {
    /// The datagram this relay-only direction forwards: the ingress datagram as it arrived, with its
    /// payload type rewritten when the two parties use different numbers for the format. One copy
    /// either way, so a call that translates nothing costs what it always did.
    pub(super) fn relayed_copy(&self, data: &[u8]) -> Bytes {
        if self.payload_type_map.is_empty() {
            return Bytes::copy_from_slice(data);
        }
        let mut copy = data.to_vec();
        retag_payload_type(&self.payload_type_map, &mut copy);
        Bytes::from(copy)
    }
}
