//! The bar a move of a signalled peer leaves on its endpoint (docs/security-and-nat.md §4 layer 3,
//! "superseded"), decided by the one rule every backend shares ([`crate::superseded_bar`]).

use std::net::SocketAddr;

use super::Inner;
use crate::{superseded_bar, EndpointId};

impl Inner {
    /// The signalled peer of `endpoint` moved from `previous` to `moved_to`: drop the latch it held
    /// and bar the transport it superseded. That is the latched source, else the bar an earlier move
    /// left and nothing has lifted (with its own deadline, never restarted), else the destination
    /// signalled before the move; moving back onto it bars nothing.
    pub(super) fn bar_superseded_peer(
        &self,
        endpoint: EndpointId,
        previous: Option<SocketAddr>,
        moved_to: Option<SocketAddr>,
    ) {
        let pending = self.superseded.remove(&endpoint).map(|(_, bar)| bar);
        let latched = self
            .latched
            .remove(&endpoint)
            .map(|(_, latch)| latch.source);
        if let Some(bar) = superseded_bar(latched, pending, previous, moved_to, self.micros()) {
            self.superseded.insert(endpoint, bar);
        }
    }
}
