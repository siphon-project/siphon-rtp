//! Why the bridge dropped a pipeline leg's datagrams, by reason, for the end-of-call CDR.
//!
//! The breakdown of an endpoint is made when its leg is registered for the pipeline, never from a
//! datagram, and forgotten with the endpoint, so a datagram handled after a deregister cannot leave
//! one behind. It is not in the HA checkpoint: a restored call's record counts only what its new
//! node dropped.

use super::*;

impl<D: Datapath + Clone + 'static> DtlsBridge<D> {
    /// Count a datagram the bridge dropped on `endpoint` under `reason`, on top of the datapath's
    /// total it is also counted in.
    pub(super) fn count_drop(&self, endpoint: EndpointId, reason: crate::ingress::DropReason) {
        self.datapath.note_dropped(endpoint);
        // A read, never an insert: a datagram handled after its endpoint was deregistered finds no
        // entry and cannot recreate one that nothing would remove.
        if let Some(drops) = self.drops.get(&endpoint) {
            drops.count(reason);
        }
    }

    /// Why `endpoint`'s datagrams were dropped by this bridge, by reason, for the drops it counts
    /// that way (today the media a pipeline leg receives before its handshake keys it). Read by the
    /// end-of-call CDR before the endpoint is deregistered.
    #[must_use]
    pub fn drop_reasons(&self, endpoint: EndpointId) -> Vec<(&'static str, u64)> {
        self.drops
            .get(&endpoint)
            .map(|drops| drops.snapshot())
            .unwrap_or_default()
    }

    /// Endpoints holding a drop breakdown; drains to zero with the legs, like
    /// [`Self::session_count`].
    #[must_use]
    pub fn drop_breakdown_count(&self) -> usize {
        self.drops.len()
    }
}
