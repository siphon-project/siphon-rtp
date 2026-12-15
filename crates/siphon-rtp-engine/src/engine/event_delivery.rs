//! How the engine hands events to a client's connection, and when a controller identity may be
//! released: the engine side of [`super::event_router`].

use std::sync::Arc;

use siphon_rtp_datapath::Datapath;
use siphon_rtp_proto::Event;

use super::event_router::{report_key, Delivery};
use super::{ClientId, Engine};

/// See [`Engine::hold_identity`].
pub(super) struct IdentityHold<'a, D: Datapath + Clone + Send + 'static> {
    engine: &'a Engine<D>,
    client: ClientId,
}

impl<D: Datapath + Clone + Send + 'static> Drop for IdentityHold<'_, D> {
    fn drop(&mut self) {
        let last = match self.engine.in_flight.entry(self.client) {
            dashmap::mapref::entry::Entry::Occupied(mut entry) => {
                *entry.get_mut() = entry.get().saturating_sub(1);
                if *entry.get() == 0 {
                    entry.remove();
                    true
                } else {
                    false
                }
            }
            dashmap::mapref::entry::Entry::Vacant(_) => false,
        };
        if last && self.engine.identity_is_detached(self.client) {
            self.engine.reap_detached_controller(self.client);
        }
    }
}

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Whether `client` stands for a controller identity with no connection attached.
    fn identity_is_detached(&self, client: ClientId) -> bool {
        self.controller_ids
            .get(&client)
            .and_then(|key| {
                self.controllers
                    .get(key.value())
                    .map(|row| row.attached.is_none())
            })
            .unwrap_or(false)
    }

    /// Keep `client`'s controller identity from being reaped while the guard lives: a command is
    /// running for it, or a pending seat of its is between being taken off its list and being
    /// seated. When the last guard goes, an identity that lost its connection in the meantime is
    /// reaped then, if nothing else holds it.
    pub(super) fn hold_identity(&self, client: ClientId) -> IdentityHold<'_, D> {
        *self.in_flight.entry(client).or_insert(0) += 1;
        IdentityHold {
            engine: self,
            client,
        }
    }

    fn router_of(&self, client: ClientId) -> Option<Arc<super::event_router::EventRouter>> {
        self.events
            .get(&client)
            .map(|sink| Arc::clone(&sink.router))
    }

    /// Push an asynchronous event to `client`, dropping it if the client is gone or its queue is
    /// full (late events are worthless: never block the engine on a slow consumer). Routed at once,
    /// after anything its actors have raised, to the connection attached now or held for the next.
    pub(super) fn push_event(&self, client: ClientId, event: Event) {
        let Some(router) = self.router_of(client) else {
            return;
        };
        let (delivery, dropped) = router.deliver(event);
        if delivery == Delivery::Dropped {
            tracing::debug!(?client, "control event dropped (queue full)");
        }
        self.clear_dropped_report_marks(&dropped);
    }

    /// Hand a quiet-seat report to `owner`'s event delivery: queued for the connection attached
    /// now, or held for the next one. The registry marks the seat with what comes back.
    pub(super) fn route_report(
        &self,
        owner: u64,
        event: Event,
    ) -> (crate::forward::ReportDelivery, Vec<(String, String)>) {
        let Some(router) = self.router_of(ClientId(owner)) else {
            return (crate::forward::ReportDelivery::Dropped, Vec::new());
        };
        let (delivery, dropped) = router.deliver(event);
        let delivery = match delivery {
            Delivery::Sent(generation) => crate::forward::ReportDelivery::Sent(generation.0),
            Delivery::Buffered => crate::forward::ReportDelivery::Buffered,
            Delivery::Dropped => crate::forward::ReportDelivery::Dropped,
        };
        (delivery, dropped.iter().filter_map(report_key).collect())
    }

    /// A quiet-seat report that was dropped to make room is raised again by the next scan.
    pub(super) fn clear_dropped_report_marks(&self, dropped: &[Event]) {
        if dropped.is_empty() {
            return;
        }
        self.conference
            .forward()
            .clear_report_marks(dropped.iter().filter_map(report_key));
    }

    /// Move what slow-path actors have raised for `client` to its connection now, rather than when
    /// its pump next runs: the synchronous point a command or a sweep ends on.
    pub(super) fn pump_client_events(&self, client: ClientId) {
        if let Some(router) = self.router_of(client) {
            let dropped = router.pump_now();
            self.clear_dropped_report_marks(&dropped);
        }
    }

    /// [`Self::pump_client_events`] for every client.
    pub(super) fn pump_all_events(&self) {
        let clients: Vec<ClientId> = self.events.iter().map(|sink| *sink.key()).collect();
        for client in clients {
            self.pump_client_events(client);
        }
    }
}
