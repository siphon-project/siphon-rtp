//! How the engine hands events to a client's connection, and when a controller identity may be
//! released: the engine side of [`super::event_router`].

use std::sync::Arc;

use siphon_rtp_datapath::Datapath;
use siphon_rtp_proto::Event;

use super::event_router::Delivery;
use super::{ClientId, Engine};
use crate::forward::DroppedReport;

/// The engine a hold keeps its identity on: borrowed for a hold that lives in one call, shared for
/// one that moves into a task.
enum HeldOn<'a, D: Datapath + Clone + Send + 'static> {
    Borrowed(&'a Engine<D>),
    Shared(Arc<Engine<D>>),
}

/// See [`Engine::hold_identity`].
pub(crate) struct IdentityHold<'a, D: Datapath + Clone + Send + 'static> {
    engine: HeldOn<'a, D>,
    client: ClientId,
}

impl<D: Datapath + Clone + Send + 'static> Drop for IdentityHold<'_, D> {
    fn drop(&mut self) {
        let engine: &Engine<D> = match &self.engine {
            HeldOn::Borrowed(engine) => engine,
            HeldOn::Shared(engine) => engine,
        };
        let last = match engine.in_flight.entry(self.client) {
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
        if last && engine.identity_is_detached(self.client) {
            engine.reap_detached_controller(self.client);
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

    /// Whether `client` still has an identity: a controller identity not yet reaped, or a client
    /// registered on its own.
    fn identity_exists(&self, client: ClientId) -> bool {
        self.controller_ids.contains_key(&client) || self.events.contains_key(&client)
    }

    /// Count one more hold on `client`, unless `require_identity` and the identity is already gone.
    /// Decided under the lock [`Self::reap_detached_controller`] takes on the same entry, so either
    /// the reap sees the hold and keeps the identity, or the identity is already gone and no hold
    /// is given.
    fn acquire_hold(&self, client: ClientId, require_identity: bool) -> bool {
        match self.in_flight.entry(client) {
            // Held already: nothing can have reaped it since.
            dashmap::mapref::entry::Entry::Occupied(mut entry) => {
                *entry.get_mut() += 1;
                true
            }
            dashmap::mapref::entry::Entry::Vacant(entry) => {
                if require_identity && !self.identity_exists(client) {
                    return false;
                }
                entry.insert(1);
                true
            }
        }
    }

    /// Keep `client`'s controller identity from being reaped while the guard lives: a command is
    /// running for it, or a pending seat of its is between being taken off its list and being
    /// seated. When the last guard goes, an identity that lost its connection in the meantime is
    /// reaped then, if nothing else holds it.
    pub(super) fn hold_identity(&self, client: ClientId) -> IdentityHold<'_, D> {
        self.acquire_hold(client, false);
        IdentityHold {
            engine: HeldOn::Borrowed(self),
            client,
        }
    }

    /// [`Self::hold_identity`] taken for a command that will run in a task of its own, before the
    /// task is spawned: it can outlive the connection that submitted it, and the connection ending
    /// first must not release the identity out from under it. `None` when the identity is already
    /// gone, which the caller answers with an error rather than run the command against a client
    /// nothing can present again.
    pub(crate) fn try_hold_identity(
        self: &Arc<Self>,
        client: ClientId,
    ) -> Option<IdentityHold<'static, D>> {
        self.acquire_hold(client, true).then(|| IdentityHold {
            engine: HeldOn::Shared(Arc::clone(self)),
            client,
        })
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
        let (delivery, dropped) = router.deliver(event, None);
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
        instance: u64,
        event: Event,
    ) -> (crate::forward::ReportDelivery, Vec<DroppedReport>) {
        let Some(router) = self.router_of(ClientId(owner)) else {
            return (crate::forward::ReportDelivery::Dropped, Vec::new());
        };
        let (delivery, dropped) = router.deliver(event, Some(instance));
        let delivery = match delivery {
            Delivery::Sent(generation) => crate::forward::ReportDelivery::Sent(generation.0),
            Delivery::Buffered => crate::forward::ReportDelivery::Buffered,
            Delivery::Dropped => crate::forward::ReportDelivery::Dropped,
        };
        (delivery, dropped)
    }

    /// A quiet-seat report that was dropped to make room is raised again by the next scan.
    pub(super) fn clear_dropped_report_marks(&self, dropped: &[DroppedReport]) {
        if dropped.is_empty() {
            return;
        }
        self.conference
            .forward()
            .clear_report_marks(dropped.iter().cloned());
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
