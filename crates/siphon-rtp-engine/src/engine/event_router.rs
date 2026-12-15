//! Delivery of one control client's events to the connection that is attached to it right now.
//!
//! A slow-path actor (a media pipeline, a room, a recording) holds a [`flume::Sender`] cloned from
//! the client's **inbox** for as long as its pipeline lives, so the sender cannot follow a
//! controller that reconnects. The [`EventRouter`] is the single consumer of that inbox: it moves
//! each event, in order, to whoever is attached **at that moment**:
//!
//! - a connection gets a queue of its own per attachment ([`EventRouter::attach`]). Attaching
//!   swaps the new queue in; the previous connection's queue is no longer fed, so it can never
//!   take an event meant for its successor, and nothing waits for it to close;
//! - while no connection is attached the events wait in a bounded buffer that the next attachment
//!   inherits, oldest first. When it is full the **oldest** event is dropped (late events are
//!   worthless) and handed back to the caller, which must undo whatever it recorded about it
//!   (a quiet-seat report has its mark cleared, so the next scan raises it again).
//!
//! Every move happens under one lock and never across an `.await`: the inbox is popped inside it
//! (see [`EventRouter::pump`]), so an event can neither be reordered nor lost between being taken
//! off the inbox and being routed.

use std::collections::{HashSet, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::Poll;

use siphon_rtp_proto::Event;

use super::ClientGeneration;

/// How many events one client's inbox, and one connection's queue, hold (the existing bound).
pub(super) const EVENT_QUEUE_CAPACITY: usize = 64;
/// How many events wait for a controller that has no connection. Past it the oldest is dropped.
pub(super) const DETACHED_BUFFER_CAPACITY: usize = 64;

/// What happened to one event handed to [`EventRouter::deliver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Delivery {
    /// Queued for the connection attached at this generation.
    Sent(ClientGeneration),
    /// Held for the next connection to attach.
    Buffered,
    /// Not delivered: the attached connection's queue was full.
    Dropped,
}

/// The connection an event is routed to.
struct Attached {
    generation: ClientGeneration,
    sender: flume::Sender<Event>,
    /// The other end of the queue: what the connection has not read yet is taken back when it
    /// is replaced, so the successor inherits it in order.
    receiver: flume::Receiver<Event>,
}

#[derive(Default)]
struct State {
    attached: Option<Attached>,
    buffer: VecDeque<Event>,
}

/// What an attachment gets.
pub(super) struct Attachment {
    /// The connection's own queue.
    pub(super) receiver: flume::Receiver<Event>,
    /// The quiet-seat reports that were waiting for it, as `(conference_id, from_tag)`.
    pub(super) handed_reports: HashSet<(String, String)>,
    /// Events dropped to make room, oldest first.
    pub(super) dropped: Vec<Event>,
}

/// The `(conference_id, from_tag)` a quiet-seat report names.
pub(super) fn report_key(event: &Event) -> Option<(String, String)> {
    match event {
        Event::ForwardSeatInactive {
            conference_id,
            from_tag,
        } => Some((conference_id.clone(), from_tag.clone())),
        _ => None,
    }
}

/// Routes one client's events (see the module docs).
pub(super) struct EventRouter {
    inbox: flume::Receiver<Event>,
    state: Mutex<State>,
}

impl EventRouter {
    pub(super) fn new(inbox: flume::Receiver<Event>) -> Self {
        Self {
            inbox,
            state: Mutex::new(State::default()),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // A poisoned lock still guards consistent queues: nothing here panics while holding it.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Put `event` where it belongs now, dropping the oldest buffered event when the buffer is full.
    fn route(state: &mut State, event: Event, dropped: &mut Vec<Event>) -> Delivery {
        if let Some(attached) = &state.attached {
            return match attached.sender.try_send(event) {
                Ok(()) => Delivery::Sent(attached.generation),
                Err(flume::TrySendError::Full(event)) => {
                    // Late events are worthless: shed this one rather than grow a queue.
                    dropped.push(event);
                    Delivery::Dropped
                }
                // The receiver cannot be gone: the router holds a clone of it.
                Err(flume::TrySendError::Disconnected(event)) => {
                    dropped.push(event);
                    Delivery::Dropped
                }
            };
        }
        Self::buffer(state, event, dropped);
        Delivery::Buffered
    }

    fn buffer(state: &mut State, event: Event, dropped: &mut Vec<Event>) {
        if state.buffer.len() >= DETACHED_BUFFER_CAPACITY {
            if let Some(oldest) = state.buffer.pop_front() {
                dropped.push(oldest);
            }
        }
        state.buffer.push_back(event);
    }

    /// Route everything waiting on the inbox, in order.
    fn drain_inbox(&self, state: &mut State, dropped: &mut Vec<Event>) {
        while let Ok(event) = self.inbox.try_recv() {
            Self::route(state, event, dropped);
        }
    }

    /// Route what the actors have put on the inbox. Returns the events dropped doing so.
    pub(super) fn pump_now(&self) -> Vec<Event> {
        let mut dropped = Vec::new();
        let mut state = self.lock();
        self.drain_inbox(&mut state, &mut dropped);
        dropped
    }

    /// Route `event` after everything already on the inbox, so order is the order of production.
    pub(super) fn deliver(&self, event: Event) -> (Delivery, Vec<Event>) {
        let mut dropped = Vec::new();
        let mut state = self.lock();
        self.drain_inbox(&mut state, &mut dropped);
        let delivery = Self::route(&mut state, event, &mut dropped);
        (delivery, dropped)
    }

    /// Attach a connection: its own queue, holding first what its predecessor had not read, then
    /// what waited while nothing was attached, in that order. The predecessor's queue is not fed
    /// again.
    pub(super) fn attach(&self, generation: ClientGeneration) -> Attachment {
        let (sender, receiver) = flume::bounded(EVENT_QUEUE_CAPACITY);
        let mut dropped = Vec::new();
        let mut state = self.lock();
        self.drain_inbox(&mut state, &mut dropped);
        let mut carried: VecDeque<Event> = VecDeque::new();
        if let Some(previous) = state.attached.take() {
            carried.extend(previous.receiver.try_iter());
        }
        carried.extend(state.buffer.drain(..));
        while carried.len() > EVENT_QUEUE_CAPACITY {
            if let Some(oldest) = carried.pop_front() {
                dropped.push(oldest);
            }
        }
        let handed_reports = carried.iter().filter_map(report_key).collect();
        for event in carried {
            // Cannot fail: at most the queue's capacity, into an empty queue.
            let _ = sender.try_send(event);
        }
        state.attached = Some(Attached {
            generation,
            sender,
            receiver: receiver.clone(),
        });
        Attachment {
            receiver,
            handed_reports,
            dropped,
        }
    }

    /// The connection at `generation` has ended: what it had not read waits for the next one.
    /// A newer attachment is left alone. Returns the events dropped doing so.
    pub(super) fn detach(&self, generation: ClientGeneration) -> Vec<Event> {
        let mut dropped = Vec::new();
        let mut state = self.lock();
        self.drain_inbox(&mut state, &mut dropped);
        if state
            .attached
            .as_ref()
            .is_some_and(|attached| attached.generation == generation)
        {
            if let Some(previous) = state.attached.take() {
                // Oldest first, ahead of anything buffered since (nothing can have been).
                let unread: Vec<Event> = previous.receiver.try_iter().collect();
                for event in unread {
                    Self::buffer(&mut state, event, &mut dropped);
                }
            }
        }
        dropped
    }

    /// The generation attached now.
    #[cfg(test)]
    pub(super) fn attached_generation(&self) -> Option<ClientGeneration> {
        self.lock()
            .attached
            .as_ref()
            .map(|attached| attached.generation)
    }

    /// Move events from the inbox to the attached connection until every sender is gone. The pop
    /// and the routing happen in one poll, under the lock, so [`Self::deliver`], [`Self::attach`]
    /// and [`Self::detach`] never see an event that has left the inbox and not yet been routed.
    /// `on_dropped` receives each batch of dropped events.
    pub(super) async fn pump(self: Arc<Self>, on_dropped: impl Fn(Vec<Event>) + Send) {
        loop {
            let mut receive = Box::pin(self.inbox.recv_async());
            let routed = std::future::poll_fn(|context| {
                let mut state = self.lock();
                match Pin::new(&mut receive).poll(context) {
                    Poll::Ready(Ok(event)) => {
                        let mut dropped = Vec::new();
                        Self::route(&mut state, event, &mut dropped);
                        // Whatever else is waiting, in the same hold.
                        self.drain_inbox(&mut state, &mut dropped);
                        Poll::Ready(Some(dropped))
                    }
                    Poll::Ready(Err(_)) => Poll::Ready(None),
                    Poll::Pending => Poll::Pending,
                }
            })
            .await;
            match routed {
                Some(dropped) if dropped.is_empty() => {}
                Some(dropped) => on_dropped(dropped),
                None => return,
            }
        }
    }
}

/// The task running [`EventRouter::pump`], aborted when the client's sink goes away: the pump is
/// owned by what it serves, so releasing a controller identity leaves no task behind.
pub(super) struct EventPump(Option<tokio::task::JoinHandle<()>>);

impl EventPump {
    /// Start the pump on the current runtime. Without one (a synchronous caller) there is no task,
    /// and events move at the synchronous points that call [`EventRouter::pump_now`].
    pub(super) fn spawn(
        router: Arc<EventRouter>,
        on_dropped: impl Fn(Vec<Event>) + Send + 'static,
    ) -> Self {
        let handle = tokio::runtime::Handle::try_current()
            .ok()
            .map(|runtime| runtime.spawn(router.pump(on_dropped)));
        Self(handle)
    }
}

impl Drop for EventPump {
    fn drop(&mut self) {
        if let Some(handle) = self.0.take() {
            handle.abort();
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, reason = "tests")]
mod tests {
    use super::*;

    fn inactive(tag: &str) -> Event {
        Event::ForwardSeatInactive {
            conference_id: "room".into(),
            from_tag: tag.into(),
        }
    }

    fn tags(events: impl IntoIterator<Item = Event>) -> Vec<String> {
        events
            .into_iter()
            .filter_map(|event| report_key(&event).map(|key| key.1))
            .collect()
    }

    fn router() -> (Arc<EventRouter>, flume::Sender<Event>) {
        let (sender, inbox) = flume::bounded(EVENT_QUEUE_CAPACITY);
        (Arc::new(EventRouter::new(inbox)), sender)
    }

    #[test]
    fn events_before_an_attachment_wait_and_arrive_in_order() {
        let (router, inbox) = router();
        for tag in ["a", "b", "c"] {
            inbox.send(inactive(tag)).unwrap();
        }
        assert!(router.pump_now().is_empty());
        let attachment = router.attach(ClientGeneration(1));
        assert_eq!(tags(attachment.receiver.try_iter()), ["a", "b", "c"]);
        assert_eq!(attachment.handed_reports.len(), 3);
    }

    #[test]
    fn a_superseded_queue_is_never_fed_again_and_its_unread_events_move_on_in_order() {
        let (router, inbox) = router();
        let old = router.attach(ClientGeneration(1));
        inbox.send(inactive("a")).unwrap();
        inbox.send(inactive("b")).unwrap();
        router.pump_now();
        // `b` is unread when the replacement attaches, and `c` is produced after.
        assert_eq!(tags(old.receiver.try_recv()), ["a"]);
        let new = router.attach(ClientGeneration(2));
        inbox.send(inactive("c")).unwrap();
        router.pump_now();
        assert_eq!(tags(new.receiver.try_iter()), ["b", "c"]);
        assert!(
            old.receiver.try_recv().is_err(),
            "the old queue gets nothing more"
        );
    }

    #[test]
    fn a_full_buffer_drops_the_oldest_and_says_which() {
        let (router, _inbox) = router();
        let mut dropped = Vec::new();
        for index in 0..=DETACHED_BUFFER_CAPACITY {
            let (_, shed) = router.deliver(inactive(&index.to_string()));
            dropped.extend(shed);
        }
        assert_eq!(tags(dropped), ["0"]);
        let attachment = router.attach(ClientGeneration(1));
        let held = tags(attachment.receiver.try_iter());
        assert_eq!(held.len(), DETACHED_BUFFER_CAPACITY);
        assert_eq!(held.first().map(String::as_str), Some("1"));
    }

    #[test]
    fn a_detached_connection_hands_what_it_had_not_read_to_the_next_one() {
        let (router, inbox) = router();
        let first = router.attach(ClientGeneration(1));
        inbox.send(inactive("a")).unwrap();
        router.pump_now();
        assert!(router.detach(ClientGeneration(1)).is_empty());
        assert_eq!(router.attached_generation(), None);
        inbox.send(inactive("b")).unwrap();
        let second = router.attach(ClientGeneration(2));
        assert_eq!(tags(second.receiver.try_iter()), ["a", "b"]);
        drop(first);
    }

    #[test]
    fn detaching_a_stale_generation_leaves_the_newer_attachment_alone() {
        let (router, _inbox) = router();
        let _first = router.attach(ClientGeneration(1));
        let _second = router.attach(ClientGeneration(2));
        router.detach(ClientGeneration(1));
        assert_eq!(router.attached_generation(), Some(ClientGeneration(2)));
    }

    #[tokio::test]
    async fn the_pump_routes_in_order_under_a_producer_that_keeps_the_inbox_full() {
        let (router, inbox) = router();
        let pump = EventPump::spawn(router.clone(), |_| {});
        let attachment = router.attach(ClientGeneration(1));
        let producer = {
            let inbox = inbox.clone();
            tokio::spawn(async move {
                for index in 0..500u32 {
                    // A full inbox sheds, as a real actor's try_send does.
                    while inbox.try_send(inactive(&index.to_string())).is_err() {
                        tokio::task::yield_now().await;
                    }
                }
            })
        };
        let mut seen = Vec::new();
        while seen.len() < 500 {
            let event = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                attachment.receiver.recv_async(),
            )
            .await
            .unwrap()
            .unwrap();
            seen.extend(report_key(&event).map(|key| key.1));
        }
        producer.await.unwrap();
        let expected: Vec<String> = (0..500u32).map(|index| index.to_string()).collect();
        assert_eq!(seen, expected, "every event, once, in order");
        drop(pump);
    }

    #[tokio::test]
    async fn dropping_the_pump_ends_its_task() {
        let (router, _inbox) = router();
        let weak = Arc::downgrade(&router);
        let pump = EventPump::spawn(router, |_| {});
        drop(pump);
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            while weak.upgrade().is_some() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
    }
}
