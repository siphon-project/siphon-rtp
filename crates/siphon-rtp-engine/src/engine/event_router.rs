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
//!   inherits, oldest first. A connection's own queue is bounded the same way. When either is
//!   full the **oldest** event is dropped (late events are worthless) and handed back to the
//!   caller, which must undo whatever it recorded about it: a quiet-seat report is handed back
//!   with the instance it was raised as, and only the mark of that instance is cleared, so the
//!   next scan raises the seat again without undoing a newer report of it.
//!
//! Every move happens under one lock and never across an `.await`: the inbox is popped inside it
//! (see [`EventRouter::pump`]), so an event can neither be reordered nor lost between being taken
//! off the inbox and being routed.

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::Poll;

use siphon_rtp_proto::Event;

use super::ClientGeneration;
use crate::forward::DroppedReport;

/// How many events one client's inbox, and one connection's queue, hold (the existing bound).
pub(super) const EVENT_QUEUE_CAPACITY: usize = 64;
/// How many events wait for a controller that has no connection. Past it the oldest is dropped.
pub(super) const DETACHED_BUFFER_CAPACITY: usize = 64;

/// Where a test can run code in the middle of the router's trim and drain of a connection queue,
/// to force the connection to read exactly then. Compiled for tests only.
#[cfg(test)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Pause {
    /// Before the router counts what the connection has read.
    BeforeTrim,
    /// After the router saw the queue full, before it takes the queue back.
    BeforeDrain,
}

#[cfg(test)]
pub(super) type PauseHook = Arc<Mutex<Option<Arc<dyn Fn(Pause) + Send + Sync>>>>;

/// What happened to one event handed to [`EventRouter::deliver`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Delivery {
    /// Queued for the connection attached at this generation.
    Sent(ClientGeneration),
    /// Held for the next connection to attach.
    Buffered,
    /// Not delivered: the client has no queue to put it in.
    Dropped,
}

/// An event on its way to a connection, with the instance of the quiet-seat report it is, if it
/// is one the registry marked.
struct Queued {
    event: Event,
    instance: Option<u64>,
}

/// The connection an event is routed to.
struct Attached {
    generation: ClientGeneration,
    sender: flume::Sender<Event>,
    /// The other end of the queue: what the connection has not read yet is taken back when it
    /// is replaced, so the successor inherits it in order.
    receiver: flume::Receiver<Event>,
    /// The report instance of each event put on the queue, oldest first. The connection reads from
    /// the front without telling anyone, so the entries it has read are trimmed whenever the
    /// router looks (`ids.len() >= receiver.len()` always holds, and the unread events are the last
    /// `receiver.len()` entries).
    instances: VecDeque<Option<u64>>,
    #[cfg(test)]
    hook: PauseHook,
}

impl Attached {
    /// Run the test hook, if one is set, at `point`. Not compiled outside tests.
    #[cfg(test)]
    fn pause(&self, point: Pause) {
        let hook = self
            .hook
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if let Some(hook) = hook {
            hook(point);
        }
    }

    fn trim(&mut self) {
        #[cfg(test)]
        self.pause(Pause::BeforeTrim);
        while self.instances.len() > self.receiver.len() {
            self.instances.pop_front();
        }
    }

    /// Take everything the connection has not read off its queue, oldest first, with the instances
    /// they were queued as. The drain is atomic and the connection only ever takes from the front,
    /// so what is drained is always the last entries pushed: the last `events.len()` entries of
    /// `instances`, whatever the connection read before or meanwhile. (The queue's receiver is the
    /// connection's own `flume::Receiver<Event>`, so an instance cannot ride inside the queued
    /// event; it travels beside it, and the router is the only one pushing either.)
    fn take_unread(&mut self) -> Vec<Queued> {
        #[cfg(test)]
        self.pause(Pause::BeforeDrain);
        // One step under the channel's lock: a connection reading at the same time cannot take an
        // event out from between two that this takes.
        let events: Vec<Event> = self.receiver.drain().collect();
        let unread_from = self.instances.len().saturating_sub(events.len());
        let mut instances = self.instances.split_off(unread_from);
        self.instances.clear();
        while instances.len() < events.len() {
            instances.push_front(None);
        }
        events
            .into_iter()
            .zip(instances)
            .map(|(event, instance)| Queued { event, instance })
            .collect()
    }
}

#[derive(Default)]
struct State {
    attached: Option<Attached>,
    buffer: VecDeque<Queued>,
}

/// The queue one control connection reads its events from.
///
/// Deliberately **not** `Clone`, and not a `Deref` to the flume receiver (which is): the router
/// pairs each event it queues with its report instance by position, and that is only sound while
/// one consumer takes from the front. With two clones, a blocked waiter can be handed an event
/// straight from a sender without it ever sitting in the queue, and the queue and the instances
/// fall out of step. One owner, one reader.
///
/// The receiving methods take `&mut self`, and what they return borrows it, so two waiters (an
/// async one and a blocking one, say) cannot be registered on one queue by sharing it through an
/// `Arc` or a reference. Sharing a `&mut ConnectionEvents` gives no way to receive:
///
/// ```compile_fail,E0596
/// fn share(events: &siphon_rtp_engine::engine::ConnectionEvents) {
///     let _waiter = events.recv_async();
/// }
/// ```
///
/// ```compile_fail,E0596
/// fn share(events: &siphon_rtp_engine::engine::ConnectionEvents) {
///     let _ = events.recv();
/// }
/// ```
///
/// ```compile_fail,E0596
/// fn share(events: &siphon_rtp_engine::engine::ConnectionEvents) {
///     let _ = events.try_recv();
/// }
/// ```
///
/// ```compile_fail,E0596
/// fn share(events: &siphon_rtp_engine::engine::ConnectionEvents) {
///     let _ = events.recv_timeout(std::time::Duration::ZERO);
/// }
/// ```
///
/// ```compile_fail,E0596
/// fn share(events: &siphon_rtp_engine::engine::ConnectionEvents) {
///     let _ = events.try_iter();
/// }
/// ```
///
/// Two waiters on one owned queue are refused for the same reason:
///
/// ```compile_fail,E0499
/// fn two(events: &mut siphon_rtp_engine::engine::ConnectionEvents) {
///     let first = events.recv_async();
///     let second = events.recv_async();
///     drop((first, second));
/// }
/// ```
///
/// One owner reading is fine:
///
/// ```no_run
/// async fn read(events: &mut siphon_rtp_engine::engine::ConnectionEvents) {
///     let _ = events.recv_async().await;
///     let _ = events.try_recv();
///     let _ = events.try_iter().count();
///     let _ = events.recv_timeout(std::time::Duration::ZERO);
///     let _ = events.recv();
/// }
/// ```
#[derive(Debug)]
pub struct ConnectionEvents(flume::Receiver<Event>);

impl ConnectionEvents {
    /// A queue over a bare receiver, for tests of the code that drains one.
    #[cfg(test)]
    pub(crate) fn from_receiver(receiver: flume::Receiver<Event>) -> Self {
        Self(receiver)
    }

    /// The next event, waiting for one. Cancellation-safe.
    pub fn recv_async(&mut self) -> flume::r#async::RecvFut<'_, Event> {
        self.0.recv_async()
    }

    /// The next event if one is queued.
    pub fn try_recv(&mut self) -> Result<Event, flume::TryRecvError> {
        self.0.try_recv()
    }

    /// The events queued now, oldest first, without waiting.
    pub fn try_iter(&mut self) -> flume::TryIter<'_, Event> {
        self.0.try_iter()
    }

    /// The next event, waiting up to `duration` for one.
    pub fn recv_timeout(
        &mut self,
        duration: std::time::Duration,
    ) -> Result<Event, flume::RecvTimeoutError> {
        self.0.recv_timeout(duration)
    }

    /// The next event, blocking the thread until one arrives.
    pub fn recv(&mut self) -> Result<Event, flume::RecvError> {
        self.0.recv()
    }

    /// Whether nothing is queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// How many events are queued.
    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }
}

/// What an attachment gets.
pub(super) struct Attachment {
    /// The connection's own queue.
    pub(super) receiver: ConnectionEvents,
    /// The quiet-seat reports that were waiting for it, by `(conference_id, from_tag)`, with the
    /// instance of the newest of each.
    pub(super) handed_reports: HashMap<(String, String), Option<u64>>,
    /// Quiet-seat reports dropped to make room, oldest first.
    pub(super) dropped: Vec<DroppedReport>,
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

/// Note a dropped event, when it is a quiet-seat report.
fn shed(dropped: &mut Vec<DroppedReport>, queued: Queued) {
    if let Some((conference_id, from_tag)) = report_key(&queued.event) {
        dropped.push(DroppedReport {
            conference_id,
            from_tag,
            instance: queued.instance,
        });
    }
}

/// Routes one client's events (see the module docs).
pub(super) struct EventRouter {
    inbox: flume::Receiver<Event>,
    state: Mutex<State>,
    #[cfg(test)]
    hook: PauseHook,
}

impl EventRouter {
    pub(super) fn new(inbox: flume::Receiver<Event>) -> Self {
        Self {
            inbox,
            state: Mutex::new(State::default()),
            #[cfg(test)]
            hook: PauseHook::default(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // A poisoned lock still guards consistent queues: nothing here panics while holding it.
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Put `queued` where it belongs now. A full queue, the connection's or the buffer, drops its
    /// oldest event to make room.
    fn route(state: &mut State, queued: Queued, dropped: &mut Vec<DroppedReport>) -> Delivery {
        let Some(attached) = &mut state.attached else {
            Self::buffer(state, queued, dropped);
            return Delivery::Buffered;
        };
        attached.trim();
        if attached.sender.is_full() {
            // Late events are worthless: the oldest unread one goes, not the newest. Taking the
            // whole queue back (and putting all but the oldest back) is exact about which event
            // that was, whatever the connection reads meanwhile.
            let mut unread = attached.take_unread().into_iter();
            if let Some(oldest) = unread.next() {
                shed(dropped, oldest);
            }
            for kept in unread {
                // At most one under the capacity, into a queue this just emptied.
                if attached.sender.try_send(kept.event).is_ok() {
                    attached.instances.push_back(kept.instance);
                }
            }
        }
        match attached.sender.try_send(queued.event) {
            Ok(()) => {
                attached.instances.push_back(queued.instance);
                Delivery::Sent(attached.generation)
            }
            // The receiver cannot be gone (the router holds a clone of it), and the queue was just
            // made room in under this lock.
            Err(flume::TrySendError::Full(event) | flume::TrySendError::Disconnected(event)) => {
                shed(
                    dropped,
                    Queued {
                        event,
                        instance: queued.instance,
                    },
                );
                Delivery::Dropped
            }
        }
    }

    fn buffer(state: &mut State, queued: Queued, dropped: &mut Vec<DroppedReport>) {
        if state.buffer.len() >= DETACHED_BUFFER_CAPACITY {
            if let Some(oldest) = state.buffer.pop_front() {
                shed(dropped, oldest);
            }
        }
        state.buffer.push_back(queued);
    }

    /// Route everything waiting on the inbox, in order.
    fn drain_inbox(&self, state: &mut State, dropped: &mut Vec<DroppedReport>) {
        while let Ok(event) = self.inbox.try_recv() {
            Self::route(
                state,
                Queued {
                    event,
                    instance: None,
                },
                dropped,
            );
        }
    }

    /// Route what the actors have put on the inbox. Returns the reports dropped doing so.
    pub(super) fn pump_now(&self) -> Vec<DroppedReport> {
        let mut dropped = Vec::new();
        let mut state = self.lock();
        self.drain_inbox(&mut state, &mut dropped);
        dropped
    }

    /// Route `event`, raised as report `instance` when it is a quiet-seat report, after everything
    /// already on the inbox, so order is the order of production.
    pub(super) fn deliver(
        &self,
        event: Event,
        instance: Option<u64>,
    ) -> (Delivery, Vec<DroppedReport>) {
        let mut dropped = Vec::new();
        let mut state = self.lock();
        self.drain_inbox(&mut state, &mut dropped);
        let delivery = Self::route(&mut state, Queued { event, instance }, &mut dropped);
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
        let mut carried: VecDeque<Queued> = VecDeque::new();
        if let Some(mut previous) = state.attached.take() {
            carried.extend(previous.take_unread());
        }
        carried.extend(state.buffer.drain(..));
        while carried.len() > EVENT_QUEUE_CAPACITY {
            if let Some(oldest) = carried.pop_front() {
                shed(&mut dropped, oldest);
            }
        }
        let mut handed_reports = HashMap::new();
        let mut instances = VecDeque::new();
        for queued in carried {
            if let Some(key) = report_key(&queued.event) {
                handed_reports.insert(key, queued.instance);
            }
            instances.push_back(queued.instance);
            // Cannot fail: at most the queue's capacity, into an empty queue.
            let _ = sender.try_send(queued.event);
        }
        state.attached = Some(Attached {
            generation,
            sender,
            receiver: receiver.clone(),
            instances,
            #[cfg(test)]
            hook: Arc::clone(&self.hook),
        });
        Attachment {
            receiver: ConnectionEvents(receiver),
            handed_reports,
            dropped,
        }
    }

    /// The connection at `generation` has ended: what it had not read waits for the next one.
    /// A newer attachment is left alone. Returns the reports dropped doing so.
    pub(super) fn detach(&self, generation: ClientGeneration) -> Vec<DroppedReport> {
        let mut dropped = Vec::new();
        let mut state = self.lock();
        self.drain_inbox(&mut state, &mut dropped);
        if state
            .attached
            .as_ref()
            .is_some_and(|attached| attached.generation == generation)
        {
            if let Some(mut previous) = state.attached.take() {
                // Oldest first, ahead of anything buffered since (nothing can have been).
                for queued in previous.take_unread() {
                    Self::buffer(&mut state, queued, &mut dropped);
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
    /// `on_dropped` receives each batch of dropped reports.
    pub(super) async fn pump(self: Arc<Self>, on_dropped: impl Fn(Vec<DroppedReport>) + Send) {
        loop {
            let mut receive = Box::pin(self.inbox.recv_async());
            let routed = std::future::poll_fn(|context| {
                let mut state = self.lock();
                match Pin::new(&mut receive).poll(context) {
                    Poll::Ready(Ok(event)) => {
                        let mut dropped = Vec::new();
                        Self::route(
                            &mut state,
                            Queued {
                                event,
                                instance: None,
                            },
                            &mut dropped,
                        );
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
        on_dropped: impl Fn(Vec<DroppedReport>) + Send + 'static,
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

    fn dropped_tags(dropped: &[DroppedReport]) -> Vec<String> {
        dropped
            .iter()
            .map(|report| report.from_tag.clone())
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
        let mut attachment = router.attach(ClientGeneration(1));
        assert_eq!(tags(attachment.receiver.try_iter()), ["a", "b", "c"]);
        assert_eq!(attachment.handed_reports.len(), 3);
    }

    #[test]
    fn a_superseded_queue_is_never_fed_again_and_its_unread_events_move_on_in_order() {
        let (router, inbox) = router();
        let mut old = router.attach(ClientGeneration(1));
        inbox.send(inactive("a")).unwrap();
        inbox.send(inactive("b")).unwrap();
        router.pump_now();
        // `b` is unread when the replacement attaches, and `c` is produced after.
        assert_eq!(tags(old.receiver.try_recv()), ["a"]);
        let mut new = router.attach(ClientGeneration(2));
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
            let (_, shed) = router.deliver(inactive(&index.to_string()), None);
            dropped.extend(shed);
        }
        assert_eq!(dropped_tags(&dropped), ["0"]);
        let mut attachment = router.attach(ClientGeneration(1));
        let held = tags(attachment.receiver.try_iter());
        assert_eq!(held.len(), DETACHED_BUFFER_CAPACITY);
        assert_eq!(held.first().map(String::as_str), Some("1"));
    }

    #[test]
    fn a_full_connection_queue_drops_the_oldest_and_keeps_the_newest() {
        let (router, _inbox) = router();
        let mut attachment = router.attach(ClientGeneration(1));
        let mut dropped = Vec::new();
        for index in 0..=EVENT_QUEUE_CAPACITY as u64 {
            let (delivery, shed) = router.deliver(inactive(&index.to_string()), Some(index));
            assert_eq!(delivery, Delivery::Sent(ClientGeneration(1)));
            dropped.extend(shed);
        }
        // Nothing was reading: the 65th event pushed the first out, not itself.
        assert_eq!(dropped_tags(&dropped), ["0"]);
        assert_eq!(dropped[0].instance, Some(0), "named by the instance it was");
        let held = tags(attachment.receiver.try_iter());
        let expected: Vec<String> = (1..=EVENT_QUEUE_CAPACITY).map(|i| i.to_string()).collect();
        assert_eq!(held, expected, "the newest survives, in order");
    }

    #[test]
    fn a_dropped_report_is_named_exactly_whatever_the_connection_has_read() {
        let (router, _inbox) = router();
        let mut attachment = router.attach(ClientGeneration(1));
        for index in 0..EVENT_QUEUE_CAPACITY as u64 {
            router.deliver(inactive(&index.to_string()), Some(index));
        }
        // The connection reads three, then three more arrive, then one more than fits.
        assert_eq!(
            tags(attachment.receiver.try_iter().take(3)),
            ["0", "1", "2"]
        );
        let capacity = EVENT_QUEUE_CAPACITY as u64;
        for index in capacity..capacity + 3 {
            let (_, shed) = router.deliver(inactive(&index.to_string()), Some(index));
            assert!(shed.is_empty(), "there was room");
        }
        let (_, shed) = router.deliver(inactive("last"), Some(capacity + 3));
        assert_eq!(dropped_tags(&shed), ["3"], "the oldest unread one");
        assert_eq!(shed[0].instance, Some(3));
    }

    #[test]
    fn a_connection_reading_while_the_oldest_is_dropped_loses_no_order_and_no_instance() {
        // A real second thread reads the connection's queue while the router keeps it full and
        // drops the oldest over and over. Whatever the reader takes between the router's steps,
        // what it read is in order, and every dropped report is named by the instance it was.
        //
        // The reader is paced, not free-running: a free reader either keeps up (the queue never
        // fills, nothing is dropped) or is not scheduled at all (nothing is read between drops),
        // and which one happens is the scheduler's choice. Here the test grants it one read every
        // other delivery, so the queue fills and keeps dropping, and before each grant waits
        // (bounded) until the previous one was used. The granted read still runs on the reader's
        // own thread, concurrently with the router's trim and drain wherever it lands, and every
        // round is guaranteed to have reads between drops: the interleaving is asserted per round.
        use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
        for round in 0..20u64 {
            let (router, _inbox) = router();
            let attachment = router.attach(ClientGeneration(1));
            let mut receiver = attachment.receiver;
            let granted = Arc::new(AtomicU64::new(0));
            let reads = Arc::new(AtomicU64::new(0));
            let done = Arc::new(AtomicBool::new(false));
            let reader = {
                let (granted, reads, done) = (granted.clone(), reads.clone(), done.clone());
                std::thread::spawn(move || {
                    let mut read = Vec::new();
                    loop {
                        if reads.load(Ordering::SeqCst) < granted.load(Ordering::SeqCst) {
                            if let Ok(event) = receiver.try_recv() {
                                read.push(event);
                                reads.fetch_add(1, Ordering::SeqCst);
                                continue;
                            }
                        } else if done.load(Ordering::SeqCst) {
                            read.extend(receiver.try_iter());
                            return read;
                        }
                        std::thread::yield_now();
                    }
                })
            };
            let total = 3000u64;
            let mut dropped = Vec::new();
            let mut reads_at_last_drop = None;
            let mut interleaved = false;
            for index in 0..total {
                if index % 2 == 1 {
                    // The previous grant was used before the next is given, so the reader trails
                    // the router by at most one read, and that read races the delivery below.
                    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
                    while reads.load(Ordering::SeqCst) < granted.load(Ordering::SeqCst) {
                        assert!(
                            std::time::Instant::now() < deadline,
                            "round {round}: the reader stalled on a granted read"
                        );
                        std::thread::yield_now();
                    }
                    granted.fetch_add(1, Ordering::SeqCst);
                }
                let (_, shed) = router.deliver(inactive(&index.to_string()), Some(index));
                if !shed.is_empty() {
                    let now = reads.load(Ordering::SeqCst);
                    if reads_at_last_drop.is_some_and(|before| before != now) {
                        interleaved = true;
                    }
                    reads_at_last_drop = Some(now);
                }
                dropped.extend(shed);
            }
            done.store(true, Ordering::SeqCst);
            let read: Vec<u64> = reader
                .join()
                .unwrap()
                .iter()
                .filter_map(|event| report_key(event).map(|key| key.1.parse().unwrap()))
                .collect();
            assert!(
                read.windows(2).all(|pair| pair[0] < pair[1]),
                "round {round}: what the connection read is in order"
            );
            for report in &dropped {
                let tag: u64 = report.from_tag.parse().unwrap();
                assert_eq!(
                    report.instance,
                    Some(tag),
                    "round {round}: a dropped report is named by its own instance"
                );
            }
            let mut accounted: Vec<u64> = read
                .iter()
                .copied()
                .chain(
                    dropped
                        .iter()
                        .map(|report| report.from_tag.parse().unwrap()),
                )
                .collect();
            accounted.sort_unstable();
            let everything: Vec<u64> = (0..total).collect();
            assert_eq!(
                accounted, everything,
                "round {round}: read or dropped, once"
            );
            assert!(
                !dropped.is_empty(),
                "round {round}: the paced reader let the queue fill and drop"
            );
            assert!(
                interleaved,
                "round {round}: the reader read between two drops"
            );
        }
    }

    #[test]
    fn every_event_keeps_its_own_instance_whatever_was_read_before_the_oldest_dropped() {
        let capacity = EVENT_QUEUE_CAPACITY as u64;
        for read in 0..=capacity {
            let (router, _inbox) = router();
            let mut first = router.attach(ClientGeneration(1));
            for index in 0..capacity {
                router.deliver(inactive(&index.to_string()), Some(index));
            }
            // The connection reads `read` events from the front; then enough arrive for exactly
            // one to be dropped.
            assert_eq!(
                first.receiver.try_iter().take(read as usize).count() as u64,
                read
            );
            let mut dropped = Vec::new();
            for index in capacity..=capacity + read {
                dropped.extend(router.deliver(inactive(&index.to_string()), Some(index)).1);
            }
            assert_eq!(dropped.len(), 1, "read {read}: one dropped");
            assert_eq!(
                dropped[0].from_tag,
                read.to_string(),
                "read {read}: the oldest unread"
            );
            assert_eq!(
                dropped[0].instance,
                Some(read),
                "read {read}: its own instance"
            );
            // What survives keeps its instance across the hand-over to the next connection.
            let mut second = router.attach(ClientGeneration(2));
            let carried = tags(second.receiver.try_iter());
            assert_eq!(carried.len() as u64, capacity, "read {read}: the survivors");
            for tag in carried {
                assert_eq!(
                    second
                        .handed_reports
                        .get(&("room".to_string(), tag.clone())),
                    Some(&Some(tag.parse().unwrap())),
                    "read {read}: {tag} keeps its instance"
                );
            }
        }
    }

    #[test]
    fn the_instance_of_a_waiting_report_follows_it_to_the_connection_that_gets_it() {
        let (router, _inbox) = router();
        router.deliver(inactive("a"), Some(11));
        router.deliver(inactive("a"), Some(12));
        let first = router.attach(ClientGeneration(1));
        assert_eq!(
            first
                .handed_reports
                .get(&("room".to_string(), "a".to_string())),
            Some(&Some(12)),
            "the newest instance of the seat"
        );
        // Unread on the first connection, handed on to the second with its instance.
        let mut second = router.attach(ClientGeneration(2));
        assert_eq!(
            second
                .handed_reports
                .get(&("room".to_string(), "a".to_string())),
            Some(&Some(12))
        );
        assert_eq!(tags(second.receiver.try_iter()), ["a", "a"]);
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
        let mut second = router.attach(ClientGeneration(2));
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
        let mut attachment = router.attach(ClientGeneration(1));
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

    fn set_pause_hook(router: &EventRouter, hook: impl Fn(Pause) + Send + Sync + 'static) {
        *router.hook.lock().unwrap() = Some(Arc::new(hook));
    }

    fn clear_pause_hook(router: &EventRouter) {
        *router.hook.lock().unwrap() = None;
    }

    #[test]
    fn a_read_forced_into_the_trim_or_the_drain_keeps_every_instance() {
        // The connection reads `read` events from the front exactly while the router is in the
        // middle of making room: at the start of the trim, or after it saw the queue full and
        // before it takes the queue back. Whatever was read then, the dropped report and every
        // survivor still carry their own instance.
        let capacity = EVENT_QUEUE_CAPACITY as u64;
        for pause in [Pause::BeforeTrim, Pause::BeforeDrain] {
            for read in 0..=capacity {
                let (router, _inbox) = router();
                let attachment = router.attach(ClientGeneration(1));
                let events = Arc::new(Mutex::new(attachment.receiver));
                for index in 0..capacity {
                    router.deliver(inactive(&index.to_string()), Some(index));
                }
                let fired = Arc::new(std::sync::atomic::AtomicBool::new(false));
                {
                    let events = events.clone();
                    set_pause_hook(&router, move |at| {
                        if at == pause && !fired.swap(true, std::sync::atomic::Ordering::SeqCst) {
                            let mut events = events.lock().unwrap();
                            for _ in 0..read {
                                assert!(events.try_recv().is_ok());
                            }
                        }
                    });
                }
                let (_, dropped) = router.deliver(inactive("last"), Some(capacity));
                clear_pause_hook(&router);
                for report in &dropped {
                    let tag: u64 = report.from_tag.parse().unwrap();
                    assert_eq!(
                        report.instance,
                        Some(tag),
                        "{pause:?} read {read}: dropped report keeps its instance"
                    );
                    assert!(tag >= read, "{pause:?} read {read}: dropped one was unread");
                }
                let dropped_count = dropped.len() as u64;
                let mut second = router.attach(ClientGeneration(2));
                let survivors = tags(second.receiver.try_iter());
                assert_eq!(
                    survivors.len() as u64,
                    capacity + 1 - read - dropped_count,
                    "{pause:?} read {read}: unread, less the dropped"
                );
                for tag in survivors.iter().filter(|tag| tag.as_str() != "last") {
                    assert_eq!(
                        second
                            .handed_reports
                            .get(&("room".to_string(), tag.clone())),
                        Some(&Some(tag.parse().unwrap())),
                        "{pause:?} read {read}: {tag} keeps its instance"
                    );
                }
            }
        }
    }

    #[test]
    fn a_reader_thread_made_to_read_inside_every_trim_and_drain_loses_no_instance() {
        // A real reader thread is woken by the router in the middle of each trim and drain, reads
        // one event, and only then lets the router go on: the overlap is forced, not hoped for.
        let (router, _inbox) = router();
        let attachment = router.attach(ClientGeneration(1));
        let (at_sender, at_receiver) = flume::unbounded::<Pause>();
        let (done_sender, done_receiver) = flume::unbounded::<()>();
        let reader = std::thread::spawn(move || {
            let mut events = attachment.receiver;
            let mut read = Vec::new();
            let mut trims = 0u64;
            while let Ok(point) = at_receiver.recv() {
                // Read inside every drain, and inside one trim in four so the queue still fills.
                let reads = match point {
                    Pause::BeforeDrain => true,
                    Pause::BeforeTrim => {
                        trims += 1;
                        trims.is_multiple_of(4)
                    }
                };
                if reads {
                    if let Ok(event) = events.try_recv() {
                        read.push(event);
                    }
                }
                let _ = done_sender.send(());
            }
            read.extend(events.try_iter());
            read
        });
        let pauses = Arc::new(std::sync::atomic::AtomicU64::new(0));
        {
            let pauses = pauses.clone();
            set_pause_hook(&router, move |point| {
                pauses.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                if at_sender.send(point).is_ok() {
                    let _ = done_receiver.recv_timeout(std::time::Duration::from_secs(10));
                }
            });
        }
        let total = 500u64;
        let mut dropped = Vec::new();
        for index in 0..total {
            dropped.extend(router.deliver(inactive(&index.to_string()), Some(index)).1);
        }
        // Dropping the hook drops the handshake senders, which ends the reader.
        clear_pause_hook(&router);
        let read: Vec<u64> = reader
            .join()
            .unwrap()
            .iter()
            .filter_map(|event| report_key(event).map(|key| key.1.parse().unwrap()))
            .collect();
        assert!(
            pauses.load(std::sync::atomic::Ordering::SeqCst) >= total,
            "the router paused in every delivery"
        );
        assert!(read.windows(2).all(|pair| pair[0] < pair[1]), "in order");
        for report in &dropped {
            let tag: u64 = report.from_tag.parse().unwrap();
            assert_eq!(report.instance, Some(tag), "named by its own instance");
        }
        let mut second = router.attach(ClientGeneration(2));
        let leftover = tags(second.receiver.try_iter());
        let mut accounted: Vec<u64> = read
            .iter()
            .copied()
            .chain(
                dropped
                    .iter()
                    .map(|report| report.from_tag.parse().unwrap()),
            )
            .chain(leftover.iter().map(|tag| tag.parse().unwrap()))
            .collect();
        accounted.sort_unstable();
        assert_eq!(accounted, (0..total).collect::<Vec<_>>(), "once each");
    }
}
