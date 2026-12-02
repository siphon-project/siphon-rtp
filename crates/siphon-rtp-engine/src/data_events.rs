//! The queue a controller's data channel events travel through.
//!
//! A WebRTC data channel (RFC 8831) carries application signalling, so a message that never reaches
//! the controller is a stuck call. Neither existing event path can promise that:
//!
//! * the ordinary queue is bounded at 64 and sheds under backpressure, because a late
//!   `media_timeout` is worth nothing;
//! * the `rtcp_app` queue ([`crate::app_events`]) sheds its **oldest** event when full, which is
//!   right for floor state and wrong for a message stream.
//!
//! So data channel events get a queue of their own, drained by the same connection loop, with three
//! properties:
//!
//! * **One FIFO per controller.** Every channel's `data_channel_open`, `data_channel_message` and
//!   `data_channel_closed` share it, so each channel's events reach the controller in the order the
//!   engine read them (RFC 8831 §6.6 ordered delivery is then not undone on the way out).
//! * **Never shed.** Nothing is dropped from the queue and nothing is dropped on the way in. A
//!   message the queue cannot hold is refused to its producer, which closes the channel with
//!   [`siphon_rtp_proto::DataChannelCloseReason::Overflow`] (a stream reset, RFC 8831 §6.7) and
//!   reports that close, so the controller learns it lost the channel instead of finding a gap.
//! * **A close always fits.** The bound counts the slot of a channel's eventual
//!   `data_channel_closed` from the moment its `data_channel_open` is admitted, so reporting the
//!   overflow itself (or the end of an association) cannot be refused by the queue it reports on.
//!
//! The bound is [`DATA_EVENT_QUEUE_CAPACITY`] events per controller, shared by all its legs. See that
//! constant for why that number.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use siphon_rtp_proto::Event;

/// Events one controller's data channel queue holds before it refuses more.
///
/// 512, counting a channel's reserved close slot. A controller drains this queue from the same
/// connection loop that serves its commands, at network speed, so a healthy controller sits near
/// empty; the bound is only the room a stall may take before the engine stops buffering on its
/// behalf. It is deliberately smaller than the `rtcp_app` queue (4096): those events are a few dozen
/// octets, whereas a data channel message may be up to the leg's message size limit (64 KiB by
/// default, RFC 8841 §5), so 512 events bound a stuck controller's backlog to a few tens of MiB
/// in the worst case and to a few KiB for signalling-sized messages, instead of growing without
/// limit. The per-channel rate limit of the SCTP host (10 000 messages a second, bursts of 2 000)
/// is above this on purpose: past the bound the channel is closed with `overflow`, a loud and
/// recoverable outcome, rather than the engine absorbing a flood.
pub const DATA_EVENT_QUEUE_CAPACITY: usize = 512;

/// The queue was full: the event was not queued.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the data channel event queue is full")]
pub struct QueueFull;

/// A controller's data channel event queue: cheap to clone, every clone feeds the same FIFO.
#[derive(Clone)]
pub struct DataEventQueue {
    sender: flume::Sender<Event>,
    /// Kept so the queue can never report itself disconnected while a producer holds it.
    receiver: flume::Receiver<Event>,
    /// Slots spoken for: events queued, plus one reserved close slot per channel whose open event
    /// was admitted and whose close event has not yet been queued. Never above `capacity`.
    committed: Arc<AtomicUsize>,
    capacity: usize,
}

impl DataEventQueue {
    /// An empty queue admitting at most `capacity` events (close reservations included).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        // The transport itself is sized to the bound, so a send the accounting admitted cannot be
        // refused for room.
        let (sender, receiver) = flume::bounded(capacity.max(1));
        Self {
            sender,
            receiver,
            committed: Arc::new(AtomicUsize::new(0)),
            capacity: capacity.max(1),
        }
    }

    /// The end the connection loop drains.
    #[must_use]
    pub fn receiver(&self) -> DataEventReceiver {
        DataEventReceiver {
            receiver: self.receiver.clone(),
            committed: self.committed.clone(),
        }
    }

    /// Events waiting to be written.
    #[must_use]
    pub fn len(&self) -> usize {
        self.receiver.len()
    }

    /// Whether nothing is waiting.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.receiver.is_empty()
    }

    /// Take `slots` of the bound, or none.
    fn reserve(&self, slots: usize) -> Result<(), QueueFull> {
        let mut committed = self.committed.load(Ordering::Acquire);
        loop {
            let total = committed.checked_add(slots).ok_or(QueueFull)?;
            if total > self.capacity {
                return Err(QueueFull);
            }
            match self.committed.compare_exchange_weak(
                committed,
                total,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Ok(()),
                Err(current) => committed = current,
            }
        }
    }

    fn send(&self, event: Event) {
        // The accounting admitted this event against a transport of the same size, and the queue
        // holds a receiver, so the only refusal left is unreachable; if it ever happened the event
        // would be lost loudly rather than silently.
        if self.sender.try_send(event).is_err() {
            tracing::error!(
                target: "siphon_rtp::control",
                "data channel event refused by an admitted queue slot; event lost"
            );
        }
    }

    /// Queue the `data_channel_open` of a channel, reserving the slot its `data_channel_closed` will
    /// take. Refused when the queue cannot hold both, in which case the channel is not reported open
    /// (and so is never reported closed).
    ///
    /// # Errors
    /// [`QueueFull`].
    pub fn push_open(&self, event: Event) -> Result<(), QueueFull> {
        self.reserve(2)?;
        self.send(event);
        Ok(())
    }

    /// Queue one `data_channel_message`, leaving every reserved close slot untouched.
    ///
    /// # Errors
    /// [`QueueFull`]: the caller closes the channel with `overflow` and reports it with
    /// [`Self::push_closed`].
    pub fn push_message(&self, event: Event) -> Result<(), QueueFull> {
        self.reserve(1)?;
        self.send(event);
        Ok(())
    }

    /// Queue the `data_channel_closed` of a channel whose open was admitted by [`Self::push_open`].
    /// It takes the slot that open reserved, so it always fits.
    pub fn push_closed(&self, event: Event) {
        self.send(event);
    }
}

/// The draining end of a [`DataEventQueue`]: releases each event's slot as the event is taken.
#[derive(Clone)]
pub struct DataEventReceiver {
    receiver: flume::Receiver<Event>,
    committed: Arc<AtomicUsize>,
}

impl DataEventReceiver {
    /// The next event, waiting for one. Cancellation-safe: a receive that loses a `select!` race
    /// consumes nothing. A closed queue never yields (it cannot close while a sink holds it).
    pub async fn recv(&self) -> Event {
        match self.receiver.recv_async().await {
            Ok(event) => {
                self.committed.fetch_sub(1, Ordering::AcqRel);
                event
            }
            Err(_) => std::future::pending().await,
        }
    }

    /// The next event, waiting for one, **without** releasing its slot: the slot stays spoken for
    /// until [`Self::release`] says the event was written. A connection that parks an event behind a
    /// held call lane keeps the bound honest this way, so a controller that does not read cannot
    /// make the engine buffer past the capacity in the connection's own memory.
    pub async fn recv_held(&self) -> Event {
        match self.receiver.recv_async().await {
            Ok(event) => event,
            Err(_) => std::future::pending().await,
        }
    }

    /// Release the slot of one event taken with [`Self::recv_held`] once it is written or abandoned.
    pub fn release(&self) {
        self.committed.fetch_sub(1, Ordering::AcqRel);
    }

    /// The next event if one is waiting.
    #[must_use]
    pub fn try_recv(&self) -> Option<Event> {
        let event = self.receiver.try_recv().ok()?;
        self.committed.fetch_sub(1, Ordering::AcqRel);
        Some(event)
    }

    /// Events waiting.
    #[must_use]
    pub fn len(&self) -> usize {
        self.receiver.len()
    }

    /// Whether nothing is waiting.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.receiver.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use siphon_rtp_proto::DataChannelCloseReason;

    use super::*;

    fn open(stream_id: u16) -> Event {
        Event::DataChannelOpen {
            call_id: "c".into(),
            from_tag: "f".into(),
            label: "chat".into(),
            stream_id,
            protocol: String::new(),
        }
    }

    fn message(stream_id: u16, text: &str) -> Event {
        Event::DataChannelMessage {
            call_id: "c".into(),
            from_tag: "f".into(),
            label: "chat".into(),
            stream_id,
            binary: false,
            payload: text.into(),
        }
    }

    fn closed(stream_id: u16, reason: DataChannelCloseReason) -> Event {
        Event::DataChannelClosed {
            call_id: "c".into(),
            from_tag: "f".into(),
            label: "chat".into(),
            stream_id,
            reason,
        }
    }

    #[test]
    fn events_come_out_in_the_order_they_went_in() {
        let queue = DataEventQueue::new(16);
        queue.push_open(open(2)).expect("open");
        for index in 0..5 {
            queue
                .push_message(message(2, &index.to_string()))
                .expect("room");
        }
        queue.push_closed(closed(2, DataChannelCloseReason::Peer));
        let receiver = queue.receiver();
        let mut heard = Vec::new();
        while let Some(event) = receiver.try_recv() {
            heard.push(event);
        }
        assert_eq!(heard.len(), 7);
        assert_eq!(heard[0], open(2));
        assert_eq!(heard[3], message(2, "2"));
        assert_eq!(heard[6], closed(2, DataChannelCloseReason::Peer));
    }

    #[test]
    fn a_full_queue_refuses_a_message_and_sheds_nothing() {
        let queue = DataEventQueue::new(6);
        queue.push_open(open(2)).expect("open (two slots)");
        // 6 - 2 = 4 slots left for messages.
        for index in 0..4 {
            queue
                .push_message(message(2, &index.to_string()))
                .expect("room");
        }
        assert_eq!(queue.push_message(message(2, "4")), Err(QueueFull));
        let receiver = queue.receiver();
        let texts: Vec<_> = std::iter::from_fn(|| receiver.try_recv())
            .filter_map(|event| match event {
                Event::DataChannelMessage { payload, .. } => Some(payload),
                _ => None,
            })
            .collect();
        assert_eq!(
            texts,
            ["0", "1", "2", "3"],
            "every admitted message survives"
        );
    }

    #[test]
    fn the_close_of_an_open_channel_always_fits_a_full_queue() {
        let queue = DataEventQueue::new(4);
        queue.push_open(open(2)).expect("open");
        queue.push_message(message(2, "a")).expect("room");
        queue.push_message(message(2, "b")).expect("room");
        assert_eq!(queue.push_message(message(2, "c")), Err(QueueFull));
        // The reservation made at open time holds the slot, so the overflow itself is reportable.
        queue.push_closed(closed(2, DataChannelCloseReason::Overflow));
        assert_eq!(queue.len(), 4);
    }

    #[test]
    fn an_open_that_cannot_be_paired_with_its_close_is_refused() {
        let queue = DataEventQueue::new(3);
        queue.push_open(open(2)).expect("open (two slots)");
        // One slot left: an open needs two (itself and its close).
        assert_eq!(queue.push_open(open(4)), Err(QueueFull));
        queue.push_message(message(2, "fits")).expect("one slot");
    }

    #[test]
    fn draining_releases_slots_and_a_closed_channel_gives_its_reservation_back() {
        let queue = DataEventQueue::new(4);
        let receiver = queue.receiver();
        queue.push_open(open(2)).expect("open");
        queue.push_closed(closed(2, DataChannelCloseReason::Peer));
        // The close used the slot its open reserved: two events, two slots in use.
        queue.push_open(open(4)).expect("the other two slots");
        assert_eq!(queue.push_message(message(4, "x")), Err(QueueFull), "full");
        assert!(receiver.try_recv().is_some());
        assert!(receiver.try_recv().is_some());
        // Channel 2's two slots are free again, channel 4's close reservation is untouched.
        queue.push_message(message(4, "x")).expect("room");
        queue.push_message(message(4, "y")).expect("room");
        assert_eq!(queue.push_message(message(4, "z")), Err(QueueFull));
        queue.push_closed(closed(4, DataChannelCloseReason::Local));
    }

    #[test]
    fn clones_feed_one_fifo_with_one_bound() {
        let queue = DataEventQueue::new(3);
        let other = queue.clone();
        queue.push_open(open(2)).expect("open");
        other.push_message(message(2, "a")).expect("room");
        assert_eq!(queue.push_message(message(2, "b")), Err(QueueFull));
        assert_eq!(other.len(), 2);
    }

    #[tokio::test]
    async fn the_receiver_waits_for_an_event_and_releases_its_slot() {
        let queue = DataEventQueue::new(2);
        let receiver = queue.receiver();
        let waiting = tokio::spawn({
            let receiver = receiver.clone();
            async move { receiver.recv().await }
        });
        queue.push_open(open(2)).expect("open");
        assert_eq!(waiting.await.expect("task"), open(2));
        // The open's own slot is free again; the close reservation remains.
        queue.push_closed(closed(2, DataChannelCloseReason::Local));
        assert_eq!(
            receiver.recv().await,
            closed(2, DataChannelCloseReason::Local)
        );
        queue.push_open(open(4)).expect("everything released");
    }

    #[tokio::test]
    async fn a_held_event_keeps_its_slot_until_it_is_released() {
        let queue = DataEventQueue::new(3);
        let receiver = queue.receiver();
        queue.push_open(open(2)).expect("open");
        queue.push_message(message(2, "a")).expect("room");
        assert_eq!(queue.push_message(message(2, "b")), Err(QueueFull));
        // Taken but not written: still counted, so the queue stays full.
        let held = receiver.recv_held().await;
        assert_eq!(held, open(2));
        assert_eq!(queue.push_message(message(2, "b")), Err(QueueFull));
        receiver.release();
        queue
            .push_message(message(2, "b"))
            .expect("the slot came back");
    }

    #[test]
    fn concurrent_producers_never_overshoot_the_bound() {
        let queue = DataEventQueue::new(64);
        let mut handles = Vec::new();
        for thread in 0..8u16 {
            let queue = queue.clone();
            handles.push(std::thread::spawn(move || {
                let mut admitted = 0usize;
                for index in 0..64 {
                    if queue
                        .push_message(message(thread, &index.to_string()))
                        .is_ok()
                    {
                        admitted += 1;
                    }
                }
                admitted
            }));
        }
        let admitted: usize = handles
            .into_iter()
            .map(|handle| handle.join().expect("producer"))
            .sum();
        assert_eq!(
            admitted, 64,
            "exactly the bound, however the producers race"
        );
        assert_eq!(queue.len(), 64);
    }
}
