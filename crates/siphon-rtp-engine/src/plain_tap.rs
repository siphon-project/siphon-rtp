//! The consumers of one crypto-bridge endpoint's plaintext RTP.
//!
//! A crypto bridge relays without decoding, so anything that wants a bridged call's audio — a
//! WebSocket tee, a decoded recording — takes a copy of the plaintext the bridge holds between its
//! two transforms and decodes it in a task of its own. Several can want it at once (a recorded call
//! that is also being transcribed), so an endpoint carries a *set* of taps keyed by the consumer's
//! own tag, and attaching or detaching one never disturbs another.
//!
//! A tap moves between owners while its consumer lives: a hold takes a bridge flow's taps into the
//! media actor and a release hands them back. A removal can therefore reach a set while the tap is
//! in transit between two of them and miss it, and the hand-over then reinstalls it. Rather than
//! chase every hand-over with a record of removed tags, a removed tap is made dead at its source:
//! the consumer stops and drops its receiver, so the sender can never deliver again wherever it
//! ends up, and a set drops a dead tap whenever it meets one ([`PlainTaps::live`] on every
//! hand-over, [`PlainTaps::prune_closed`] when [`PlainTaps::offer`] finds one). A removal is then
//! final however many owners the tap passes through afterwards.

use std::sync::Arc;

/// Where a tap's copies go. Bounded by its owner: the bridge never waits on a consumer.
pub type PlainTapSender = flume::Sender<bytes::Bytes>;

/// One endpoint's plaintext taps.
///
/// The bridge snapshots its flow on every datagram, so this clones as one reference-count bump
/// (or nothing at all on an untapped endpoint) rather than a `Vec` copy. Mutation happens only on
/// the control path and rebuilds the list.
#[derive(Clone, Default)]
pub struct PlainTaps {
    taps: Option<Arc<[(String, PlainTapSender)]>>,
    /// The pcap capture's feed of this endpoint (see [`BridgedCopy`]), which rides the same hand-overs.
    capture: Option<BridgeCaptureSender>,
}

/// Which hop of a bridged datagram a [`BridgedCopy`] is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BridgeHop {
    /// The datagram as the endpoint's peer sent it, after the crypto.
    Ingress,
    /// The datagram as the bridge sends it on, before the crypto toward its receiver.
    Egress,
}

/// One plaintext datagram of a captured crypto-bridge call, with the facts the capture needs to
/// write it truthfully: the engine endpoint it passed through, the address on the other end, and the
/// wall clock when it did. RTP and RTCP alike.
#[derive(Clone, Debug)]
pub struct BridgedCopy {
    /// Whether the peer sent it to the engine or the engine sends it on.
    pub hop: BridgeHop,
    /// The engine endpoint that received it (ingress) or sends it (egress).
    pub endpoint: siphon_rtp_datapath::EndpointId,
    /// Where an ingress datagram came from, or where an egress datagram actually goes.
    pub peer: std::net::SocketAddr,
    /// Microseconds since the Unix epoch when the bridge handled it.
    pub wall_micros: u64,
    /// The plaintext packet.
    pub data: bytes::Bytes,
}

/// Where a capture's copies go. Bounded: the bridge never waits on the capture.
pub type BridgeCaptureSender = flume::Sender<BridgedCopy>;

impl PlainTaps {
    /// Feed the pcap capture from this endpoint, or stop feeding it.
    pub fn set_capture(&mut self, sender: Option<BridgeCaptureSender>) {
        self.capture = sender;
    }

    /// Whether a pcap capture is fed from this endpoint.
    #[must_use]
    pub fn capturing(&self) -> bool {
        self.capture.is_some()
    }

    /// Offer the capture one datagram, stamped now. Returns whether its consumer has gone, for the
    /// owner to [`Self::prune_closed`] its set. A full queue loses the copy (late media is
    /// worthless and the bridge never waits).
    pub fn offer_capture(
        &self,
        hop: BridgeHop,
        endpoint: siphon_rtp_datapath::EndpointId,
        peer: std::net::SocketAddr,
        plaintext: &[u8],
    ) -> bool {
        let Some(capture) = &self.capture else {
            return false;
        };
        let wall_micros = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| {
                u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX)
            });
        matches!(
            capture.try_send(BridgedCopy {
                hop,
                endpoint,
                peer,
                wall_micros,
                data: bytes::Bytes::copy_from_slice(plaintext),
            }),
            Err(flume::TrySendError::Disconnected(_))
        )
    }

    /// Add the tap labelled `tag`, replacing one already carrying that tag.
    pub fn add(&mut self, tag: &str, tap: PlainTapSender) {
        let mut taps = self.without(tag);
        taps.push((tag.to_string(), tap));
        self.taps = Some(taps.into());
    }

    /// Remove the tap labelled `tag`, leaving every other one in place. Idempotent.
    pub fn remove(&mut self, tag: &str) {
        let taps = self.without(tag);
        self.taps = (!taps.is_empty()).then(|| taps.into());
    }

    /// Every live tap but the one labelled `tag`.
    fn without(&self, tag: &str) -> Vec<(String, PlainTapSender)> {
        self.taps
            .iter()
            .flat_map(|taps| taps.iter())
            .filter(|(existing, tap)| existing != tag && !tap.is_disconnected())
            .cloned()
            .collect()
    }

    /// Drop every tap whose consumer has gone. Cheap when none has.
    pub fn prune_closed(&mut self) {
        if self
            .capture
            .as_ref()
            .is_some_and(flume::Sender::is_disconnected)
        {
            self.capture = None;
        }
        let any_closed = self
            .taps
            .iter()
            .flat_map(|taps| taps.iter())
            .any(|(_, tap)| tap.is_disconnected());
        if any_closed {
            let taps: Vec<_> = self
                .taps
                .iter()
                .flat_map(|taps| taps.iter())
                .filter(|(_, tap)| !tap.is_disconnected())
                .cloned()
                .collect();
            self.taps = (!taps.is_empty()).then(|| taps.into());
        }
    }

    /// This set without the taps whose consumer has gone: what an owner takes over at a hand-over.
    #[must_use]
    pub fn live(mut self) -> Self {
        self.prune_closed();
        self
    }

    /// The tags of the attached taps.
    #[cfg(test)]
    #[must_use]
    pub fn tags(&self) -> Vec<String> {
        self.taps
            .iter()
            .flat_map(|taps| taps.iter())
            .map(|(tag, _)| tag.clone())
            .collect()
    }

    /// Whether no consumer is attached.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.taps.is_none()
    }

    /// Offer one accepted plaintext RTP datagram to every tap: copied once, shared between them.
    /// A tap that has fallen behind loses the datagram rather than delaying the relay — late audio
    /// is worthless. Returns whether a tap's consumer has gone, for the owner to
    /// [`Self::prune_closed`] its set.
    pub fn offer(&self, plaintext: &[u8]) -> bool {
        self.offer_except(plaintext, &[])
    }

    /// [`Self::offer`], skipping the taps labelled in `skip`: the taps a takeover has replaced
    /// (a recording's "what the taken party hears" channel, which carries the bot while one has
    /// the party). The skipped taps stay attached, so they carry on from the same set when the
    /// takeover ends. No allocation: `skip` is a handful of labels and is empty in the common case.
    pub fn offer_except(&self, plaintext: &[u8], skip: &[String]) -> bool {
        let Some(taps) = &self.taps else {
            return false;
        };
        let copy = bytes::Bytes::copy_from_slice(plaintext);
        let mut closed = false;
        for (tag, tap) in taps.iter() {
            if skip.iter().any(|skipped| skipped == tag) {
                continue;
            }
            closed |= matches!(
                tap.try_send(copy.clone()),
                Err(flume::TrySendError::Disconnected(_))
            );
        }
        closed
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_untapped_endpoint_offers_to_nobody() {
        let taps = PlainTaps::default();
        assert!(taps.is_empty());
        taps.offer(&[0x80, 0x00]);
    }

    #[test]
    fn every_tap_receives_each_datagram() {
        let mut taps = PlainTaps::default();
        let (tee, tee_received) = flume::bounded(4);
        let (recording, recording_received) = flume::bounded(4);
        taps.add("tee-1", tee);
        taps.add("rec-1", recording);
        taps.offer(&[0x80, 0x00, 0x01]);
        assert_eq!(
            tee_received.try_recv().expect("tee copy").as_ref(),
            [0x80, 0x00, 0x01]
        );
        assert_eq!(
            recording_received
                .try_recv()
                .expect("recording copy")
                .as_ref(),
            [0x80, 0x00, 0x01]
        );
    }

    #[test]
    fn a_skipped_tap_stays_attached_and_hears_again_once_it_is_not_skipped() {
        let mut taps = PlainTaps::default();
        let (tee, tee_received) = flume::bounded(4);
        let (recording, recording_received) = flume::bounded(4);
        taps.add("tee-1", tee);
        taps.add("rec-1", recording);
        taps.offer_except(&[0x80, 0x01], &["rec-1".to_string()]);
        assert!(tee_received.try_recv().is_ok(), "the other tap is offered");
        assert!(
            recording_received.try_recv().is_err(),
            "the skipped tap is not"
        );
        taps.offer_except(&[0x80, 0x02], &[]);
        assert!(recording_received.try_recv().is_ok(), "no longer skipped");
        assert_eq!(taps.tags().len(), 2, "skipping never detaches");
    }

    #[test]
    fn removing_one_tap_leaves_the_other_attached() {
        let mut taps = PlainTaps::default();
        let (tee, tee_received) = flume::bounded(4);
        let (recording, recording_received) = flume::bounded(4);
        taps.add("tee-1", tee);
        taps.add("rec-1", recording);
        taps.remove("tee-1");
        taps.offer(&[0x80]);
        assert!(
            tee_received.try_recv().is_err(),
            "the removed tap hears nothing"
        );
        assert!(recording_received.try_recv().is_ok());
        assert!(!taps.is_empty());
        taps.remove("rec-1");
        assert!(taps.is_empty());
        taps.remove("rec-1");
        assert!(taps.is_empty(), "removing an absent tap is a no-op");
    }

    #[test]
    fn adding_a_tag_twice_replaces_the_earlier_tap() {
        let mut taps = PlainTaps::default();
        let (first, first_received) = flume::bounded(4);
        let (second, second_received) = flume::bounded(4);
        taps.add("tee-1", first);
        taps.add("tee-1", second);
        taps.offer(&[0x80]);
        assert!(first_received.try_recv().is_err());
        assert!(second_received.try_recv().is_ok());
    }

    #[test]
    fn a_full_tap_drops_the_datagram_without_starving_the_others() {
        let mut taps = PlainTaps::default();
        let (stalled, stalled_received) = flume::bounded(1);
        let (healthy, healthy_received) = flume::bounded(4);
        taps.add("stalled", stalled);
        taps.add("healthy", healthy);
        taps.offer(&[0x01]);
        taps.offer(&[0x02]);
        assert_eq!(stalled_received.len(), 1, "bounded: the second was dropped");
        assert_eq!(healthy_received.len(), 2);
    }

    #[test]
    fn a_tap_whose_consumer_has_gone_is_reported_and_pruned() {
        let mut taps = PlainTaps::default();
        let (dead, dead_received) = flume::bounded(4);
        let (live, live_received) = flume::bounded(4);
        taps.add("rec-1", dead);
        taps.add("tee-1", live);
        assert!(!taps.offer(&[0x80]), "both consumers are there");
        drop(dead_received);
        assert!(taps.offer(&[0x80]), "the stopped consumer is reported");
        taps.prune_closed();
        assert_eq!(taps.tags(), vec!["tee-1".to_string()]);
        assert!(!taps.offer(&[0x80]));
        assert_eq!(live_received.len(), 3);
        drop(live_received);
        assert!(taps.live().is_empty(), "a set of dead taps is empty");
    }

    #[test]
    fn a_dead_tap_handed_over_does_not_come_back_and_a_new_add_drops_it() {
        let mut taps = PlainTaps::default();
        let (dead, dead_received) = flume::bounded(4);
        taps.add("rec-1", dead);
        drop(dead_received);
        assert!(taps.clone().live().is_empty());
        let (tee, _tee_received) = flume::bounded(4);
        taps.add("tee-1", tee);
        assert_eq!(taps.tags(), vec!["tee-1".to_string()]);
    }

    #[test]
    fn a_snapshot_keeps_delivering_after_the_tap_is_removed_from_the_flow() {
        // The bridge clones the set out of the map before it works on a datagram; a detach racing
        // that datagram must not panic or lose the copy already in flight.
        let mut taps = PlainTaps::default();
        let (tap, received) = flume::bounded(4);
        taps.add("rec-1", tap);
        let snapshot = taps.clone();
        taps.remove("rec-1");
        snapshot.offer(&[0x80]);
        assert!(received.try_recv().is_ok());
    }

    #[test]
    fn a_capture_gets_each_datagram_with_its_hop_endpoint_and_peer() {
        let mut taps = PlainTaps::default();
        assert!(!taps.capturing());
        let (sender, receiver) = flume::bounded(4);
        taps.set_capture(Some(sender));
        assert!(taps.capturing());
        let peer: std::net::SocketAddr = "192.0.2.7:4000".parse().expect("address");
        assert!(!taps.offer_capture(
            BridgeHop::Egress,
            siphon_rtp_datapath::EndpointId(3),
            peer,
            &[0x80, 0x00, 0x09]
        ));
        let copy = receiver.try_recv().expect("the copy");
        assert_eq!(copy.hop, BridgeHop::Egress);
        assert_eq!(copy.endpoint, siphon_rtp_datapath::EndpointId(3));
        assert_eq!(copy.peer, peer);
        assert_eq!(copy.data.as_ref(), [0x80, 0x00, 0x09]);
        assert!(copy.wall_micros > 1_600_000_000_000_000);
    }

    #[test]
    fn a_capture_whose_consumer_went_is_reported_and_pruned() {
        let mut taps = PlainTaps::default();
        let (sender, receiver) = flume::bounded(1);
        taps.set_capture(Some(sender));
        drop(receiver);
        let peer: std::net::SocketAddr = "192.0.2.7:4000".parse().expect("address");
        assert!(taps.offer_capture(
            BridgeHop::Ingress,
            siphon_rtp_datapath::EndpointId(1),
            peer,
            &[0x80]
        ));
        taps.prune_closed();
        assert!(!taps.capturing());
        // A capture never counts as a tee or recording consumer.
        assert!(taps.is_empty());
    }
}
