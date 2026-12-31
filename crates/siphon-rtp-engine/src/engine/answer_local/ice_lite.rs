//! The ice-lite responder on a single-leg call: a browser on a local leg (IVR, announcement,
//! voicemail) or on a WebSocket takeover leg is served without `--ice-full`.
//!
//! The responder answers the browser's connectivity checks and adopts the source of a nominating one
//! into the datapath's latch (RFC 8445 §7.3.1.5). That latch gates only a `Forward` rule, and a
//! single-leg call is `Redirect`: its egress belongs to the media actor or to the bridge's drain task.
//! So the datapath's published source (`Datapath::watch_ice_validated`) is followed here and handed to
//! whichever of the two owns the endpoint, exactly as a full agent's selection is, and the leg sends
//! nothing until a check has validated a source (RFC 8445 §12) and then sends to it (§12.1.1), also
//! after a later nomination moves it. Ingress is already gated to that same source at layer 4 by the
//! datapath (docs/security-and-nat.md §4).

use siphon_rtp_datapath::{Datapath, EndpointId, IceConfig};
use std::net::SocketAddr;
use std::time::Duration;
use tokio::sync::watch;

use crate::ice;
use crate::sdp;

use super::Engine;

/// How a validated source is offered to the leg that owns the endpoint. A selection is a control
/// message on a bounded mailbox (late media is dropped before a queue grows), so the owner can
/// refuse it for a moment: that is congestion, retried with a growing wait for as long as the leg
/// lives. No owner at all is a different thing, either a hand-over between the media actor and the
/// bridge, which the new owner closes within moments, or a call that is gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Delivery {
    Delivered,
    Congested,
    NoOwner,
    /// A newer follower has taken over the endpoint: this one must deliver nothing more.
    Stale,
}

/// Take `epoch`'s turn to deliver: run `deliver` only while `epoch` is still the follower the
/// endpoint's turn names, and hold the turn for the whole delivery. A new follower
/// ([`begin_turn`]) waits for a delivery in flight to finish before it is entitled to its own, and
/// from then on every delivery of an older follower is [`Delivery::Stale`]. That orders the deliveries
/// themselves, not just the tasks making them: aborting a follower cannot interrupt a delivery
/// already running, and in a chain of replacements the oldest one could otherwise still be
/// delivering when the newest starts.
fn take_turn(
    turn: &std::sync::Mutex<u64>,
    epoch: u64,
    deliver: impl FnOnce() -> Delivery,
) -> Delivery {
    let current = turn
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if *current != epoch {
        return Delivery::Stale;
    }
    deliver()
}

/// Start a new follower's epoch: from here on no older follower may deliver. Waits for a delivery in
/// flight, which holds the turn.
fn begin_turn(turn: &std::sync::Mutex<u64>) -> u64 {
    let mut current = turn
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    *current += 1;
    *current
}

/// The pace of delivery retries and how long an endpoint may stay without an owner before the
/// follower concludes the call is gone.
#[derive(Debug, Clone, Copy)]
struct Retry {
    first: Duration,
    longest: Duration,
    owner_grace: Duration,
}

const RETRY: Retry = Retry {
    first: Duration::from_millis(10),
    longest: Duration::from_millis(500),
    owner_grace: Duration::from_secs(5),
};

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Whether an ICE-offering caller is served on a single-leg call, and with what.
    ///
    /// `Ok(true)`: run ICE on the leg, with the full agent under `--ice-full` (it needs the offer's
    /// credentials and candidates to check against) and the ice-lite responder otherwise (it needs
    /// the offer's credentials, which authenticate the peer's checks). `Ok(false)`: no ICE on the
    /// leg. An offer that carries nothing to serve is declined on a local leg, which runs on the
    /// signalled address (RFC 8839 §5.1: an answer without ICE attributes means ICE is not used),
    /// and refused on a takeover leg, where it cannot be left to run on a `c=` the browser may not
    /// be reachable at.
    ///
    /// # Errors
    /// The refusal reason, led by the stable token `ws-takeover-ice-unsupported`.
    pub(in crate::engine) fn single_leg_ice_wanted(
        &self,
        takeover: bool,
        offered_ice: bool,
        peer: &Option<ice::IceCredentials>,
        info: &sdp::MediaInfo,
    ) -> Result<bool, String> {
        if !offered_ice {
            return Ok(false);
        }
        let full = self.ice_agents.is_some();
        let servable = if full {
            peer.is_some() && !info.candidates.is_empty()
        } else {
            peer.is_some()
        };
        if servable {
            return Ok(true);
        }
        if !takeover {
            return Ok(false);
        }
        Err(if full {
            "ws-takeover-ice-unsupported: the ICE offer carries no usable credentials or \
             candidates, so no agent can run on the takeover leg"
        } else {
            "ws-takeover-ice-unsupported: the ICE offer carries no usable credentials, so the \
             ice-lite responder has nothing to authenticate the peer's checks against"
        }
        .to_string())
    }

    /// Put the ice-lite responder on a single-leg call's endpoint, record the ICE session on the
    /// call (so a re-offer can tell a restart from a restatement), and follow the source it
    /// validates. Returns `false` when the datapath publishes no validated source for the endpoint,
    /// in which case the leg would never open and the caller must not go on with it.
    pub(super) fn arm_single_leg_ice_lite(
        &self,
        call_id: &str,
        near_rtp: siphon_rtp_datapath::Endpoint,
        arming: super::IceArming<'_>,
    ) -> bool {
        let super::IceArming {
            config,
            peer,
            remote_candidates,
            local_candidates,
            controlling,
        } = arming;
        if let Some(mut call) = self.calls.get_mut(call_id) {
            call.ice = Some(ice::IceCredentials {
                ufrag: config.local_ufrag.clone(),
                pwd: config.local_pwd.clone(),
            });
            call.near_remote_ice = peer.cloned();
            call.near_remote_candidates = remote_candidates.to_vec();
            call.near_local_candidates = local_candidates.to_vec();
            // RFC 8445 §6.1.1: the answerer controls only against a lite offerer.
            call.near_peer_is_lite = controlling;
        }
        self.datapath.set_ice(near_rtp.id, Some(config));
        self.signal_lite_candidates(near_rtp.id, [near_rtp.id], remote_candidates);
        self.follow_single_leg_ice(near_rtp.id)
    }

    /// Tell the datapath the peer's signalled candidates on ice-lite `endpoints` (`rtp` the RTP one,
    /// any other RTCP), each its own component's: the only addresses a later nomination may move a
    /// path to (docs/security-and-nat.md §4 layer 4, "a later nomination"). Harmless on an endpoint a
    /// full agent owns: its datapath responder answers nothing, and the agent checks the candidates
    /// itself.
    pub(in crate::engine) fn signal_lite_candidates(
        &self,
        rtp: EndpointId,
        endpoints: impl IntoIterator<Item = EndpointId>,
        remote_candidates: &[siphon_rtp_ice::Candidate],
    ) {
        for endpoint in endpoints {
            let component = if endpoint == rtp { 1 } else { 2 };
            self.datapath.set_ice_remote_candidates(
                endpoint,
                remote_candidates
                    .iter()
                    .filter(|candidate| candidate.component == component)
                    .map(|candidate| candidate.address)
                    .collect(),
            );
        }
    }

    /// (Re)start following `endpoint`'s validated source. A new follower reads the current value
    /// first, so it also **replays** the last publication: the way a new owner of the leg (the
    /// bridge after an attach, the pipeline after a detach) learns the source that was validated
    /// before it existed. A no-op under `--ice-full`, whose selection reaches the owner through the
    /// sweep.
    pub(in crate::engine) fn follow_single_leg_ice(&self, endpoint: EndpointId) -> bool {
        if self.ice_agents.is_some() {
            return true;
        }
        let Some(validated) = self.datapath.watch_ice_validated(endpoint) else {
            return false;
        };
        let media = self.media.clone();
        let ws = self.ws.clone();
        let turn = self.lite_follow_turns.entry(endpoint).or_default().clone();
        // The new follower owns every delivery from here on; the old one is stopped, and one it is
        // in the middle of finishes first (it holds the turn) and is the last it makes.
        let epoch = begin_turn(&turn);
        if let Some((_, previous)) = self.seat_ice_followers.remove(&endpoint) {
            previous.abort();
        }
        let follower = tokio::spawn(async move {
            follow_validated_source(validated, endpoint, RETRY, |remote| {
                take_turn(&turn, epoch, || {
                    // Both registries are told, without short-circuiting: only one owns the
                    // endpoint, and neither is told anything it does not.
                    let media_took = media.ice_selected(endpoint, remote);
                    let ws_took = ws.ice_selected(endpoint, remote);
                    if media_took || ws_took {
                        Delivery::Delivered
                    } else if media.owns(endpoint) || ws.owns(endpoint) {
                        Delivery::Congested
                    } else {
                        Delivery::NoOwner
                    }
                })
            })
            .await;
        });
        self.seat_ice_followers.insert(endpoint, follower);
        true
    }

    /// Install a restart's new credentials on the ice-lite responder of a single-leg call's
    /// endpoints. The responder has no agent to rebuild, and the re-offer's answer advertises the new
    /// credentials already: without this the browser checks the new session against a responder still
    /// answering the old one, and the holder of the old credentials could still nominate a source.
    /// Installing them clears the old session's nomination order (RFC 8445 §9.1.1.1) while the
    /// validated source stays, and so does the media on it until the new session nominates one
    /// (§9.3). A no-op under `--ice-full`, whose agents the re-offer rebuilds itself.
    pub(in crate::engine) fn restart_lite_responder(
        &self,
        restarted_single_leg: bool,
        endpoints: impl IntoIterator<Item = EndpointId>,
        credentials: Option<&ice::IceCredentials>,
    ) {
        let (true, None, Some(credentials)) = (restarted_single_leg, &self.ice_agents, credentials)
        else {
            return;
        };
        let config = IceConfig {
            local_ufrag: credentials.ufrag.clone(),
            local_pwd: credentials.pwd.clone(),
        };
        for endpoint in endpoints {
            self.datapath.set_ice(endpoint, Some(config.clone()));
        }
    }

    /// Whether the party of a leg receives media: its direction lets it (RFC 3264 §5.1), and, on a
    /// leg that runs no ICE, its media address is not the all-zeros one, the older way to hold
    /// (RFC 3264 §8.4). On a leg that runs ICE `0.0.0.0` with port 9 is the trickle placeholder
    /// (RFC 8840 §4.1.1, RFC 8839 §4.3.1 and §4.2.5), which says nothing about direction, so the
    /// address is not read. The one rule every gate of a leg is derived from (the join, a joined re-offer and the
    /// end of a join).
    pub(in crate::engine) fn leg_receives(
        &self,
        direction: crate::sdp::MediaDirection,
        remote_rtp: Option<std::net::SocketAddr>,
        endpoint: EndpointId,
    ) -> bool {
        direction.receives()
            && (self.runs_ice(endpoint)
                || remote_rtp
                    .is_none_or(|address| super::super::reoffer::is_real_address(&address)))
    }

    /// Whether a responder or an agent runs ICE on a single-leg call's endpoint: what decides that a
    /// pipeline or bridge built for it starts withheld until a source is validated (RFC 8445 §12).
    pub(in crate::engine) fn runs_ice(&self, endpoint: EndpointId) -> bool {
        let agent = self
            .ice_agents
            .as_ref()
            .is_some_and(|agents| agents.runs(endpoint));
        agent
            || (self.ice_agents.is_none() && self.datapath.watch_ice_validated(endpoint).is_some())
    }

    /// The validated source an ice-lite leg's DTLS handshake follows, `None` for a leg that is not
    /// gated on ICE or runs a full agent (which re-points the bridge through `set_ice_selected`).
    pub(in crate::engine) fn lite_validated_source(
        &self,
        endpoint: EndpointId,
        gate_on_ice: bool,
    ) -> Option<watch::Receiver<Option<SocketAddr>>> {
        if gate_on_ice && self.ice_agents.is_none() {
            self.datapath.watch_ice_validated(endpoint)
        } else {
            None
        }
    }
}

/// Hand every source `validated` publishes to `deliver`, until the publisher is gone or the endpoint
/// has had no owner for `retry.owner_grace`. A source the owner refuses for congestion is offered
/// again with a growing wait, and a newer publication replaces it: only the latest is ever
/// pending, and it is never given up on while the leg lives.
async fn follow_validated_source(
    mut validated: watch::Receiver<Option<SocketAddr>>,
    endpoint: EndpointId,
    retry: Retry,
    deliver: impl Fn(SocketAddr) -> Delivery,
) {
    'latest: loop {
        let current = *validated.borrow_and_update();
        if let Some(remote) = current {
            let mut wait = retry.first;
            let mut without_owner: Option<tokio::time::Instant> = None;
            loop {
                match deliver(remote) {
                    Delivery::Delivered => break,
                    Delivery::Stale => return,
                    Delivery::Congested => without_owner = None,
                    Delivery::NoOwner => {
                        let since = *without_owner.get_or_insert_with(tokio::time::Instant::now);
                        if since.elapsed() >= retry.owner_grace {
                            tracing::debug!(
                                target: "siphon_rtp::media",
                                ?endpoint, %remote,
                                "no owner took the ICE-validated source (the call is gone); no longer following it"
                            );
                            return;
                        }
                    }
                }
                tokio::select! {
                    changed = validated.changed() => {
                        if changed.is_err() {
                            return; // the publisher is gone: the endpoint's ICE state is gone
                        }
                        continue 'latest;
                    }
                    () = tokio::time::sleep(wait) => wait = (wait * 2).min(retry.longest),
                }
            }
            tracing::debug!(
                target: "siphon_rtp::media",
                ?endpoint, %remote,
                "ice-lite leg follows the source a nominating check validated (RFC 8445 §12.1.1)"
            );
        }
        if validated.changed().await.is_err() {
            return; // the datapath dropped the publisher: the endpoint's ICE state is gone
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;

    const FAST: Retry = Retry {
        first: Duration::from_millis(1),
        longest: Duration::from_millis(4),
        owner_grace: Duration::from_millis(100),
    };

    fn address(text: &str) -> SocketAddr {
        text.parse().expect("address")
    }

    #[tokio::test]
    async fn a_published_source_is_delivered_and_a_later_one_replaces_it() {
        let (publisher, validated) = watch::channel(None);
        let delivered = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = delivered.clone();
        let task = tokio::spawn(follow_validated_source(
            validated,
            EndpointId(7),
            FAST,
            move |remote| {
                sink.lock().expect("sink").push(remote);
                Delivery::Delivered
            },
        ));
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert!(
            delivered.lock().expect("sink").is_empty(),
            "nothing is delivered before a source is validated (RFC 8445 §12)"
        );
        publisher.send_replace(Some(address("203.0.113.9:41000")));
        tokio::time::sleep(Duration::from_millis(30)).await;
        publisher.send_replace(Some(address("203.0.113.9:41002")));
        tokio::time::sleep(Duration::from_millis(30)).await;
        assert_eq!(
            *delivered.lock().expect("sink"),
            vec![address("203.0.113.9:41000"), address("203.0.113.9:41002")],
            "each published source is handed on, in order"
        );
        drop(publisher);
        tokio::time::timeout(Duration::from_secs(1), task)
            .await
            .expect("the follower ends with the publisher")
            .expect("no panic");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn a_chain_of_replacements_cannot_deliver_an_older_source_after_a_newer_one() {
        // F0 is caught in the middle of delivering source A (a delivery is a plain call, which an
        // abort cannot interrupt). F1 replaces it and is itself replaced by F2 before F0's delivery
        // is over, so F1 never gets to wait for F0. F2's B must still come after A, and F0's next
        // source must never be delivered at all.
        let turn = Arc::new(std::sync::Mutex::new(0u64));
        let log = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));

        let epoch0 = begin_turn(&turn);
        let (publisher0, validated0) = watch::channel(Some(address("203.0.113.9:41000")));
        let f0 = {
            let (turn, log) = (turn.clone(), log.clone());
            tokio::spawn(follow_validated_source(
                validated0,
                EndpointId(7),
                FAST,
                move |remote| {
                    take_turn(&turn, epoch0, || {
                        log.lock().expect("log").push(format!("{remote} begins"));
                        std::thread::sleep(Duration::from_millis(200));
                        log.lock().expect("log").push(format!("{remote} ends"));
                        Delivery::Delivered
                    })
                },
            ))
        };
        while log.lock().expect("log").is_empty() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }

        // F1 starts (blocked behind F0's delivery) and is dropped for F2 at once.
        let turn_for_f1 = turn.clone();
        let f1 = tokio::task::spawn_blocking(move || begin_turn(&turn_for_f1));
        tokio::time::sleep(Duration::from_millis(20)).await;
        f1.abort();
        let turn_for_f2 = turn.clone();
        let epoch2 = tokio::task::spawn_blocking(move || begin_turn(&turn_for_f2))
            .await
            .expect("f2 epoch");
        let (_publisher2, validated2) = watch::channel(Some(address("203.0.113.9:41002")));
        let f2 = {
            let (turn, log) = (turn.clone(), log.clone());
            tokio::spawn(follow_validated_source(
                validated2,
                EndpointId(7),
                FAST,
                move |remote| {
                    take_turn(&turn, epoch2, || {
                        log.lock().expect("log").push(format!("{remote} delivered"));
                        Delivery::Delivered
                    })
                },
            ))
        };
        // F0 learns a newer source of its own after it was replaced: it must be refused.
        publisher0.send_replace(Some(address("203.0.113.9:41004")));
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(
            *log.lock().expect("log"),
            vec![
                "203.0.113.9:41000 begins".to_string(),
                "203.0.113.9:41000 ends".to_string(),
                "203.0.113.9:41002 delivered".to_string(),
            ],
            "B follows A's delivery, and the replaced follower delivers nothing afterwards"
        );
        assert!(f0.is_finished(), "the replaced follower stood down");
        f2.abort();
    }

    #[tokio::test]
    async fn a_wedged_mailbox_never_costs_the_leg_its_selection() {
        // Congestion outlasts the owner grace by far: a follower that treated a refusal as a gone
        // owner would have exited long before the mailbox drains.
        let (publisher, validated) = watch::channel(Some(address("203.0.113.9:41000")));
        let attempts = Arc::new(AtomicU32::new(0));
        let counter = attempts.clone();
        let task = tokio::spawn(follow_validated_source(
            validated,
            EndpointId(7),
            FAST,
            move |_| {
                if counter.fetch_add(1, Ordering::SeqCst) >= 100 {
                    Delivery::Delivered
                } else {
                    Delivery::Congested
                }
            },
        ));
        tokio::time::sleep(Duration::from_millis(900)).await;
        assert!(
            attempts.load(Ordering::SeqCst) > 100,
            "retried past the grace until the mailbox took it ({} attempts)",
            attempts.load(Ordering::SeqCst)
        );
        assert!(!task.is_finished(), "still following after the delivery");
        drop(publisher);
        task.await.expect("no panic");
    }

    #[tokio::test]
    async fn a_newer_source_replaces_a_pending_one_instead_of_queueing_behind_it() {
        let (publisher, validated) = watch::channel(Some(address("203.0.113.9:41000")));
        let accepted = Arc::new(std::sync::Mutex::new(Vec::new()));
        let sink = accepted.clone();
        let task = tokio::spawn(follow_validated_source(
            validated,
            EndpointId(7),
            FAST,
            move |remote| {
                // The mailbox refuses the first source however often it is offered.
                if remote.port() == 41000 {
                    Delivery::Congested
                } else {
                    sink.lock().expect("sink").push(remote);
                    Delivery::Delivered
                }
            },
        ));
        tokio::time::sleep(Duration::from_millis(30)).await;
        publisher.send_replace(Some(address("203.0.113.9:41002")));
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(
            *accepted.lock().expect("sink"),
            vec![address("203.0.113.9:41002")],
            "the latest source is delivered while the older one is still refused"
        );
        drop(publisher);
        task.await.expect("no panic");
    }

    #[tokio::test]
    async fn an_owner_that_appears_within_the_grace_takes_the_source() {
        // The hand-over between the media actor and the bridge leaves the endpoint without an owner
        // for a moment; the new owner must still be told.
        let (publisher, validated) = watch::channel(Some(address("203.0.113.9:41000")));
        let attempts = Arc::new(AtomicU32::new(0));
        let counter = attempts.clone();
        let task = tokio::spawn(follow_validated_source(
            validated,
            EndpointId(7),
            FAST,
            move |_| {
                if counter.fetch_add(1, Ordering::SeqCst) >= 3 {
                    Delivery::Delivered
                } else {
                    Delivery::NoOwner
                }
            },
        ));
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(attempts.load(Ordering::SeqCst), 4);
        assert!(!task.is_finished());
        drop(publisher);
        task.await.expect("no panic");
    }

    #[tokio::test]
    async fn a_call_that_stays_without_an_owner_ends_the_follower() {
        let (publisher, validated) = watch::channel(Some(address("203.0.113.9:41000")));
        let task = tokio::spawn(follow_validated_source(
            validated,
            EndpointId(7),
            FAST,
            |_| Delivery::NoOwner,
        ));
        tokio::time::timeout(Duration::from_secs(3), task)
            .await
            .expect("the follower gives up on a call that is gone")
            .expect("no panic");
        drop(publisher);
    }
}
