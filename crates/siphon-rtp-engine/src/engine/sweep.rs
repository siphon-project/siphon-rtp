//! Periodic engine work: idle-media reaping, latch refresh, and driving ICE agents, TURN
//! allocations and consent.

use siphon_rtp_datapath::{Datapath, EndpointId, FlowAction};
use siphon_rtp_proto::{Event, MediaTimeoutReason};
use siphon_rtp_stun::turn_client::TurnAction;
use std::net::SocketAddr;

use crate::ice::driver::{AgentOutcome, CommittedMove, ConsentOutcome};

use super::{Engine, PromotionReason};

mod ice_move;

impl<D: Datapath + Clone + Send + 'static> Engine<D> {
    /// Reap calls whose media has been idle for at least `idle_ticks`, freeing their ports/FDs and
    /// registry/quota slots, and return the reaped call ids. Deterministic: it reads the datapath's
    /// logical clock, so tests drive it via `advance_clock` rather than wall time (never
    /// `Instant::now()`). (docs/security-and-nat.md §4 layer 6.)
    ///
    /// **Silence only means a dead path while someone was expected to speak.** A dead media path and a
    /// held call are indistinguishable at the packet layer — both are silence — and only the SDP says
    /// which it is. RFC 3264 §8.4 lets a party that holds a call send nothing at all, and its peer
    /// answers `recvonly` and correctly sends nothing back, so a rule that reads "no packets from
    /// anyone" tears down a call whose user is still holding the handset. Hold, park and queue are all
    /// exactly that state, and they last minutes.
    ///
    /// So a call the signalling has taken off two-way media (`Call::is_held`) is measured against
    /// `held_idle_ticks` — a much longer ceiling (`--held-media-timeout-secs`) so a call abandoned on
    /// hold still ends eventually, with `0` disabling it so such a call never ages out. Everything else
    /// keeps the dead-path rule unchanged, down to reading the same endpoint set. The
    /// [`MediaTimeoutReason`] on the event says which rule fired.
    ///
    /// **And silence that was never due is not a dead path either.** A controller anchors a call when
    /// it *builds the offer*, before it dials, so a call that is still ringing has no media by
    /// definition: its activity sits at `created_tick` because nothing has been sent yet, not because
    /// something stopped. Judging that against `idle_ticks` puts the media budget in a race with the
    /// controller's ring budget, and the anchor wins it, having been created a fraction of a second
    /// before the ring deadline was armed — so a call that rings out is reported as a media fault and
    /// the controller's own ring-timeout path never runs. A call that was anchored before anyone
    /// answered it (`Call::anchored_before_answer` — `offer`, not `answer_local`, whose command *is*
    /// the answer) and has carried **no** accepted packet on any endpoint is therefore measured
    /// against `setup_ticks` (`--setup-timeout-secs`, `0` disables it) and reported as
    /// [`MediaTimeoutReason::SetupTimeout`], so a controller can tell "the far end went silent" from
    /// "nothing ever arrived". It is the same split rtpengine makes between its `timeout` and its
    /// `silent-timeout`, for the same reason.
    ///
    /// The three ceilings are tried in that order — held, then setup, then dead path — because a call
    /// the signalling has explicitly suspended is the one whose silence is *most* expected, whether or
    /// not it has carried media yet. The setup rule is the strictly narrower claim: it applies only
    /// while nothing has **ever** arrived, and the first accepted packet on any leg moves the call onto
    /// the dead-path rule for good (`last_activity` is sticky — it is never reset). A caller that sends
    /// a burst of early media and then stops while the far end is still ringing therefore lands on the
    /// dead-path rule from that burst onwards: a packet did arrive, so it is judged as one that
    /// stopped.
    pub async fn reap_idle(
        &self,
        idle_ticks: u64,
        held_idle_ticks: u64,
        setup_ticks: u64,
    ) -> Vec<String> {
        // A recording that ended on its own still holds its added sources until something lets
        // them go; this sweep is that something.
        self.release_sources_of_ended_recordings().await;
        // A tee whose server closed on it likewise keeps its taps and its hold until reaped.
        self.reap_ended_ws_tees().await;
        let now = self.datapath.now_ticks();
        // First pass (no `.await`, so holding the shard guards is fine): find the idle calls.
        let mut stale = Vec::new();
        for entry in self.calls.iter() {
            let call = entry.value();
            // A held call with its ceiling disabled can never be reaped whatever the endpoints say,
            // so it skips the scan below entirely — that scan is the only per-call cost this sweep
            // pays, and a parked-call-heavy node is exactly where it would otherwise add up.
            let held = call.is_held();
            if held && held_idle_ticks == 0 {
                continue;
            }
            // A call whose leg was taken back out of a room (`conference_leave`) relays nothing and
            // is judged like any call. One still seated is judged too, but reported rather than freed
            // (below).
            // Measured exactly as before — the latest accepted packet across every endpoint, text
            // included (RFC 4103 text is media too, and a text-only exchange is not a dead path). `0`
            // is the datapath's documented "no accepted packet yet" sentinel ([`Datapath::
            // last_activity`]), so a zero maximum across every endpoint is a call that has never
            // carried media, which is what picks the setup ceiling below. The sentinel is exact
            // because a backend's clock never reports `0` while it is running (the loopback backend
            // starts at one), so no accepted packet can ever stamp it.
            let mut last_media = 0;
            for endpoint in call.all_endpoint_ids() {
                if let Some(seen) = self.datapath.last_activity(endpoint) {
                    last_media = last_media.max(seen);
                }
            }
            let (budget, reason) = if held {
                (held_idle_ticks, MediaTimeoutReason::HeldTooLong)
            } else if call.anchored_before_answer && last_media == 0 {
                (setup_ticks, MediaTimeoutReason::SetupTimeout)
            } else {
                (idle_ticks, MediaTimeoutReason::NoMedia)
            };
            // `0` disables the setup ceiling (the held one is handled above). It is never a valid
            // *media* timeout, so this only ever spares a call still in setup.
            if budget == 0 {
                continue;
            }
            // Fall back to the call's creation, which is the baseline until the first packet lands. A
            // held call that *does* carry music-on-hold refreshes its own ceiling, which is right: it
            // is demonstrably alive.
            let last_activity = last_media.max(call.created_tick);
            if now.saturating_sub(last_activity) >= budget {
                stale.push((entry.key().clone(), reason));
            }
        }
        // Second pass: tear each idle call down (no map guard held across the awaits). Shared with
        // consent failure — both are dead-path detections and must free identical state. A seated
        // call leg is the exception `reap_call` makes: reported against its call, never freed.
        let mut reaped = Vec::new();
        for (call_id, reason) in stale {
            // Reported, not reaped: the call is still there for its controller to delete.
            if self.seated_room(&call_id).is_some() {
                let last_activity = self.call_last_activity(&call_id);
                self.report_seat_timeout(&call_id, reason, last_activity);
                continue;
            }
            let cdr_reason = match reason {
                MediaTimeoutReason::HeldTooLong => "held_timeout",
                MediaTimeoutReason::SetupTimeout => "setup_timeout",
                _ => "media_timeout",
            };
            if self.reap_call(&call_id, cdr_reason, reason).await {
                reaped.push(call_id);
            }
        }
        reaped
    }

    /// Point everything that follows an ICE endpoint's media path, beyond the datapath's own gate and
    /// forward rule, at `remote`: on a selection, and on a move the datapath committed.
    fn follow_ice_path(&self, endpoint: EndpointId, remote: SocketAddr) {
        // A conference seat is not a relay leg — the room, not a forward rule, owns its egress — so
        // adopting the source is not enough: the room must be told, or it would keep sending the mix
        // to the signalled `c=` address (for a NATed ICE peer, one it cannot receive on) and keep
        // dropping ingress on its pending gate. A no-op for the common case of a 2-party leg.
        self.conference.ice_selected(endpoint, remote);
        // Same for a WebSocket-takeover leg: the bridge's drain task owns its egress, so without this
        // the downlink would keep going to the signalled `c=` while the registry's pending gate kept
        // dropping ingress. A no-op for any other leg.
        self.ws.ice_selected(endpoint, remote);
        // And for a leg the engine's own pipeline carries — a locally answered call, or a transcoded
        // one — whose egress the actor owns just as a takeover bridge owns its.
        self.media.ice_selected(endpoint, remote);
        // A DTLS-SRTP leg keys the path ICE chose: this releases a gated handshake and re-points its
        // records and media at the selected pair (RFC 8445 §12). A no-op for a leg with no DTLS
        // bridge.
        self.dtls_bridge().set_ice_selected(endpoint, remote);
    }

    /// Act on the moves the datapath committed (docs/security-and-nat.md §4 layer 4, "a later
    /// nomination"): the gate already admits the new source and refuses the old one. An ice-lite
    /// endpoint's followers watch its validated source, which the commit already published
    /// (`Datapath::watch_ice_validated`), as they do for its first nomination. A full agent is told,
    /// and is the one source of truth for its endpoint's path (see [`Self::settle_committed_move`]).
    fn follow_ice_moves(&self, now_ms: u64) {
        for (endpoint, remote) in self.datapath.take_ice_moves() {
            let outcome = self
                .ice_agents
                .as_ref()
                .map_or(CommittedMove::NoAgent, |agents| {
                    agents.confirm_move(endpoint, remote, now_ms)
                });
            self.settle_committed_move(endpoint, remote, outcome);
        }
    }

    /// Settle one committed move of `endpoint` to `remote` by what its full agent made of it. When the
    /// agent follows, the rest of the path is re-pointed as on its selection. When it no longer stood
    /// behind the move (it withdrew or replaced the proposal while the commit was in flight), the
    /// datapath is put back on the pair the agent has selected, which publishes that source again, and
    /// nothing is reported as moved. The revert is the engine's write, not a move of the peer's: the
    /// hold-down the committed move started still stands. An agent with no pair selected (`to` is
    /// `None`, as after it was rebuilt) has nothing to put back, so the datapath stays on the moved pair,
    /// which the peer's media or an authenticated probe proved, until the agent's own selection replaces it.
    pub(in crate::engine) fn settle_committed_move(
        &self,
        endpoint: EndpointId,
        remote: SocketAddr,
        outcome: CommittedMove,
    ) {
        match outcome {
            CommittedMove::Followed => self.follow_ice_path(endpoint, remote),
            CommittedMove::NoAgent => {}
            CommittedMove::Revert { to, session } => {
                let restored = to.is_some_and(|selected| {
                    self.datapath
                        .adopt_source_in_session(endpoint, selected, session)
                });
                tracing::info!(
                    target: "siphon_rtp::media",
                    ?endpoint, %remote, ?to, restored,
                    "ICE move not followed: the agent no longer stood behind it"
                );
                return;
            }
        }
        tracing::info!(
            target: "siphon_rtp::media",
            ?endpoint, %remote,
            "ICE media path moved to a later nomination"
        );
    }

    /// Drive the full RFC 8445 agents one tick at `now_ms`: hand them the STUN the datapath
    /// forwarded, let them emit checks, and act on what they decide.
    ///
    /// A no-op unless `--ice full` is set. Called on a sub-second clock (the RFC's `Ta` pacing is
    /// 50 ms and its initial RTO 500 ms — far finer than the 1 Hz media sweep), which is why it takes
    /// an explicit millisecond rather than reading the datapath's logical tick.
    pub async fn drive_ice_agents(&self, now_ms: u64) -> Vec<String> {
        // Probes of a keyed leg's proposed move, verified with its key, then the moves the datapath
        // committed since the last tick, an ice-lite leg's as much as an agent's.
        self.settle_ice_move_probes();
        self.follow_ice_moves(now_ms);
        // The checks an offered leg receives before its answer are answered under ICE-lite too.
        let Some(agents) = self.ice_agents.clone() else {
            self.drive_early_ice(now_ms).await;
            return Vec::new();
        };
        // Ingest first, so a check that arrived this tick is answered on this tick.
        let mut outcomes = agents.drain_events(now_ms);
        outcomes.extend(agents.poll(now_ms));

        // Keep every live allocation alive and reachable before handling this tick's outcomes: a
        // lapsed allocation or a missing permission silently stops the relay carrying anything.
        self.drive_turn_allocations(now_ms).await;

        let mut failed = Vec::new();
        for outcome in outcomes {
            match outcome {
                AgentOutcome::Send {
                    endpoint,
                    dst,
                    datagram,
                } => {
                    if let Err(error) = self.datapath.send(endpoint, dst, &datagram).await {
                        // Transient: the RFC 8489 retransmission covers it, and the checklist's own
                        // failure path covers a pair that never works.
                        tracing::debug!(
                            target: "siphon_rtp::media",
                            ?endpoint, %dst, %error,
                            "failed to transmit ICE connectivity check"
                        );
                    }
                }
                AgentOutcome::Selected {
                    endpoint,
                    call_id,
                    remote,
                    session,
                } => {
                    // The one write that opens the media path. The datapath's forward rule already
                    // prefers an endpoint's adopted source over the signalled `out_dst`, so this both
                    // gates ingress to the selected pair and re-points the sibling's egress at it —
                    // and RFC 7675 consent, which resolves its target from the same adopted source,
                    // follows the selection without being told.
                    // Refused when the endpoint has moved on to another ICE session since the agent
                    // decided (a restart landed while this outcome was queued): the old session's
                    // pair must not become the new session's path (RFC 8445 §9).
                    if !self
                        .datapath
                        .adopt_source_in_session(endpoint, remote, session)
                    {
                        tracing::debug!(
                            target: "siphon_rtp::media",
                            %call_id, ?endpoint, %remote,
                            "ICE selection of a previous session dropped (RFC 8445 §9)"
                        );
                        continue;
                    }
                    self.follow_ice_path(endpoint, remote);
                    tracing::info!(
                        target: "siphon_rtp::media",
                        %call_id, ?endpoint, %remote,
                        "ICE selected a candidate pair (RFC 8445 §8.1.1) — media path open"
                    );
                }
                AgentOutcome::MoveProposed {
                    endpoint,
                    call_id,
                    remote,
                    session,
                } => {
                    // Nothing moves yet: the datapath commits the move when the peer's media arrives
                    // from `remote`, and `follow_ice_moves` re-points the rest then.
                    let recorded = self.datapath.propose_ice_move(endpoint, remote, session);
                    tracing::debug!(
                        target: "siphon_rtp::media",
                        %call_id, ?endpoint, %remote, recorded,
                        "ICE later nomination proposed, waiting for the peer's media"
                    );
                }
                AgentOutcome::MoveWithdrawn {
                    endpoint,
                    call_id,
                    remote,
                } => {
                    let withdrawn = self.datapath.withdraw_ice_move(endpoint, remote);
                    tracing::debug!(
                        target: "siphon_rtp::media",
                        %call_id, ?endpoint, %remote, withdrawn,
                        "ICE later nomination withdrawn, the path stays"
                    );
                }
                AgentOutcome::TurnDatagram { endpoint, datagram } => {
                    // An allocation response (Allocate / Refresh / CreatePermission / ChannelBind).
                    if let Some(mut allocation) = self.ice_relays.get_mut(&endpoint) {
                        allocation.client.on_datagram(&datagram, now_ms);
                    }
                }
                AgentOutcome::Failed { endpoint, call_id } => {
                    // RFC 8445 §8.1.2: every pair failed, so there is no path to this peer at all.
                    // A conference seat is dropped rather than reaped as a call: it has no `MediaCall`
                    // to tear down, and leaving it seated would hold a room open around a participant
                    // that can never be reached — its gate would stay pending forever.
                    // A live call's seated leg is its call's, not the room's: it falls through to the
                    // call path below, which reports it against the call.
                    if let Some((conference_id, tag)) = self
                        .conference
                        .participant_at(endpoint)
                        .filter(|(room, tag)| self.conference.seated_call(room, tag).is_none())
                    {
                        // A seat can own more than one endpoint (audio plus an RFC 9071 text leg),
                        // so free every one `leave` hands back — not just the ICE one that failed.
                        for seat_endpoint in self.conference.leave(&conference_id, &tag) {
                            self.stop_seat_ice_follow(&[seat_endpoint]);
                            self.retire_dtls_endpoints(&[seat_endpoint]);
                            self.endpoint_calls.remove(&seat_endpoint);
                            self.awaiting_media.remove(&seat_endpoint);
                            self.release_endpoint(seat_endpoint).await;
                        }
                        self.end_orphaned_seat_x3().await;
                        tracing::warn!(
                            target: "siphon_rtp::media",
                            conference = %conference_id, tag, ?endpoint,
                            "ICE failed for a conference seat — no candidate pair succeeded; \
                             participant removed"
                        );
                        failed.push(conference_id);
                        continue;
                    }
                    // A forwarding-room seat is dropped the same way: no pair means it can never be
                    // reached, and its gate would stay pending forever.
                    if let Some((room_id, tag)) = self.conference.forward().seat_at(endpoint) {
                        self.release_forward_seat(&room_id, &tag).await;
                        tracing::warn!(
                            target: "siphon_rtp::media",
                            room = %room_id, tag, ?endpoint,
                            "ICE failed for a forwarding seat — no candidate pair succeeded; seat removed"
                        );
                        failed.push(room_id);
                        continue;
                    }
                    // An ICE failure is a dead path: no candidate pair ever succeeded, so there is no
                    // media path to be held on. `NoMedia`, never the held reason.
                    if self
                        .reap_call(&call_id, "ice_failed", MediaTimeoutReason::NoMedia)
                        .await
                    {
                        tracing::warn!(
                            target: "siphon_rtp::media",
                            %call_id, ?endpoint,
                            "ICE failed — no candidate pair succeeded; call torn down"
                        );
                        failed.push(call_id);
                    }
                }
            }
        }
        // A data-only call whose peer has stopped sending consent checks on its selected pair
        // (RFC 7675 §5.1) is lost too, on the same clock.
        failed.extend(self.drive_full_agent_liveness(now_ms).await);
        failed
    }

    /// Drive every live TURN allocation one tick (RFC 5766): transmit whatever the client has due,
    /// make sure each remote candidate the checklist may probe has a permission, and push any change
    /// in the bound channels down to the datapath.
    ///
    /// This is what keeps a relayed candidate *usable* rather than merely advertised. An allocation
    /// that is not refreshed lapses and the relay silently stops carrying media mid-call; a peer with
    /// no permission has its traffic dropped by the server (§9), so its pairs fail for a reason that
    /// looks like a network problem and is not.
    ///
    /// An allocation that dies is torn out and the datapath's relay cleared, so the leg falls back to
    /// its host and server-reflexive candidates instead of sending into a relay that no longer exists.
    async fn drive_turn_allocations(&self, now_ms: u64) {
        if self.ice_relays.is_empty() {
            return;
        }
        // Collected first: the sends below are `.await`s, and a `DashMap` guard must never be held
        // across one.
        let endpoints: Vec<EndpointId> = self.ice_relays.iter().map(|entry| *entry.key()).collect();
        for endpoint in endpoints {
            // Every remote candidate the agent knows about needs a permission before the server will
            // relay its traffic. Adding a peer is idempotent, so this can run every tick.
            let peers = self
                .ice_agents
                .as_ref()
                .map(|agents| agents.remote_addresses(endpoint))
                .unwrap_or_default();

            let (server, datagrams, relay_update, terminal, writer) = {
                let Some(mut allocation) = self.ice_relays.get_mut(&endpoint) else {
                    continue;
                };
                allocation.last_driven_ms = now_ms;
                // A stream allocation's replies come off its own connection, not the datapath.
                // The client is told first, so a closed stream is terminal this very tick.
                if let Some(handle) = allocation.stream.as_ref().map(|s| s.handle().clone()) {
                    for message in handle.drain_responses() {
                        allocation.client.on_datagram(&message, now_ms);
                    }
                    if handle.is_closed() {
                        allocation.client.on_transport_closed();
                    }
                }
                for peer in peers {
                    allocation.client.add_peer(peer);
                }
                // Drain everything due this tick — an allocation refresh and several permission or
                // channel requests can fall due together.
                let server = allocation.client.server();
                // The client serialises its requests — at most one is outstanding at a time — so a
                // tick emits at most one datagram, and the next is picked up on the next tick.
                let mut datagrams = Vec::new();
                if let TurnAction::Send { datagram } = allocation.client.poll(now_ms) {
                    datagrams.push(datagram);
                }
                let channels: Vec<(SocketAddr, u16)> = allocation
                    .client
                    .peers()
                    .iter()
                    .filter_map(|binding| binding.channel.map(|channel| (binding.peer, channel)))
                    .collect();
                let permitted: Vec<SocketAddr> = allocation
                    .client
                    .peers()
                    .iter()
                    .filter(|binding| binding.permitted)
                    .map(|binding| binding.peer)
                    .collect();
                let changed =
                    channels != allocation.published || permitted != allocation.published_permitted;
                if changed {
                    allocation.published.clone_from(&channels);
                    allocation.published_permitted.clone_from(&permitted);
                }
                let terminal = allocation.client.is_terminal();
                let writer = allocation.stream.as_ref().map(|s| s.handle().clone());
                (
                    server,
                    datagrams,
                    changed.then_some((channels, permitted)),
                    terminal,
                    writer,
                )
            };

            // A newly bound (or lost) channel, or a new permission, changes how the datapath frames
            // this leg's traffic.
            if let Some((channels, permitted)) = relay_update {
                self.datapath.set_turn_relay(
                    endpoint,
                    Some(siphon_rtp_datapath::TurnRelay {
                        carrier: writer
                            .as_ref()
                            .map_or(siphon_rtp_datapath::TurnCarrier::Udp, |handle| {
                                handle.carrier()
                            }),
                        server,
                        channels,
                        permitted,
                    }),
                );
            }
            for datagram in datagrams {
                if let Some(handle) = &writer {
                    if !handle.send(&datagram) {
                        tracing::debug!(
                            target: "siphon_rtp::media",
                            ?endpoint, %server,
                            "TURN stream is not accepting a request"
                        );
                    }
                } else if let Err(error) = self.datapath.send(endpoint, server, &datagram).await {
                    // Transient: the RFC 8489 retransmission covers it, and the client's own timeout
                    // covers a server that has genuinely gone away.
                    tracing::debug!(
                        target: "siphon_rtp::media",
                        ?endpoint, %server, %error,
                        "failed to transmit a TURN request"
                    );
                }
            }
            if terminal {
                // The relay is gone. Clear it rather than keep wrapping traffic for a server that is
                // no longer relaying — the leg's host / server-reflexive pairs still work.
                let state = self
                    .ice_relays
                    .remove(&endpoint)
                    .map(|(_, allocation)| format!("{:?}", allocation.client.state()));
                self.datapath.set_turn_relay(endpoint, None);
                if let Some(agents) = &self.ice_agents {
                    agents.set_turn_server(endpoint, None);
                }
                tracing::warn!(
                    target: "siphon_rtp::media",
                    ?endpoint, %server, ?state,
                    "TURN allocation ended — the relayed candidate is no longer usable"
                );
            }
        }
    }

    /// Drive RFC 7675 consent freshness one tick: correlate the STUN the datapath forwarded since the
    /// last tick, emit each due connectivity check on its endpoint's **validated** path, and tear down
    /// any call whose peer has stopped answering. Returns the call-ids torn down (for the sweeper's
    /// log). A no-op when consent is disabled (the ICE-lite posture, RFC 7675 §4).
    ///
    /// Deterministic: driven by the datapath's logical clock, exactly like [`Self::reap_idle`], so
    /// tests advance it with `advance_clock` instead of waiting on wall time.
    pub async fn drive_consent(&self) -> Vec<String> {
        let Some(consent) = self.consent.clone() else {
            return Vec::new();
        };
        let now = self.datapath.now_ticks();
        // Ingest first: a response that arrived this tick must refresh consent *before* expiry is
        // evaluated, or a live path could be failed by a check answered moments ago.
        consent.drain_events();
        let outcomes = consent.poll(|endpoint| self.datapath.ice_validated_source(endpoint), now);

        let mut failed = Vec::new();
        for outcome in outcomes {
            match outcome {
                ConsentOutcome::Send {
                    endpoint,
                    dst,
                    datagram,
                } => {
                    // Checks egress the media endpoint itself, so the peer sees them from the same
                    // transport address it validated (RFC 8445 §7.1: a check is sent from the base of
                    // the local candidate). A send failure is transient — the retransmit schedule
                    // covers it; only the RFC 7675 window declares the pair dead.
                    if let Err(error) = self.datapath.send(endpoint, dst, &datagram).await {
                        tracing::debug!(
                            target: "siphon_rtp::media",
                            ?endpoint,
                            %dst,
                            %error,
                            "failed to transmit ICE consent check"
                        );
                    }
                }
                ConsentOutcome::Failed { endpoint, call_id } => {
                    // Only tear the call down once, even though both its legs may fail on the same
                    // tick: `reap_call` removes it from the registry, so the second attempt is a
                    // no-op and must not double-count.
                    consent.unregister(endpoint);
                    // A consent failure is a dead path by definition — the peer stopped answering
                    // checks — so it reports `NoMedia` rather than either idle rule.
                    if self
                        .reap_call(&call_id, "consent_failed", MediaTimeoutReason::NoMedia)
                        .await
                    {
                        tracing::warn!(
                            target: "siphon_rtp::media",
                            %call_id,
                            ?endpoint,
                            "ICE consent freshness lost (RFC 7675) — peer stopped answering checks; call torn down"
                        );
                        failed.push(call_id);
                    }
                }
            }
        }
        failed
    }

    /// Tear down one call as a **dead path**: emit its CDR with `reason`, free every resource it
    /// holds, and notify its owner with [`Event::MediaTimeout`]. Returns whether the call was still
    /// live (so a caller can avoid double-reporting). Shared by the media-timeout sweep and consent
    /// failure so both dead-path detectors free exactly the same state.
    ///
    /// The event is `MediaTimeout` for a consent failure too: the control contract has no dedicated
    /// ICE-state event yet, and to a controller both mean the same thing — this call's media path is
    /// gone, tear the dialog down. The distinction is preserved in the CDR `reason`, the log, and (for
    /// the two idle rules) the event's own [`MediaTimeoutReason`].
    pub(super) async fn reap_call(
        &self,
        call_id: &str,
        reason: &str,
        timeout_reason: MediaTimeoutReason,
    ) -> bool {
        // A call leg seated in a conference room is not freed by the engine: the controller hears
        // `media_timeout` for its call, naming the room, and ends the dialog with its own `delete`
        // (the dialog and any charging on it are the controller's to end). Reported once per
        // silence, so a sweep that finds it still silent says nothing more.
        if self.seated_room(call_id).is_some() {
            let last_activity = self.call_last_activity(call_id);
            return self.report_seat_timeout(call_id, timeout_reason, last_activity);
        }
        let Some((_, call)) = self.calls.remove(call_id) else {
            return false;
        };
        // A phone call riding this call's association ends with it (`finish_call`, CDR
        // `association_lost`), so its controller is told here: nobody else will.
        let phone = self.phone_call_riding(call_id);
        self.finish_call(call_id, &call, reason).await;
        self.push_event(
            call.owner,
            Event::MediaTimeout {
                call_id: call_id.to_string(),
                from_tag: call.from_tag,
                conference_id: None,
                reason: timeout_reason,
            },
        );
        if let Some((phone_id, owner, from_tag)) = phone {
            self.push_event(
                owner,
                Event::MediaTimeout {
                    call_id: phone_id,
                    from_tag,
                    conference_id: None,
                    reason: timeout_reason,
                },
            );
        }
        true
    }

    /// The latest accepted-packet tick across a call's endpoints (`0` when none has carried media).
    fn call_last_activity(&self, call_id: &str) -> u64 {
        let endpoints: Vec<EndpointId> = self
            .calls
            .get(call_id)
            .map(|call| call.all_endpoint_ids().collect())
            .unwrap_or_default();
        endpoints
            .into_iter()
            .filter_map(|endpoint| self.datapath.last_activity(endpoint))
            .max()
            .unwrap_or(0)
    }

    /// Propagate each in-kernel-learned peer source into the sibling leg's forward destination — the
    /// engine half of the in-kernel symmetric-RTP loop (RFC 3550 §8, docs/security-and-nat.md §4 layer
    /// 3). A split userspace/kernel backend (XDP) forwards a `Forward` flow to the static `out_dst`
    /// from the negotiated SDP but *learns* the peer's real source in its own ingress latch; unlike the
    /// loopback backend (which owns both legs and resolves the sibling latch inline when forwarding),
    /// the per-flow kernel model cannot cross-reference siblings. So a NATed peer whose real source
    /// differs from the signalled address never drives the in-kernel fast path until userspace
    /// reprograms the sibling leg's rule (rtpengine's "userspace learns → reprograms the kernel rule"
    /// model). For every installed `Forward` flow: read the learned source of the endpoint the flow
    /// forwards **to** (its ingress latch is where this flow should now send); if the backend has
    /// learned one and it differs from the flow's current `out_dst`, reinstall the flow with
    /// `out_dst = learned` and write the updated action back into `relay_flows` (so `block`/`unblock`,
    /// which restore endpoints from `relay_flows`, keep the learned destination).
    ///
    /// RTPBleed-safe: only a source the kernel already validated (its own source-gate + SSRC re-latch)
    /// is ever exposed by [`Datapath::learned_source`], so this mirrors the kernel's validated latch —
    /// it never adopts an unvalidated source. An `install_flow` failure is logged and skipped, never
    /// fatal. A no-op on the loopback backend (its `learned_source` default is `None`; it resolves the
    /// latch inline when forwarding). Driven once per daemon sweep tick — NAT rebinds are rare. Purely
    /// synchronous work (`install_flow` is sync), so no map guard is ever held across an `.await`.
    pub async fn refresh_latched_destinations(&self) {
        for mut entry in self.calls.iter_mut() {
            // A call a join is working on or has joined is the join's: its stored `Forward` rules
            // are the unwind's to install (the host keeps them from its surrender to the record),
            // and writing one now would overwrite the join relay's `Redirect`.
            if self.join_claimed(entry.key()) {
                continue;
            }
            let call = entry.value_mut();
            // Media/SRTP/transcode calls take the Redirect+userspace path (which latches in userspace
            // already), so their `relay_flows` is empty and they are naturally skipped.
            // The text and video relays are their own streams with their own latches, refreshed by the
            // same rule as the audio relay (a NATed peer's text or picture needs the learned address
            // as much as its voice does).
            let call = &mut *call;
            // A call a split holds keeps its endpoints on the actor: its stored `Forward` rules are
            // for the detach to install, not for a latch refresh to.
            if call.promotion_reasons.contains(&PromotionReason::WsSplit)
                || call
                    .promotion_reasons
                    .contains(&PromotionReason::WsTakeover)
                || call.promotion_reasons.contains(&PromotionReason::WsJoin)
            {
                continue;
            }
            let flows = call
                .relay_flows
                .iter_mut()
                .chain(call.text_relay_flows.iter_mut())
                .chain(call.video.flows.iter_mut());
            for (installed_on, action) in flows {
                // Only in-kernel `Forward` flows carry an `out_dst` to reprogram; skip Redirect/Drop.
                let FlowAction::Forward(rule) = *action else {
                    continue;
                };
                let installed_on = *installed_on;
                // The endpoint THIS flow forwards TO — its learned ingress source is where THIS flow
                // should send (the sibling's real post-NAT source, symmetric RTP RFC 3550 §8).
                let Some(learned) = self.datapath.learned_source(rule.out_endpoint) else {
                    continue;
                };
                if rule.out_dst == Some(learned) {
                    continue; // Already pointed at the learned source — idempotent, nothing to do.
                }
                let mut updated = rule;
                updated.out_dst = Some(learned);
                let updated_action = FlowAction::Forward(updated);
                if let Err(error) = self.datapath.install_flow(installed_on, updated_action) {
                    tracing::warn!(
                        endpoint = ?installed_on,
                        out_endpoint = ?updated.out_endpoint,
                        %learned,
                        %error,
                        "failed to reprogram sibling forward destination from kernel-learned latch"
                    );
                    continue;
                }
                *action = updated_action;
            }
        }
    }

    /// Reap conference participants whose media has been idle for at least `idle_ticks`, freeing their
    /// endpoints and tearing down any room left empty (the conference analogue of [`Engine::reap_idle`]
    /// — abandoned legs / a control client that disconnected without leaving never leak a room). Driven
    /// by the datapath's logical clock, so tests advance it via `advance_clock`.
    pub async fn reap_idle_conferences(&self, idle_ticks: u64, held_idle_ticks: u64) -> usize {
        let now = self.datapath.now_ticks();
        let freed = self
            .conference
            .reap_idle(now, idle_ticks, held_idle_ticks, |endpoint| {
                self.datapath.last_activity(endpoint)
            });
        self.stop_seat_ice_follow(&freed);
        self.retire_dtls_endpoints(&freed);
        for endpoint in &freed {
            self.release_endpoint(*endpoint).await;
            self.endpoint_calls.remove(endpoint);
            self.awaiting_media.remove(endpoint);
        }
        self.end_orphaned_seat_x3().await;
        freed.len()
    }

    /// Report forwarding-room seats that have received nothing for `idle_ticks` (the media timeout),
    /// as [`siphon_rtp_proto::Event::ForwardSeatInactive`] to the client that seated them. Never
    /// frees one: a push-to-talk listener sends nothing for as long as others talk, so a quiet seat
    /// is the controller's to judge. Driven by the datapath's logical clock, so tests advance it with
    /// `advance_clock`. Returns how many events were raised.
    pub fn scan_inactive_forward_seats(&self, idle_ticks: u64) -> usize {
        let now = self.datapath.now_ticks();
        let deliver = |owner: u64, instance: u64, event: siphon_rtp_proto::Event| {
            self.route_report(owner, instance, event)
        };
        self.conference.forward().scan_inactive_routed(
            now,
            idle_ticks,
            |endpoint| self.datapath.last_activity(endpoint),
            Some(&deliver),
        )
    }

    /// Free the forwarding rooms in which **every** seat has received nothing at all for
    /// `idle_ticks` (`--forward-room-idle-secs`): each seat's client is told with a `media_timeout`
    /// (`no_media`, an empty `call_id`, the room as `conference_id`), then the room, its sockets, flows
    /// and DTLS and ICE state are freed. A seat pending its answer is not a seat and is not
    /// measured. This is the only reaping a forwarding room gets; a single seat is never freed for
    /// silence (see [`Self::scan_inactive_forward_seats`]). Driven by the datapath's logical clock,
    /// so tests advance it with `advance_clock`. Returns how many rooms were freed.
    pub async fn reap_idle_forward_rooms(&self, idle_ticks: u64) -> usize {
        let now = self.datapath.now_ticks();
        let forward = self.conference.forward();
        let before = forward.room_count();
        let freed = forward.reap_silent_rooms(now, idle_ticks, |endpoint| {
            self.datapath.last_activity(endpoint)
        });
        self.stop_seat_ice_follow(&freed);
        self.retire_dtls_endpoints(&freed);
        for endpoint in &freed {
            self.release_endpoint(*endpoint).await;
            self.endpoint_calls.remove(endpoint);
            self.awaiting_media.remove(endpoint);
        }
        // The rooms' seats may have been the last thing holding a disconnected controller's identity.
        self.reap_detached_controllers();
        // The `media_timeout`s the rooms raised go to their controllers now, not at the next wake.
        self.pump_all_events();
        before.saturating_sub(forward.room_count())
    }

    /// The call-id owning `endpoint`, if any — RTCP-telemetry correlation.
    #[must_use]
    pub fn call_for_endpoint(&self, endpoint: EndpointId) -> Option<String> {
        self.endpoint_calls
            .get(&endpoint)
            .map(|entry| entry.value().clone())
    }
}
