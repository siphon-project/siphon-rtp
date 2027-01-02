//! Registering a DTLS leg whose media belongs to the media pipeline (a per-call actor) rather than
//! to a peer socket.

use super::*;

impl<D: Datapath + Clone + 'static> DtlsBridge<D> {
    /// Register a DTLS leg whose **media belongs to the media pipeline** rather than to a peer socket
    /// — the DTLS analogue of `SrtpMedia`, and what lets a WebRTC leg be transcoded, recorded,
    /// WS-bridged or teed instead of only relayed.
    ///
    /// Only the *secure* endpoint is claimed here (the plain side is owned by the media registry
    /// directly), and only for what the bridge uniquely does: the RFC 7983 demux and the handshake.
    /// An accepted media datagram is forwarded to the actor still encrypted; the actor's
    /// `secure_ingress` decrypts it.
    ///
    /// On handshake success the key is delivered to the actor **first**
    /// ([`crate::media_pipeline::MediaControl::AttachSecureLeg`]) and only then published here, so the
    /// actor's FIFO mailbox is guaranteed to hold the key ahead of the first media packet this bridge
    /// releases — no window in which media arrives at an unkeyed pipeline.
    ///
    /// The flow carries a reply latch when the leg has no ICE (docs/security-and-nat.md §4 layer 3),
    /// which a release back to a relay resumes what the actor learned into (`latch.rs`). A fresh
    /// one: nothing of a replaced association's transport opens under the new keys, so no bar or
    /// stream carries. A pipeline flow never admits through it.
    pub fn register_for_pipeline(&self, plan: DtlsCallPlan, target: PipelineTarget) {
        // As in [`Self::register`]: retire the displaced association before installing this one.
        self.retire(plan.secure_endpoint);
        self.associations
            .insert(plan.secure_endpoint, Association::of(&plan));
        // Made here, never from a datagram: a late one racing `deregister` then finds nothing to
        // count into instead of bringing the endpoint's entry back. Kept across a re-registration,
        // so the call's record spans every association the leg had.
        self.drops.entry(plan.secure_endpoint).or_default();
        // A leg gated on ICE learns its destination from the selection, which a full agent reports
        // once (RFC 8445 §12) and a lite responder's watcher replays: a replacement association on
        // the same endpoint must start from the pair the displaced one was using (RFC 8445 §9.3: a
        // new DTLS association does not restart ICE), or it would wait for a selection that never
        // comes again.
        let initial = self.initial_destination(&plan);
        let destination: SecureDestination = Arc::new(tokio::sync::watch::Sender::new(initial));
        let (dtls_in, inbound) = flume::bounded(INBOUND_CAPACITY);
        let keyed = Arc::new(std::sync::atomic::AtomicBool::new(false));
        // A data-only leg may end its handshake with no keys and says which way it ended.
        let keying = matches!(target, PipelineTarget::DataOnly).then(|| {
            let state = Arc::new(KeyingState::default());
            self.keying.insert(plan.secure_endpoint, state.clone());
            state
        });

        let session = spawn_session(DriverPlan {
            datapath: self.datapath.clone(),
            secure_endpoint: plan.secure_endpoint,
            destination: destination.clone(),
            inbound,
            certificate: plan.certificate,
            role: plan.role,
            peer_fingerprint: plan.peer_fingerprint,
            outcome: SessionOutcome::Pipeline {
                target: target.clone(),
                keyed: keyed.clone(),
                retained: self.pipeline_keys.clone(),
                secure_endpoint: plan.secure_endpoint,
                signal: self.key_signal.clone(),
                live: {
                    let live = Arc::new(Mutex::new(true));
                    self.deliveries.insert(plan.secure_endpoint, live.clone());
                    live
                },
            },
            floor_channel: self
                .floor_channels
                .get(&plan.secure_endpoint)
                .map(|channel| channel.clone()),
            keying,
        });

        self.flows.insert(
            plan.secure_endpoint,
            Flow {
                direction: Direction::Pipeline {
                    dtls_in,
                    target,
                    keyed,
                },
                accepted_source: plan.secure_source,
                out_endpoint: plan.secure_endpoint,
                out_dst: None,
                secure_dst: Some(destination.clone()),
                secure: Arc::new(Mutex::new(None)),
                plain_leg: None,
                x3: X3Taps::default(),
                plain_taps: PlainTaps::default(),
                // The per-call actor relays RTCP itself (`plan.plain_rtcp` is not used here).
                rtcp_only: false,
                refusals: Arc::new(RefusalLog::default()),
                video: None,
                rtp_closed: false,
                rtcp_out: None,
                track: Arc::default(),
                payload_type_map: RetagTable::default(),
                latch: Self::latch_for_pipeline(
                    plan.gate_on_ice || plan.latch_off,
                    plan.secure_dst,
                    &destination,
                ),
                rtcp_of: None,
            },
        );
        self.sessions.insert(plan.secure_endpoint, session);
        self.follow(
            plan.secure_endpoint,
            plan.ice_validated,
            Some(destination.clone()),
        );
        self.destinations.insert(plan.secure_endpoint, destination);
    }
}
