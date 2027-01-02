//! The JSON-over-TCP control server.
//!
//! Each accepted connection is a persistent stream of length-prefixed JSON frames
//! ([`siphon_rtp_proto::frame`]). Requests are processed in order per connection and answered with
//! a correlated [`Response`]; connections are handled concurrently. This is SIPhon's native
//! front-end — the rtpengine NG/bencode compat listener is a separate front-end added later.

use std::sync::Arc;

use siphon_rtp_datapath::Datapath;
use siphon_rtp_proto::{frame, CmdResult, Command, Event, Request, Response, Scoped};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

use crate::data_events::{DataEventQueue, DataEventReceiver};
use crate::engine::{ClientGeneration, ClientId, ControllerAttachError, Engine};
use crate::metrics::RateLimiter;
use crate::shutdown::Shutdown;

/// The longest a write to a control connection may make no progress before the connection is closed.
///
/// A controller whose peer stops reading fills the socket buffers, and a write into a full buffer
/// never completes. The connection task would sit in it forever, never get back to the select that
/// watches for eviction, and so a connection superseded by a reconnect under the same controller
/// identity would keep its socket and task alive. This is an inactivity deadline, not a cap on a
/// whole frame: it restarts whenever some bytes are accepted, so a slow peer that keeps draining a
/// large frame is left alone. A write that stalls for this long ends the connection and is never
/// resumed, since the frame on the wire may be half written.
pub(crate) const CONTROL_WRITE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Default per-connection control request cap (requests/second) when none is configured.
///
/// Sized for a whole SIPhon node on one connection, which is how SIPhon drives an engine: one
/// connection per engine instance, three requests (`offer`, `answer`, `delete`) per anchored call
/// and more for re-INVITEs, hold or playback. 5000/s is ~1600 basic anchored calls a second, more
/// than one node relays. A command costs ~0.15 ms to handle, so a flood held at the cap costs under
/// one core of control work; anything past it is refused before any work is done.
pub const DEFAULT_MAX_CONTROL_RPS: u64 = 5000;

/// Accept loop with no control-plane authentication — suitable only for a trusted, private control
/// network. Use [`serve_with_auth`] to require a shared secret.
pub async fn serve<D>(engine: Arc<Engine<D>>, listener: TcpListener) -> std::io::Result<()>
where
    D: Datapath + Clone + Send + 'static,
{
    serve_with_auth(engine, listener, None).await
}

/// Accept loop: serve control connections against `engine` until the listener errors. When `secret`
/// is `Some`, a connection must first send [`Command::Authenticate`] with the matching token before
/// any other command is honoured (docs/security-and-nat.md §5).
pub async fn serve_with_auth<D>(
    engine: Arc<Engine<D>>,
    listener: TcpListener,
    secret: Option<String>,
) -> std::io::Result<()>
where
    D: Datapath + Clone + Send + 'static,
{
    let (_trigger, never) = crate::shutdown::channel();
    serve_with_options(engine, listener, secret, never, DEFAULT_MAX_CONTROL_RPS).await
}

/// Accept loop with the full production posture: optional auth `secret`, a `shutdown` flag that
/// stops the loop accepting new connections (in-flight connections drain), and a per-connection
/// control request cap (`max_control_rps`; 0 disables limiting).
///
/// Returns once `shutdown` is tripped or the listener errors. Already-accepted connections keep
/// running on their own tasks — the daemon waits for the session count to drain separately.
pub async fn serve_with_options<D>(
    engine: Arc<Engine<D>>,
    listener: TcpListener,
    secret: Option<String>,
    shutdown: Shutdown,
    max_control_rps: u64,
) -> std::io::Result<()>
where
    D: Datapath + Clone + Send + 'static,
{
    let secret = secret.map(Arc::new);
    // Each accepted connection gets a distinct identity; a call is private to the connection that
    // created it (docs/security-and-nat.md §5).
    let next_client_id = std::sync::atomic::AtomicU64::new(0);
    loop {
        let (stream, peer) = tokio::select! {
            // Stop accepting the moment shutdown is requested; drop out of the loop cleanly so the
            // daemon can drain in-flight calls and return from main (Drops run).
            _ = shutdown.cancelled() => {
                tracing::info!(target: "siphon_rtp::control", "control accept loop draining (shutdown requested)");
                return Ok(());
            }
            accepted = listener.accept() => accepted?,
        };
        let client = ClientId(next_client_id.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
        tracing::info!(target: "siphon_rtp::control", %peer, client = client.0, "control connection accepted");
        let engine = engine.clone();
        let secret = secret.clone();
        tokio::spawn(async move {
            if let Err(error) =
                handle_connection(engine, client, secret, stream, max_control_rps).await
            {
                tracing::warn!(target: "siphon_rtp::control", %peer, client = client.0, %error, "control connection closed with error");
            }
        });
    }
}

/// Everything a `controller_id` claim rewrites about a live connection: the [`ClientId`] its verbs
/// are keyed by, the event receiver drained to the socket, the flag a newer connection on the same
/// identity trips, and the registrations its teardown releases.
///
/// Releasing on drop covers every exit path (clean close, error, eviction, or task drop), and both
/// releases are conditional on the generation *this* connection registered — a reconnecting
/// controller resolves to the same `ClientId`, so an unconditional release would let the connection
/// being replaced silence the one replacing it.
struct ConnectionIdentity<D: Datapath + Clone + Send + 'static> {
    engine: Arc<Engine<D>>,
    client: ClientId,
    generation: ClientGeneration,
    /// The stable identity this connection claimed, if it claimed one.
    controller: Option<String>,
    events: crate::engine::ConnectionEvents,
    /// The client's `rtcp_app` queue, drained beside `events` (see [`crate::app_events`]).
    app_events: flume::Receiver<Event>,
    /// The client's data channel queue, drained beside both (see [`crate::data_events`]).
    data_events: DataEventReceiver,
    evicted: Shutdown,
}

impl<D: Datapath + Clone + Send + 'static> ConnectionIdentity<D> {
    /// Point the APP-event receiver at the queue of the client this connection is now registered as.
    fn refresh_app_events(&mut self) {
        if let Some(receiver) = self.engine.app_event_receiver(self.client) {
            self.app_events = receiver;
        }
        if let Some(receiver) = self.engine.data_event_receiver(self.client) {
            self.data_events = receiver;
        }
    }

    /// Claim the stable identity `controller_id`, re-keying this connection onto the [`ClientId`]
    /// the engine already minted for it (docs/security-and-nat.md §5).
    ///
    /// Claimed once or not at all: the identity decides which calls the connection owns, so letting
    /// it change mid-connection would strand them exactly as a reconnect does today. Re-presenting
    /// the *same* id is a no-op, since a controller that re-authenticates has not changed identity.
    fn claim(&mut self, controller_id: &str) -> Result<(), ControllerAttachError> {
        if let Some(claimed) = &self.controller {
            return if claimed == controller_id {
                Ok(())
            } else {
                Err(ControllerAttachError::AlreadyClaimed)
            };
        }
        // The attach registers a sink under the resolved id, so the connection-ordinal one goes
        // first — otherwise it would linger in the registry with nothing left to release it.
        self.engine.deregister_client(self.client, self.generation);
        let attachment = match self.engine.attach_controller(controller_id, self.client) {
            Ok(attachment) => attachment,
            Err(error) => {
                // The claim failed but the connection lives on, so put it back on its own identity.
                let (generation, events) = self.engine.register_client_generation(self.client);
                self.generation = generation;
                self.events = events;
                self.refresh_app_events();
                return Err(error);
            }
        };
        self.client = attachment.client;
        self.generation = attachment.generation;
        self.events = attachment.events;
        self.refresh_app_events();
        self.evicted = attachment.evicted;
        self.controller = Some(controller_id.to_string());
        Ok(())
    }
}

impl<D: Datapath + Clone + Send + 'static> Drop for ConnectionIdentity<D> {
    fn drop(&mut self) {
        self.engine.deregister_client(self.client, self.generation);
        if let Some(controller) = &self.controller {
            self.engine.detach_controller(controller, self.generation);
        }
    }
}

/// Drive one connection: decode request frames and dispatch them, write back responses, and push
/// the engine's asynchronous events (e.g. `MediaTimeout`) out the same socket.
///
/// A per-connection token bucket caps the request rate at `max_control_rps` requests/second (0
/// disables it). A command that breaches the cap is answered `Error { reason: "rate limit
/// exceeded" }` and counted in `siphon_rtp_control_rate_limited_total` instead of being processed —
/// closing the control-plane flood/OOM surface (docs/security-and-nat.md §5). Refill is driven by a
/// `tokio::time` 1-second interval; the bucket logic itself is the deterministic [`RateLimiter`].
async fn handle_connection<D, S>(
    engine: Arc<Engine<D>>,
    client: ClientId,
    secret: Option<Arc<String>>,
    stream: S,
    max_control_rps: u64,
) -> std::io::Result<()>
where
    D: Datapath + Clone + Send + 'static,
    S: AsyncRead + AsyncWrite + Send + Unpin + 'static,
{
    let (generation, events) = engine.register_client_generation(client);
    let metrics = engine.metrics();
    // A connection that claims no identity is never evicted: it holds the trigger for its own
    // placeholder flag for its whole life, so the flag neither trips nor resolves on a dropped
    // sender. A successful claim replaces the flag with the registry-backed one.
    let (_never_evicted, evicted) = crate::shutdown::channel();
    let app_events = engine
        .app_event_receiver(client)
        .unwrap_or_else(|| flume::bounded(1).1);
    let data_events = engine
        .data_event_receiver(client)
        .unwrap_or_else(|| DataEventQueue::new(1).receiver());
    let mut identity = ConnectionIdentity {
        engine: engine.clone(),
        client,
        generation,
        controller: None,
        events,
        app_events,
        data_events,
        evicted,
    };
    // Split so the inbound-read future and the event/response writes borrow disjoint halves.
    let (mut read_half, mut write_half) = tokio::io::split(stream);

    // With no configured secret the connection starts authenticated; otherwise it must authenticate
    // before any other command is honoured.
    let mut authenticated = secret.is_none();
    // Per-connection request rate cap. The refill interval ticks once a second; the first tick
    // fires immediately and is harmless (the bucket starts full).
    let mut rate_limiter = RateLimiter::new(max_control_rps);
    let mut refill = tokio::time::interval(std::time::Duration::from_secs(1));
    let mut buffer = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let mut lanes = Lanes::new(engine.clone(), client);
    loop {
        // Drain every complete request frame currently buffered, writing each response.
        loop {
            match frame::decode::<Scoped<Request>>(&buffer) {
                Ok(Some((frame, consumed))) => {
                    // A frame without a `scope` key is the frame every earlier controller sends,
                    // and addresses the unscoped call.
                    let Scoped {
                        scope,
                        inner: request,
                    } = frame;
                    buffer.drain(..consumed);
                    // Spend a rate-limit token first: a breach is rejected before any work (and
                    // before the auth check) so a flood cannot drive engine work or probe auth.
                    // Every command answers at once, except one that dials a WebSocket server: that
                    // one runs off this loop and answers when its dial has, see [`Lanes`].
                    let result = if !rate_limiter.try_acquire() {
                        metrics.record_rate_limited();
                        if rate_limiter.take_refusal_report() {
                            tracing::warn!(
                                cap = max_control_rps,
                                "control connection over its request rate cap; refusing requests \
                                 until the next one-second refill (raise --max-control-rps if \
                                 this is a legitimate controller)"
                            );
                        }
                        Some(CmdResult::Error {
                            reason: "rate limit exceeded".to_string(),
                        })
                    } else {
                        match request.command {
                            Command::Authenticate {
                                token,
                                controller_id,
                            } => {
                                // Judged on this frame's token alone, so a wrong one is refused
                                // whether or not the connection authenticated earlier.
                                let accepted = match secret.as_deref() {
                                    None => true,
                                    Some(secret) => {
                                        tokens_match(token.as_bytes(), secret.as_bytes())
                                    }
                                };
                                authenticated |= accepted;
                                // A controller id is an identity claim, not a credential: where a
                                // secret is configured it is honoured only on a connection that
                                // presented the matching token (docs/security-and-nat.md §5).
                                Some(match (accepted, controller_id) {
                                    (false, _) => CmdResult::Error {
                                        reason: "authentication failed".to_string(),
                                    },
                                    (true, None) => auth_ok(),
                                    (true, Some(controller_id)) => {
                                        match identity.claim(&controller_id) {
                                            Ok(()) => {
                                                // The claim may have given this connection another
                                                // identity's calls: later commands act as it.
                                                lanes.client = identity.client;
                                                auth_ok()
                                            }
                                            Err(error) => CmdResult::Error {
                                                reason: error.to_string(),
                                            },
                                        }
                                    }
                                })
                            }
                            command if !authenticated => {
                                let _ = command;
                                Some(CmdResult::Error {
                                    reason: "authentication required".to_string(),
                                })
                            }
                            command => lanes.admit(request.id, scope, command).await,
                        }
                    };
                    if let Some(result) = result {
                        write_response(&mut write_half, &identity, request.id, result).await?;
                    }
                }
                Ok(None) => break,
                Err(error) => {
                    tracing::warn!(%error, "malformed control frame; closing connection");
                    return Ok(());
                }
            }
        }

        // Wait for more inbound data, an event to push, or a rate-limit refill tick. Every arm is
        // cancellation-safe: a read that loses the race drops without consuming, an unreceived event
        // stays queued, and the interval tick is idempotent.
        //
        // Biased, eviction first and the read (which sees the end of the stream) next, ahead of the
        // events. A reconnect hands the new connection a receiver on the *same* event channel, so
        // until this loop has noticed it was superseded it is a second consumer of it. Polled with
        // its eviction, its end of stream and a new event all ready, an unbiased select picked one
        // at random and sometimes took the event, writing it into the closed socket while the
        // connection that replaced it never saw it: a lost call summary after every reconnect race.
        tokio::select! {
            biased;
            () = identity.evicted.cancelled() => {
                // A newer connection claimed this connection's controller identity. Newest wins,
                // so this one closes rather than two connections sharing one identity's calls.
                tracing::warn!(
                    target: "siphon_rtp::control",
                    client = identity.client.0,
                    "control connection superseded by a newer one on the same controller identity"
                );
                return Ok(());
            }
            read = read_half.read(&mut chunk) => {
                let read = read?;
                if read == 0 {
                    return Ok(()); // peer closed
                }
                buffer.extend_from_slice(&chunk[..read]);
            }
            finished = lanes.finished.recv_async() => {
                // A command that was dialling has its answer. Write it, then serve what waited
                // behind it on the same call, in the order it arrived.
                if let Ok(finished) = finished {
                    let lane = finished.lane;
                    write_response(&mut write_half, &identity, finished.id, finished.result).await?;
                    // Then the events it raised, which were kept back so that they follow the
                    // response as they do for a command served in line.
                    let mut parked = lanes.take_deferred(&lane).into_iter();
                    while let Some((bytes, channel)) = parked.next() {
                        let written = write_bounded(&mut write_half, &identity, &bytes).await;
                        lanes.settle(channel, written.is_ok());
                        if let Err(error) = written {
                            // The rest never leave: their channels are closed, not resumed.
                            for (_, channel) in parked {
                                lanes.settle(channel, false);
                            }
                            return Err(error);
                        }
                    }
                    while let Some((id, scope, command)) = lanes.next_waiting(&lane) {
                        if let Some(result) = lanes.serve(id, scope, command, &lane).await {
                            write_response(&mut write_half, &identity, id, result).await?;
                        } else {
                            break; // it dials too: the lane stays held until it answers
                        }
                    }
                }
            }
            (event, from_data) = next_event(&mut identity.events, &identity.app_events, &identity.data_events) => {
                // The engine's actors name a call by its key; the wire names it by `call_id`
                // with the scope beside it, and an unscoped event is unchanged by this. A held
                // lane is named by the key too, so it is looked up before the key is taken out.
                let lane = lanes.held_lane(&event);
                // A data channel event keeps its queue slot until it is written, and the channel
                // it belongs to is remembered until then (see `Lanes::abandon`).
                let channel = from_data.then(|| ChannelRef::of(&event)).flatten();
                if from_data {
                    lanes.data = Some(identity.data_events.clone());
                }
                match frame::encode(&crate::engine::scope::scoped_event(event)) {
                    Ok(bytes) => {
                        if let Some(bytes) = lanes.defer_event(lane, bytes, channel.clone()) {
                            let written = write_bounded(&mut write_half, &identity, &bytes).await;
                            lanes.settle(channel, written.is_ok());
                            written?;
                        }
                    }
                    Err(error) => {
                        tracing::error!(%error, "failed to encode control event");
                        lanes.settle(channel, false);
                    }
                }
            }
            _ = refill.tick() => {
                rate_limiter.refill(1);
            }
        }
    }
}

/// The next event for the wire, from the ordinary queue, the APP queue or the data channel queue,
/// whichever has one. Cancellation-safe: every arm is a `recv_async`, and a receive that loses the
/// race consumes nothing.
///
/// The flag is whether the event came off the data channel queue: such an event is taken **without**
/// releasing its slot ([`DataEventReceiver::recv_held`]), which the caller releases once the event is
/// written or abandoned.
async fn next_event(
    events: &mut crate::engine::ConnectionEvents,
    app_events: &flume::Receiver<Event>,
    data_events: &DataEventReceiver,
) -> (Event, bool) {
    /// A closed queue never yields again; park it rather than spin the loop on its error.
    async fn receive<E>(next: impl std::future::Future<Output = Result<Event, E>>) -> Event {
        match next.await {
            Ok(event) => event,
            Err(_) => std::future::pending().await,
        }
    }
    tokio::select! {
        event = receive(events.recv_async()) => (event, false),
        event = receive(app_events.recv_async()) => (event, false),
        event = data_events.recv_held() => (event, true),
    }
}

/// Write `bytes` to the connection, giving up once a write makes no progress for
/// [`CONTROL_WRITE_TIMEOUT`].
///
/// The deadline restarts after every write that accepted some bytes. A stalled write returns
/// [`std::io::ErrorKind::TimedOut`] and the caller ends the connection: the dropped write may have
/// written part of the frame, so nothing more is written to it.
async fn write_bounded<W, D>(
    write_half: &mut W,
    identity: &ConnectionIdentity<D>,
    bytes: &[u8],
) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
    D: Datapath + Clone + Send + 'static,
{
    let mut remaining = bytes;
    while !remaining.is_empty() {
        match tokio::time::timeout(CONTROL_WRITE_TIMEOUT, write_half.write(remaining)).await {
            Ok(Ok(0)) => return Err(std::io::ErrorKind::WriteZero.into()),
            Ok(Ok(written)) => remaining = &remaining[written..],
            Ok(Err(error)) => return Err(error),
            Err(_) => {
                tracing::warn!(
                    target: "siphon_rtp::control",
                    client = identity.client.0,
                    controller_id = identity.controller.as_deref().unwrap_or(""),
                    timeout_seconds = CONTROL_WRITE_TIMEOUT.as_secs(),
                    "control write made no progress, the peer is not reading; closing connection"
                );
                return Err(std::io::Error::new(
                    std::io::ErrorKind::TimedOut,
                    "control write timed out",
                ));
            }
        }
    }
    Ok(())
}

/// Write one response frame.
async fn write_response<W, D>(
    write_half: &mut W,
    identity: &ConnectionIdentity<D>,
    id: u64,
    result: CmdResult,
) -> std::io::Result<()>
where
    W: AsyncWrite + Unpin,
    D: Datapath + Clone + Send + 'static,
{
    match frame::encode(&Response { id, result }) {
        Ok(bytes) => write_bounded(write_half, identity, &bytes).await,
        Err(error) => {
            tracing::error!(%error, "failed to encode control response");
            Ok(())
        }
    }
}

/// The most commands that may wait behind one call's pending dial. A controller that pipelines
/// more than this onto a call that is still dialling is answered with an error for the excess.
const MAX_WAITING_PER_LANE: usize = 64;

/// A command waiting behind its call's pending dial: the request id, the scope its frame named and
/// the command.
type Waiting = (u64, Option<String>, Command);

/// A command that ran off the connection's loop, finished.
struct Finished {
    id: u64,
    lane: String,
    result: CmdResult,
}

/// Which commands of one control connection run when.
///
/// A connection serves its requests in order, one at a time, and that order is what a controller
/// relies on: an `answer` after its `offer`, a `delete` after everything else. Almost every
/// command is over in microseconds, so serving them in line is also the fastest way. The
/// exception is a command that makes the engine dial a WebSocket server
/// ([`Engine::command_dials`]): it takes as long as that server takes to answer, up to the connect
/// timeout, and a server that accepts a connection and then says nothing takes all of it. Served
/// in line, such a command stops the connection for that long: no health probe is answered, no
/// other call is set up or torn down.
///
/// Ending a call's media is the other such command ([`Engine::command_runs_off_loop`]): a
/// `delete` or `stop_recording` may wait, up to a bound, for a WebSocket bridge blocked on its
/// peer to let go of a recording, and one call's slow teardown must not be every call's.
///
/// So a command that dials runs as a task of its own, and its answer is written when it has one.
/// While it runs, its **lane** (the call or conference it addresses, a call being the one of its
/// scope: two scopes of one `call_id` are two lanes) is held: later commands for
/// the same call wait behind it and are then served in the order they arrived, so nothing a
/// controller sent for one call is ever reordered. Commands for any other call, and the ones that
/// address no call at all, are served at once. Responses carry the request id, so one that
/// arrives after a later request's is still correlated.
///
/// An event about a call whose lane is held is kept back until that command's response has been
/// written, so that a controller sees `ok` and then `ws_tee_started`, never the reverse, exactly
/// as it does for a command served in line. Events about other calls are written at once.
///
/// A task is not cancelled when the connection goes away: a command half-applied is worse than
/// one whose answer nobody reads, and the dial inside it is bounded.
struct Lanes<D: Datapath + Clone + Send + 'static> {
    engine: Arc<Engine<D>>,
    client: ClientId,
    /// The lanes held by a running task, each with the commands waiting behind it.
    held: std::collections::HashMap<String, std::collections::VecDeque<Waiting>>,
    /// Encoded events kept back for a held lane, in the order they were raised.
    deferred: std::collections::HashMap<String, Vec<Parked>>,
    /// The data channel queue the held slots belong to, once a data event has passed through.
    data: Option<DataEventReceiver>,
    done: flume::Sender<Finished>,
    finished: flume::Receiver<Finished>,
}

impl<D> Lanes<D>
where
    D: Datapath + Clone + Send + 'static,
{
    fn new(engine: Arc<Engine<D>>, client: ClientId) -> Self {
        let (done, finished) = flume::unbounded();
        Self {
            engine,
            client,
            held: std::collections::HashMap::new(),
            deferred: std::collections::HashMap::new(),
            data: None,
            done,
            finished,
        }
    }

    /// Take a command off the wire: its result when it was served in line, `None` when it waits
    /// behind its call's pending dial or dials itself, and will be answered later.
    async fn admit(
        &mut self,
        id: u64,
        scope: Option<String>,
        command: Command,
    ) -> Option<CmdResult> {
        let lane = Self::lane(scope.as_deref(), &command);
        if let Some(waiting) = lane.as_ref().and_then(|lane| self.held.get_mut(lane)) {
            if waiting.len() >= MAX_WAITING_PER_LANE {
                return Some(CmdResult::Error {
                    reason: "too many commands queued behind a pending dial on this call"
                        .to_string(),
                });
            }
            waiting.push_back((id, scope, command));
            return None;
        }
        match lane {
            Some(lane) => self.serve(id, scope, command, &lane).await,
            None => Some(self.handle(scope.as_deref(), command).await),
        }
    }

    /// The lane of a command: the key of the call it addresses under `scope`, which is how the
    /// engine and its events name that call, or the conference it addresses. `None` for a verb
    /// that addresses neither, and for a frame the engine refuses before any work (a malformed
    /// scope, a `call_id` that cannot be keyed), which is answered at once.
    fn lane(scope: Option<&str>, command: &Command) -> Option<String> {
        let addressed = Engine::<D>::command_lane(command)?;
        let scope = siphon_rtp_proto::normalize_scope(scope).ok()?;
        crate::engine::scope::compose(scope, addressed).ok()
    }

    async fn handle(&self, scope: Option<&str>, command: Command) -> CmdResult {
        self.engine.handle_scoped(self.client, scope, command).await
    }

    /// Serve a command whose lane is free (or is this command's to hold): in line, or as a task
    /// that holds the lane when it dials.
    async fn serve(
        &mut self,
        id: u64,
        scope: Option<String>,
        command: Command,
        lane: &str,
    ) -> Option<CmdResult> {
        if !Engine::<D>::command_runs_off_loop(&command)
            && !self.engine.command_completes_a_dial(lane, &command)
        {
            return Some(self.handle(scope.as_deref(), command).await);
        }
        // Held here, before the task exists: it can first run after this connection has ended, and
        // the identity must not be released in between.
        let Some(hold) = self.engine.try_hold_identity(self.client) else {
            return Some(CmdResult::Error {
                reason: "the controller identity this command belongs to has ended".to_string(),
            });
        };
        self.held.entry(lane.to_owned()).or_default();
        let (engine, client, done) = (self.engine.clone(), self.client, self.done.clone());
        let lane = lane.to_owned();
        tokio::spawn(async move {
            let result = engine.handle_held(client, scope.as_deref(), command).await;
            drop(hold);
            // The connection may be gone by now; the command was served all the same.
            let _ = done.send(Finished { id, lane, result });
        });
        None
    }

    /// The held lane an event is about, if any, read off the event as the engine emitted it (it
    /// names a call by its key). Only looks when a lane is held at all, which is the rare case.
    fn held_lane(&self, event: &Event) -> Option<String> {
        if self.held.is_empty() {
            return None;
        }
        let lane = serde_json::to_value(event).ok().and_then(|value| {
            ["call_id", "conference_id"]
                .iter()
                .find_map(|key| value.get(key)?.as_str().map(str::to_owned))
        })?;
        self.held.contains_key(&lane).then_some(lane)
    }

    /// Keep an encoded event back when it is about a call whose lane is held ([`Self::held_lane`]),
    /// or hand it back to be written now.
    fn defer_event(
        &mut self,
        lane: Option<String>,
        bytes: Vec<u8>,
        channel: Option<ChannelRef>,
    ) -> Option<Vec<u8>> {
        match lane {
            Some(lane) => {
                self.deferred
                    .entry(lane)
                    .or_default()
                    .push((bytes, channel));
                None
            }
            None => Some(bytes),
        }
    }

    /// The events kept back for `lane`, to be written after its command's response.
    fn take_deferred(&mut self, lane: &str) -> Vec<Parked> {
        self.deferred.remove(lane).unwrap_or_default()
    }

    /// A data channel event (`channel` is `Some`) has been written (`delivered`) or has not and
    /// never will be. Either way its queue slot is released; an undelivered one also closes its
    /// channel with `overflow`, because the controller would otherwise see the channel carry on past
    /// a message it never got.
    fn settle(&mut self, channel: Option<ChannelRef>, delivered: bool) {
        let Some(channel) = channel else {
            return;
        };
        if let Some(queue) = &self.data {
            queue.release();
        }
        if !delivered {
            self.engine.close_undelivered_data_channel(
                &channel.call_key,
                &channel.from_tag,
                channel.stream_id,
            );
        }
    }

    /// The next command waiting on `lane`, releasing the lane when there is none.
    fn next_waiting(&mut self, lane: &str) -> Option<Waiting> {
        let next = self
            .held
            .get_mut(lane)
            .and_then(|waiting| waiting.pop_front());
        if next.is_none() {
            self.held.remove(lane);
        }
        next
    }
}

impl<D: Datapath + Clone + Send + 'static> Drop for Lanes<D> {
    fn drop(&mut self) {
        // The connection ends with events parked behind a held lane that were taken off the queue
        // and never written: their slots go back, and each channel is closed rather than resumed
        // with a gap.
        let parked: Vec<_> = self
            .deferred
            .drain()
            .flat_map(|(_, events)| events)
            .collect();
        for (_, channel) in parked {
            let Some(channel) = channel else { continue };
            if let Some(queue) = &self.data {
                queue.release();
            }
            self.engine.close_undelivered_data_channel(
                &channel.call_key,
                &channel.from_tag,
                channel.stream_id,
            );
        }
    }
}

/// An encoded event parked behind a held lane, with its data channel when it is a data event.
type Parked = (Vec<u8>, Option<ChannelRef>);

/// The data channel an event belongs to, named as the engine names it (the call's key, before the
/// scope moves to the frame).
#[derive(Clone, Debug)]
struct ChannelRef {
    call_key: String,
    from_tag: String,
    stream_id: u16,
}

impl ChannelRef {
    fn of(event: &Event) -> Option<Self> {
        match event {
            Event::DataChannelOpen {
                call_id,
                from_tag,
                stream_id,
                ..
            }
            | Event::DataChannelMessage {
                call_id,
                from_tag,
                stream_id,
                ..
            }
            | Event::DataChannelClosed {
                call_id,
                from_tag,
                stream_id,
                ..
            } => Some(Self {
                call_key: call_id.clone(),
                from_tag: from_tag.clone(),
                stream_id: *stream_id,
            }),
            _ => None,
        }
    }
}

/// Length-checked, branch-free token comparison — no early exit on the first differing byte.
fn tokens_match(provided: &[u8], expected: &[u8]) -> bool {
    if provided.len() != expected.len() {
        return false;
    }
    let mut diff = 0u8;
    for (a, b) in provided.iter().zip(expected) {
        diff |= a ^ b;
    }
    diff == 0
}

/// The success result for an accepted control verb that carries no payload (e.g. `Authenticate`).
fn auth_ok() -> CmdResult {
    CmdResult::Ok {
        sdp: None,
        duration_ms: None,
        play_id: None,
        recording_id: None,
        to_tag: None,
        stats: None,
        streams: Vec::new(),
        video_declined: None,
        stream_id: None,
        fax_id: None,
        fax: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ordinary(call: &str) -> Event {
        Event::MediaTimeout {
            call_id: call.into(),
            from_tag: "a".into(),
            conference_id: None,
            reason: siphon_rtp_proto::MediaTimeoutReason::NoMedia,
        }
    }

    fn app(subtype: u8) -> Event {
        Event::RtcpApp {
            call_id: None,
            conference_id: Some("room".into()),
            from_tag: "a".into(),
            stream: siphon_rtp_proto::RtcpAppStream::Floor,
            ssrc: 1,
            name: "MCPT".into(),
            subtype,
            payload: Vec::new(),
        }
    }

    #[tokio::test]
    async fn the_connection_drains_the_app_queue_beside_the_ordinary_one_in_order() {
        let (ordinary_tx, events) = flume::bounded(8);
        let mut events = crate::engine::ConnectionEvents::from_receiver(events);
        let (floor, app_events) = flume::bounded(8);
        let data = DataEventQueue::new(8);
        let data_events = data.receiver();
        floor.send(app(1)).unwrap();
        floor.send(app(2)).unwrap();
        ordinary_tx.send(ordinary("call")).unwrap();
        let mut heard = Vec::new();
        for _ in 0..3 {
            heard.push(next_event(&mut events, &app_events, &data_events).await.0);
        }
        let subtypes: Vec<u8> = heard
            .iter()
            .filter_map(|event| match event {
                Event::RtcpApp { subtype, .. } => Some(*subtype),
                _ => None,
            })
            .collect();
        assert_eq!(subtypes, [1, 2], "APP events keep their order");
        assert_eq!(heard.len(), 3);
    }

    #[tokio::test]
    async fn the_connection_drains_the_data_channel_queue_in_order() {
        let (_ordinary_tx, events) = flume::bounded::<Event>(8);
        let mut events = crate::engine::ConnectionEvents::from_receiver(events);
        let (_floor, app_events) = flume::bounded::<Event>(8);
        let data = DataEventQueue::new(8);
        let data_events = data.receiver();
        for stream_id in [2u16, 4, 6] {
            data.push_message(Event::DataChannelMessage {
                call_id: "c".into(),
                from_tag: "f".into(),
                label: "chat".into(),
                stream_id,
                binary: false,
                payload: String::new(),
            })
            .unwrap();
        }
        let mut heard = Vec::new();
        for _ in 0..3 {
            match next_event(&mut events, &app_events, &data_events).await.0 {
                Event::DataChannelMessage { stream_id, .. } => heard.push(stream_id),
                other => panic!("unexpected {other:?}"),
            }
        }
        assert_eq!(heard, [2, 4, 6]);
    }

    fn data_message(stream_id: u16) -> Event {
        Event::DataChannelMessage {
            call_id: "held-call".into(),
            from_tag: "leg".into(),
            label: "chat".into(),
            stream_id,
            binary: false,
            payload: "x".into(),
        }
    }

    /// Lanes over a fresh engine with the lane `held-call` held by a pending dial.
    fn lanes_holding_a_call() -> Lanes<siphon_rtp_datapath::udp::UdpLoopbackDatapath> {
        let engine = Arc::new(Engine::new(
            siphon_rtp_datapath::udp::UdpLoopbackDatapath::new(),
        ));
        let mut lanes = Lanes::new(engine, ClientId(1));
        lanes.held.insert("held-call".into(), Default::default());
        lanes
    }

    /// Take every data event off `queue` the way the connection loop does and park it.
    async fn park_all(
        lanes: &mut Lanes<siphon_rtp_datapath::udp::UdpLoopbackDatapath>,
        queue: &DataEventQueue,
    ) -> usize {
        let receiver = queue.receiver();
        let (_ordinary, events) = flume::bounded::<Event>(1);
        let mut events = crate::engine::ConnectionEvents::from_receiver(events);
        let (_app, app_events) = flume::bounded::<Event>(1);
        let mut parked = 0;
        while !receiver.is_empty() {
            let (event, from_data) = next_event(&mut events, &app_events, &receiver).await;
            assert!(from_data);
            let lane = lanes.held_lane(&event);
            let channel = ChannelRef::of(&event);
            lanes.data = Some(receiver.clone());
            let bytes = frame::encode(&event).unwrap();
            assert!(lanes.defer_event(lane, bytes, channel).is_none());
            parked += 1;
        }
        parked
    }

    #[tokio::test]
    async fn data_events_parked_behind_a_held_lane_keep_their_slots_so_the_bound_holds() {
        let queue = DataEventQueue::new(4);
        let mut lanes = lanes_holding_a_call();
        queue
            .push_open(Event::DataChannelOpen {
                call_id: "held-call".into(),
                from_tag: "leg".into(),
                label: "chat".into(),
                stream_id: 2,
                protocol: String::new(),
            })
            .unwrap();
        queue.push_message(data_message(2)).unwrap();
        queue.push_message(data_message(2)).unwrap();
        assert_eq!(park_all(&mut lanes, &queue).await, 3);
        // Everything is off the queue and parked in the connection, and the bound still says full:
        // the connection's own memory is not an unbounded second queue.
        assert!(queue.is_empty());
        assert!(queue.push_message(data_message(2)).is_err());
        // Written after the lane's response: the slots come back.
        for (_, channel) in lanes.take_deferred("held-call") {
            lanes.settle(channel, true);
        }
        queue.push_message(data_message(2)).unwrap();
    }

    #[tokio::test]
    async fn a_connection_that_ends_with_parked_data_events_releases_their_slots() {
        let queue = DataEventQueue::new(4);
        let mut lanes = lanes_holding_a_call();
        queue.push_message(data_message(2)).unwrap();
        queue.push_message(data_message(2)).unwrap();
        assert_eq!(park_all(&mut lanes, &queue).await, 2);
        assert!(queue.push_message(data_message(2)).is_ok());
        assert!(queue.push_message(data_message(2)).is_ok());
        assert!(queue.push_message(data_message(2)).is_err());
        drop(lanes);
        queue.push_message(data_message(2)).unwrap();
        queue.push_message(data_message(2)).unwrap();
    }

    #[tokio::test]
    async fn a_closed_queue_parks_instead_of_spinning() {
        let (_keep_open, events) = flume::bounded::<Event>(1);
        let mut events = crate::engine::ConnectionEvents::from_receiver(events);
        let (floor, app_events) = flume::bounded::<Event>(1);
        drop(floor);
        let data_events = DataEventQueue::new(1).receiver();
        let waited = tokio::time::timeout(
            std::time::Duration::from_millis(50),
            next_event(&mut events, &app_events, &data_events),
        )
        .await;
        assert!(
            waited.is_err(),
            "nothing to deliver, and no busy error loop"
        );
    }

    /// A controller whose peer stops reading, over an in-memory stream whose buffer is tiny so a
    /// handful of responses fills it. Time is paused, so the deadlines are exact and instant.
    mod stalled_writer {
        use std::sync::Arc;
        use std::time::Duration;

        use siphon_rtp_datapath::udp::UdpLoopbackDatapath;
        use siphon_rtp_proto::{frame, Command, Request, Scoped};
        use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
        use tokio::task::JoinHandle;

        use crate::data_events::DataEventQueue;
        use crate::engine::ClientId;
        use crate::server::{
            handle_connection, write_bounded, ConnectionIdentity, CONTROL_WRITE_TIMEOUT,
        };
        use crate::Engine;

        type Engines = Arc<Engine<UdpLoopbackDatapath>>;

        fn engine() -> Engines {
            Arc::new(Engine::new(UdpLoopbackDatapath::new()))
        }

        fn spawn_connection(
            engine: &Engines,
            client: u64,
            stream: DuplexStream,
        ) -> JoinHandle<std::io::Result<()>> {
            tokio::spawn(handle_connection(
                engine.clone(),
                ClientId(client),
                None,
                stream,
                0,
            ))
        }

        fn request(id: u64, command: Command) -> Vec<u8> {
            frame::encode(&Scoped::new(None, Request { id, command })).expect("encode request")
        }

        fn authenticate(id: u64, controller: &str) -> Vec<u8> {
            request(
                id,
                Command::Authenticate {
                    token: String::new(),
                    controller_id: Some(controller.to_string()),
                },
            )
        }

        /// Send `frames` on `client` from a task of its own (the pipe is as small as the one the
        /// server writes into, so the sender would block too), and never read a byte back.
        fn flood(mut client: DuplexStream, frames: Vec<Vec<u8>>) -> JoinHandle<DuplexStream> {
            tokio::spawn(async move {
                for bytes in frames {
                    if client.write_all(&bytes).await.is_err() {
                        break;
                    }
                }
                client
            })
        }

        fn pings(first_id: u64, count: u64) -> Vec<Vec<u8>> {
            (first_id..first_id + count)
                .map(|id| request(id, Command::Ping))
                .collect()
        }

        #[tokio::test(start_paused = true)]
        async fn a_controller_that_stops_reading_is_disconnected_after_the_write_timeout() {
            let engine = engine();
            let (client, server) = tokio::io::duplex(64);
            let connection = spawn_connection(&engine, 1, server);
            let _stuck_peer = flood(client, pings(1, 40));
            tokio::time::sleep(Duration::from_millis(10)).await;
            assert!(
                engine.app_event_receiver(ClientId(1)).is_some(),
                "the connection is registered while it is blocked in a write"
            );
            let ended = tokio::time::timeout(CONTROL_WRITE_TIMEOUT * 2, connection)
                .await
                .expect("the connection task ends within the write timeout")
                .expect("the connection task does not panic");
            let error = ended.expect_err("a timed out write ends the connection with an error");
            assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
            assert!(
                engine.app_event_receiver(ClientId(1)).is_none(),
                "the stalled connection released its registration"
            );
        }

        /// A frame far larger than the pipe, drained a little at a time: every step is well inside
        /// the deadline, the total is many times past it.
        #[tokio::test(start_paused = true)]
        async fn a_slow_reader_that_makes_progress_is_not_disconnected_mid_frame() {
            let engine = engine();
            let (generation, events) = engine.register_client_generation(ClientId(1));
            let identity = ConnectionIdentity {
                engine: engine.clone(),
                client: ClientId(1),
                generation,
                controller: Some("controller-a".to_string()),
                events,
                app_events: flume::bounded(1).1,
                data_events: DataEventQueue::new(1).receiver(),
                evicted: crate::shutdown::channel().1,
            };
            let (mut writer, mut reader) = tokio::io::duplex(64);
            let frame = vec![b'x'; 640];
            let step = Duration::from_secs(3);
            let drained = tokio::spawn(async move {
                let mut received = 0;
                let mut chunk = [0u8; 16];
                while received < 640 {
                    tokio::time::sleep(step).await;
                    match reader.read(&mut chunk).await {
                        Ok(0) | Err(_) => break,
                        Ok(read) => received += read,
                    }
                }
                received
            });
            let started = tokio::time::Instant::now();
            write_bounded(&mut writer, &identity, &frame)
                .await
                .expect("a reader that keeps draining is never cut off");
            assert!(
                started.elapsed() > CONTROL_WRITE_TIMEOUT * 4,
                "the frame took far longer than one deadline in total"
            );
            assert_eq!(drained.await.expect("reader"), 640);
        }

        #[tokio::test(start_paused = true)]
        async fn a_superseded_connection_stuck_in_a_write_is_closed_after_the_reconnect() {
            let engine = engine();
            let (old_client, old_server) = tokio::io::duplex(64);
            let old = spawn_connection(&engine, 1, old_server);
            let mut frames = vec![authenticate(1, "controller-a")];
            frames.extend(pings(2, 40));
            let _stuck_peer = flood(old_client, frames);
            tokio::time::sleep(Duration::from_millis(10)).await;
            assert!(!old.is_finished(), "the old connection is stuck, not gone");

            let (mut new_client, new_server) = tokio::io::duplex(4096);
            let new = spawn_connection(&engine, 2, new_server);
            new_client
                .write_all(&authenticate(1, "controller-a"))
                .await
                .expect("send reconnect");
            let mut buffer = [0u8; 256];
            assert_ne!(new_client.read(&mut buffer).await.expect("read"), 0);

            tokio::time::timeout(CONTROL_WRITE_TIMEOUT * 2, old)
                .await
                .expect("the superseded connection is closed after the reconnect")
                .expect("the connection task does not panic")
                .expect_err("it ends on the stalled write");
            assert!(!new.is_finished(), "the connection that replaced it lives");
        }

        /// Quiet-seat reports queued for a connection whose peer never reads, written by the
        /// connection task itself (the event pump only routes into queues and never writes).
        fn queue_forward_seat_reports(engine: &Engines, client: u64, count: u64) {
            for index in 0..count {
                engine.push_event(
                    ClientId(client),
                    siphon_rtp_proto::Event::ForwardSeatInactive {
                        conference_id: "room".into(),
                        from_tag: format!("seat-{index}"),
                    },
                );
            }
        }

        #[tokio::test(start_paused = true)]
        async fn a_reader_that_stops_with_forward_seat_events_queued_is_closed() {
            let engine = engine();
            let (mut client, server) = tokio::io::duplex(256);
            let connection = spawn_connection(&engine, 1, server);
            client
                .write_all(&authenticate(1, "controller-a"))
                .await
                .expect("authenticate");
            tokio::time::sleep(Duration::from_millis(10)).await;
            queue_forward_seat_reports(&engine, 1, 60);
            // The peer never reads a byte.
            let ended = tokio::time::timeout(CONTROL_WRITE_TIMEOUT * 2, connection)
                .await
                .expect("the connection task ends within the write timeout")
                .expect("the connection task does not panic");
            let error = ended.expect_err("a stalled event write ends the connection");
            assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
            drop(client);
        }

        #[tokio::test(start_paused = true)]
        async fn a_superseded_reader_stuck_on_forward_seat_events_goes_away_after_the_reconnect() {
            let engine = engine();
            let (mut old_client, old_server) = tokio::io::duplex(256);
            let old = spawn_connection(&engine, 1, old_server);
            old_client
                .write_all(&authenticate(1, "controller-a"))
                .await
                .expect("authenticate");
            tokio::time::sleep(Duration::from_millis(10)).await;
            queue_forward_seat_reports(&engine, 1, 60);
            tokio::time::sleep(Duration::from_millis(10)).await;
            assert!(!old.is_finished(), "the old connection is stuck, not gone");

            let (mut new_client, new_server) = tokio::io::duplex(4096);
            let new = spawn_connection(&engine, 2, new_server);
            new_client
                .write_all(&authenticate(1, "controller-a"))
                .await
                .expect("send reconnect");
            let mut buffer = [0u8; 256];
            assert_ne!(new_client.read(&mut buffer).await.expect("read"), 0);

            tokio::time::timeout(CONTROL_WRITE_TIMEOUT * 2, old)
                .await
                .expect("the superseded connection is closed after the reconnect")
                .expect("the connection task does not panic")
                .expect_err("it ends on the stalled write");
            assert!(!new.is_finished(), "the connection that replaced it lives");
            drop(old_client);
        }
    }

    /// A slow teardown on one call, over the real control connection.
    mod stalled_bot {
        use std::net::{Ipv4Addr, SocketAddr};
        use std::time::{Duration, Instant};

        use futures_util::StreamExt;
        use siphon_rtp_datapath::udp::UdpLoopbackDatapath;
        use siphon_rtp_datapath::Datapath;
        use siphon_rtp_proto::{
            frame, CmdResult, Command, ProfileFlags, RecordingChannels, RecordingDirection,
            RecordingFormat, Request, Response, Scoped,
        };
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream, UdpSocket};
        use tokio::time::timeout;

        use crate::server::serve;
        use crate::Engine;

        /// How long a command unrelated to the slow one may take.
        const PROMPT: Duration = Duration::from_millis(400);

        struct Control {
            stream: TcpStream,
            buffer: Vec<u8>,
            next_id: u64,
        }

        impl Control {
            async fn send(&mut self, command: Command) -> u64 {
                let id = self.next_id;
                self.next_id += 1;
                let bytes =
                    frame::encode(&Scoped::new(None, Request { id, command })).expect("encode");
                self.stream.write_all(&bytes).await.expect("write request");
                id
            }

            /// The next response (events skipped), which must answer `id`, inside `wait`.
            async fn response_to(&mut self, id: u64, wait: Duration) -> CmdResult {
                let deadline = Instant::now() + wait;
                let mut chunk = [0u8; 4096];
                loop {
                    while let Some((value, consumed)) =
                        frame::decode::<serde_json::Value>(&self.buffer).expect("decode frame")
                    {
                        self.buffer.drain(..consumed);
                        if value.get("event").is_none() {
                            let response: Response =
                                serde_json::from_value(value).expect("response shape");
                            assert_eq!(response.id, id, "the next response answers request {id}");
                            return response.result;
                        }
                    }
                    let remaining = deadline
                        .checked_duration_since(Instant::now())
                        .unwrap_or_else(|| panic!("no response to request {id} within {wait:?}"));
                    let read = timeout(remaining, self.stream.read(&mut chunk))
                        .await
                        .unwrap_or_else(|_| panic!("no response to request {id} within {wait:?}"))
                        .expect("read control");
                    assert_ne!(read, 0, "control connection closed");
                    self.buffer.extend_from_slice(&chunk[..read]);
                }
            }
        }

        /// A bot that accepts the bridge and reads (and ignores) whatever it is sent.
        async fn bot() -> String {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind bot");
            let addr = listener.local_addr().expect("bot addr");
            tokio::spawn(async move {
                while let Ok((stream, _)) = listener.accept().await {
                    tokio::spawn(async move {
                        if let Ok(mut socket) = tokio_tungstenite::accept_async(stream).await {
                            while let Some(Ok(_)) = socket.next().await {}
                        }
                    });
                }
            });
            format!("ws://{addr}/voice")
        }

        async fn phone_sdp() -> String {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind phone");
            let addr: SocketAddr = socket.local_addr().expect("phone addr");
            format!(
                "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
                 m=audio {port} RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\n",
                ip = addr.ip(),
                port = addr.port()
            )
        }

        fn answer_local(call_id: &str, sdp: String, ws_uri: Option<String>) -> Command {
            Command::AnswerLocal {
                call_id: call_id.into(),
                from_tag: "tag-a".into(),
                sdp,
                profile: ProfileFlags {
                    ws_uri,
                    ..Default::default()
                },
            }
        }

        #[tokio::test]
        async fn an_off_loop_command_whose_connection_ends_before_it_runs_keeps_its_identity() {
            // The command runs as a task of its own, which can first run after the connection that
            // submitted it has ended. The identity is held when the command is accepted, so the
            // connection ending in between does not release it, and what the command makes is
            // still its controller's after the reconnect.
            let engine = std::sync::Arc::new(Engine::new(UdpLoopbackDatapath::new()));
            let first = engine
                .attach_controller("sbc-1", crate::engine::ClientId(1))
                .expect("attach");
            let uri = bot().await;
            let sdp = phone_sdp().await;
            let mut lanes = super::super::Lanes::new(engine.clone(), first.client);
            let accepted = lanes
                .serve(7, None, answer_local("late", sdp, Some(uri)), "late")
                .await;
            assert!(accepted.is_none(), "it runs as a task of its own");

            // The connection ends before the task has run.
            engine.deregister_client(first.client, first.generation);
            engine.detach_controller("sbc-1", first.generation);

            let finished = timeout(Duration::from_secs(5), lanes.finished.recv_async())
                .await
                .expect("the command ran")
                .expect("and finished");
            assert!(
                matches!(finished.result, CmdResult::Ok { .. }),
                "{:?}",
                finished.result
            );
            let second = engine
                .attach_controller("sbc-1", crate::engine::ClientId(2))
                .expect("reattach");
            assert_eq!(
                second.client, first.client,
                "the identity was kept for the command that was in flight"
            );
            let listed = engine.handle(second.client, Command::List).await;
            assert!(
                format!("{listed:?}").contains("late"),
                "the call is still its controller's: {listed:?}"
            );
        }

        #[tokio::test]
        async fn an_off_loop_command_for_an_identity_that_is_gone_is_answered_with_an_error() {
            let engine = std::sync::Arc::new(Engine::new(UdpLoopbackDatapath::new()));
            let first = engine
                .attach_controller("sbc-1", crate::engine::ClientId(1))
                .expect("attach");
            engine.deregister_client(first.client, first.generation);
            engine.detach_controller("sbc-1", first.generation);
            let mut lanes = super::super::Lanes::new(engine.clone(), first.client);
            let answered = lanes
                .serve(
                    7,
                    None,
                    answer_local("late", phone_sdp().await, Some(bot().await)),
                    "late",
                )
                .await;
            assert!(
                matches!(answered, Some(CmdResult::Error { .. })),
                "answered at once, not dropped and not run: {answered:?}"
            );
            assert_eq!(
                engine.session_count(),
                0,
                "nothing was made under a dead client"
            );
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_teardown_waiting_on_a_stalled_bot_holds_up_no_other_call() {
            // The controller multiplexes every call over one connection. A `delete` that has to wait
            // for a bot's bridge to let go of a recording must answer the other calls meanwhile.
            let engine = std::sync::Arc::new(Engine::new(UdpLoopbackDatapath::new()));
            tokio::spawn(crate::srtp_bridge::run_redirect_dispatcher(
                engine.datapath().rx(),
                engine.bridge(),
                engine.media(),
                engine.ws(),
                engine.conference(),
                None,
            ));
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind control");
            let addr = listener.local_addr().expect("control addr");
            let serving = engine.clone();
            tokio::spawn(async move {
                let _ = serve(serving, listener).await;
            });
            let mut control = Control {
                stream: TcpStream::connect(addr).await.expect("connect control"),
                buffer: Vec::new(),
                next_id: 1,
            };

            let answered = control
                .send(answer_local("slow", phone_sdp().await, Some(bot().await)))
                .await;
            let answered = control.response_to(answered, Duration::from_secs(3)).await;
            assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
            let directory = tempfile::tempdir().expect("tempdir");
            let recording = control
                .send(Command::StartRecording {
                    call_id: "slow".into(),
                    from_tag: "tag-a".into(),
                    recording_dir: Some(directory.path().to_string_lossy().into_owned()),
                    format: Some(RecordingFormat::Wav),
                    direction: Some(RecordingDirection::Both),
                    channels: Some(RecordingChannels::Stereo),
                    max_duration_ms: None,
                    silence_ms: None,
                    path: None,
                    bitrate_bps: None,
                    additional_sources: Vec::new(),
                })
                .await;
            let recording = control.response_to(recording, PROMPT).await;
            assert!(matches!(recording, CmdResult::Ok { .. }), "{recording:?}");
            let _unread = engine
                .stall_ws_bridge_mailbox("slow")
                .expect("the call has a bridge");

            let started = Instant::now();
            let deleted = control
                .send(Command::Delete {
                    call_id: "slow".into(),
                    from_tag: "tag-a".into(),
                    to_tag: None,
                })
                .await;
            let ping = control.send(Command::Ping).await;
            let bystander = control
                .send(answer_local("bystander", phone_sdp().await, None))
                .await;
            assert_eq!(control.response_to(ping, PROMPT).await, CmdResult::Pong);
            let bystander = control.response_to(bystander, PROMPT).await;
            assert!(matches!(bystander, CmdResult::Ok { .. }), "{bystander:?}");
            assert!(
                started.elapsed() < crate::engine::BRIDGE_REQUEST_TIMEOUT,
                "the other call was served while the delete still waited"
            );

            let bound = crate::engine::BRIDGE_REQUEST_TIMEOUT
                + crate::engine::WRITER_CLOSE_TIMEOUT
                + Duration::from_secs(4);
            let deleted = control.response_to(deleted, bound).await;
            assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");
            assert_eq!(engine.session_count(), 1, "only the bystander is left");
        }
    }

    /// The default per-connection cap, over the real control connection.
    ///
    /// A SIPhon node holds one connection per engine and spends three requests on every anchored
    /// call (`offer`, `answer`, `delete`), so the default has to carry a whole node's call rate on
    /// one connection, while still refusing a flood.
    mod default_rate_cap {
        use std::io::Write;
        use std::net::Ipv4Addr;
        use std::sync::{Arc, Mutex};
        use std::time::Duration;

        use siphon_rtp_datapath::udp::UdpLoopbackDatapath;
        use siphon_rtp_proto::{frame, CmdResult, Command, Request, Response, Scoped};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        use tokio::net::{TcpListener, TcpStream};
        use tokio::time::timeout;

        use crate::server::{serve, DEFAULT_MAX_CONTROL_RPS};
        use crate::Engine;

        /// Requests one anchored call costs its controller: `offer`, `answer`, `delete`.
        const REQUESTS_PER_CALL: u64 = 3;
        /// Anchored calls per second one controller must be able to drive under the default.
        const CALLS_PER_SECOND: u64 = 1_500;

        #[derive(Clone, Default)]
        struct Captured(Arc<Mutex<Vec<u8>>>);

        impl Write for Captured {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                self.0.lock().expect("capture").extend_from_slice(bytes);
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }

        impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
            type Writer = Captured;
            fn make_writer(&'a self) -> Self::Writer {
                self.clone()
            }
        }

        /// Send `count` pings back to back on one default-configured connection and return how
        /// many the rate cap refused. Any answer other than a pong or a rate refusal fails.
        async fn refused_of(count: u64) -> u64 {
            let engine = Arc::new(Engine::new(UdpLoopbackDatapath::new()));
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
                .await
                .expect("bind control");
            let addr = listener.local_addr().expect("control addr");
            tokio::spawn(async move {
                let _ = serve(engine, listener).await;
            });
            let stream = TcpStream::connect(addr).await.expect("connect control");
            let (mut read_half, mut write_half) = tokio::io::split(stream);
            // Written from its own task so neither side's socket buffer can fill and stall the
            // other while the answers come back.
            let writer = tokio::spawn(async move {
                let mut bytes = Vec::new();
                for id in 0..count {
                    let request = Scoped::new(
                        None,
                        Request {
                            id,
                            command: Command::Ping,
                        },
                    );
                    bytes.extend_from_slice(&frame::encode(&request).expect("encode"));
                }
                write_half.write_all(&bytes).await.expect("write pings");
                write_half
            });
            let mut buffer = Vec::new();
            let mut chunk = [0u8; 65536];
            let (mut answered, mut refused) = (0u64, 0u64);
            while answered < count {
                while let Some((value, consumed)) =
                    frame::decode::<serde_json::Value>(&buffer).expect("decode frame")
                {
                    buffer.drain(..consumed);
                    if value.get("event").is_some() {
                        continue;
                    }
                    let response: Response = serde_json::from_value(value).expect("response");
                    answered += 1;
                    match response.result {
                        CmdResult::Pong => {}
                        CmdResult::Error { reason } if reason == "rate limit exceeded" => {
                            refused += 1;
                        }
                        other => panic!("unexpected answer to a ping: {other:?}"),
                    }
                }
                if answered == count {
                    break;
                }
                let read = timeout(Duration::from_secs(10), read_half.read(&mut chunk))
                    .await
                    .expect("answers keep coming")
                    .expect("read control");
                assert_ne!(
                    read, 0,
                    "control connection closed after {answered} answers"
                );
                buffer.extend_from_slice(&chunk[..read]);
            }
            drop(writer.await.expect("writer"));
            refused
        }

        #[tokio::test]
        async fn one_controller_at_a_node_call_rate_is_not_refused_by_default() {
            let requests = REQUESTS_PER_CALL * CALLS_PER_SECOND;
            let refused = refused_of(requests).await;
            assert_eq!(
                refused, 0,
                "{requests} requests in one second ({CALLS_PER_SECOND} anchored calls) must fit \
                 the default cap of {DEFAULT_MAX_CONTROL_RPS}/s"
            );
        }

        #[tokio::test]
        async fn a_flood_past_the_default_cap_is_refused_and_logged_once_not_per_request() {
            let captured = Captured::default();
            let subscriber = tracing_subscriber::fmt()
                .with_writer(captured.clone())
                .with_ansi(false)
                .finish();
            let _guard = tracing::subscriber::set_default(subscriber);

            // Twice the cap plus a margin, in one burst: even if the one-second refill ticks once
            // while the burst is in flight, at least the margin is refused.
            let margin = 100;
            let refused = refused_of(2 * DEFAULT_MAX_CONTROL_RPS + margin).await;
            assert!(refused >= margin, "a flood is still refused: {refused}");

            let output =
                String::from_utf8(captured.0.lock().expect("capture").clone()).expect("utf8");
            let warnings = output
                .lines()
                .filter(|line| line.contains("WARN") && line.contains("rate cap"))
                .count();
            assert!(
                (1..=2).contains(&warnings),
                "one warning per refill window, not one per refused request \
                 ({refused} refused, {warnings} warnings):\n{output}"
            );
        }
    }
}
