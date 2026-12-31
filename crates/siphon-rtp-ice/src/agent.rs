//! The RFC 8445 full ICE agent: connectivity checks, both roles, peer-reflexive discovery, and
//! regular nomination.
//!
//! Pure like the rest of the crate. [`IceAgent::poll`] says what to transmit at a given logical
//! millisecond and [`IceAgent::on_datagram`] takes the wire back; the caller owns every socket. Two
//! agents can therefore be driven against each other in a unit test and complete a real ICE exchange
//! with no network at all, which is how the behaviour below is verified against the specification.
//!
//! # What this implements
//!
//! - **Checks** (§7.1): a Binding request with PRIORITY, the role attribute, and MESSAGE-INTEGRITY
//!   over `<remote-ufrag>:<local-ufrag>` keyed by the **remote** password.
//! - **Request handling** (§7.3): authenticate, answer, discover peer-reflexive *remote* candidates
//!   (§7.3.1.3), enqueue a triggered check (§7.3.1.4), honour USE-CANDIDATE (§7.3.1.5).
//! - **Response handling** (§7.2.5): symmetry check (§7.2.5.2.1), peer-reflexive *local* candidate
//!   discovery (§7.2.5.3.1), success + foundation unfreezing (§7.2.5.3.3).
//! - **Role conflict** (§7.3.1.1 / §7.2.5.1): tie-breaker comparison, the 487 error response, and the
//!   role switch on receiving one.
//! - **Regular nomination** (§8.1.1) and completion/failure (§8.1.2).
//!
//! # Aggressive nomination
//!
//! Never sent: RFC 8445 removed it. It is still *accepted* from an RFC 5245 peer when we are
//! controlled — such a peer sets USE-CANDIDATE on every check, and refusing to select would fail
//! calls against deployed SIP UAs.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;

use siphon_rtp_stun::{
    self as stun,
    client::{
        self, binding_error_response, binding_request_ice, IceRole, RetransmitSchedule,
        Transaction, TransactionAction, TransactionId,
    },
};

use crate::candidate::{Candidate, CandidateKind, Transport};
use crate::checklist::{CandidatePair, Checklist, PairState};

/// RFC 8445 §14.2 `Ta`: minimum spacing between checks.
pub const DEFAULT_PACING_MS: u64 = 50;
/// RFC 8489 §6.2.1 initial RTO for a connectivity check.
pub const DEFAULT_RTO_MS: u64 = 500;
/// How long an agent that has nothing to check waits for a candidate before it fails: the peer gave
/// credentials but no candidate (RFC 8838 trickle) and has neither trickled one nor sent a check that
/// revealed a peer-reflexive one (RFC 8445 §7.3.1.3). RFC 8445 fixes no number for this; 30 s is the
/// RFC 7675 §5.1 consent expiry, the longest the engine already lets a peer be silent before it ends a
/// call, and the same bound is what a trickle peer's first candidate has to beat.
pub const DEFAULT_ESTABLISHMENT_TIMEOUT_MS: u64 = 30_000;
/// RFC 8445 §7.3.1.1 error code for a role conflict.
const ERROR_ROLE_CONFLICT: u16 = 487;

/// One side's short-term ICE credentials (RFC 8445 §5.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Credentials {
    /// The username fragment.
    pub ufrag: String,
    /// The password.
    pub pwd: String,
}

impl Credentials {
    /// Build credentials from borrowed parts.
    #[must_use]
    pub fn new(ufrag: impl Into<String>, pwd: impl Into<String>) -> Self {
        Self {
            ufrag: ufrag.into(),
            pwd: pwd.into(),
        }
    }
}

/// How the agent is doing (a coarse view of RFC 8445 §6.1.2.6 / §8.1.2 for the caller).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IceState {
    /// Checks are running; no pair has succeeded yet.
    Running,
    /// At least one pair is valid — media can flow, but nothing is nominated yet.
    Connected,
    /// A pair has been nominated and selected. ICE is done.
    Completed,
    /// Every pair failed. There is no usable path.
    Failed,
}

/// What the agent asks the caller to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentAction {
    /// Transmit `datagram` from the local candidate `from` to `to`.
    Send {
        /// The local transport address to send from (the pair's local candidate base).
        from: SocketAddr,
        /// The peer transport address to send to.
        to: SocketAddr,
        /// The STUN datagram.
        datagram: Vec<u8>,
    },
    /// The agent's state changed.
    StateChanged(IceState),
    /// A pair was selected (RFC 8445 §8.1.1). This is the path media must use from now on.
    Selected {
        /// Our side of the selected pair.
        local: SocketAddr,
        /// The peer's side.
        remote: SocketAddr,
    },
    /// After completion, the peer nominated another pair built from its signalled candidates, in a
    /// request not seen before, and a check of that pair started after the nomination succeeded: the
    /// pair the media path may move to (docs/security-and-nat.md, "After completion a nomination
    /// selects nothing by itself"). Not a selection: the agent's selection follows only when the
    /// caller reports a committed move with [`IceAgent::confirm_move`].
    MoveProposed {
        /// Our side of the proposed pair.
        local: SocketAddr,
        /// The peer's side.
        remote: SocketAddr,
    },
    /// The last [`AgentAction::MoveProposed`] no longer stands: the peer nominated the selected pair
    /// again or another pair instead, or a check of the proposed pair failed. A move to `remote` that
    /// was not committed yet must not be.
    MoveWithdrawn {
        /// The peer's side of the withdrawn pair.
        remote: SocketAddr,
    },
}

/// How many peer-reflexive remote candidates (RFC 8445 §7.3.1.3) one agent learns. Each check from an
/// unknown source would otherwise add a pair, and a party holding the credentials could grow the
/// checklist without bound; a real peer reveals one per local interface and NAT mapping. Checks from
/// further sources are still answered, but pair with nothing.
pub const MAX_PEER_REFLEXIVE_REMOTES: usize = 16;

/// How many nominating requests' transaction IDs one agent remembers, to refuse a replay of one
/// (RFC 8489 §6: a new request carries a new transaction ID, a retransmission the same one). Without
/// it a captured nomination, replayed from a signalled address, makes the agent check that pair, the
/// real peer answers, and the move is proposed with no password in the attacker's hands. The peer's
/// nominations of the selected pair take slots too: a browser that nominates on every consent check
/// (about every 2.5 s) cycles the cache in about ten minutes. An older capture can propose a move
/// again, which moves nothing until it is committed (docs/security-and-nat.md, "The replay cache is
/// bounded").
pub const REMEMBERED_NOMINATIONS: usize = 256;

/// How to build an [`IceAgent`].
#[derive(Debug, Clone)]
pub struct AgentConfig {
    /// Our credentials, as advertised in our SDP.
    pub local_credentials: Credentials,
    /// The peer's credentials, from its SDP.
    pub remote_credentials: Credentials,
    /// Our candidates (from gathering).
    pub local_candidates: Vec<Candidate>,
    /// The peer's candidates (from its SDP).
    pub remote_candidates: Vec<Candidate>,
    /// Whether we are the controlling agent (RFC 8445 §6.1.1: the offerer controls; against an
    /// ICE-lite peer the full agent always controls).
    pub controlling: bool,
    /// Our tie-breaker for role conflicts (RFC 8445 §5.2). MUST be drawn from a CSPRNG by the caller.
    pub tie_breaker: u64,
    /// `Ta` pacing between checks, in milliseconds.
    pub pacing_ms: u64,
    /// Initial RTO per check, in milliseconds.
    pub rto_ms: u64,
    /// How long, from the first [`IceAgent::poll`], an agent that [`awaits_candidates`] and still has
    /// an empty checklist waits for a candidate before it fails. See
    /// [`DEFAULT_ESTABLISHMENT_TIMEOUT_MS`].
    ///
    /// [`awaits_candidates`]: Self::awaits_candidates
    pub establishment_timeout_ms: u64,
    /// The peer gave credentials and no candidates at all (RFC 8838 trickle), so an empty checklist
    /// means "wait", not "no path". Without it an empty checklist fails at once, as it does for a
    /// component the peer offered no candidate for (an RTCP endpoint against an RTP-only offer).
    pub awaits_candidates: bool,
}

impl AgentConfig {
    /// A configuration with the RFC's default timers.
    #[must_use]
    pub fn new(
        local_credentials: Credentials,
        remote_credentials: Credentials,
        controlling: bool,
        tie_breaker: u64,
    ) -> Self {
        Self {
            local_credentials,
            remote_credentials,
            local_candidates: Vec::new(),
            remote_candidates: Vec::new(),
            controlling,
            tie_breaker,
            pacing_ms: DEFAULT_PACING_MS,
            rto_ms: DEFAULT_RTO_MS,
            establishment_timeout_ms: DEFAULT_ESTABLISHMENT_TIMEOUT_MS,
            awaits_candidates: false,
        }
    }

    /// Mark the peer as one that has yet to deliver any candidate (RFC 8838 trickle): the agent waits
    /// for one, up to the establishment deadline, instead of failing on its empty checklist.
    #[must_use]
    pub fn awaiting_candidates(mut self, awaits: bool) -> Self {
        self.awaits_candidates = awaits;
        self
    }

    /// Set the candidate sets.
    #[must_use]
    pub fn with_candidates(mut self, local: Vec<Candidate>, remote: Vec<Candidate>) -> Self {
        self.local_candidates = local;
        self.remote_candidates = remote;
        self
    }
}

/// An outstanding connectivity check.
#[derive(Debug, Clone)]
struct OutstandingCheck {
    transaction: Transaction,
    /// Whether this check carried USE-CANDIDATE (so a success nominates the pair, §7.2.5.3.4).
    nominating: bool,
    /// Its place in the order checks were started: only a check started after a later nomination
    /// can confirm it (a millisecond clock cannot order a nomination and a check in the same tick).
    started_seq: u64,
}

/// A check cancelled by RFC 8445 §7.3.1.4 or §8.1.2: never retransmitted and never failed for want of
/// an answer, but an answer that still arrives within `expires_ms` counts (RFC 8445 §7.3.1.4).
#[derive(Debug, Clone, Copy)]
struct CancelledCheck {
    index: usize,
    nominating: bool,
    started_seq: u64,
    expires_ms: u64,
}

/// A full RFC 8445 ICE agent for one media component set.
#[derive(Debug)]
pub struct IceAgent {
    config: AgentConfig,
    checklist: Checklist,
    state: IceState,
    /// Pair index → its outstanding check.
    checks: HashMap<usize, OutstandingCheck>,
    /// Transaction id → pair index, for correlating responses.
    transactions: HashMap<[u8; 12], usize>,
    /// RFC 8445 §7.3.1.4 triggered-check queue — pairs to check ahead of the ordinary list.
    triggered: Vec<usize>,
    /// Earliest millisecond at which the next check may be transmitted (`Ta`).
    next_check_ms: u64,
    /// Checked pair → the valid pair its check produced (RFC 8445 §7.2.5.3.2). They differ whenever a
    /// peer-reflexive *local* candidate was discovered, and §7.3.1.5 nominates the **valid** one, so
    /// the peer's USE-CANDIDATE (which names the pair it checked) has to be resolved through this.
    generated_valid: HashMap<usize, usize>,
    /// The selected pair's index once nominated (§8.1.1).
    selected: Option<usize>,
    /// Set while we have nominated a pair and are awaiting its check (controlling side).
    nomination_sent: bool,
    /// The pair our nomination went out on (controlling side), so a check of it that is cancelled
    /// (§7.3.1.4) is sent again nominating that same pair, never another.
    nominating_pair: Option<usize>,
    /// Cancelled checks by transaction id, whose late answers still count until they expire.
    cancelled: HashMap<[u8; 12], CancelledCheck>,
    /// After completion: the pair the peer last nominated in place of the selected one, and how many
    /// checks had been started by then. A success of a check of it started later proposes the move.
    later_nomination: Option<(usize, u64)>,
    /// How many checks this agent has started, which orders checks against nominations.
    checks_started: u64,
    /// The pair the last [`AgentAction::MoveProposed`] named, which [`IceAgent::confirm_move`] takes
    /// whatever check of it is in flight by then.
    proposed: Option<usize>,
    /// Transaction IDs of the nominating requests seen, oldest first ([`REMEMBERED_NOMINATIONS`]).
    nominations_seen: VecDeque<[u8; 12]>,
    /// The `now_ms` of the first poll: the establishment deadline runs from it, not from creation,
    /// because the caller's clock is not the agent's birth time.
    first_poll_ms: Option<u64>,
}

impl IceAgent {
    /// Build an agent and form its checklist.
    #[must_use]
    pub fn new(config: AgentConfig, now_ms: u64) -> Self {
        let checklist = Checklist::form(
            &config.local_candidates,
            &config.remote_candidates,
            config.controlling,
        );
        // An empty checklist is a failure unless the peer has yet to give any candidate (RFC 8838
        // trickle): that peer is waited for, its candidates arriving through `add_remote_candidate`
        // or its own checks revealing peer-reflexive ones (RFC 8445 §7.3.1.3).
        let state = if checklist.is_empty() && !config.awaits_candidates {
            IceState::Failed
        } else {
            IceState::Running
        };
        Self {
            config,
            checklist,
            state,
            checks: HashMap::new(),
            transactions: HashMap::new(),
            triggered: Vec::new(),
            generated_valid: HashMap::new(),
            next_check_ms: now_ms,
            selected: None,
            nomination_sent: false,
            nominating_pair: None,
            cancelled: HashMap::new(),
            later_nomination: None,
            checks_started: 0,
            proposed: None,
            nominations_seen: VecDeque::new(),
            first_poll_ms: None,
        }
    }

    /// The agent's current state.
    #[must_use]
    pub fn state(&self) -> IceState {
        self.state
    }

    /// Whether we are currently the controlling agent (this can flip on a role conflict).
    #[must_use]
    pub fn is_controlling(&self) -> bool {
        self.config.controlling
    }

    /// Whether this agent runs the exchange these credentials identify (RFC 8445 §9: a restart is a
    /// change of either side's ufrag or pwd; anything else continues the session).
    #[must_use]
    pub fn runs_session(&self, local: &Credentials, remote: &Credentials) -> bool {
        self.config.local_credentials == *local && self.config.remote_credentials == *remote
    }

    /// The selected pair's transport addresses, once ICE has completed.
    #[must_use]
    pub fn selected_pair(&self) -> Option<(SocketAddr, SocketAddr)> {
        self.selected.map(|index| {
            let pair = &self.checklist.pairs()[index];
            (pair.local.address, pair.remote.address)
        })
    }

    /// Mutable checklist access, tests only — for driving a state the wire would take a while to
    /// produce.
    #[cfg(test)]
    pub(crate) fn checklist_mut_for_test(&mut self) -> &mut [CandidatePair] {
        self.checklist.pairs_mut()
    }

    /// Force the agent state, tests only.
    #[cfg(test)]
    pub(crate) fn force_state_for_test(&mut self, state: IceState) {
        self.state = state;
    }

    /// Read-only access to the checklist (diagnostics and tests).
    #[must_use]
    pub fn checklist(&self) -> &Checklist {
        &self.checklist
    }

    /// Drive the agent at `now_ms`: retransmit outstanding checks, start the next one, and nominate
    /// when we are controlling and have something valid to nominate.
    pub fn poll(&mut self, now_ms: u64) -> Vec<AgentAction> {
        let mut actions = Vec::new();
        if self.state == IceState::Failed {
            return actions;
        }
        // A completed agent starts no ordinary check and nominates nothing more, but it still sends
        // the triggered checks the peer's own checks queue, and retransmits them: a controlling peer
        // may nominate another pair after the first, and a controlled agent selects it only once its
        // triggered check on that pair succeeds (RFC 8445 §7.3.1.4, §7.3.1.5).
        let completed = self.state == IceState::Completed;
        // An agent with no pair to check is waiting for a candidate (trickle, or a peer-reflexive one
        // from the peer's own check). It does not wait forever: a peer that never delivers either has
        // no reachable path, which is a failure like every pair failing (RFC 8445 §8.1.2).
        let first_poll = *self.first_poll_ms.get_or_insert(now_ms);
        if !completed
            && self.config.awaits_candidates
            && self.checklist.is_empty()
            && now_ms.saturating_sub(first_poll) >= self.config.establishment_timeout_ms
        {
            self.set_state(IceState::Failed, &mut actions);
            return actions;
        }

        // A cancelled check's answer is waited for only as long as the transaction would have run.
        self.cancelled.retain(|transaction, cancelled| {
            let live = now_ms < cancelled.expires_ms;
            if !live {
                self.transactions.remove(transaction);
            }
            live
        });

        // 1. Retransmissions (RFC 8489 §6.2.1). These are not paced by `Ta` — the schedule owns them.
        let indices: Vec<usize> = self.checks.keys().copied().collect();
        for index in indices {
            let Some(check) = self.checks.get_mut(&index) else {
                continue;
            };
            let transaction_id = *check.transaction.id();
            let nominating = check.nominating;
            match check.transaction.poll(now_ms) {
                TransactionAction::Retransmit(_) => {
                    actions.push(self.build_check_action(index, &transaction_id, nominating));
                }
                TransactionAction::Failed => {
                    self.checks.remove(&index);
                    self.transactions.remove(transaction_id.as_bytes());
                    self.fail_pair(index, &mut actions);
                    self.recompute_state(&mut actions);
                }
                TransactionAction::Wait => {}
            }
        }

        // 2. Nominate (RFC 8445 §8.1.1, regular nomination): the controlling agent picks the
        //    highest-priority valid pair and re-checks it with USE-CANDIDATE.
        if !completed && self.config.controlling && !self.nomination_sent && self.selected.is_none()
        {
            if let Some(&best) = self.checklist.valid().first() {
                self.nomination_sent = true;
                self.nominating_pair = Some(best);
                // A plain check of the pair still in flight is superseded by the nominating one.
                if let Some(check) = self.checks.remove(&best) {
                    self.cancel(best, check, now_ms);
                }
                if let Some(action) = self.start_check(best, now_ms, true) {
                    actions.push(action);
                    return actions;
                }
            }
        }

        // 3. Ordinary + triggered checks, paced at `Ta` (§6.1.4.2, §7.3.1.4).
        if now_ms < self.next_check_ms {
            return actions;
        }
        // Triggered checks take precedence over the ordinary list.
        let next = self.take_triggered().or_else(|| {
            if completed {
                None
            } else {
                self.checklist.next_waiting()
            }
        });
        if let Some(index) = next {
            // Our cancelled nomination goes out again on its own pair (§8.1.1).
            let nominating = self.selected.is_none() && self.nominating_pair == Some(index);
            if let Some(action) = self.start_check(index, now_ms, nominating) {
                self.next_check_ms = now_ms.saturating_add(self.config.pacing_ms.max(1));
                actions.push(action);
            }
        }
        actions
    }

    /// Pop the next triggered pair that is still worth checking.
    fn take_triggered(&mut self) -> Option<usize> {
        while !self.triggered.is_empty() {
            let index = self.triggered.remove(0);
            if self.checks.contains_key(&index) {
                continue; // already in flight
            }
            if index < self.checklist.len() {
                return Some(index);
            }
        }
        None
    }

    /// Begin a check on `index`, optionally nominating.
    fn start_check(&mut self, index: usize, now_ms: u64, nominating: bool) -> Option<AgentAction> {
        let transaction_id = TransactionId::new()?;
        self.checks_started += 1;
        let schedule = RetransmitSchedule::new(self.config.rto_ms.max(1));
        self.checks.insert(
            index,
            OutstandingCheck {
                transaction: Transaction::start(transaction_id, schedule, now_ms),
                nominating,
                started_seq: self.checks_started,
            },
        );
        self.transactions.insert(*transaction_id.as_bytes(), index);
        self.checklist.pairs_mut()[index].state = PairState::InProgress;
        Some(self.build_check_action(index, &transaction_id, nominating))
    }

    /// Build the Binding request for a pair (RFC 8445 §7.1.2).
    fn build_check_action(
        &self,
        index: usize,
        transaction_id: &TransactionId,
        nominating: bool,
    ) -> AgentAction {
        let pair = &self.checklist.pairs()[index];
        // §7.1.2.1: USERNAME is <remote-ufrag>:<local-ufrag>, keyed by the REMOTE password.
        let username = format!(
            "{}:{}",
            self.config.remote_credentials.ufrag, self.config.local_credentials.ufrag
        );
        AgentAction::Send {
            from: pair.local.address,
            to: pair.remote.address,
            datagram: binding_request_ice(
                transaction_id.as_bytes(),
                &username,
                self.config.remote_credentials.pwd.as_bytes(),
                pair.local.priority,
                self.role(),
                nominating,
            ),
        }
    }

    /// Our role plus tie-breaker, in the form the STUN client encodes.
    fn role(&self) -> IceRole {
        if self.config.controlling {
            IceRole::Controlling(self.config.tie_breaker)
        } else {
            IceRole::Controlled(self.config.tie_breaker)
        }
    }

    /// Add a remote candidate learned after the offer/answer — a **trickled** candidate
    /// (RFC 8838 §4.2).
    ///
    /// Pairs it with every compatible local candidate, starts those pairs `Waiting`, and queues them
    /// as triggered checks so the next `poll` probes them rather than waiting for their turn in the
    /// ordinary list. Returns how many pairs it created; `0` means nothing was compatible (a
    /// cross-family or cross-component candidate, or a transport we do not check), which is not an
    /// error — a peer may trickle candidates we cannot use.
    ///
    /// Ignores a duplicate: a peer that re-sends a candidate must not double the checklist.
    pub fn add_remote_candidate(&mut self, remote: &Candidate) -> usize {
        if !remote.transport.is_supported() {
            return 0;
        }
        // A remote first learned from the peer's own check, now signalled: it is no longer only the
        // check's word for the address (RFC 8445 §7.3.1.3), so a later nomination may move to it. Every
        // pair to it takes the signalled candidate, including one built on a peer-reflexive local.
        let controlling = self.config.controlling;
        for pair in self.checklist.pairs_mut() {
            if pair.remote.address == remote.address
                && pair.remote.component == remote.component
                && pair.remote.kind == CandidateKind::PeerReflexive
            {
                pair.remote.kind = remote.kind;
                pair.remote.foundation.clone_from(&remote.foundation);
                pair.remote.priority = remote.priority;
                pair.priority = crate::checklist::pair_priority(
                    pair.local.priority,
                    remote.priority,
                    controlling,
                );
            }
        }
        let mut added = 0;
        // Pair against our own candidates, honouring the same §6.1.2.2 rules the initial checklist
        // used — same component, same address family.
        for local in &self.config.local_candidates {
            if local.component != remote.component
                || local.address.is_ipv4() != remote.address.is_ipv4()
                || !local.transport.is_supported()
            {
                continue;
            }
            if self.checklist.find(local.address, remote.address).is_some() {
                continue; // already known
            }
            let mut pair =
                CandidatePair::new(local.clone(), remote.clone(), self.config.controlling);
            pair.state = PairState::Waiting;
            let index = self.checklist.push(pair);
            // After completion no pair is checked for its own sake (RFC 8445 §8.1.2); the pair waits
            // for a later nomination to check it.
            if self.selected.is_none() && !self.triggered.contains(&index) {
                self.triggered.push(index);
            }
            added += 1;
        }
        // A checklist that had failed can come back to life on a late candidate.
        if added > 0 && self.state == IceState::Failed {
            self.state = IceState::Running;
        }
        added
    }

    /// Feed a datagram that arrived on `local` from `source`.
    pub fn on_datagram(
        &mut self,
        local: SocketAddr,
        source: SocketAddr,
        datagram: &[u8],
        now_ms: u64,
    ) -> Vec<AgentAction> {
        let mut actions = Vec::new();
        let Ok(message) = stun::parse(datagram) else {
            return actions;
        };
        if message.is_binding_request() {
            self.on_request(local, source, datagram, &message, now_ms, &mut actions);
        } else if message.message_type == stun::BINDING_SUCCESS {
            self.on_success(source, datagram, &message, now_ms, &mut actions);
        } else {
            self.on_error_response(datagram, &message, now_ms, &mut actions);
        }
        actions
    }

    /// RFC 8445 §7.3: an inbound connectivity check.
    fn on_request(
        &mut self,
        local: SocketAddr,
        source: SocketAddr,
        datagram: &[u8],
        message: &stun::StunMessage,
        now_ms: u64,
        actions: &mut Vec<AgentAction>,
    ) {
        // §7.3: the USERNAME must address us and MESSAGE-INTEGRITY must verify with OUR password.
        // An unauthenticated check is dropped — it proves nothing and must not move any state.
        let addressed_to_us = message
            .username()
            .and_then(|username| username.split(':').next())
            .is_some_and(|ufrag| ufrag == self.config.local_credentials.ufrag);
        if !addressed_to_us
            || !stun::verify_message_integrity(
                datagram,
                self.config.local_credentials.pwd.as_bytes(),
            )
        {
            return;
        }

        // §7.3.1.1 role conflict: the peer claims the same role we hold. The higher tie-breaker
        // keeps its role; the loser switches. Resolved before anything else, because the answer we
        // send depends on it.
        if let Some(theirs) = client::ice_controlling(message) {
            if self.config.controlling {
                if self.config.tie_breaker >= theirs {
                    // We keep controlling; tell them to switch.
                    actions.push(AgentAction::Send {
                        from: local,
                        to: source,
                        datagram: binding_error_response(
                            &message.transaction_id,
                            ERROR_ROLE_CONFLICT,
                            "Role Conflict",
                            Some(self.config.local_credentials.pwd.as_bytes()),
                        ),
                    });
                    return;
                }
                self.switch_role(false);
                // As on a 487: a controlled agent has no nomination of its own in flight.
                self.nomination_sent = false;
                self.nominating_pair = None;
            }
        } else if let Some(theirs) = client::ice_controlled(message) {
            if !self.config.controlling {
                if self.config.tie_breaker >= theirs {
                    actions.push(AgentAction::Send {
                        from: local,
                        to: source,
                        datagram: binding_error_response(
                            &message.transaction_id,
                            ERROR_ROLE_CONFLICT,
                            "Role Conflict",
                            Some(self.config.local_credentials.pwd.as_bytes()),
                        ),
                    });
                    return;
                }
                self.switch_role(true);
            }
        }

        // §7.3.1.3: a check from a source we have no candidate for reveals a peer-reflexive remote
        // candidate. This is the piece that makes ICE work through a NAT whose mapping neither side
        // could have signalled — without it, a symmetric-NAT peer is simply unreachable.
        let index = match self.checklist.find(local, source) {
            Some(index) => index,
            None if self
                .checklist
                .pairs()
                .iter()
                .filter(|pair| pair.remote.kind == CandidateKind::PeerReflexive)
                .map(|pair| pair.remote.address)
                .collect::<std::collections::HashSet<_>>()
                .len()
                >= MAX_PEER_REFLEXIVE_REMOTES =>
            {
                // Answered (§7.3.1.4 still applies to a valid check), but it pairs with nothing.
                actions.push(AgentAction::Send {
                    from: local,
                    to: source,
                    datagram: stun::binding_success_response(
                        &message.transaction_id,
                        source,
                        Some(self.config.local_credentials.pwd.as_bytes()),
                    ),
                });
                return;
            }
            None => {
                let priority = client::priority(message).unwrap_or(0);
                let remote = Candidate {
                    foundation: Candidate::compute_foundation(
                        CandidateKind::PeerReflexive,
                        source.ip(),
                        &Transport::Udp,
                        None,
                    ),
                    priority,
                    ..Candidate::new(String::new(), 1, source, CandidateKind::PeerReflexive, 0)
                };
                // Pair it with the local candidate the check arrived on.
                let Some(local_candidate) = self.local_candidate_for(local) else {
                    return;
                };
                let mut pair = CandidatePair::new(local_candidate, remote, self.config.controlling);
                pair.state = PairState::Waiting;
                self.checklist.push(pair)
            }
        };

        // Answer the check (§7.3.1.4). The response is signed with OUR password and reports the
        // source we saw, which is how the peer discovers *its* reflexive address.
        actions.push(AgentAction::Send {
            from: local,
            to: source,
            datagram: stun::binding_success_response(
                &message.transaction_id,
                source,
                Some(self.config.local_credentials.pwd.as_bytes()),
            ),
        });

        // §7.3.1.5: a controlled agent honours USE-CANDIDATE. (An RFC 5245 peer sets it on every
        // check — aggressive nomination — so this is also the interop path for deployed SIP UAs.)
        let nominating = client::has_use_candidate(message) && !self.config.controlling;
        // §7.3.1.5: the flag belongs on the **valid** pair this pair's check produced, which is a
        // different pair whenever a peer-reflexive local candidate was discovered from it
        // (§7.2.5.3.2). Marking the checked pair instead would leave a NATed controlled agent
        // nominated-but-never-selected.
        let nominate = self.generated_valid.get(&index).copied().unwrap_or(index);
        // Every nominating transaction is remembered; after completion a replayed one (seen before)
        // changes nothing, and was answered above. Before selection a replay goes on as a first
        // sight would, and that is equivalent: the first sight already marked the pair nominated,
        // and the valid pair its check generates inherits the flag on success (§7.2.5.3.4), so a
        // replay has nothing left to change. Returning early there is a mutant with no effect.
        let fresh = !nominating || self.first_sight_of(message.transaction_id);
        if nominating && self.selected.is_some() && !fresh {
            return;
        }
        if nominating && self.selected.is_some() {
            // A later nomination, which §8.1.1 forbids a controlling agent to make and browsers make
            // anyway. Followed within bounds (docs/security-and-nat.md §4 layer 4, "a later
            // nomination"): only a pair built from the peer's signalled candidates, only on a
            // nomination not seen before, and only on a check of it this agent starts from now on, so
            // neither a replayed nomination nor a stale success can propose a move. The selection
            // itself waits for the peer's media.
            if self.selected == Some(nominate) {
                self.later_nomination = None;
                self.withdraw(actions);
            } else {
                if self.proposed.is_some_and(|proposed| proposed != nominate) {
                    self.withdraw(actions);
                }
                if !self.may_move_to(nominate) {
                    self.later_nomination = None;
                    return;
                }
                self.later_nomination = Some((nominate, self.checks_started));
                self.queue_triggered(index, now_ms);
            }
            return;
        }
        if nominating {
            self.checklist.pairs_mut()[nominate].nominated = true;
            // Mark the checked pair too, so a success still in flight inherits it.
            self.checklist.pairs_mut()[index].nominated = true;
            if self.checklist.pairs()[nominate].state == PairState::Succeeded {
                self.select(nominate, now_ms, actions);
            }
        }

        // §7.3.1.4: enqueue a triggered check on this pair unless it has already succeeded; one in
        // progress is cancelled and checked anew.
        if self.checklist.pairs()[index].state != PairState::Succeeded {
            self.queue_triggered(index, now_ms);
        }
    }

    /// RFC 8445 §7.3.1.4: put `index` on the triggered-check queue in the Waiting state, cancelling a
    /// check of it in progress (not retransmitted, not failed for want of an answer, but its answer
    /// still counts if it comes).
    fn queue_triggered(&mut self, index: usize, now_ms: u64) {
        if let Some(check) = self.checks.remove(&index) {
            self.cancel(index, check, now_ms);
        }
        self.checklist.pairs_mut()[index].state = PairState::Waiting;
        if !self.triggered.contains(&index) {
            self.triggered.push(index);
        }
    }

    /// Cancel an outstanding `check` of `index` (RFC 8445 §7.3.1.4, §8.1.2).
    fn cancel(&mut self, index: usize, check: OutstandingCheck, now_ms: u64) {
        // RFC 8489 §6.2.1: the last wait of a transaction is Rm (16) times the RTO.
        let expires_ms = now_ms.saturating_add(self.config.rto_ms.max(1).saturating_mul(16));
        self.cancelled.insert(
            *check.transaction.id().as_bytes(),
            CancelledCheck {
                index,
                nominating: check.nominating,
                started_seq: check.started_seq,
                expires_ms,
            },
        );
    }

    /// Withdraw the standing proposal, if any ([`AgentAction::MoveWithdrawn`]).
    fn withdraw(&mut self, actions: &mut Vec<AgentAction>) {
        if let Some(index) = self.proposed.take() {
            actions.push(AgentAction::MoveWithdrawn {
                remote: self.checklist.pairs()[index].remote.address,
            });
        }
    }

    /// Record `transaction` as a nominating request; returns whether it is new.
    fn first_sight_of(&mut self, transaction: [u8; 12]) -> bool {
        if self.nominations_seen.contains(&transaction) {
            return false;
        }
        if self.nominations_seen.len() == REMEMBERED_NOMINATIONS {
            self.nominations_seen.pop_front();
        }
        self.nominations_seen.push_back(transaction);
        true
    }

    /// Whether a later nomination of `index` may move the path there: its remote is one of the
    /// peer's signalled candidates (SDP or trickle), never a peer-reflexive one (RFC 8445 §7.3.1.3),
    /// whose address only the check itself vouches for.
    fn may_move_to(&self, index: usize) -> bool {
        self.checklist.pairs()[index].remote.kind != CandidateKind::PeerReflexive
    }

    /// The datapath moved the media path to `remote` after this agent proposed it
    /// ([`AgentAction::MoveProposed`]) and the peer's media followed: the selection follows too, and
    /// with it the pair consent is judged on. The nominated flag moves with it. Returns whether a
    /// move to `remote` was standing: only the pair of the last [`AgentAction::MoveProposed`], not
    /// withdrawn since, whatever check of it the peer's next nomination put in flight.
    pub fn confirm_move(&mut self, remote: SocketAddr) -> bool {
        let Some(index) = self
            .proposed
            .filter(|index| self.checklist.pairs()[*index].remote.address == remote)
        else {
            return false;
        };
        self.proposed = None;
        if let Some(previous) = self.selected.replace(index) {
            self.checklist.pairs_mut()[previous].nominated = false;
        }
        self.checklist.pairs_mut()[index].nominated = true;
        if self
            .later_nomination
            .is_some_and(|(pending, _)| pending == index)
        {
            self.later_nomination = None;
        }
        true
    }

    /// RFC 8445 §7.2.5: a success response to one of our checks.
    fn on_success(
        &mut self,
        source: SocketAddr,
        datagram: &[u8],
        message: &stun::StunMessage,
        now_ms: u64,
        actions: &mut Vec<AgentAction>,
    ) {
        let Some(&index) = self.transactions.get(&message.transaction_id) else {
            return;
        };
        // The response is signed with the *peer's* password (it is the responder).
        if !stun::verify_message_integrity(datagram, self.config.remote_credentials.pwd.as_bytes())
        {
            return;
        }
        // §7.2.5.2.1: the response must come from the address the check went to, and arrive on the
        // address it left from. A non-symmetric response fails the pair — it is not the same path.
        if self.checklist.pairs()[index].remote.address != source {
            self.fail_check(index, message, actions);
            return;
        }

        let in_flight = self
            .checks
            .get(&index)
            .is_some_and(|check| check.transaction.id().as_bytes() == &message.transaction_id);
        let (nominating, started_seq) = if in_flight {
            let Some(check) = self.checks.remove(&index) else {
                return;
            };
            (check.nominating, check.started_seq)
        } else {
            // The answer must be to the pair the cancelled transaction checked.
            match self.cancelled.get(&message.transaction_id) {
                Some(cancelled) if cancelled.index == index => {}
                _ => return,
            }
            let Some(cancelled) = self.cancelled.remove(&message.transaction_id) else {
                return;
            };
            (cancelled.nominating, cancelled.started_seq)
        };
        self.transactions.remove(&message.transaction_id);

        // §7.2.5.3.1: if the mapped address is not one of our local candidates, we have just learned
        // a peer-reflexive *local* candidate — our own address as the peer sees it. The valid pair is
        // the one built from it, not the one we checked.
        let valid_index = match message.xor_mapped_address() {
            Some(mapped) if self.local_candidate_for(mapped).is_none() => {
                self.discover_local_reflexive(index, mapped)
            }
            _ => index,
        };
        if valid_index != index {
            self.generated_valid.insert(index, valid_index);
        }
        if valid_index != index && self.checklist.pairs()[index].nominated {
            // The valid pair was *generated from* the pair we checked (§7.2.5.3.2), so it inherits
            // that pair's nomination (§7.2.5.3.4, §7.3.1.5). Without this the controlled side of a
            // NATed call never completes: the peer's USE-CANDIDATE marks the pair it addressed, while
            // the success discovers a peer-reflexive local candidate and produces a *different* valid
            // pair — the nomination would land on one pair and the validity on another.
            self.checklist.pairs_mut()[valid_index].nominated = true;
        }

        self.checklist.pairs_mut()[valid_index].state = PairState::Succeeded;
        // §7.2.5.3.3: success unfreezes the rest of this foundation.
        let foundation = self.checklist.pairs()[valid_index].foundation();
        self.checklist.unfreeze_foundation(&foundation);

        // After completion a success selects nothing: it may confirm a later nomination, if this
        // check of the nominated pair was started after it (docs/security-and-nat.md §4 layer 4).
        if self.selected.is_some() {
            if let Some((pending, started_before)) = self.later_nomination {
                let checked = pending == valid_index || pending == index;
                if checked && started_seq > started_before && self.selected != Some(valid_index) {
                    self.later_nomination = None;
                    self.proposed = Some(valid_index);
                    let pair = &self.checklist.pairs()[valid_index];
                    actions.push(AgentAction::MoveProposed {
                        local: pair.local.address,
                        remote: pair.remote.address,
                    });
                }
            }
            return;
        }
        // §7.2.5.3.4: a successful *nominating* check selects the pair (controlling side). On the
        // controlled side the pair was already marked by the peer's USE-CANDIDATE.
        if nominating || self.checklist.pairs()[valid_index].nominated {
            self.checklist.pairs_mut()[valid_index].nominated = true;
            self.select(valid_index, now_ms, actions);
        } else {
            self.recompute_state(actions);
        }
    }

    /// RFC 8445 §7.2.5.1: an error response. The one we must act on is 487 Role Conflict.
    fn on_error_response(
        &mut self,
        datagram: &[u8],
        message: &stun::StunMessage,
        now_ms: u64,
        actions: &mut Vec<AgentAction>,
    ) {
        let Some(&index) = self.transactions.get(&message.transaction_id) else {
            return;
        };
        if !stun::verify_message_integrity(datagram, self.config.remote_credentials.pwd.as_bytes())
        {
            // An unsigned error response could be forged by anyone who saw the request go by.
            return;
        }
        if self.cancelled.remove(&message.transaction_id).is_none() {
            self.checks.remove(&index);
        }
        self.transactions.remove(&message.transaction_id);

        if stun::turn::error_code(message) == Some(ERROR_ROLE_CONFLICT) {
            // §7.2.5.1: switch to the role the peer insists on and retry the pair immediately.
            self.switch_role(!self.config.controlling);
            self.checklist.pairs_mut()[index].state = PairState::Waiting;
            if !self.triggered.contains(&index) {
                self.triggered.push(index);
            }
            // A conflict invalidates any nomination we had in flight.
            self.nomination_sent = false;
            self.nominating_pair = None;
            let _ = now_ms;
            return;
        }
        self.fail_pair(index, actions);
        self.recompute_state(actions);
    }

    /// Mark a pair failed after a non-symmetric response.
    fn fail_check(
        &mut self,
        index: usize,
        message: &stun::StunMessage,
        actions: &mut Vec<AgentAction>,
    ) {
        if self.cancelled.remove(&message.transaction_id).is_none() {
            self.checks.remove(&index);
        }
        self.transactions.remove(&message.transaction_id);
        self.fail_pair(index, actions);
        self.recompute_state(actions);
    }

    /// Mark `index` Failed. A move proposed to it, or a later nomination of it awaiting its check,
    /// no longer stands; nor does one on the valid pair its check generated (§7.2.5.3.2, a
    /// peer-reflexive local behind a port-remapping NAT), which is only as good as that check. The
    /// one place a pair fails, so no path can leave a failed pair proposed.
    fn fail_pair(&mut self, index: usize, actions: &mut Vec<AgentAction>) {
        self.checklist.pairs_mut()[index].state = PairState::Failed;
        let generated = self.generated_valid.get(&index).copied();
        let rests_on_it = |pair: usize| pair == index || Some(pair) == generated;
        if self.proposed.is_some_and(rests_on_it) {
            self.withdraw(actions);
        }
        if self
            .later_nomination
            .is_some_and(|(pending, _)| rests_on_it(pending))
        {
            self.later_nomination = None;
        }
    }

    /// §7.2.5.3.1: build the pair for a newly discovered peer-reflexive local candidate.
    fn discover_local_reflexive(&mut self, checked: usize, mapped: SocketAddr) -> usize {
        if let Some(existing) = self
            .checklist
            .find(mapped, self.checklist.pairs()[checked].remote.address)
        {
            return existing;
        }
        let base = self.checklist.pairs()[checked].local.address;
        let local = Candidate {
            foundation: Candidate::compute_foundation(
                CandidateKind::PeerReflexive,
                base.ip(),
                &Transport::Udp,
                None,
            ),
            related: Some(base),
            ..Candidate::new(
                String::new(),
                self.checklist.pairs()[checked].component(),
                mapped,
                CandidateKind::PeerReflexive,
                65535,
            )
        };
        let remote = self.checklist.pairs()[checked].remote.clone();
        let pair = CandidatePair::new(local, remote, self.config.controlling);
        self.checklist.push(pair)
    }

    /// Our local candidate whose transport address is `address`, if any.
    fn local_candidate_for(&self, address: SocketAddr) -> Option<Candidate> {
        self.config
            .local_candidates
            .iter()
            .find(|candidate| candidate.address == address)
            .cloned()
            .or_else(|| {
                self.checklist
                    .pairs()
                    .iter()
                    .find(|pair| pair.local.address == address)
                    .map(|pair| pair.local.clone())
            })
    }

    /// Select a nominated pair and complete (RFC 8445 §8.1.1). Once: a later nomination is a
    /// proposed move ([`AgentAction::MoveProposed`]), never a second selection.
    ///
    /// RFC 8445 §8.1.2: the checks still waiting are dropped from the triggered queue and those in
    /// progress cancelled. The pairs themselves are kept, as a later nomination is checked on them.
    fn select(&mut self, index: usize, now_ms: u64, actions: &mut Vec<AgentAction>) {
        if self.selected.is_some() {
            return;
        }
        self.selected = Some(index);
        self.triggered.clear();
        let in_flight: Vec<(usize, OutstandingCheck)> = self.checks.drain().collect();
        for (pending, check) in in_flight {
            self.cancel(pending, check, now_ms);
            if self.checklist.pairs()[pending].state == PairState::InProgress {
                self.checklist.pairs_mut()[pending].state = PairState::Waiting;
            }
        }
        let pair = &self.checklist.pairs()[index];
        actions.push(AgentAction::Selected {
            local: pair.local.address,
            remote: pair.remote.address,
        });
        self.set_state(IceState::Completed, actions);
    }

    /// Recompute Connected/Failed from the checklist (RFC 8445 §8.1.2).
    fn recompute_state(&mut self, actions: &mut Vec<AgentAction>) {
        if self.selected.is_some() {
            return;
        }
        if !self.checklist.valid().is_empty() {
            self.set_state(IceState::Connected, actions);
        } else if self.checklist.is_exhausted() && self.checks.is_empty() {
            // Every pair settled and none is valid: there is no path.
            self.set_state(IceState::Failed, actions);
        }
    }

    fn set_state(&mut self, state: IceState, actions: &mut Vec<AgentAction>) {
        if self.state != state {
            self.state = state;
            actions.push(AgentAction::StateChanged(state));
        }
    }

    /// Switch roles and re-price every pair — the §6.1.2.3 priority depends on who controls, and both
    /// agents must keep agreeing on it.
    fn switch_role(&mut self, controlling: bool) {
        if self.config.controlling == controlling {
            return;
        }
        self.config.controlling = controlling;
        for pair in self.checklist.pairs_mut() {
            pair.priority = crate::checklist::pair_priority(
                pair.local.priority,
                pair.remote.priority,
                controlling,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;

    const LEFT_ADDR: &str = "192.0.2.1:40000";
    const RIGHT_ADDR: &str = "198.51.100.1:50000";
    /// The public address a NATed right-hand agent's packets appear to come from.
    const RIGHT_PUBLIC: &str = "203.0.113.9:60000";

    fn address(text: &str) -> SocketAddr {
        text.parse().expect("addr")
    }

    fn host(text: &str, foundation: &str) -> Candidate {
        Candidate {
            foundation: foundation.to_string(),
            ..Candidate::new(String::new(), 1, address(text), CandidateKind::Host, 65535)
        }
    }

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Side {
        Left,
        Right,
    }

    impl Side {
        fn other(self) -> Self {
            match self {
                Side::Left => Side::Right,
                Side::Right => Side::Left,
            }
        }
    }

    /// A test network joining two agents with **no sockets**: whatever one emits is handed to the
    /// other as if it had arrived. `translate` models the middle of the path — the identity for a
    /// direct link, or a NAT that rewrites addresses.
    ///
    /// Returning `None` from `translate` drops the datagram, which is how an unroutable private
    /// address is modelled.
    struct Wire<F> {
        left: IceAgent,
        right: IceAgent,
        queue: VecDeque<(Side, SocketAddr, SocketAddr, Vec<u8>)>,
        translate: F,
    }

    impl<F> Wire<F>
    where
        F: Fn(Side, SocketAddr, SocketAddr) -> Option<(SocketAddr, SocketAddr)>,
    {
        fn new(left: IceAgent, right: IceAgent, translate: F) -> Self {
            Self {
                left,
                right,
                queue: VecDeque::new(),
                translate,
            }
        }

        fn agent(&mut self, side: Side) -> &mut IceAgent {
            match side {
                Side::Left => &mut self.left,
                Side::Right => &mut self.right,
            }
        }

        /// Queue everything `side` just emitted, translated for the path.
        fn emit(&mut self, side: Side, actions: Vec<AgentAction>) {
            for action in actions {
                if let AgentAction::Send { from, to, datagram } = action {
                    // (source, destination-local) as the far side observes them.
                    if let Some((source, local)) = (self.translate)(side, from, to) {
                        self.queue
                            .push_back((side.other(), local, source, datagram));
                    }
                }
            }
        }

        /// Run both agents to `now_ms`, delivering everything in flight.
        fn step(&mut self, now_ms: u64) {
            for side in [Side::Left, Side::Right] {
                let actions = self.agent(side).poll(now_ms);
                self.emit(side, actions);
            }
            // Deliver until quiet — a response can immediately provoke another datagram.
            let mut guard = 0;
            while let Some((side, local, source, datagram)) = self.queue.pop_front() {
                let actions = self
                    .agent(side)
                    .on_datagram(local, source, &datagram, now_ms);
                self.emit(side, actions);
                guard += 1;
                assert!(guard < 500, "the exchange is not converging");
            }
        }

        /// Step until both agents complete, or `limit_ms` elapses.
        fn run(&mut self, limit_ms: u64) {
            let mut now = 0;
            while now <= limit_ms {
                self.step(now);
                if self.left.state() == IceState::Completed
                    && self.right.state() == IceState::Completed
                {
                    return;
                }
                now += 10;
            }
        }
    }

    /// A direct link: nothing between the agents.
    fn direct(_side: Side, from: SocketAddr, to: SocketAddr) -> Option<(SocketAddr, SocketAddr)> {
        Some((from, to))
    }

    fn agents(left_controlling: bool, right_controlling: bool) -> (IceAgent, IceAgent) {
        let left_credentials = Credentials::new("LEFTUF", "leftpasswordleftpassword");
        let right_credentials = Credentials::new("RIGHTUF", "rightpasswordrightpassw");
        let left = IceAgent::new(
            AgentConfig::new(
                left_credentials.clone(),
                right_credentials.clone(),
                left_controlling,
                0xAAAA_AAAA_AAAA_AAAA,
            )
            .with_candidates(vec![host(LEFT_ADDR, "l1")], vec![host(RIGHT_ADDR, "r1")]),
            0,
        );
        let right = IceAgent::new(
            AgentConfig::new(
                right_credentials,
                left_credentials,
                right_controlling,
                0x1111_1111_1111_1111,
            )
            .with_candidates(vec![host(RIGHT_ADDR, "r1")], vec![host(LEFT_ADDR, "l1")]),
            0,
        );
        (left, right)
    }

    #[test]
    fn two_agents_complete_a_full_exchange_and_agree_on_the_pair() {
        let (left, right) = agents(true, false);
        let mut wire = Wire::new(left, right, direct);
        wire.run(2_000);

        assert_eq!(wire.left.state(), IceState::Completed, "controlling side");
        assert_eq!(wire.right.state(), IceState::Completed, "controlled side");
        // Both agents select the same path, seen from their own end.
        let (left_local, left_remote) = wire.left.selected_pair().expect("left selected");
        let (right_local, right_remote) = wire.right.selected_pair().expect("right selected");
        assert_eq!(left_local, address(LEFT_ADDR));
        assert_eq!(left_remote, address(RIGHT_ADDR));
        assert_eq!(right_local, address(RIGHT_ADDR));
        assert_eq!(right_remote, address(LEFT_ADDR));
    }

    #[test]
    fn a_natted_peer_is_reached_through_peer_reflexive_discovery() {
        // The piece half-agents skip. The right agent sits behind a symmetric NAT: the address it
        // signalled is unroutable, and the only way left can ever reach it is by learning the
        // translated source of right's own checks (RFC 8445 §7.3.1.3).
        let (left, right) = agents(true, false);
        let mut wire = Wire::new(left, right, |side, from, to| match side {
            // Right's packets are translated to its public address on the way out.
            Side::Right => Some((address(RIGHT_PUBLIC), to)),
            // Left's packets reach right only via that public address; the signalled private one is
            // unroutable and simply disappears, exactly as it would in production.
            Side::Left if to == address(RIGHT_PUBLIC) => Some((from, address(RIGHT_ADDR))),
            Side::Left => None,
        });
        wire.run(3_000);

        assert_eq!(wire.left.state(), IceState::Completed);
        assert_eq!(wire.right.state(), IceState::Completed);
        let (_, left_remote) = wire.left.selected_pair().expect("left selected");
        assert_eq!(
            left_remote,
            address(RIGHT_PUBLIC),
            "left selected the peer-reflexive candidate, not the unroutable signalled one"
        );
        // And that candidate really is peer-reflexive — it was discovered, never signalled.
        assert!(
            wire.left
                .checklist()
                .pairs()
                .iter()
                .any(|pair| pair.remote.kind == CandidateKind::PeerReflexive
                    && pair.remote.address == address(RIGHT_PUBLIC)),
            "a peer-reflexive remote candidate was created"
        );
    }

    #[test]
    fn a_role_conflict_is_resolved_by_the_tie_breaker_and_the_exchange_still_completes() {
        // Both sides think they control (a re-INVITE glare, or two offerers). RFC 8445 §7.3.1.1: the
        // higher tie-breaker keeps the role, the other switches — and exactly one switches, or the
        // pair priorities would disagree forever.
        let (left, right) = agents(true, true);
        assert!(left.is_controlling() && right.is_controlling());
        let mut wire = Wire::new(left, right, direct);
        wire.run(3_000);

        assert_ne!(
            wire.left.is_controlling(),
            wire.right.is_controlling(),
            "exactly one agent controls after the conflict is resolved"
        );
        assert!(
            wire.left.is_controlling(),
            "the higher tie-breaker (left) keeps the controlling role"
        );
        assert_eq!(wire.left.state(), IceState::Completed);
        assert_eq!(wire.right.state(), IceState::Completed);
    }

    #[test]
    fn the_lower_tie_breaker_switching_is_symmetric() {
        // The same conflict with the tie-breakers the other way round: the *other* agent keeps it.
        let left_credentials = Credentials::new("LEFTUF", "leftpasswordleftpassword");
        let right_credentials = Credentials::new("RIGHTUF", "rightpasswordrightpassw");
        let left = IceAgent::new(
            AgentConfig::new(
                left_credentials.clone(),
                right_credentials.clone(),
                true,
                1, // lowest possible
            )
            .with_candidates(vec![host(LEFT_ADDR, "l1")], vec![host(RIGHT_ADDR, "r1")]),
            0,
        );
        let right = IceAgent::new(
            AgentConfig::new(right_credentials, left_credentials, true, u64::MAX)
                .with_candidates(vec![host(RIGHT_ADDR, "r1")], vec![host(LEFT_ADDR, "l1")]),
            0,
        );
        let mut wire = Wire::new(left, right, direct);
        wire.run(3_000);
        assert!(
            !wire.left.is_controlling(),
            "left had the lower tie-breaker"
        );
        assert!(wire.right.is_controlling());
    }

    #[test]
    fn an_unauthenticated_check_moves_no_state() {
        // A check that fails MESSAGE-INTEGRITY proves nothing. It must not be answered, must not
        // create a peer-reflexive candidate, and must not touch the checklist.
        let (mut left, _right) = agents(true, false);
        let forged = stun::binding_request(&[7u8; 12], "LEFTUF:RIGHTUF", b"WRONG-PASSWORD");
        let before = left.checklist().len();
        let actions =
            left.on_datagram(address(LEFT_ADDR), address("203.0.113.66:1234"), &forged, 0);
        assert!(
            actions.is_empty(),
            "no response to an unauthenticated check"
        );
        assert_eq!(left.checklist().len(), before, "no candidate was invented");
    }

    #[test]
    fn a_check_addressed_to_another_agent_is_ignored() {
        // Right ufrag, wrong agent: the USERNAME must address *us* (RFC 8445 §7.3).
        let (mut left, _right) = agents(true, false);
        let wrong = stun::binding_request(
            &[7u8; 12],
            "SOMEONEELSE:RIGHTUF",
            b"leftpasswordleftpassword",
        );
        assert!(left
            .on_datagram(address(LEFT_ADDR), address(RIGHT_ADDR), &wrong, 0)
            .is_empty());
    }

    #[test]
    fn a_response_from_the_wrong_source_fails_the_pair() {
        // RFC 8445 §7.2.5.2.1: a response must return on the same path the check took. One that does
        // not is not evidence about that pair.
        let (mut left, _right) = agents(true, false);
        let actions = left.poll(0);
        let Some(AgentAction::Send { datagram, .. }) = actions.first() else {
            panic!("expected a check, got {actions:?}");
        };
        let request = stun::parse(datagram).expect("parse check");
        let response = stun::binding_success_response(
            &request.transaction_id,
            address(LEFT_ADDR),
            Some(b"rightpasswordrightpassw"),
        );
        // Correct transaction, correct signature — but from an address we never checked.
        left.on_datagram(
            address(LEFT_ADDR),
            address("203.0.113.77:9999"),
            &response,
            10,
        );
        assert_eq!(left.checklist().pairs()[0].state, PairState::Failed);
        assert_eq!(left.state(), IceState::Failed, "no pair left to try");
    }

    #[test]
    fn an_agent_with_no_compatible_pair_fails_immediately() {
        // A v6-only peer against a v4-only agent: nothing can be paired (§6.1.2.2), so there is no
        // point pretending to check.
        let agent = IceAgent::new(
            AgentConfig::new(
                Credentials::new("A", "passwordpasswordpasswo"),
                Credentials::new("B", "passwordpasswordpasswo"),
                true,
                1,
            )
            .with_candidates(
                vec![host(LEFT_ADDR, "l1")],
                vec![host("[2001:db8::1]:50000", "r1")],
            ),
            0,
        );
        assert_eq!(agent.state(), IceState::Failed);
        assert!(agent.checklist().is_empty());
    }

    #[test]
    fn an_agent_given_no_remote_candidates_waits_instead_of_failing() {
        // RFC 8838: a trickle peer sends credentials first. The agent neither fails nor spins, and a
        // candidate that arrives later is paired and checked.
        let mut agent = IceAgent::new(
            AgentConfig::new(
                Credentials::new("A", "passwordpasswordpasswo"),
                Credentials::new("B", "passwordpasswordpasswo"),
                true,
                1,
            )
            .with_candidates(vec![host(LEFT_ADDR, "l1")], Vec::new())
            .awaiting_candidates(true),
            0,
        );
        assert_eq!(agent.state(), IceState::Running);
        assert!(agent.poll(0).is_empty() && agent.poll(10_000).is_empty());
        assert_eq!(agent.state(), IceState::Running);
        assert_eq!(agent.add_remote_candidate(&host(RIGHT_ADDR, "r1")), 1);
        assert!(
            !agent.poll(10_020).is_empty(),
            "the trickled pair is checked"
        );
    }

    fn waiting_agent() -> IceAgent {
        IceAgent::new(
            AgentConfig::new(
                Credentials::new("A", "passwordpasswordpasswo"),
                Credentials::new("B", "passwordpasswordpasswo"),
                true,
                1,
            )
            .with_candidates(vec![host(LEFT_ADDR, "l1")], Vec::new())
            .awaiting_candidates(true),
            0,
        )
    }

    #[test]
    fn an_agent_that_never_gets_a_candidate_fails_at_the_establishment_deadline() {
        let mut agent = waiting_agent();
        // The deadline runs from the first poll, not from creation: the driver's clock is not zero
        // when an agent is registered late in the process's life.
        assert!(agent.poll(100_000).is_empty());
        assert!(agent
            .poll(100_000 + DEFAULT_ESTABLISHMENT_TIMEOUT_MS - 1)
            .is_empty());
        assert_eq!(agent.state(), IceState::Running);
        let actions = agent.poll(100_000 + DEFAULT_ESTABLISHMENT_TIMEOUT_MS);
        assert_eq!(actions, vec![AgentAction::StateChanged(IceState::Failed)]);
        assert_eq!(agent.state(), IceState::Failed);
        assert!(agent.poll(500_000).is_empty(), "a failed agent stays quiet");
    }

    #[test]
    fn a_candidate_that_arrives_before_the_deadline_cancels_it() {
        let mut agent = waiting_agent();
        assert!(agent.poll(0).is_empty());
        assert_eq!(agent.add_remote_candidate(&host(RIGHT_ADDR, "r1")), 1);
        // Past the old deadline the agent is checking, not failed.
        let actions = agent.poll(DEFAULT_ESTABLISHMENT_TIMEOUT_MS + 1);
        assert!(
            actions
                .iter()
                .any(|action| matches!(action, AgentAction::Send { .. })),
            "{actions:?}"
        );
        assert_eq!(agent.state(), IceState::Running);
    }

    #[test]
    fn checks_are_paced_and_retransmitted_on_the_logical_clock() {
        let (mut left, _right) = agents(true, false);
        // First check goes out immediately.
        assert!(matches!(
            left.poll(0).first(),
            Some(AgentAction::Send { .. })
        ));
        // Nothing else before `Ta` — the pacing is what keeps a big checklist from bursting.
        for now in 1..DEFAULT_PACING_MS {
            assert!(
                left.poll(now).is_empty(),
                "a check went out inside the Ta window at {now}"
            );
        }
        // With one pair, the only thing due later is its RFC 8489 retransmission at the initial RTO.
        let mut retransmit_at = None;
        for now in DEFAULT_PACING_MS..=DEFAULT_RTO_MS {
            if !left.poll(now).is_empty() {
                retransmit_at = Some(now);
                break;
            }
        }
        assert_eq!(retransmit_at, Some(DEFAULT_RTO_MS));
    }

    #[test]
    fn aggressive_nomination_from_an_rfc_5245_peer_is_honoured_when_controlled() {
        // RFC 5245 §8.1.1.2: a legacy peer sets USE-CANDIDATE on every check. RFC 8445 removed that,
        // but refusing to select would fail calls against deployed SIP UAs, so a controlled agent
        // still honours it.
        let (_left, mut right) = agents(true, false);
        assert!(!right.is_controlling());

        // The peer's check, nominating on the first try.
        let check = binding_request_ice(
            &[5u8; 12],
            "RIGHTUF:LEFTUF",
            b"rightpasswordrightpassw",
            2_130_706_431,
            IceRole::Controlling(0xAAAA_AAAA_AAAA_AAAA),
            true, // USE-CANDIDATE
        );
        let actions = right.on_datagram(address(RIGHT_ADDR), address(LEFT_ADDR), &check, 0);
        assert!(
            actions
                .iter()
                .any(|action| matches!(action, AgentAction::Send { .. })),
            "the check is answered"
        );
        assert!(
            right.checklist().pairs().iter().any(|pair| pair.nominated),
            "the pair is marked nominated by USE-CANDIDATE"
        );

        // Once our own check on that pair succeeds, the nomination selects it.
        let mut wire = Wire::new(agents(true, false).0, right, direct);
        wire.run(2_000);
        assert_eq!(wire.right.state(), IceState::Completed);
    }

    fn is_success(datagram: &[u8]) -> bool {
        stun::parse(datagram).is_ok_and(|message| message.message_type == stun::BINDING_SUCCESS)
    }

    /// The other address the left (controlling) peer nominates from after completion.
    const MOVED_ADDR: &str = "192.0.2.7:41000";

    /// A completed controlled agent (the right one), the left peer's selected pair at `LEFT_ADDR`.
    fn completed_controlled() -> IceAgent {
        let (left, right) = agents(true, false);
        let mut wire = Wire::new(left, right, direct);
        wire.run(2_000);
        let right = wire.right;
        assert_eq!(right.state(), IceState::Completed);
        assert_eq!(
            right.selected_pair().map(|(_, remote)| remote),
            Some(address(LEFT_ADDR))
        );
        right
    }

    /// The left peer's nominating check from `source`, signed with `password`, in transaction
    /// `transaction`, at a PRIORITY lower than the selected pair's (priority does not decide).
    fn later_nomination(transaction: u8, password: &[u8]) -> Vec<u8> {
        binding_request_ice(
            &[transaction; 12],
            "RIGHTUF:LEFTUF",
            password,
            1_862_270_975,
            IceRole::Controlling(0xAAAA_AAAA_AAAA_AAAA),
            true,
        )
    }

    /// The check `actions` send to `to`, parsed.
    fn check_to(actions: &[AgentAction], to: SocketAddr) -> Option<stun::StunMessage> {
        actions.iter().find_map(|action| match action {
            AgentAction::Send {
                to: sent_to,
                datagram,
                ..
            } if *sent_to == to && stun::parse(datagram).is_ok_and(|m| m.is_binding_request()) => {
                stun::parse(datagram).ok()
            }
            _ => None,
        })
    }

    /// The left peer's answer to `request`, signed with its password.
    fn answer(request: &stun::StunMessage) -> Vec<u8> {
        stun::binding_success_response(
            &request.transaction_id,
            address(RIGHT_ADDR),
            Some(b"leftpasswordleftpassword"),
        )
    }

    fn proposed(actions: &[AgentAction]) -> Option<SocketAddr> {
        actions.iter().find_map(|action| match action {
            AgentAction::MoveProposed { remote, .. } => Some(*remote),
            _ => None,
        })
    }

    #[test]
    fn a_later_nomination_of_a_signalled_pair_proposes_a_move_on_a_fresh_check() {
        // A browser, controlling, nominates a second pair after the first and sends from there.
        let mut right = completed_controlled();
        let moved = address(MOVED_ADDR);
        right.add_remote_candidate(&host(MOVED_ADDR, "second-interface"));

        right.on_datagram(
            address(RIGHT_ADDR),
            moved,
            &later_nomination(9, b"rightpasswordrightpassw"),
            2_000,
        );
        // The check goes out although the agent completed (RFC 8445 §7.3.1.4).
        let actions = right.poll(2_100);
        let request = check_to(&actions, moved).expect("a completed agent sends the check");
        let actions = right.on_datagram(address(RIGHT_ADDR), moved, &answer(&request), 2_120);
        assert_eq!(proposed(&actions), Some(moved), "{actions:?}");
        assert!(
            !actions
                .iter()
                .any(|action| matches!(action, AgentAction::Selected { .. })),
            "a later nomination is never a selection: the media must confirm it"
        );
        assert_eq!(
            right.selected_pair().map(|(_, remote)| remote),
            Some(address(LEFT_ADDR)),
            "the selection waits for the datapath"
        );

        // The datapath saw the peer's media from there: the selection and the flag follow.
        assert!(right.confirm_move(moved));
        assert_eq!(right.selected_pair().map(|(_, remote)| remote), Some(moved));
        let nominated: Vec<SocketAddr> = right
            .checklist()
            .pairs()
            .iter()
            .filter(|pair| pair.nominated)
            .map(|pair| pair.remote.address)
            .collect();
        assert_eq!(nominated, vec![moved], "the old pair's flag is cleared");
    }

    /// Nominate the pair to `moved` in `transaction`, run the check it triggers and answer it,
    /// returning what the answer produced.
    fn nominate_and_answer(
        right: &mut IceAgent,
        moved: SocketAddr,
        transaction: u8,
        now_ms: u64,
    ) -> Vec<AgentAction> {
        right.on_datagram(
            address(RIGHT_ADDR),
            moved,
            &later_nomination(transaction, b"rightpasswordrightpassw"),
            now_ms,
        );
        let Some(request) = check_to(&right.poll(now_ms + 100), moved) else {
            return Vec::new();
        };
        right.on_datagram(address(RIGHT_ADDR), moved, &answer(&request), now_ms + 120)
    }

    #[test]
    fn a_replayed_later_nomination_checks_nothing_and_proposes_nothing() {
        // A captured nomination replayed from a signalled address would make the agent check the
        // pair; the real peer answers, and the move would be proposed without the password.
        let mut right = completed_controlled();
        let moved = address(MOVED_ADDR);
        right.add_remote_candidate(&host(MOVED_ADDR, "second-interface"));
        assert_eq!(
            proposed(&nominate_and_answer(&mut right, moved, 9, 2_000)),
            Some(moved)
        );

        let replay = later_nomination(9, b"rightpasswordrightpassw");
        let actions = right.on_datagram(address(RIGHT_ADDR), moved, &replay, 3_000);
        assert!(
            actions.iter().any(|action| matches!(
                action,
                AgentAction::Send { to, datagram, .. } if *to == moved && is_success(datagram)
            )),
            "a replay is still answered (RFC 8445 §7.3)"
        );
        assert!(
            check_to(&right.poll(3_100), moved).is_none(),
            "but checks nothing"
        );

        // The control: the peer's own next nomination is a new transaction, and is followed.
        assert_eq!(
            proposed(&nominate_and_answer(&mut right, moved, 10, 4_000)),
            Some(moved)
        );
    }

    #[test]
    fn a_proposed_move_is_confirmed_while_the_peers_next_nomination_checks_the_pair_again() {
        // The datapath commits on the peer's media; by then the peer may have nominated the pair once
        // more, putting a new check of it in flight. The agent must follow the committed path, or the
        // gate is on the new pair while selection, consent and egress stay on the old one.
        let mut right = completed_controlled();
        let moved = address(MOVED_ADDR);
        right.add_remote_candidate(&host(MOVED_ADDR, "second-interface"));
        assert_eq!(
            proposed(&nominate_and_answer(&mut right, moved, 9, 2_000)),
            Some(moved)
        );
        right.on_datagram(
            address(RIGHT_ADDR),
            moved,
            &later_nomination(10, b"rightpasswordrightpassw"),
            2_200,
        );
        assert!(
            check_to(&right.poll(2_300), moved).is_some(),
            "a check of it is in flight"
        );

        assert!(right.confirm_move(moved));
        assert_eq!(right.selected_pair().map(|(_, remote)| remote), Some(moved));
    }

    #[test]
    fn a_trickled_candidate_first_seen_as_peer_reflexive_may_be_moved_to() {
        // The peer's check arrived before its trickled candidate did: the pair was learned as
        // peer-reflexive, and the signalling that follows vouches for the address.
        let mut right = completed_controlled();
        let moved = address(MOVED_ADDR);
        assert_eq!(
            proposed(&nominate_and_answer(&mut right, moved, 9, 2_000)),
            None
        );

        right.add_remote_candidate(&host(MOVED_ADDR, "second-interface"));
        assert_eq!(
            proposed(&nominate_and_answer(&mut right, moved, 10, 3_000)),
            Some(moved)
        );
    }

    #[test]
    fn a_later_nomination_from_a_peer_reflexive_source_proposes_nothing() {
        // The address was never signalled: a check from it is answered and learned, but only the
        // check vouches for it, and a party holding the credentials could send one from anywhere.
        let mut right = completed_controlled();
        let moved = address(MOVED_ADDR);
        let actions = right.on_datagram(
            address(RIGHT_ADDR),
            moved,
            &later_nomination(9, b"rightpasswordrightpassw"),
            2_000,
        );
        assert!(
            actions.iter().any(|action| matches!(
                action,
                AgentAction::Send { to, datagram, .. }
                    if *to == moved && is_success(datagram)
            )),
            "still answered (RFC 8445 §7.3)"
        );
        assert!(right.poll(2_100).is_empty(), "no check, no proposal");
        assert!(!right.confirm_move(moved), "nor can it be confirmed");
        assert_eq!(
            right.selected_pair().map(|(_, remote)| remote),
            Some(address(LEFT_ADDR))
        );
    }

    #[test]
    fn a_success_of_a_check_started_before_the_later_nomination_proposes_nothing() {
        // A stale Succeeded state is not evidence: the check confirming a move must postdate it.
        let mut right = completed_controlled();
        let moved = address(MOVED_ADDR);
        right.add_remote_candidate(&host(MOVED_ADDR, "second-interface"));
        // The peer checks the pair first without nominating; our triggered check goes out.
        right.on_datagram(
            address(RIGHT_ADDR),
            moved,
            &binding_request_ice(
                &[8u8; 12],
                "RIGHTUF:LEFTUF",
                b"rightpasswordrightpassw",
                1_862_270_975,
                IceRole::Controlling(0xAAAA_AAAA_AAAA_AAAA),
                false,
            ),
            2_000,
        );
        let early = check_to(&right.poll(2_100), moved).expect("triggered check");
        // Then it nominates, which cancels that check (RFC 8445 §7.3.1.4) and queues a new one.
        right.on_datagram(
            address(RIGHT_ADDR),
            moved,
            &later_nomination(9, b"rightpasswordrightpassw"),
            2_200,
        );
        // The early check's answer arrives late: it still counts as a success, proposes nothing.
        let actions = right.on_datagram(address(RIGHT_ADDR), moved, &answer(&early), 2_210);
        assert_eq!(proposed(&actions), None, "{actions:?}");
        // The fresh check's answer does.
        let fresh =
            check_to(&right.poll(2_300), moved).expect("a fresh check after the nomination");
        assert_ne!(fresh.transaction_id, early.transaction_id);
        let actions = right.on_datagram(address(RIGHT_ADDR), moved, &answer(&fresh), 2_320);
        assert_eq!(proposed(&actions), Some(moved));
    }

    #[test]
    fn a_later_nomination_with_the_wrong_password_or_a_forged_answer_proposes_nothing() {
        let mut right = completed_controlled();
        let moved = address(MOVED_ADDR);
        right.add_remote_candidate(&host(MOVED_ADDR, "second-interface"));
        // Signed with a guessed password: dropped unanswered, nothing queued.
        let actions = right.on_datagram(
            address(RIGHT_ADDR),
            moved,
            &later_nomination(9, b"guessed"),
            2_000,
        );
        assert!(actions.is_empty());
        assert!(right.poll(2_100).is_empty());

        // A replayed genuine nomination queues our own check, but only the peer can answer it: an
        // answer not signed with its password proposes nothing.
        right.on_datagram(
            address(RIGHT_ADDR),
            moved,
            &later_nomination(10, b"rightpasswordrightpassw"),
            2_200,
        );
        let request = check_to(&right.poll(2_300), moved).expect("check");
        let forged = stun::binding_success_response(
            &request.transaction_id,
            address(RIGHT_ADDR),
            Some(b"guessedguessedguessedgu"),
        );
        let actions = right.on_datagram(address(RIGHT_ADDR), moved, &forged, 2_320);
        assert_eq!(proposed(&actions), None);
        // Control: the genuine answer proposes.
        let actions = right.on_datagram(address(RIGHT_ADDR), moved, &answer(&request), 2_330);
        assert_eq!(proposed(&actions), Some(moved));
    }

    #[test]
    fn a_nomination_of_the_selected_pair_withdraws_a_later_one() {
        // RFC 5245 aggressive nomination: USE-CANDIDATE on every check, the selected pair's included.
        let mut right = completed_controlled();
        let moved = address(MOVED_ADDR);
        right.add_remote_candidate(&host(MOVED_ADDR, "second-interface"));
        right.on_datagram(
            address(RIGHT_ADDR),
            moved,
            &later_nomination(9, b"rightpasswordrightpassw"),
            2_000,
        );
        let request = check_to(&right.poll(2_100), moved).expect("check");
        right.on_datagram(
            address(RIGHT_ADDR),
            address(LEFT_ADDR),
            &later_nomination(10, b"rightpasswordrightpassw"),
            2_110,
        );
        let actions = right.on_datagram(address(RIGHT_ADDR), moved, &answer(&request), 2_120);
        assert_eq!(
            proposed(&actions),
            None,
            "the peer went back to the selected pair"
        );
    }

    #[test]
    fn a_check_in_progress_is_cancelled_and_queued_again_when_the_peer_checks_the_pair() {
        // RFC 8445 §7.3.1.4: an In-Progress pair the peer checks gets a new transaction; the old one
        // is no longer retransmitted.
        let (left, mut right) = agents(true, false);
        let first = check_to(&right.poll(0), address(LEFT_ADDR)).expect("ordinary check");
        let _ = left;
        right.on_datagram(
            address(RIGHT_ADDR),
            address(LEFT_ADDR),
            &binding_request_ice(
                &[7u8; 12],
                "RIGHTUF:LEFTUF",
                b"rightpasswordrightpassw",
                1_862_270_975,
                IceRole::Controlling(0xAAAA_AAAA_AAAA_AAAA),
                false,
            ),
            10,
        );
        let again = check_to(&right.poll(100), address(LEFT_ADDR)).expect("a new check");
        assert_ne!(again.transaction_id, first.transaction_id);
        // Past the first check's retransmission time only the new one is retransmitted.
        let retransmitted: Vec<_> = right
            .poll(600)
            .into_iter()
            .filter_map(|action| match action {
                AgentAction::Send { datagram, .. } => stun::parse(&datagram).ok(),
                _ => None,
            })
            .map(|message| message.transaction_id)
            .collect();
        assert!(
            !retransmitted.contains(&first.transaction_id),
            "{retransmitted:?}"
        );
        assert!(
            right.cancelled.contains_key(&first.transaction_id),
            "the old transaction is kept as cancelled"
        );
        // Its late answer still counts (§7.3.1.4)...
        let late = stun::binding_success_response(
            &first.transaction_id,
            address(RIGHT_ADDR),
            Some(b"leftpasswordleftpassword"),
        );
        right.on_datagram(address(RIGHT_ADDR), address(LEFT_ADDR), &late, 620);
        assert!(
            right.checklist().valid().iter().any(|&index| {
                right.checklist().pairs()[index].remote.address == address(LEFT_ADDR)
            }),
            "the late answer of the cancelled check validates the pair"
        );
        // ...and a cancelled transaction that is never answered is retired after Rm x RTO.
        let (_, mut other) = agents(true, false);
        let first = check_to(&other.poll(0), address(LEFT_ADDR)).expect("ordinary check");
        other.on_datagram(
            address(RIGHT_ADDR),
            address(LEFT_ADDR),
            &binding_request_ice(
                &[7u8; 12],
                "RIGHTUF:LEFTUF",
                b"rightpasswordrightpassw",
                1_862_270_975,
                IceRole::Controlling(0xAAAA_AAAA_AAAA_AAAA),
                false,
            ),
            10,
        );
        assert!(other.transactions.contains_key(&first.transaction_id));
        other.poll(10 + other.config.rto_ms * 16 + 1);
        assert!(!other.cancelled.contains_key(&first.transaction_id));
        assert!(
            !other.transactions.contains_key(&first.transaction_id),
            "the retired transaction is forgotten"
        );
    }

    /// A wire whose path is a plain function, as [`direct`].
    type DirectWire = Wire<fn(Side, SocketAddr, SocketAddr) -> Option<(SocketAddr, SocketAddr)>>;

    /// Run two real agents to `limit_ms`, dropping the first datagram `drop` matches on its way.
    fn run_dropping_first(
        wire: &mut DirectWire,
        drop: impl Fn(Side, &[u8]) -> bool,
        limit_ms: u64,
    ) {
        let mut dropped = false;
        let mut now = 0;
        while now <= limit_ms {
            for side in [Side::Left, Side::Right] {
                let actions: Vec<AgentAction> = wire
                    .agent(side)
                    .poll(now)
                    .into_iter()
                    .filter(|action| match action {
                        AgentAction::Send { datagram, .. } if !dropped && drop(side, datagram) => {
                            dropped = true;
                            false
                        }
                        _ => true,
                    })
                    .collect();
                wire.emit(side, actions);
            }
            let mut guard = 0;
            while let Some((side, local, source, datagram)) = wire.queue.pop_front() {
                let actions = wire.agent(side).on_datagram(local, source, &datagram, now);
                wire.emit(side, actions);
                guard += 1;
                assert!(guard < 500, "the exchange is not converging");
            }
            if wire.left.state() == IceState::Completed && wire.right.state() == IceState::Completed
            {
                return;
            }
            now += 10;
        }
    }

    #[test]
    fn a_lost_nomination_is_sent_again_although_a_peer_check_cancelled_it() {
        // The controlling agent's first USE-CANDIDATE is lost; the peer's own check of the pair lands
        // while it is outstanding and cancels it (RFC 8445 §7.3.1.4). The agent must nominate again,
        // not stay Connected with nothing selected.
        let (left, right) = agents(true, false);
        let mut wire: DirectWire = Wire::new(left, right, direct);
        let nomination = |side: Side, datagram: &[u8]| {
            side == Side::Left
                && stun::parse(datagram).is_ok_and(|message| {
                    message.is_binding_request() && client::has_use_candidate(&message)
                })
        };
        run_dropping_first(&mut wire, nomination, 10_000);
        assert_eq!(wire.left.state(), IceState::Completed, "controlling side");
        assert_eq!(wire.right.state(), IceState::Completed, "controlled side");
    }

    #[test]
    fn only_a_standing_proposal_is_confirmed() {
        // A pair to the address that merely succeeded (a peer check and our triggered check, with no
        // later nomination) is no proposal.
        let mut right = completed_controlled();
        let moved = address(MOVED_ADDR);
        right.add_remote_candidate(&host(MOVED_ADDR, "second-interface"));
        right.on_datagram(
            address(RIGHT_ADDR),
            moved,
            &binding_request_ice(
                &[8u8; 12],
                "RIGHTUF:LEFTUF",
                b"rightpasswordrightpassw",
                1_862_270_975,
                IceRole::Controlling(0xAAAA_AAAA_AAAA_AAAA),
                false,
            ),
            2_000,
        );
        if let Some(request) = check_to(&right.poll(2_100), moved) {
            right.on_datagram(address(RIGHT_ADDR), moved, &answer(&request), 2_120);
        }
        assert!(
            !right.confirm_move(moved),
            "no proposal, nothing to confirm"
        );

        // The control: proposed, then confirmed.
        assert_eq!(
            proposed(&nominate_and_answer(&mut right, moved, 9, 3_000)),
            Some(moved)
        );
        assert!(right.confirm_move(moved));
    }

    fn withdrawn(actions: &[AgentAction]) -> Option<SocketAddr> {
        actions.iter().find_map(|action| match action {
            AgentAction::MoveWithdrawn { remote } => Some(*remote),
            _ => None,
        })
    }

    #[test]
    fn a_proposal_the_peer_takes_back_is_withdrawn_and_cannot_be_confirmed() {
        let mut right = completed_controlled();
        let moved = address(MOVED_ADDR);
        right.add_remote_candidate(&host(MOVED_ADDR, "second-interface"));
        assert_eq!(
            proposed(&nominate_and_answer(&mut right, moved, 9, 2_000)),
            Some(moved)
        );
        // The peer nominates the selected pair again.
        let actions = right.on_datagram(
            address(RIGHT_ADDR),
            address(LEFT_ADDR),
            &later_nomination(10, b"rightpasswordrightpassw"),
            2_300,
        );
        assert_eq!(withdrawn(&actions), Some(moved), "{actions:?}");
        assert!(!right.confirm_move(moved));
        assert_eq!(
            right.selected_pair().map(|(_, remote)| remote),
            Some(address(LEFT_ADDR))
        );
    }

    #[test]
    fn a_proposal_superseded_by_another_pair_is_withdrawn() {
        const THIRD_ADDR: &str = "192.0.2.8:42000";
        let mut right = completed_controlled();
        let moved = address(MOVED_ADDR);
        let third = address(THIRD_ADDR);
        right.add_remote_candidate(&host(MOVED_ADDR, "second-interface"));
        right.add_remote_candidate(&host(THIRD_ADDR, "third-interface"));
        assert_eq!(
            proposed(&nominate_and_answer(&mut right, moved, 9, 2_000)),
            Some(moved)
        );
        let actions = right.on_datagram(
            address(RIGHT_ADDR),
            third,
            &later_nomination(10, b"rightpasswordrightpassw"),
            2_300,
        );
        assert_eq!(withdrawn(&actions), Some(moved), "{actions:?}");
        assert!(
            !right.confirm_move(moved),
            "the superseded pair cannot be confirmed"
        );
        let request = check_to(&right.poll(2_400), third).expect("check of the new pair");
        let actions = right.on_datagram(address(RIGHT_ADDR), third, &answer(&request), 2_420);
        assert_eq!(proposed(&actions), Some(third));
        assert!(right.confirm_move(third));
    }

    #[test]
    fn a_proposal_superseded_by_a_pair_we_refuse_is_withdrawn_too() {
        // The peer's latest nomination names an address it never signalled: we follow neither it
        // (peer-reflexive) nor the pair it replaced.
        let mut right = completed_controlled();
        let moved = address(MOVED_ADDR);
        right.add_remote_candidate(&host(MOVED_ADDR, "second-interface"));
        assert_eq!(
            proposed(&nominate_and_answer(&mut right, moved, 9, 2_000)),
            Some(moved)
        );
        let unsignalled = address("192.0.2.9:43000");
        let actions = right.on_datagram(
            address(RIGHT_ADDR),
            unsignalled,
            &later_nomination(10, b"rightpasswordrightpassw"),
            2_300,
        );
        assert_eq!(withdrawn(&actions), Some(moved), "{actions:?}");
        assert!(!right.confirm_move(moved));
        assert!(check_to(&right.poll(2_400), unsignalled).is_none());
    }

    #[test]
    fn a_proposal_whose_pair_then_fails_is_withdrawn() {
        let mut right = completed_controlled();
        let moved = address(MOVED_ADDR);
        right.add_remote_candidate(&host(MOVED_ADDR, "second-interface"));
        assert_eq!(
            proposed(&nominate_and_answer(&mut right, moved, 9, 2_000)),
            Some(moved)
        );
        // The peer nominates it once more; this check is never answered.
        right.on_datagram(
            address(RIGHT_ADDR),
            moved,
            &later_nomination(10, b"rightpasswordrightpassw"),
            2_300,
        );
        assert!(check_to(&right.poll(2_400), moved).is_some());
        let mut actions = Vec::new();
        for now in (2_400..60_000).step_by(100) {
            actions.extend(right.poll(now));
        }
        assert_eq!(withdrawn(&actions), Some(moved), "{actions:?}");
        assert!(!right.confirm_move(moved));
    }

    #[test]
    fn peer_reflexive_remotes_are_capped() {
        let mut right = completed_controlled();
        let before = right.checklist().len();
        for octet in 0..(MAX_PEER_REFLEXIVE_REMOTES as u8 + 8) {
            let source = SocketAddr::from(([203, 0, 113, octet], 40_000));
            let actions = right.on_datagram(
                address(RIGHT_ADDR),
                source,
                &later_nomination(octet, b"rightpasswordrightpassw"),
                2_000,
            );
            assert!(!actions.is_empty(), "every valid check is answered");
        }
        let reflexive = right
            .checklist()
            .pairs()
            .iter()
            .filter(|pair| pair.remote.kind == CandidateKind::PeerReflexive)
            .count();
        assert!(reflexive <= MAX_PEER_REFLEXIVE_REMOTES, "{reflexive}");
        assert!(right.checklist().len() <= before + MAX_PEER_REFLEXIVE_REMOTES);
    }

    #[test]
    fn a_completed_agent_starts_no_ordinary_check() {
        // The control beside the test above: with nothing triggered, a completed agent stays quiet.
        let (left, right) = agents(true, false);
        let mut wire = Wire::new(left, right, direct);
        wire.run(2_000);
        let mut right = wire.right;
        assert_eq!(right.state(), IceState::Completed);
        right.add_remote_candidate(&host("192.0.2.8:42000", "late-after-completion"));
        assert!(
            right.poll(4_000).is_empty(),
            "no ordinary check after completion"
        );
    }

    #[test]
    fn a_trickled_candidate_is_paired_and_checked_ahead_of_the_ordinary_list() {
        // RFC 8838 §4.2: a candidate that arrives after the offer/answer is paired and checked, not
        // dropped. It becomes a triggered check so it is probed promptly.
        let (mut left, _right) = agents(true, false);
        let before = left.checklist().len();
        let late = host("203.0.113.50:7000", "late");
        assert_eq!(
            left.add_remote_candidate(&late),
            1,
            "one local to pair with"
        );
        assert_eq!(left.checklist().len(), before + 1);

        // The very next check goes to the trickled candidate, ahead of the rest.
        let actions = left.poll(0);
        let Some(AgentAction::Send { to, .. }) = actions.first() else {
            panic!("expected a check, got {actions:?}");
        };
        assert_eq!(*to, address("203.0.113.50:7000"));

        // Re-trickling the same candidate does not grow the checklist.
        assert_eq!(left.add_remote_candidate(&late), 0);
        assert_eq!(left.checklist().len(), before + 1);
    }

    #[test]
    fn an_incompatible_trickled_candidate_is_ignored_without_error() {
        // A peer may trickle things we cannot pair with — a different family, a different component,
        // or a transport we do not check. None of those is a failure.
        let (mut left, _right) = agents(true, false);
        let before = left.checklist().len();

        assert_eq!(
            left.add_remote_candidate(&host("[2001:db8::99]:7000", "v6")),
            0,
            "cross-family"
        );
        let mut other_component = host("203.0.113.51:7000", "c2");
        other_component.component = 2;
        assert_eq!(left.add_remote_candidate(&other_component), 0);
        let mut tcp = host("203.0.113.52:7000", "tcp");
        tcp.transport = crate::candidate::Transport::Other("TCP".into());
        assert_eq!(left.add_remote_candidate(&tcp), 0);

        assert_eq!(left.checklist().len(), before, "checklist untouched");
    }

    #[test]
    fn a_late_candidate_revives_a_failed_checklist() {
        // Trickle's real payoff: the initial set can all fail before a usable candidate arrives.
        // Declaring the call dead and then receiving a working path would be the wrong order.
        let (mut left, _right) = agents(true, false);
        for pair in left.checklist_mut_for_test() {
            pair.state = PairState::Failed;
        }
        left.force_state_for_test(IceState::Failed);
        assert_eq!(left.state(), IceState::Failed);

        assert_eq!(
            left.add_remote_candidate(&host("203.0.113.50:7000", "late")),
            1
        );
        assert_eq!(
            left.state(),
            IceState::Running,
            "a late candidate reopens the session"
        );
    }

    #[test]
    fn a_controlling_agent_never_sends_use_candidate_on_a_first_check() {
        // RFC 8445 removed aggressive nomination: our first check must not nominate. Nomination is a
        // second, deliberate check on a pair already known to be valid (§8.1.1).
        let (mut left, _right) = agents(true, false);
        let actions = left.poll(0);
        let Some(AgentAction::Send { datagram, .. }) = actions.first() else {
            panic!("expected a check");
        };
        let message = stun::parse(datagram).expect("parse");
        assert!(
            !client::has_use_candidate(&message),
            "regular nomination only — never aggressive"
        );
        assert_eq!(
            client::ice_controlling(&message),
            Some(0xAAAA_AAAA_AAAA_AAAA),
            "and the check carries our role + tie-breaker (RFC 8445 §7.1.2)"
        );
    }
    const RIGHT2_ADDR: &str = "198.51.100.2:50002";
    const LEFT2_ADDR: &str = "192.0.2.2:40002";

    fn multi_agents(two_left: bool, two_right: bool) -> (IceAgent, IceAgent) {
        let left_credentials = Credentials::new("LEFTUF", "leftpasswordleftpassword");
        let right_credentials = Credentials::new("RIGHTUF", "rightpasswordrightpassw");
        let mut lefts = vec![host(LEFT_ADDR, "l1")];
        if two_left {
            lefts.push(Candidate {
                foundation: "l2".into(),
                ..Candidate::new(
                    String::new(),
                    1,
                    address(LEFT2_ADDR),
                    CandidateKind::Host,
                    65000,
                )
            });
        }
        let mut rights = vec![host(RIGHT_ADDR, "r1")];
        if two_right {
            rights.push(Candidate {
                foundation: "r2".into(),
                ..Candidate::new(
                    String::new(),
                    1,
                    address(RIGHT2_ADDR),
                    CandidateKind::Host,
                    65000,
                )
            });
        }
        let left = IceAgent::new(
            AgentConfig::new(
                left_credentials.clone(),
                right_credentials.clone(),
                true,
                0xAAAA_AAAA_AAAA_AAAA,
            )
            .with_candidates(lefts.clone(), rights.clone()),
            0,
        );
        let right = IceAgent::new(
            AgentConfig::new(
                right_credentials,
                left_credentials,
                false,
                0x1111_1111_1111_1111,
            )
            .with_candidates(rights, lefts),
            0,
        );
        (left, right)
    }

    /// Whether `agent` shows a pair InProgress with no check of it in flight (a check cancelled at
    /// selection and never put back), which the public checklist would misreport.
    fn reports_a_check_it_is_not_running(agent: &IceAgent) -> bool {
        agent
            .checklist()
            .pairs()
            .iter()
            .enumerate()
            .any(|(index, pair)| {
                pair.state == PairState::InProgress && !agent.checks.contains_key(&index)
            })
    }

    /// Whether `agent` still maps a transaction to a pair although no check of it runs under that
    /// transaction and none was cancelled with it: a check overwritten instead of cancelled, whose
    /// late answer would then be taken for the check that replaced it.
    fn keeps_a_transaction_it_is_not_running(agent: &IceAgent) -> bool {
        agent.transactions.iter().any(|(transaction, index)| {
            let running = agent
                .checks
                .get(index)
                .is_some_and(|check| check.transaction.id().as_bytes() == transaction);
            !running && !agent.cancelled.contains_key(transaction)
        })
    }

    /// One run of two real agents over a wire with one-way `delay`, the controlled side starting
    /// `right_offset` late, and `drop_mode` 1 losing the answer to the first nomination, 2 the first
    /// nomination itself, 3 every answer once both sides have selected (so a check cut off by the
    /// selection is never answered). Returns whether anything went wrong, and the trace.
    #[allow(clippy::too_many_lines)]
    fn run_repro(
        two_left: bool,
        two_right: bool,
        drop_mode: u8,
        delay: u64,
        right_offset: u64,
    ) -> (bool, String) {
        let (left, right) = multi_agents(two_left, two_right);
        let mut wire: DirectWire = Wire::new(left, right, direct);
        let mut first_nomination: Option<[u8; 12]> = None;
        let mut dropped = false;
        let mut nominated_pairs: Vec<(SocketAddr, SocketAddr)> = Vec::new();
        let mut selected = [0usize; 2];
        let mut proposals = 0usize;
        let mut log = String::new();
        let mut in_flight: Vec<(u64, Side, SocketAddr, SocketAddr, Vec<u8>)> = Vec::new();
        let mut now = 0u64;
        while now <= 20_000 {
            let mut produced: Vec<(Side, Vec<AgentAction>)> = Vec::new();
            // deliver due
            let mut due = Vec::new();
            in_flight.retain(|item| {
                if item.0 <= now {
                    due.push(item.clone());
                    false
                } else {
                    true
                }
            });
            for (_, side, local, source, datagram) in due {
                let actions = wire.agent(side).on_datagram(local, source, &datagram, now);
                produced.push((side, actions));
            }
            for side in [Side::Left, Side::Right] {
                if side == Side::Right && now < right_offset {
                    continue;
                }
                let actions = wire.agent(side).poll(now);
                produced.push((side, actions));
            }
            for (side, actions) in produced {
                for action in actions {
                    match action {
                        AgentAction::Send { from, to, datagram } => {
                            let message = stun::parse(&datagram).expect("stun");
                            let nominating = side == Side::Left
                                && message.is_binding_request()
                                && client::has_use_candidate(&message);
                            if nominating {
                                if first_nomination.is_none() {
                                    first_nomination = Some(message.transaction_id);
                                    if drop_mode == 2 {
                                        dropped = true;
                                        log.push_str(&format!(
                                            "t={now} DROPPED first nomination request\n"
                                        ));
                                        continue;
                                    }
                                }
                                if !nominated_pairs.contains(&(from, to)) {
                                    nominated_pairs.push((from, to));
                                }
                                log.push_str(&format!("t={now} left USE-CANDIDATE {from}->{to}\n"));
                            }
                            if drop_mode == 1
                                && !dropped
                                && side == Side::Right
                                && is_success(&datagram)
                                && Some(message.transaction_id) == first_nomination
                            {
                                dropped = true;
                                log.push_str(&format!(
                                    "t={now} DROPPED answer to first nomination\n"
                                ));
                                continue;
                            }
                            if drop_mode == 3 && selected == [1, 1] && is_success(&datagram) {
                                continue;
                            }
                            in_flight.push((now + delay, side.other(), to, from, datagram));
                        }
                        AgentAction::Selected { local, remote } => {
                            selected[side as usize] += 1;
                            log.push_str(&format!("t={now} {side:?} Selected {local}->{remote}\n"));
                        }
                        AgentAction::MoveProposed { remote, .. } => {
                            proposals += 1;
                            log.push_str(&format!("t={now} {side:?} MoveProposed {remote}\n"));
                        }
                        AgentAction::MoveWithdrawn { remote } => {
                            log.push_str(&format!("t={now} {side:?} MoveWithdrawn {remote}\n"));
                        }
                        AgentAction::StateChanged(state) => {
                            log.push_str(&format!("t={now} {side:?} {state:?}\n"));
                        }
                    }
                }
            }
            now += 10;
        }
        let left_selected = wire.left.selected_pair();
        let right_selected = wire.right.selected_pair().map(|(a, b)| (b, a));
        let anomaly = left_selected != right_selected
            || wire.left.state() != IceState::Completed
            || wire.right.state() != IceState::Completed
            || nominated_pairs.len() != 1
            || selected != [1, 1]
            || proposals != 0
            || reports_a_check_it_is_not_running(&wire.left)
            || reports_a_check_it_is_not_running(&wire.right)
            || keeps_a_transaction_it_is_not_running(&wire.left)
            || keeps_a_transaction_it_is_not_running(&wire.right);
        (anomaly, format!(
            "two_left={two_left} two_right={two_right} drop={drop_mode} delay={delay} right_offset={right_offset}\n{log}left={:?} {:?}\nright={:?} {:?}\nselected counts={selected:?} proposals={proposals} nominated_pairs={} left_tx={} left_cancelled={}\n",
            wire.left.state(), wire.left.selected_pair(), wire.right.state(), wire.right.selected_pair(),
            nominated_pairs.len(), wire.left.transactions.len(), wire.left.cancelled.len()
        ))
    }

    #[test]
    fn a_proposal_whose_check_is_answered_from_another_address_is_withdrawn() {
        // A non-symmetric answer fails the pair (RFC 8445 §7.2.5.2.1); a move to it no longer stands.
        let mut right = completed_controlled();
        let moved = address(MOVED_ADDR);
        right.add_remote_candidate(&host(MOVED_ADDR, "second-interface"));
        assert_eq!(
            proposed(&nominate_and_answer(&mut right, moved, 9, 2_000)),
            Some(moved)
        );
        right.on_datagram(
            address(RIGHT_ADDR),
            moved,
            &later_nomination(10, b"rightpasswordrightpassw"),
            2_300,
        );
        let request = check_to(&right.poll(2_400), moved).expect("check");
        let elsewhere = address("192.0.2.99:41000");
        let actions = right.on_datagram(address(RIGHT_ADDR), elsewhere, &answer(&request), 2_420);
        assert_eq!(withdrawn(&actions), Some(moved), "{actions:?}");
        assert!(!right.confirm_move(moved));
    }

    /// A plain check from `source` to our `local`, as the controlling left agent signs it.
    fn check_from(right: &mut IceAgent, local: &str, source: SocketAddr, transaction: u8) {
        right.on_datagram(
            address(local),
            source,
            &binding_request_ice(
                &[transaction; 12],
                "RIGHTUF:LEFTUF",
                b"rightpasswordrightpassw",
                1_862_270_975,
                IceRole::Controlling(0xAAAA_AAAA_AAAA_AAAA),
                false,
            ),
            0,
        );
    }

    #[test]
    fn the_peer_reflexive_cap_counts_addresses_not_pairs() {
        // One source reaching two local candidates is one remote and two pairs.
        let (_, mut right) = multi_agents(false, true);
        let source_at = |octet: u8| SocketAddr::from(([203, 0, 113, octet], 40_000));
        check_from(&mut right, RIGHT_ADDR, source_at(1), 1);
        check_from(&mut right, RIGHT2_ADDR, source_at(1), 2);
        for octet in 2..(MAX_PEER_REFLEXIVE_REMOTES as u8 + 6) {
            check_from(&mut right, RIGHT_ADDR, source_at(octet), octet + 1);
        }
        let remotes: std::collections::HashSet<SocketAddr> = right
            .checklist()
            .pairs()
            .iter()
            .filter(|pair| pair.remote.kind == CandidateKind::PeerReflexive)
            .map(|pair| pair.remote.address)
            .collect();
        assert_eq!(remotes.len(), MAX_PEER_REFLEXIVE_REMOTES);
    }

    #[test]
    fn a_trickled_candidate_upgrades_every_pair_learned_to_its_address() {
        let (_, mut right) = multi_agents(false, true);
        let moved = address(MOVED_ADDR);
        check_from(&mut right, RIGHT_ADDR, moved, 1);
        check_from(&mut right, RIGHT2_ADDR, moved, 2);
        let signalled = host(MOVED_ADDR, "second-interface");
        right.add_remote_candidate(&signalled);
        let to_moved: Vec<&CandidatePair> = right
            .checklist()
            .pairs()
            .iter()
            .filter(|pair| pair.remote.address == moved)
            .collect();
        assert_eq!(to_moved.len(), 2, "one pair per local candidate");
        for pair in to_moved {
            assert_eq!(pair.remote.kind, CandidateKind::Host);
            assert_eq!(pair.remote.foundation, "second-interface");
            assert_eq!(
                pair.priority,
                crate::checklist::pair_priority(pair.local.priority, signalled.priority, false),
                "the pair is ordered as the signalled candidate's"
            );
        }
    }

    /// The left peer's answer to `request` reporting `mapped` as the address it saw us at, signed
    /// with its password: an address none of our candidates has is a port-remapping NAT (§7.2.5.3.1).
    fn answer_mapped(request: &stun::StunMessage, mapped: SocketAddr) -> Vec<u8> {
        stun::binding_success_response(
            &request.transaction_id,
            mapped,
            Some(b"leftpasswordleftpassword"),
        )
    }

    /// The left peer's signed error `code` to `request`.
    fn answer_error(request: &stun::StunMessage, code: u16) -> Vec<u8> {
        binding_error_response(
            &request.transaction_id,
            code,
            "Bad Request",
            Some(b"leftpasswordleftpassword"),
        )
    }

    #[test]
    fn a_proposal_on_a_generated_pair_is_withdrawn_when_the_checked_pair_fails() {
        // Behind a port-remapping NAT the success produces another valid pair (a peer-reflexive
        // local, §7.2.5.3.2), and the move is proposed on that one. It is only as good as the pair
        // checked: when that pair fails, the move goes with it.
        let mut right = completed_controlled();
        let moved = address(MOVED_ADDR);
        right.add_remote_candidate(&host(MOVED_ADDR, "second-interface"));
        right.on_datagram(
            address(RIGHT_ADDR),
            moved,
            &later_nomination(9, b"rightpasswordrightpassw"),
            2_000,
        );
        let request = check_to(&right.poll(2_100), moved).expect("check");
        let remapped = address("203.0.113.40:62000");
        let actions = right.on_datagram(
            address(RIGHT_ADDR),
            moved,
            &answer_mapped(&request, remapped),
            2_120,
        );
        assert_eq!(proposed(&actions), Some(moved), "{actions:?}");
        right.on_datagram(
            address(RIGHT_ADDR),
            moved,
            &later_nomination(10, b"rightpasswordrightpassw"),
            2_300,
        );
        let request = check_to(&right.poll(2_400), moved).expect("check");
        let actions = right.on_datagram(
            address(RIGHT_ADDR),
            moved,
            &answer_error(&request, 400),
            2_420,
        );
        assert_eq!(withdrawn(&actions), Some(moved), "{actions:?}");
        assert!(!right.confirm_move(moved));
    }

    #[test]
    fn a_proposal_whose_check_is_answered_with_an_error_is_withdrawn() {
        let mut right = completed_controlled();
        let moved = address(MOVED_ADDR);
        right.add_remote_candidate(&host(MOVED_ADDR, "second-interface"));
        assert_eq!(
            proposed(&nominate_and_answer(&mut right, moved, 9, 2_000)),
            Some(moved)
        );
        right.on_datagram(
            address(RIGHT_ADDR),
            moved,
            &later_nomination(10, b"rightpasswordrightpassw"),
            2_300,
        );
        let request = check_to(&right.poll(2_400), moved).expect("check");
        let actions = right.on_datagram(
            address(RIGHT_ADDR),
            moved,
            &answer_error(&request, 400),
            2_420,
        );
        assert_eq!(withdrawn(&actions), Some(moved), "{actions:?}");
        assert!(!right.confirm_move(moved));
    }

    /// After a later nomination of `moved` was dropped, a plain check of the pair (no USE-CANDIDATE)
    /// and its success: what that produced. It must propose nothing, as nothing nominates the pair.
    fn plain_check_and_success(
        right: &mut IceAgent,
        moved: SocketAddr,
        now_ms: u64,
    ) -> Vec<AgentAction> {
        check_from(right, RIGHT_ADDR, moved, 30);
        let request = check_to(&right.poll(now_ms), moved).expect("a triggered check of the pair");
        right.on_datagram(address(RIGHT_ADDR), moved, &answer(&request), now_ms + 20)
    }

    #[test]
    fn a_later_nomination_of_a_pair_that_fails_is_forgotten() {
        let mut right = completed_controlled();
        let moved = address(MOVED_ADDR);
        right.add_remote_candidate(&host(MOVED_ADDR, "second-interface"));
        right.on_datagram(
            address(RIGHT_ADDR),
            moved,
            &later_nomination(9, b"rightpasswordrightpassw"),
            2_000,
        );
        let request = check_to(&right.poll(2_100), moved).expect("check");
        right.on_datagram(
            address(RIGHT_ADDR),
            moved,
            &answer_error(&request, 400),
            2_120,
        );
        let actions = plain_check_and_success(&mut right, moved, 2_500);
        assert_eq!(proposed(&actions), None, "{actions:?}");
    }

    #[test]
    fn a_later_nomination_superseded_by_a_refused_one_is_forgotten() {
        let mut right = completed_controlled();
        let moved = address(MOVED_ADDR);
        right.add_remote_candidate(&host(MOVED_ADDR, "second-interface"));
        right.on_datagram(
            address(RIGHT_ADDR),
            moved,
            &later_nomination(9, b"rightpasswordrightpassw"),
            2_000,
        );
        // The peer nominates an address it never signalled before the check of `moved` is answered.
        right.on_datagram(
            address(RIGHT_ADDR),
            address("192.0.2.9:43000"),
            &later_nomination(10, b"rightpasswordrightpassw"),
            2_050,
        );
        let request = check_to(&right.poll(2_100), moved).expect("check");
        let actions = right.on_datagram(address(RIGHT_ADDR), moved, &answer(&request), 2_120);
        assert_eq!(
            proposed(&actions),
            None,
            "the check answered was for a nomination the peer replaced: {actions:?}"
        );
    }

    #[test]
    fn several_candidates_nominate_one_pair_and_agree_over_a_delayed_lossy_wire() {
        // A cancelled nomination must be sent again on its own pair: nominating another while the
        // first is on the wire lets the two sides select different pairs (dead or one-way audio).
        let mut anomalies = Vec::new();
        for (two_left, two_right) in [(false, false), (false, true), (true, false), (true, true)] {
            for drop in [0u8, 1, 2, 3] {
                for delay in [0u64, 10, 20, 30, 40, 50, 60, 80, 100, 150, 240] {
                    for right_offset in [0u64, 10, 20, 30, 50, 70, 100, 200] {
                        let (anomaly, trace) =
                            run_repro(two_left, two_right, drop, delay, right_offset);
                        if anomaly {
                            anomalies.push(trace);
                        }
                    }
                }
            }
        }
        assert!(
            anomalies.is_empty(),
            "{} of 1408 runs went wrong; the first:\n{}",
            anomalies.len(),
            anomalies.first().map_or("", String::as_str)
        );
    }
}
