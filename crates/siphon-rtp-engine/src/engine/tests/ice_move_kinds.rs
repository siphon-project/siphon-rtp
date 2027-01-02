#![cfg(test)]

//! A later ICE nomination of each ICE party, on every kind that carries a keyed party, on an ice-lite
//! engine (docs/security-and-nat.md §4 layer 4, "a later nomination").
//!
//! One table, one call builder: each party is plain, SDES (RFC 4568) or DTLS-SRTP (RFC 5764), and
//! every keyed party runs ICE from its own socket. A party the engine keys moves only on a probe its
//! key authenticates: neither the nomination, nor a forged frame, nor a frame it already sent on its
//! old path replayed from the new one moves it, and its next genuine frame does once the ICE tick
//! settles it. A keyed party whose keys sit in a relay the datapath cannot consult (the SDES party of
//! a crypto bridge) follows the hardened ICE rule instead: a fresh nominating check moves it at once.
//! The test observes the datapath's validated source alone, so it does not depend on how a kind
//! relays media, and then checks the other party's media reaches the party where it moved to.

use super::secure_hold::{engine_with_dispatcher, LOUD};
use super::*;
use siphon_rtp_dtls::{DtlsCertificate, DtlsRole};

/// How a party keys its media.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Keying {
    Plain,
    Sdes,
    Dtls,
}

impl Keying {
    fn transport(self) -> &'static str {
        match self {
            Self::Plain => "RTP/AVP",
            Self::Sdes => "RTP/SAVP",
            Self::Dtls => "UDP/TLS/RTP/SAVPF",
        }
    }
}

/// What may move a party's path, as the engine should have classified it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Moves {
    /// Only a probe its key authenticates.
    OnAuthenticatedProbe,
    /// A fresh nominating check of equal or higher priority, at once.
    OnIceRule,
}

/// The hold-down between two committed moves, in the loopback datapath's 20 ms ticks, and one more.
const ICE_MOVE_HOLD_DOWN_TICKS: u64 = siphon_rtp_datapath::ICE_MOVE_HOLD_DOWN_MICROS / 20_000 + 1;

const ICE_PWD: &str = "ppasswordppasswordppas";

/// One party of the call: its socket, its keys and, once negotiated, how it reaches the engine.
pub(super) struct Party {
    pub(super) socket: Arc<UdpSocket>,
    address: SocketAddr,
    keying: Keying,
    ufrag: &'static str,
    certificate: DtlsCertificate,
    own_key: CryptoAttribute,
    pub(super) leg: Option<SecureLeg>,
    ssrc: u32,
    sequence: u16,
    /// The engine's address of this party's leg.
    pub(super) toward: SocketAddr,
    /// The username and password of a check from this party to the engine.
    credentials: (String, String),
}

impl Party {
    async fn bind(ip: Ipv4Addr, keying: Keying, ufrag: &'static str, ssrc: u32) -> Self {
        let socket = Arc::new(UdpSocket::bind((ip, 0)).await.expect("bind a party"));
        let address = socket.local_addr().expect("party address");
        Self {
            socket,
            address,
            keying,
            ufrag,
            certificate: DtlsCertificate::generate().expect("party certificate"),
            own_key: CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80)
                .expect("party key"),
            leg: None,
            ssrc,
            sequence: 1000,
            toward: address,
            credentials: (String::new(), String::new()),
        }
    }

    fn keyed(&self) -> bool {
        self.keying != Keying::Plain
    }

    /// What the party signals: one PCMU m-line, its keying, and its ICE credentials and host
    /// candidate when it is keyed.
    fn sdp(&self, setup: &str) -> String {
        let keying = match self.keying {
            Keying::Plain => String::new(),
            Keying::Sdes => format!("a={}\r\n", self.own_key.to_attribute_value()),
            Keying::Dtls => {
                let fingerprint = self.certificate.fingerprint();
                let hex = fingerprint
                    .bytes
                    .iter()
                    .map(|byte| format!("{byte:02X}"))
                    .collect::<Vec<_>>()
                    .join(":");
                format!(
                    "a=setup:{setup}\r\na=fingerprint:{} {hex}\r\n",
                    fingerprint.hash_function
                )
            }
        };
        let ice = if self.keyed() {
            format!(
                "a=ice-ufrag:{}\r\na=ice-pwd:{ICE_PWD}\r\n\
                 a=candidate:1 1 UDP 2130706431 {} {} typ host\r\n",
                self.ufrag,
                self.address.ip(),
                self.address.port()
            )
        } else {
            String::new()
        };
        format!(
            "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
             m=audio {port} {transport} 0\r\na=rtpmap:0 PCMU/8000\r\na=rtcp-mux\r\n{keying}{ice}",
            ip = self.address.ip(),
            port = self.address.port(),
            transport = self.keying.transport(),
        )
    }

    /// Learn how to reach the engine from what the engine signalled to this party.
    fn negotiated(&mut self, engine: &sdp::MediaInfo) {
        self.toward = engine.remote_rtp;
        if !self.keyed() {
            return;
        }
        self.credentials = (
            format!(
                "{}:{}",
                engine.ice_ufrag.clone().expect("the engine's ice-ufrag"),
                self.ufrag
            ),
            engine.ice_pwd.clone().expect("the engine's ice-pwd"),
        );
        if self.keying == Keying::Sdes {
            let engines = engine.crypto.first().expect("the engine's SDES key");
            self.leg = Some(SecureLeg::new(&self.own_key.key, &engines.key));
        }
    }

    /// The party's next frame, sealed under its keys when it has them.
    pub(super) fn next_datagram(&mut self) -> Vec<u8> {
        let packet = g711_rtp(0, self.sequence, self.ssrc, LOUD);
        self.sequence = self.sequence.wrapping_add(1);
        match self.leg.as_mut() {
            Some(leg) => {
                let mut sealed = Vec::new();
                leg.protect(&packet, &mut sealed).expect("the party seals");
                sealed
            }
            None => packet,
        }
    }

    pub(super) async fn send(&mut self) {
        let datagram = self.next_datagram();
        self.socket
            .send_to(&datagram, self.toward)
            .await
            .expect("send media");
    }
}

/// A nominating check from `socket` to `to`, retried until the engine answers it.
pub(super) async fn nominate_from(
    socket: &UdpSocket,
    to: SocketAddr,
    (username, pwd): (&str, &str),
    transaction: u8,
) {
    let check = nominating_binding_request(&[transaction; 12], username, pwd.as_bytes());
    let mut buffer = [0u8; 2048];
    for _ in 0..20 {
        socket.send_to(&check, to).await.expect("send check");
        let deadline = tokio::time::Instant::now() + Duration::from_millis(200);
        while let Ok(Ok((len, _))) =
            tokio::time::timeout_at(deadline, socket.recv_from(&mut buffer)).await
        {
            if siphon_rtp_stun::parse(&buffer[..len])
                .is_ok_and(|response| response.message_type == siphon_rtp_stun::BINDING_SUCCESS)
            {
                return;
            }
        }
    }
    panic!("the engine never answered the connectivity check");
}

/// Whether `socket` receives an RTP datagram within `wait`.
pub(super) async fn receives_rtp(socket: &UdpSocket, wait: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + wait;
    let mut buffer = [0u8; 2048];
    while let Ok(Ok((len, _))) =
        tokio::time::timeout_at(deadline, socket.recv_from(&mut buffer)).await
    {
        // RFC 7983 §7 and RFC 5761 §4: RTP, not RTCP, a DTLS record or a STUN message.
        if len > 12 && (128..=191).contains(&buffer[0]) && !(192..=223).contains(&buffer[1]) {
            return true;
        }
    }
    false
}

/// One row of the table: the two parties' keying, whether the answer needs the decoded audio, the
/// kind the engine must pick, and what may move each keyed party's path.
pub(super) struct Row {
    pub(super) call_id: &'static str,
    caller: Keying,
    callee: Keying,
    decoding: bool,
    pub(super) kind: PipelineKind,
    caller_moves: Option<Moves>,
    callee_moves: Option<Moves>,
}

/// A call built from a row, both handshakes done and the keys installed.
pub(super) struct Call {
    pub(super) engine: Engine<UdpLoopbackDatapath>,
    pub(super) call_id: &'static str,
    pub(super) caller: Party,
    pub(super) callee: Party,
    offer_profile: ProfileFlags,
    answer_profile: ProfileFlags,
    /// The next nominating transaction of a move; the first nominations used 1 and 2.
    transactions: std::sync::atomic::AtomicU8,
}

/// Which party of the call.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Side {
    Caller,
    Callee,
}

impl Call {
    pub(super) async fn build(row: &Row) -> Self {
        let engine = engine_with_dispatcher();
        let mut caller =
            Party::bind(Ipv4Addr::new(127, 0, 0, 2), row.caller, "AAAA", 0x0A0A_0A0A).await;
        let mut callee =
            Party::bind(Ipv4Addr::new(127, 0, 0, 3), row.callee, "BBBB", 0x0B0B_0B0B).await;
        let offer_profile = ProfileFlags {
            transport_protocol: Some(row.callee.transport().into()),
            ice: callee.keyed().then(|| "force".to_owned()),
            ..Default::default()
        };
        let answer_profile = ProfileFlags {
            noise_suppression: row.decoding,
            ..Default::default()
        };
        let offered = offer_from_a(
            &engine,
            row.call_id,
            caller.sdp("actpass"),
            offer_profile.clone(),
        )
        .await;
        let answered = answer_from_b(
            &engine,
            row.call_id,
            callee.sdp("active"),
            answer_profile.clone(),
        )
        .await;
        caller.negotiated(&answered);
        callee.negotiated(&offered);
        let mut call = Self {
            engine,
            call_id: row.call_id,
            caller,
            callee,
            offer_profile,
            answer_profile,
            transactions: std::sync::atomic::AtomicU8::new(10),
        };
        assert_eq!(call.kind(), row.kind, "{}: the kind", row.call_id);
        // The engine answered the caller's `actpass` with `active`, so the caller is the DTLS server;
        // the callee answered `active` itself.
        for (side, role, transaction) in [
            (Side::Caller, DtlsRole::Server, 1),
            (Side::Callee, DtlsRole::Client, 2),
        ] {
            let endpoint = call.endpoint(side);
            let fingerprint = if side == Side::Caller {
                answered.fingerprint.clone()
            } else {
                offered.fingerprint.clone()
            };
            let party = call.party_mut(side);
            if !party.keyed() {
                continue;
            }
            let (username, pwd) = party.credentials.clone();
            nominate_from(&party.socket, party.toward, (&username, &pwd), transaction).await;
            if party.keying == Keying::Dtls {
                let leg = drive_peer_dtls(
                    party.socket.clone(),
                    party.toward,
                    &party.certificate,
                    &fingerprint.expect("the engine's fingerprint"),
                    role,
                )
                .await;
                party.leg = Some(leg);
                call.wait_keyed(endpoint).await;
            }
        }
        // Media each way, so a media actor has been handed its legs, then the ICE tick that moves a
        // keyed leg onto its probe once its key is installed.
        for _ in 0..5 {
            call.caller.send().await;
            call.callee.send().await;
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        call.settle().await;
        call.settle().await;
        call
    }

    /// The caller re-offers and the callee answers again, each with what it signals now: a new SDES
    /// key or certificate of the callee's is renegotiated, and an unchanged one is not.
    async fn renegotiate(&mut self) -> sdp::MediaInfo {
        let reoffered = reoffer_from(
            &self.engine,
            self.call_id,
            "a",
            self.caller.sdp("actpass"),
            self.offer_profile.clone(),
        )
        .await;
        let offered = sdp::parse(&ok_sdp_text(&reoffered)).expect("the re-offer B receives");
        let answered = answer_from_b(
            &self.engine,
            self.call_id,
            self.callee.sdp("active"),
            self.answer_profile.clone(),
        )
        .await;
        self.caller.negotiated(&answered);
        self.callee.negotiated(&offered);
        offered
    }

    pub(super) fn kind(&self) -> PipelineKind {
        self.engine.calls.get(self.call_id).expect("call").pipeline
    }

    pub(super) fn endpoint(&self, side: Side) -> EndpointId {
        let call = self.engine.calls.get(self.call_id).expect("call");
        match side {
            Side::Caller => call.near.rtp.id,
            Side::Callee => call.far.expect("far leg").rtp.id,
        }
    }

    pub(super) fn party_mut(&mut self, side: Side) -> &mut Party {
        match side {
            Side::Caller => &mut self.caller,
            Side::Callee => &mut self.callee,
        }
    }

    pub(super) fn path(&self, side: Side) -> Option<SocketAddr> {
        self.engine
            .datapath()
            .ice_validated_source(self.endpoint(side))
    }

    async fn wait_keyed(&self, endpoint: EndpointId) {
        for _ in 0..500 {
            if self.engine.dtls_bridge().has_key(endpoint) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("the engine never keyed its side of the handshake");
    }

    /// One tick of the ICE driver, which verifies and settles every probe the datapath copied.
    pub(super) async fn settle(&self) {
        tokio::time::sleep(Duration::from_millis(30)).await;
        self.engine.drive_ice_agents(0).await;
    }

    /// A socket the party moves to: a source no SDP carried (peer-reflexive, RFC 8445 §7.3.1.3).
    pub(super) async fn new_socket() -> Arc<UdpSocket> {
        Arc::new(
            UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 5), 0))
                .await
                .expect("bind moved"),
        )
    }

    /// The party nominates a pair from `moved`, in a transaction of its own: the engine remembers
    /// the nominations of a session and moves nothing on one it has seen (RFC 8489 §6).
    pub(super) async fn nominate_moved(&self, side: Side, moved: &UdpSocket) {
        let transaction = self
            .transactions
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let party = match side {
            Side::Caller => &self.caller,
            Side::Callee => &self.callee,
        };
        let (username, pwd) = party.credentials.clone();
        nominate_from(moved, party.toward, (&username, &pwd), transaction).await;
    }

    /// `side` sends a genuine frame from its current socket and the call is given time to deliver
    /// it: what the old path received, for a replay.
    pub(super) async fn sent_on_old_path(&mut self, side: Side) -> Vec<u8> {
        let party = self.party_mut(side);
        let datagram = party.next_datagram();
        party
            .socket
            .send_to(&datagram, party.toward)
            .await
            .expect("send");
        tokio::time::sleep(Duration::from_millis(60)).await;
        datagram
    }

    /// Send `datagram` from `moved` as `side`, settle it, and assert the path did not move.
    pub(super) async fn assert_not_moved_by(
        &self,
        side: Side,
        moved: &UdpSocket,
        datagram: &[u8],
        what: &str,
    ) {
        let before = self.path(side);
        let toward = match side {
            Side::Caller => self.caller.toward,
            Side::Callee => self.callee.toward,
        };
        moved.send_to(datagram, toward).await.expect("send");
        self.settle().await;
        assert_eq!(
            self.path(side),
            before,
            "{}: {what} moved the path",
            self.call_id
        );
    }

    /// `side`'s next genuine frame from `moved` moves the path only once the ICE tick settles it.
    pub(super) async fn assert_moved_only_once_settled(
        &mut self,
        side: Side,
        moved: &Arc<UdpSocket>,
    ) {
        let call_id = self.call_id;
        let before = self.path(side);
        let moved_addr = moved.local_addr().expect("moved address");
        assert_ne!(before, Some(moved_addr));
        let party = self.party_mut(side);
        let genuine = party.next_datagram();
        moved.send_to(&genuine, party.toward).await.expect("send");
        tokio::time::sleep(Duration::from_millis(40)).await;
        assert_eq!(
            self.path(side),
            before,
            "{call_id}: the path waits for the engine"
        );
        self.settle().await;
        assert_eq!(
            self.path(side),
            Some(moved_addr),
            "{call_id}: a probe its key authenticates moves the path ({:?})",
            self.engine
                .datapath()
                .ice_move_counters(self.endpoint(side))
        );
        let counters = self
            .engine
            .datapath()
            .ice_move_counters(self.endpoint(side));
        assert_eq!(
            (counters.refusals, counters.probes_capped),
            (0, 0),
            "{call_id}"
        );
        let party = self.party_mut(side);
        party.socket = moved.clone();
        party.address = moved_addr;
    }

    /// The other party's media reaches `side` where it is now.
    pub(super) async fn assert_reached(&mut self, side: Side, what: &str) {
        let call_id = self.call_id;
        let other = match side {
            Side::Caller => Side::Callee,
            Side::Callee => Side::Caller,
        };
        let socket = self.party_mut(side).socket.clone();
        let mut reached = false;
        for _ in 0..25 {
            self.party_mut(other).send().await;
            self.party_mut(side).send().await;
            self.engine.drive_ice_agents(0).await;
            if receives_rtp(&socket, Duration::from_millis(20)).await {
                reached = true;
                break;
            }
        }
        assert!(
            reached,
            "{call_id} on {:?}: the other party's media reaches {side:?} {what}",
            self.kind()
        );
    }
}

/// A keyed party nominates a pair from a new socket. Neither the nomination, a forged frame nor a
/// frame it already sent on its old path replayed from there moves it (the replay fails the key's
/// replay check, RFC 3711 §3.3.2); its next genuine frame does, once settled.
pub(super) async fn assert_moves_only_on_an_authenticated_probe(call: &mut Call, side: Side) {
    let call_id = call.call_id;
    let replay = call.sent_on_old_path(side).await;
    let moved = Call::new_socket().await;
    call.nominate_moved(side, &moved).await;
    let address = call.party_mut(side).address;
    assert_eq!(
        call.path(side),
        Some(address),
        "{call_id}: the nomination alone moves nothing"
    );
    let mut forged = call.party_mut(side).next_datagram();
    let last = forged.len() - 1;
    forged[last] ^= 0xFF;
    call.assert_not_moved_by(side, &moved, &forged, "a forged frame")
        .await;
    call.assert_not_moved_by(side, &moved, &replay, "a replayed frame")
        .await;
    call.assert_moved_only_once_settled(side, &moved).await;
    call.assert_reached(side, "at its new socket").await;
}

/// A keyed party on the ICE rule: a fresh nominating check from a new socket moves its path at once.
async fn assert_moves_on_the_ice_rule(call: &mut Call, side: Side) {
    let moved = Call::new_socket().await;
    let moved_addr = moved.local_addr().expect("moved address");
    call.nominate_moved(side, &moved).await;
    assert_eq!(
        call.path(side),
        Some(moved_addr),
        "{}: {side:?} follows on the ICE rule",
        call.call_id
    );
}

const ROWS: &[Row] = &[
    Row {
        call_id: "kinds-dtls-callee",
        caller: Keying::Plain,
        callee: Keying::Dtls,
        decoding: false,
        kind: PipelineKind::Dtls,
        caller_moves: None,
        callee_moves: Some(Moves::OnAuthenticatedProbe),
    },
    Row {
        call_id: "kinds-dtls-callee-media",
        caller: Keying::Plain,
        callee: Keying::Dtls,
        decoding: true,
        kind: PipelineKind::DtlsMedia,
        caller_moves: None,
        callee_moves: Some(Moves::OnAuthenticatedProbe),
    },
    Row {
        call_id: "kinds-sdes-callee",
        caller: Keying::Plain,
        callee: Keying::Sdes,
        decoding: false,
        kind: PipelineKind::Srtp,
        caller_moves: None,
        callee_moves: Some(Moves::OnAuthenticatedProbe),
    },
    Row {
        call_id: "kinds-sdes-to-sdes",
        caller: Keying::Sdes,
        callee: Keying::Sdes,
        decoding: false,
        kind: PipelineKind::SrtpTranscrypt,
        caller_moves: Some(Moves::OnAuthenticatedProbe),
        callee_moves: Some(Moves::OnAuthenticatedProbe),
    },
    Row {
        call_id: "kinds-sdes-callee-media",
        caller: Keying::Plain,
        callee: Keying::Sdes,
        decoding: true,
        kind: PipelineKind::SrtpMedia,
        caller_moves: None,
        callee_moves: Some(Moves::OnAuthenticatedProbe),
    },
    Row {
        call_id: "kinds-dtls-both",
        caller: Keying::Dtls,
        callee: Keying::Dtls,
        decoding: false,
        kind: PipelineKind::DtlsBoth,
        caller_moves: Some(Moves::OnAuthenticatedProbe),
        callee_moves: Some(Moves::OnAuthenticatedProbe),
    },
    Row {
        call_id: "kinds-dtls-both-media",
        caller: Keying::Dtls,
        callee: Keying::Dtls,
        decoding: true,
        kind: PipelineKind::DtlsBothMedia,
        caller_moves: Some(Moves::OnAuthenticatedProbe),
        callee_moves: Some(Moves::OnAuthenticatedProbe),
    },
    Row {
        call_id: "kinds-dtls-to-sdes",
        caller: Keying::Dtls,
        callee: Keying::Sdes,
        decoding: false,
        kind: PipelineKind::DtlsOffererTranscrypt,
        caller_moves: Some(Moves::OnAuthenticatedProbe),
        callee_moves: Some(Moves::OnIceRule),
    },
    Row {
        call_id: "kinds-dtls-to-sdes-media",
        caller: Keying::Dtls,
        callee: Keying::Sdes,
        decoding: true,
        kind: PipelineKind::DtlsOffererTranscryptMedia,
        caller_moves: Some(Moves::OnAuthenticatedProbe),
        callee_moves: Some(Moves::OnAuthenticatedProbe),
    },
    Row {
        call_id: "kinds-sdes-to-dtls",
        caller: Keying::Sdes,
        callee: Keying::Dtls,
        decoding: false,
        kind: PipelineKind::DtlsTranscrypt,
        caller_moves: Some(Moves::OnIceRule),
        callee_moves: Some(Moves::OnAuthenticatedProbe),
    },
    Row {
        call_id: "kinds-sdes-to-dtls-media",
        caller: Keying::Sdes,
        callee: Keying::Dtls,
        decoding: true,
        kind: PipelineKind::DtlsTranscryptMedia,
        caller_moves: Some(Moves::OnAuthenticatedProbe),
        callee_moves: Some(Moves::OnAuthenticatedProbe),
    },
    Row {
        call_id: "kinds-sdes-to-sdes-media",
        caller: Keying::Sdes,
        callee: Keying::Sdes,
        decoding: true,
        kind: PipelineKind::SrtpTranscryptMedia,
        caller_moves: Some(Moves::OnAuthenticatedProbe),
        callee_moves: Some(Moves::OnAuthenticatedProbe),
    },
];

async fn run_row(row: &Row) {
    for (side, moves) in [
        (Side::Caller, row.caller_moves),
        (Side::Callee, row.callee_moves),
    ] {
        let Some(moves) = moves else { continue };
        // A fresh call per party, so the other party's move cannot stand in for this one's.
        let mut call = Call::build(row).await;
        match moves {
            Moves::OnAuthenticatedProbe => {
                assert_moves_only_on_an_authenticated_probe(&mut call, side).await;
            }
            Moves::OnIceRule => assert_moves_on_the_ice_rule(&mut call, side).await,
        }
    }
}

fn row(call_id: &str) -> &'static Row {
    ROWS.iter()
        .find(|row| row.call_id == call_id)
        .expect("a row of the table")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dtls_callee_on_the_bridge_moves_only_on_an_authenticated_probe() {
    run_row(row("kinds-dtls-callee")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dtls_callee_on_the_media_actor_moves_only_on_an_authenticated_probe() {
    run_row(row("kinds-dtls-callee-media")).await;
}

/// The far party of the SDES bridge: its keys sit in the bridge's relay, which the datapath cannot
/// consult, so the bridge's own key authenticates the probe (`ice_move_authority`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_callee_on_the_bridge_moves_only_on_an_authenticated_probe() {
    run_row(row("kinds-sdes-callee")).await;
}

/// Both parties of the SDES transcrypt bridge move only on a frame their own key authenticates.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_parties_of_the_sdes_transcrypt_bridge_move_only_on_an_authenticated_probe() {
    run_row(row("kinds-sdes-to-sdes")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_callee_on_the_media_actor_moves_only_on_an_authenticated_probe() {
    run_row(row("kinds-sdes-callee-media")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_dtls_parties_of_the_bridge_move_only_on_an_authenticated_probe() {
    run_row(row("kinds-dtls-both")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_dtls_parties_of_the_media_actor_move_only_on_an_authenticated_probe() {
    run_row(row("kinds-dtls-both-media")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dtls_caller_toward_sdes_moves_on_its_probe_and_the_sdes_callee_on_the_ice_rule() {
    run_row(row("kinds-dtls-to-sdes")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_parties_of_a_transcoded_dtls_to_sdes_call_move_only_on_an_authenticated_probe() {
    run_row(row("kinds-dtls-to-sdes-media")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_caller_toward_dtls_moves_on_the_ice_rule_and_the_dtls_callee_on_its_probe() {
    run_row(row("kinds-sdes-to-dtls")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_parties_of_a_transcoded_sdes_to_dtls_call_move_only_on_an_authenticated_probe() {
    run_row(row("kinds-sdes-to-dtls-media")).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn both_parties_of_a_transcoded_sdes_call_move_only_on_an_authenticated_probe() {
    run_row(row("kinds-sdes-to-sdes-media")).await;
}

// ----------------------------------------------------------------------------------------------
// A probe taken before the leg's keying or owner changes never commits after it (C5).
// ----------------------------------------------------------------------------------------------

/// `side` nominates a pair from `moved` and sends a genuine frame from there, which the datapath holds
/// as a probe; nothing settles it yet. Returns the path it stands on.
async fn probe_unsettled(call: &mut Call, side: Side, moved: &UdpSocket) -> Option<SocketAddr> {
    let before = call.path(side);
    call.nominate_moved(side, moved).await;
    let party = call.party_mut(side);
    let genuine = party.next_datagram();
    moved.send_to(&genuine, party.toward).await.expect("send");
    tokio::time::sleep(Duration::from_millis(40)).await;
    assert_eq!(call.path(side), before, "{}: unsettled", call.call_id);
    before
}

/// The ICE ticks after a change: the probe taken before it settles without moving the path, and the
/// leg, keyed again, is classified for what comes next.
async fn assert_probe_settles_without_moving(call: &Call, side: Side, before: Option<SocketAddr>) {
    call.settle().await;
    call.settle().await;
    assert_eq!(
        call.path(side),
        before,
        "{}: a probe taken before the change committed after it",
        call.call_id
    );
}

/// A re-offer that keeps every key still sets the call's pipeline, which starts a new epoch: the probe
/// taken before it would authenticate under the same key, and still does not commit.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_probe_taken_before_a_reoffer_that_keeps_the_key_does_not_commit_after_it() {
    let mut call = Call::build(row("kinds-sdes-callee-media")).await;
    let moved = Call::new_socket().await;
    let before = probe_unsettled(&mut call, Side::Callee, &moved).await;
    call.renegotiate().await;
    assert_eq!(call.kind(), PipelineKind::SrtpMedia);
    assert_probe_settles_without_moving(&call, Side::Callee, before).await;
    assert_moves_only_on_an_authenticated_probe(&mut call, Side::Callee).await;
}

/// An SDES re-key between the probe and its verdict: the probe does not commit, and a probe under the
/// new key does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_probe_taken_before_an_sdes_rekey_does_not_commit_and_one_under_the_new_key_does() {
    let mut call = Call::build(row("kinds-sdes-callee-media")).await;
    let moved = Call::new_socket().await;
    let before = probe_unsettled(&mut call, Side::Callee, &moved).await;
    call.callee.own_key =
        CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("new key");
    call.renegotiate().await;
    assert_probe_settles_without_moving(&call, Side::Callee, before).await;
    assert_moves_only_on_an_authenticated_probe(&mut call, Side::Callee).await;
}

/// A DTLS renegotiation (a new certificate, so a new association, RFC 8842 §3.1) between the probe and
/// its verdict: the probe does not commit, and a probe under the new association's keys does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_probe_taken_before_a_dtls_renegotiation_does_not_commit_and_one_under_the_new_keys_does()
{
    let mut call = Call::build(row("kinds-dtls-callee-media")).await;
    let moved = Call::new_socket().await;
    let before = probe_unsettled(&mut call, Side::Callee, &moved).await;
    call.callee.certificate = DtlsCertificate::generate().expect("new certificate");
    let offered = call.renegotiate().await;
    let leg = drive_peer_dtls(
        call.callee.socket.clone(),
        call.callee.toward,
        &call.callee.certificate,
        &offered
            .fingerprint
            .clone()
            .expect("the engine's fingerprint"),
        DtlsRole::Client,
    )
    .await;
    call.callee.leg = Some(leg);
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_probe_settles_without_moving(&call, Side::Callee, before).await;
    assert_moves_only_on_an_authenticated_probe(&mut call, Side::Callee).await;
}

/// A hold between the probe and its verdict hands the keys to the media actor, and the restore hands
/// them back: neither lets the probe of before commit, though the key is the same throughout, and a
/// probe after each does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_probe_taken_before_a_hold_or_its_restore_does_not_commit_after_it() {
    let mut call = Call::build(row("kinds-dtls-both")).await;
    // Control: the held call and the restored one each carry the callee's media to the caller.
    call.engine
        .hold_in_userspace(
            call.call_id,
            PromotionReason::WsSplit,
            PromoteMode::Processing,
        )
        .await
        .expect("held");
    call.assert_reached(Side::Caller, "while held").await;
    call.engine
        .release_userspace_hold(call.call_id, PromotionReason::WsSplit)
        .await;
    call.assert_reached(Side::Caller, "once restored").await;
    let moved = Call::new_socket().await;
    let before = probe_unsettled(&mut call, Side::Caller, &moved).await;
    call.engine
        .hold_in_userspace(
            call.call_id,
            PromotionReason::WsSplit,
            PromoteMode::Processing,
        )
        .await
        .expect("held");
    assert_eq!(call.kind(), PipelineKind::DtlsBothMedia);
    assert_probe_settles_without_moving(&call, Side::Caller, before).await;
    assert_moves_only_on_an_authenticated_probe(&mut call, Side::Caller).await;

    // Past the hold-down of that move, so only the restore can keep the next probe from committing.
    call.engine
        .datapath()
        .advance_clock(ICE_MOVE_HOLD_DOWN_TICKS);
    let moved = Call::new_socket().await;
    let before = probe_unsettled(&mut call, Side::Caller, &moved).await;
    call.engine
        .release_userspace_hold(call.call_id, PromotionReason::WsSplit)
        .await;
    assert_eq!(call.kind(), PipelineKind::DtlsBoth);
    assert_probe_settles_without_moving(&call, Side::Caller, before).await;
    assert_moves_only_on_an_authenticated_probe(&mut call, Side::Caller).await;
}

/// Seating the leg in a conference between the probe and its verdict puts it on the ICE rule: the
/// probe of before does not commit, and the next fresh nomination moves it at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_probe_taken_before_a_seat_does_not_commit_and_the_seat_follows_the_ice_rule() {
    let mut call = Call::build(row("kinds-dtls-both")).await;
    let moved = Call::new_socket().await;
    let before = probe_unsettled(&mut call, Side::Caller, &moved).await;
    let seated = call
        .engine
        .handle(
            CLIENT,
            Command::ConferenceSeat {
                call_id: call.call_id.into(),
                from_tag: "a".into(),
                conference_id: "room".into(),
                role: siphon_rtp_proto::ConferenceRole::Talker,
                dtmf: siphon_rtp_proto::ConferenceDtmf::Events,
            },
        )
        .await;
    assert!(matches!(seated, CmdResult::Ok { .. }), "{seated:?}");
    assert_probe_settles_without_moving(&call, Side::Caller, before).await;
    assert_moves_on_the_ice_rule(&mut call, Side::Caller).await;
}

// ----------------------------------------------------------------------------------------------
// A probe is delivered to nothing (C2).
// ----------------------------------------------------------------------------------------------

/// Until the engine confirms it, a probe reaches no consumer of the leg: it stamps no activity (the
/// media-timeout sweep), refreshes no consent, latches nothing, and neither the other party nor an X3
/// delivery sees it. Once confirmed, the same consumers see the party's media from its new socket.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_probe_reaches_no_consumer_of_the_leg_until_the_engine_confirms_it() {
    let mut call = Call::build(row("kinds-dtls-both")).await;
    let delivery = super::x3_hand_over::inject_session(&call.engine, call.call_id);
    let sources = call.engine.x3_tap_sources(call.call_id);
    call.engine
        .install_x3_taps(call.call_id, &sources)
        .await
        .expect("X3 attaches to the call");
    let endpoint = call.endpoint(Side::Caller);
    let datapath = call.engine.datapath();
    // Control: the caller's media from its pair reaches X3 and stamps activity.
    let mut x3_saw_the_caller = false;
    for _ in 0..25 {
        call.caller.send().await;
        if let Ok(Ok(packet)) =
            tokio::time::timeout(Duration::from_millis(20), delivery.packets.recv_async()).await
        {
            x3_saw_the_caller |= packet.direction == siphon_rtp_li::PayloadDirection::FromTarget;
        }
        if x3_saw_the_caller {
            break;
        }
    }
    assert!(x3_saw_the_caller, "control: X3 sees the caller's media");

    let moved = Call::new_socket().await;
    let moved_addr = moved.local_addr().expect("moved address");
    call.nominate_moved(Side::Caller, &moved).await;
    tokio::time::sleep(Duration::from_millis(60)).await;
    while delivery.packets.try_recv().is_ok() {}
    while receives_rtp(&call.callee.socket, Duration::from_millis(20)).await {}
    datapath.advance_clock(5);
    let activity = datapath.last_activity(endpoint);
    let consent = datapath.ice_consent_tick(endpoint);
    let learned = datapath.learned_source(endpoint);

    // Probes: genuine frames from the new socket, none of them settled.
    for _ in 0..3 {
        let datagram = call.caller.next_datagram();
        moved
            .send_to(&datagram, call.caller.toward)
            .await
            .expect("probe");
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(datapath.last_activity(endpoint), activity, "activity");
    assert_eq!(datapath.ice_consent_tick(endpoint), consent, "consent");
    assert_eq!(datapath.learned_source(endpoint), learned, "latch");
    assert_eq!(call.path(Side::Caller), Some(call.caller.address), "path");
    assert!(
        delivery.packets.try_recv().is_err(),
        "an X3 delivery saw a probe"
    );
    assert!(
        !receives_rtp(&call.callee.socket, Duration::from_millis(50)).await,
        "the other party heard a probe"
    );

    // Confirmed: the same consumers see the party's media from where it moved.
    call.settle().await;
    assert_eq!(call.path(Side::Caller), Some(moved_addr));
    call.caller.socket = moved;
    call.caller.address = moved_addr;
    let mut x3_saw_the_move = false;
    for _ in 0..25 {
        call.caller.send().await;
        if let Ok(Ok(packet)) =
            tokio::time::timeout(Duration::from_millis(20), delivery.packets.recv_async()).await
        {
            x3_saw_the_move |= packet.direction == siphon_rtp_li::PayloadDirection::FromTarget;
        }
        if x3_saw_the_move {
            break;
        }
    }
    assert!(x3_saw_the_move, "X3 sees the caller's media after the move");
    assert!(
        datapath.last_activity(endpoint) > activity,
        "the confirmed media stamps activity"
    );
}

/// Joining a browser's leg to another call between the probe and its verdict: the probe does not
/// commit, the lent leg follows the ICE rule while it is joined, and once unjoined it is back on the
/// probe gate. An unjoin cannot itself fall between a probe and its verdict: a joined leg is on the ICE
/// rule, which takes no probes.
#[test]
fn a_probe_taken_before_a_join_does_not_commit_and_an_unjoined_leg_is_back_on_the_probe_gate() {
    super::dtls_sdes_transcrypt::on_big_stack(probe_across_a_join());
}

async fn probe_across_a_join() {
    use super::ice_lite_local::nominate;
    use super::join_leg::{rig, unjoin_command, HostKeying, BROWSER_CALL};
    let mut rig = rig(HostKeying::Plain).await;
    let answer = sdp::parse(&rig.browser_answer).expect("the browser's answer");
    let endpoint = rig
        .engine
        .calls
        .get(BROWSER_CALL)
        .expect("the browser's call")
        .near
        .rtp
        .id;
    let first = rig.browser.reflexive_address;
    let second = rig.browser.moved_address;
    let reflexive = rig.browser.reflexive.clone();
    let moved = rig.browser.moved.clone();
    let path =
        |engine: &Engine<UdpLoopbackDatapath>| engine.datapath().ice_validated_source(endpoint);
    async fn settle(engine: &Engine<UdpLoopbackDatapath>) {
        tokio::time::sleep(Duration::from_millis(30)).await;
        engine.drive_ice_agents(0).await;
    }
    settle(&rig.engine).await;
    settle(&rig.engine).await;
    assert_eq!(path(&rig.engine), Some(first));

    nominate(&moved, &answer, 100, 21).await;
    rig.browser_sends_from(&moved, 500, 1).await;
    assert_eq!(path(&rig.engine), Some(first), "unsettled");
    rig.join_ok().await;
    assert_eq!(rig.kinds(), (PipelineKind::Joined, PipelineKind::Lent));
    settle(&rig.engine).await;
    settle(&rig.engine).await;
    assert_eq!(
        path(&rig.engine),
        Some(first),
        "a probe taken before the join committed after it"
    );
    nominate(&moved, &answer, 100, 22).await;
    assert_eq!(path(&rig.engine), Some(second), "joined: the ICE rule");
    // Past the hold-down that rule move started, so the unjoined probe's verdict alone decides.
    rig.engine
        .datapath()
        .advance_clock(ICE_MOVE_HOLD_DOWN_TICKS);

    let unjoined = rig.engine.handle(CLIENT, unjoin_command()).await;
    assert!(matches!(unjoined, CmdResult::Ok { .. }), "{unjoined:?}");
    settle(&rig.engine).await;
    settle(&rig.engine).await;
    nominate(&reflexive, &answer, 100, 23).await;
    assert_eq!(path(&rig.engine), Some(second), "unjoined: only proposed");
    rig.browser_sends_from(&reflexive, 600, 1).await;
    assert_eq!(
        path(&rig.engine),
        Some(second),
        "unjoined: waits for the engine"
    );
    settle(&rig.engine).await;
    assert_eq!(
        path(&rig.engine),
        Some(first),
        "unjoined: a probe the browser's key authenticates moves it"
    );
}

/// A call held in the media actor follows a later nomination of its keyed party like one built on
/// that kind: the move commits on an authenticated probe, and the actor sends to the new pair.
async fn assert_held_call_follows(call_id: &str, side: Side, held: PipelineKind) {
    let mut call = Call::build(row(call_id)).await;
    call.engine
        .hold_in_userspace(
            call.call_id,
            PromotionReason::WsSplit,
            PromoteMode::Processing,
        )
        .await
        .expect("held");
    assert_eq!(call.kind(), held);
    call.assert_reached(side, "while held").await;
    call.settle().await;
    call.settle().await;
    assert_moves_only_on_an_authenticated_probe(&mut call, side).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_dtls_callee_follows_a_later_nomination() {
    assert_held_call_follows("kinds-dtls-callee", Side::Callee, PipelineKind::DtlsMedia).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_dtls_both_caller_follows_a_later_nomination() {
    assert_held_call_follows("kinds-dtls-both", Side::Caller, PipelineKind::DtlsBothMedia).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_dtls_both_callee_follows_a_later_nomination() {
    assert_held_call_follows("kinds-dtls-both", Side::Callee, PipelineKind::DtlsBothMedia).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_dtls_caller_toward_sdes_follows_a_later_nomination() {
    assert_held_call_follows(
        "kinds-dtls-to-sdes",
        Side::Caller,
        PipelineKind::DtlsOffererTranscryptMedia,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_held_dtls_callee_of_an_sdes_caller_follows_a_later_nomination() {
    assert_held_call_follows(
        "kinds-sdes-to-dtls",
        Side::Callee,
        PipelineKind::DtlsTranscryptMedia,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_restored_with_ice_starts_its_session_fail_closed() {
    // The node the call ran on saw its nominating checks and the standby did not: a check captured
    // before the failover would look fresh here, so the restored session refuses later nominations
    // on the ICE rule until an ICE restart.
    let (min, max) = free_port_window(40);
    let bind = IpAddr::V4(Ipv4Addr::LOCALHOST);
    let engine_a = Engine::new(UdpLoopbackDatapath::with_port_range(bind, min, max));
    let (_phone_a, addr_a) = phone().await;
    let (_phone_b, addr_b) = phone().await;
    for command in [
        Command::Offer {
            call_id: "ha-ice".into(),
            from_tag: "tag-a".into(),
            sdp: sdp_for(addr_a, true),
            profile: ProfileFlags::default(),
            association: None,
        },
        Command::Answer {
            call_id: "ha-ice".into(),
            from_tag: "tag-a".into(),
            to_tag: "tag-b".into(),
            sdp: sdp_for(addr_b, true),
            profile: ProfileFlags::default(),
            association: None,
        },
    ] {
        engine_a.handle(CLIENT, command).await;
    }
    let CmdResult::Checkpoint { snapshot } = engine_a
        .handle(
            CLIENT,
            Command::Checkpoint {
                call_id: "ha-ice".into(),
                from_tag: "tag-a".into(),
            },
        )
        .await
    else {
        panic!("expected a checkpoint result");
    };
    engine_a
        .handle(
            CLIENT,
            Command::Delete {
                call_id: "ha-ice".into(),
                from_tag: "tag-a".into(),
                to_tag: None,
            },
        )
        .await;
    drop(engine_a);
    // The same call as one that negotiated ICE.
    let mut with_ice: serde_json::Value = serde_json::from_str(&snapshot).expect("snapshot json");
    with_ice["ice"] = serde_json::json!({"ufrag": "HAUF", "pwd": "hapasswordhapassword"});
    let with_ice = with_ice.to_string();

    wait_for_free_ports(min, max).await;
    let standby = Engine::new(UdpLoopbackDatapath::with_port_range(bind, min, max));
    // Control: a restore without ICE leaves no session fail-closed.
    assert!(matches!(
        standby
            .handle(
                CLIENT,
                Command::Restore {
                    snapshot: snapshot.clone()
                }
            )
            .await,
        CmdResult::Ok { .. }
    ));
    assert_eq!(standby.datapath().ice_move_totals().sessions_fail_closed, 0);
    standby
        .handle(
            CLIENT,
            Command::Delete {
                call_id: "ha-ice".into(),
                from_tag: "tag-a".into(),
                to_tag: None,
            },
        )
        .await;
    drop(standby);

    wait_for_free_ports(min, max).await;
    let standby = Engine::new(UdpLoopbackDatapath::with_port_range(bind, min, max));
    assert!(matches!(
        standby
            .handle(CLIENT, Command::Restore { snapshot: with_ice })
            .await,
        CmdResult::Ok { .. }
    ));
    assert_eq!(
        standby.datapath().ice_move_totals().sessions_fail_closed,
        1,
        "the restored session is fail-closed"
    );
    // Armed again on a restored endpoint, the session refuses a later nomination on the rule.
    let near = standby
        .calls
        .get("ha-ice")
        .map(|call| call.near.rtp.id)
        .expect("the restored call");
    standby.datapath().set_ice(
        near,
        Some(IceConfig {
            local_ufrag: "HAUF".into(),
            local_pwd: "hapasswordhapassword".into(),
        }),
    );
    let first: SocketAddr = "192.0.2.10:40000".parse().expect("first");
    let later: SocketAddr = "192.0.2.20:40000".parse().expect("later");
    standby.datapath().adopt_nominated_source(near, first, 500);
    standby.datapath().adopt_nominated_source(near, later, 900);
    assert_eq!(standby.datapath().ice_validated_source(near), Some(first));
    assert_eq!(standby.datapath().ice_move_counters(near).refusals, 1);
}
