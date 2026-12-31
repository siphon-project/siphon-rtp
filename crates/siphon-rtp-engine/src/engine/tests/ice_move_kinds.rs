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
        let offered = offer_from_a(
            &engine,
            row.call_id,
            caller.sdp("actpass"),
            ProfileFlags {
                transport_protocol: Some(row.callee.transport().into()),
                ice: callee.keyed().then(|| "force".to_owned()),
                ..Default::default()
            },
        )
        .await;
        let answered = answer_from_b(
            &engine,
            row.call_id,
            callee.sdp("active"),
            ProfileFlags {
                noise_suppression: row.decoding,
                ..Default::default()
            },
        )
        .await;
        caller.negotiated(&answered);
        callee.negotiated(&offered);
        let mut call = Self {
            engine,
            call_id: row.call_id,
            caller,
            callee,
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

    /// The party nominates a pair from `moved`.
    pub(super) async fn nominate_moved(&self, side: Side, moved: &UdpSocket, transaction: u8) {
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
            "{call_id}: a probe its key authenticates moves the path"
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
    pub(super) async fn assert_reached(&mut self, side: Side) {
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
            "{call_id}: the other party's media follows {side:?} to its new socket"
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
    call.nominate_moved(side, &moved, 11).await;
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
    call.assert_reached(side).await;
}

/// A keyed party on the ICE rule: a fresh nominating check from a new socket moves its path at once.
async fn assert_moves_on_the_ice_rule(call: &mut Call, side: Side) {
    let moved = Call::new_socket().await;
    let moved_addr = moved.local_addr().expect("moved address");
    call.nominate_moved(side, &moved, 12).await;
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
