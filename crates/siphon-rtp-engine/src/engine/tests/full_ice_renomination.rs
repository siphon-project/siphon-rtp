#![cfg(test)]

//! A controlling browser that moves its media to another pair after the first selection, and the
//! bounds within which the engine follows it (docs/security-and-nat.md §4 layer 4, "a later
//! nomination").
//!
//! A browser gathers a host candidate per interface and, as the controlling agent, ranks pairs by
//! its own measure (network cost, RTT), not by candidate priority alone. Seen on the wire: it
//! nominated its loopback pair first, then nominated its other interface's pair, which carries the
//! lower PRIORITY, and sent every later packet from there. RFC 8445 §8.1.1 forbids that second
//! nomination and the engine follows it anyway, but only to a signalled candidate, only after a
//! fresh check of it succeeds, at most once per hold-down, and only once the browser's media comes
//! from there. Everything below is red against a rule that lets the last nomination win.

use super::full_ice_roles::run_ice;
use super::*;
use siphon_rtp_ice::agent::{AgentConfig, Credentials};
use siphon_rtp_ice::{Candidate, CandidateKind, IceAgent};

/// The browser's stream: it keeps its SSRC when it moves.
const STREAM: u32 = 0x0A0A_0A0A;

/// The browser's next RTP packet in `ssrc`: each carries the next sequence number, as a real stream
/// does, so a packet from a moved path continues the stream the old one carried (a plain leg commits
/// a move only on that). Shadows the one-packet helper the other engine tests share.
fn rtp(ssrc: u32) -> Vec<u8> {
    static SEQUENCE: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(1);
    rtp_packet(
        SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed),
        ssrc,
    )
}

/// How long a refused packet is waited for.
const QUIET: Duration = Duration::from_millis(250);

/// A browser's offer with two host candidates: `first` at the higher priority, `second` lower.
fn offer_with_two_hosts(first: SocketAddr, second: SocketAddr) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 host.invalid\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         a=ice-ufrag:{A_UFRAG}\r\na=ice-pwd:{A_PWD}\r\n\
         m=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n\
         a=candidate:first 1 UDP 2130706431 {ip} {port} typ host\r\n\
         a=candidate:second 1 UDP 2130705919 {ip2} {port2} typ host\r\n\
         a=end-of-candidates\r\n",
        ip = first.ip(),
        port = first.port(),
        ip2 = second.ip(),
        port2 = second.port(),
    )
}

/// The browser's controlling agent on one of its interfaces, `local` at `local_preference`.
fn browser_on(engine_sdp: &sdp::MediaInfo, local: SocketAddr, local_preference: u16) -> IceAgent {
    let candidate = Candidate::new(
        format!("host-{}", local.port()),
        1,
        local,
        CandidateKind::Host,
        local_preference,
    );
    IceAgent::new(
        AgentConfig::new(
            Credentials::new(A_UFRAG, A_PWD),
            Credentials::new(
                engine_sdp.ice_ufrag.clone().expect("engine ufrag"),
                engine_sdp.ice_pwd.clone().expect("engine pwd"),
            ),
            true,
            0xFFFF_0000_FFFF_0000,
        )
        .with_candidates(
            vec![candidate],
            engine_sdp
                .candidates
                .iter()
                .filter(|candidate| candidate.component == 1)
                .cloned()
                .collect(),
        ),
        0,
    )
}

/// Send `ssrc`'s packets from `from` to `engine` until `to` receives one (bounded), driving the
/// engine's ICE tick between packets. Returns the SSRC of the RTP packet `to` received.
async fn heard_through(
    call: &Call,
    from: &UdpSocket,
    engine: SocketAddr,
    to: &UdpSocket,
    ssrc: u32,
) -> Option<u32> {
    let mut buffer = [0u8; 2048];
    for _ in 0..20 {
        from.send_to(&rtp(ssrc), engine).await.expect("send media");
        call.engine.drive_ice_agents(call.tick()).await;
        if let Ok(Ok((len, _))) =
            timeout(Duration::from_millis(50), to.recv_from(&mut buffer)).await
        {
            return buffer[..len]
                .get(8..12)
                .and_then(|bytes| bytes.try_into().ok())
                .map(u32::from_be_bytes);
        }
    }
    None
}

/// A full-ICE call whose browser selected its loopback pair, with media flowing from it to B.
struct Call {
    engine: Engine<UdpLoopbackDatapath>,
    near: sdp::MediaInfo,
    near_rtp: EndpointId,
    engine_near: SocketAddr,
    engine_far: SocketAddr,
    loopback: UdpSocket,
    addr_loopback: SocketAddr,
    interface: UdpSocket,
    addr_interface: SocketAddr,
    phone_b: UdpSocket,
    /// The engine's ICE clock, in milliseconds, past what the first selection used.
    clock: std::sync::atomic::AtomicU64,
}

impl Call {
    async fn selected_on_loopback(call_id: &str) -> Self {
        let call = Self::selected_with(call_id, None).await;
        assert_eq!(
            heard_through(
                &call,
                &call.loopback,
                call.engine_near,
                &call.phone_b,
                STREAM
            )
            .await,
            Some(STREAM),
            "media from the first selected pair reaches B"
        );
        call
    }

    /// The call with its first pair selected; with `sdes`, the browser offers SDES under that key and
    /// the answer needs the decoded audio, so the media actor keys the browser's leg.
    async fn selected_with(call_id: &str, sdes: Option<&CryptoAttribute>) -> Self {
        let engine = super::secure_hold::engine_with_dispatcher_of(
            Engine::new(UdpLoopbackDatapath::new()).with_full_ice(),
        );
        let (loopback, addr_loopback) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
        let (interface, addr_interface) = phone_at(Ipv4Addr::new(127, 0, 0, 5)).await;
        let (phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
        let offered = engine
            .handle(
                CLIENT,
                Command::Offer {
                    call_id: call_id.into(),
                    from_tag: "a".into(),
                    sdp: sdes.map_or_else(
                        || offer_with_two_hosts(addr_loopback, addr_interface),
                        |key| {
                            offer_with_two_hosts(addr_loopback, addr_interface)
                                .replace("RTP/AVP", "RTP/SAVP")
                                .replace(
                                    "a=rtpmap:0 PCMU/8000\r\n",
                                    &format!(
                                        "a=rtpmap:0 PCMU/8000\r\na={}\r\n",
                                        key.to_attribute_value()
                                    ),
                                )
                        },
                    ),
                    profile: Default::default(),
                    association: None,
                },
            )
            .await;
        let answer = engine
            .handle(
                CLIENT,
                Command::Answer {
                    call_id: call_id.into(),
                    from_tag: "a".into(),
                    to_tag: "b".into(),
                    sdp: sdp_for(addr_b, false),
                    profile: ProfileFlags {
                        noise_suppression: sdes.is_some(),
                        ..Default::default()
                    },
                    association: None,
                },
            )
            .await;
        let near = sdp::parse(&ok_sdp_text(&answer)).expect("parse answer");
        let engine_near = near.remote_rtp;
        let engine_far = sdp::parse(&ok_sdp_text(&offered))
            .expect("parse offer")
            .remote_rtp;
        let near_rtp = engine
            .calls
            .get(call_id)
            .map(|call| call.near.rtp.id)
            .expect("call");
        let mut first = browser_on(&near, addr_loopback, 65535);
        assert!(
            run_ice(&engine, &mut first, &loopback, addr_loopback, near_rtp).await,
            "the first pair is selected"
        );
        Self {
            engine,
            near,
            near_rtp,
            engine_near,
            engine_far,
            loopback,
            addr_loopback,
            interface,
            addr_interface,
            phone_b,
            clock: std::sync::atomic::AtomicU64::new(10_000),
        }
    }

    /// The next ICE tick, 50 ms on.
    fn tick(&self) -> u64 {
        self.clock
            .fetch_add(50, std::sync::atomic::Ordering::Relaxed)
    }

    fn selected(&self) -> Option<SocketAddr> {
        self.engine.datapath().ice_validated_source(self.near_rtp)
    }

    /// The browser's nominating check, signed with `password`, in `transaction`.
    fn nomination(&self, transaction: u8, password: &str) -> Vec<u8> {
        siphon_rtp_stun::client::binding_request_ice(
            &[transaction; 12],
            &format!(
                "{}:{A_UFRAG}",
                self.near.ice_ufrag.clone().expect("engine ufrag")
            ),
            password.as_bytes(),
            1_000,
            siphon_rtp_stun::client::IceRole::Controlling(0xFFFF_0000_FFFF_0000),
            true,
        )
    }

    fn engine_password(&self) -> String {
        self.near.ice_pwd.clone().expect("engine pwd")
    }

    /// Drive the engine for `ticks` ICE ticks, answering every check it sends to `socket` as the
    /// browser would (signed with the browser's password) when `answer` is set.
    async fn drive(&self, socket: &UdpSocket, answer: bool, ticks: usize) {
        let mut buffer = [0u8; 2048];
        for _ in 0..ticks {
            self.engine.drive_ice_agents(self.tick()).await;
            while let Ok(Ok((len, from))) =
                timeout(Duration::from_millis(10), socket.recv_from(&mut buffer)).await
            {
                let Ok(message) = siphon_rtp_stun::parse(&buffer[..len]) else {
                    continue;
                };
                if answer && message.is_binding_request() {
                    let response = siphon_rtp_stun::binding_success_response(
                        &message.transaction_id,
                        from,
                        Some(A_PWD.as_bytes()),
                    );
                    socket.send_to(&response, from).await.expect("answer");
                }
            }
        }
    }

    /// Nominate the interface pair and answer the engine's check of it: what a browser that
    /// renominates does, short of moving its media.
    async fn interface_nominates(&self, transaction: u8) {
        self.interface
            .send_to(
                &self.nomination(transaction, &self.engine_password()),
                self.engine_near,
            )
            .await
            .expect("nominate");
        self.drive(&self.interface, true, 10).await;
    }

    /// Whether B receives anything within the quiet window.
    async fn b_hears(&self) -> bool {
        let mut buffer = [0u8; 2048];
        timeout(QUIET, self.phone_b.recv_from(&mut buffer))
            .await
            .is_ok()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_browser_that_nominates_a_lower_priority_pair_after_the_first_is_followed() {
    let call = Call::selected_on_loopback("renominate").await;

    // The browser nominates its other interface's pair, at a lower PRIORITY: its own agent runs the
    // exchange to completion. A nomination alone moves nothing.
    let mut moved = browser_on(&call.near, call.addr_interface, 32767);
    let _ = run_ice(
        &call.engine,
        &mut moved,
        &call.interface,
        call.addr_interface,
        call.near_rtp,
    )
    .await;
    call.drive(&call.interface, true, 10).await;
    assert_eq!(
        call.selected(),
        Some(call.addr_loopback),
        "a nomination alone never moves the gate"
    );

    // Its media then comes from there, in the same stream: the move commits and the media reaches B.
    assert_eq!(
        heard_through(
            &call,
            &call.interface,
            call.engine_near,
            &call.phone_b,
            STREAM
        )
        .await,
        Some(STREAM),
        "media from the pair the browser moved to reaches B"
    );
    assert_eq!(call.selected(), Some(call.addr_interface));

    // And B's media goes to where the browser now is, not to the pair it left.
    assert_eq!(
        heard_through(
            &call,
            &call.phone_b,
            call.engine_far,
            &call.interface,
            0x0B0B_0B0B
        )
        .await,
        Some(0x0B0B_0B0B),
        "B's media follows the browser to its new pair"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn after_a_move_the_old_pair_and_a_stranger_are_refused() {
    let call = Call::selected_on_loopback("renominate-after").await;
    call.interface_nominates(1).await;
    assert_eq!(
        heard_through(
            &call,
            &call.interface,
            call.engine_near,
            &call.phone_b,
            STREAM
        )
        .await,
        Some(STREAM)
    );
    assert_eq!(
        call.selected(),
        Some(call.addr_interface),
        "the move happened"
    );
    let _ = timeout(QUIET, call.phone_b.recv_from(&mut [0u8; 2048])).await;

    // The pair the browser left: refused, even in the browser's own stream.
    call.loopback
        .send_to(&rtp(STREAM), call.engine_near)
        .await
        .expect("old pair media");
    assert!(!call.b_hears().await, "media from the old pair is refused");
    // A stranger: refused.
    let stranger = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 4), 0))
        .await
        .expect("bind stranger");
    stranger
        .send_to(&rtp(STREAM), call.engine_near)
        .await
        .expect("stranger media");
    assert!(!call.b_hears().await, "media from a stranger is refused");
    assert_eq!(call.selected(), Some(call.addr_interface));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replayed_nomination_from_the_old_pair_or_a_new_source_changes_nothing() {
    let call = Call::selected_on_loopback("renominate-replay").await;
    call.interface_nominates(1).await;
    assert_eq!(
        heard_through(
            &call,
            &call.interface,
            call.engine_near,
            &call.phone_b,
            STREAM
        )
        .await,
        Some(STREAM)
    );
    assert_eq!(call.selected(), Some(call.addr_interface));

    // The interface pair's nomination, captured and replayed byte for byte from the old pair's
    // address (spoofed: nobody there answers the engine's check) with media behind it.
    let captured = call.nomination(1, &call.engine_password());
    call.loopback
        .send_to(&captured, call.engine_near)
        .await
        .expect("replay");
    call.drive(&call.loopback, false, 10).await;
    for _ in 0..5 {
        call.loopback
            .send_to(&rtp(STREAM), call.engine_near)
            .await
            .expect("media");
    }
    call.drive(&call.loopback, false, 2).await;
    assert_eq!(
        call.selected(),
        Some(call.addr_interface),
        "old pair replay"
    );

    // And from a new source, answering the engine's check itself: it is not a signalled candidate.
    let stranger = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 4), 0))
        .await
        .expect("bind stranger");
    stranger
        .send_to(&captured, call.engine_near)
        .await
        .expect("replay");
    call.drive(&stranger, true, 10).await;
    for _ in 0..5 {
        stranger
            .send_to(&rtp(STREAM), call.engine_near)
            .await
            .expect("media");
    }
    call.drive(&stranger, true, 2).await;
    assert_eq!(
        call.selected(),
        Some(call.addr_interface),
        "new source replay"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_nomination_signed_with_the_wrong_password_changes_nothing() {
    let call = Call::selected_on_loopback("renominate-forged").await;
    call.interface
        .send_to(
            &call.nomination(1, "guessedguessedguessedgu"),
            call.engine_near,
        )
        .await
        .expect("forged");
    call.drive(&call.interface, true, 10).await;
    for _ in 0..5 {
        call.interface
            .send_to(&rtp(STREAM), call.engine_near)
            .await
            .expect("media");
    }
    call.drive(&call.interface, true, 2).await;
    assert_eq!(call.selected(), Some(call.addr_loopback));

    // Control: signed with the engine's password, the same moves it.
    call.interface_nominates(2).await;
    assert_eq!(
        heard_through(
            &call,
            &call.interface,
            call.engine_near,
            &call.phone_b,
            STREAM
        )
        .await,
        Some(STREAM)
    );
    assert_eq!(call.selected(), Some(call.addr_interface));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_aggressive_nominator_stays_on_its_highest_priority_pair() {
    // RFC 5245 aggressive nomination: USE-CANDIDATE on every check of every pair, media on the best.
    let call = Call::selected_on_loopback("renominate-aggressive").await;
    // Checks go in priority order, so each round's last nomination is of the worse pair: a rule
    // that lets the last nomination win would move the media gate off the pair the media is on.
    for round in 0..4u8 {
        call.loopback
            .send_to(
                &call.nomination(20 + round, &call.engine_password()),
                call.engine_near,
            )
            .await
            .expect("nominate the best");
        call.drive(&call.loopback, true, 4).await;
        call.interface_nominates(10 + round).await;
        assert_eq!(
            heard_through(
                &call,
                &call.loopback,
                call.engine_near,
                &call.phone_b,
                STREAM
            )
            .await,
            Some(STREAM),
            "the media keeps coming from the highest-priority pair and keeps reaching B"
        );
    }
    assert_eq!(call.selected(), Some(call.addr_loopback));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn nominations_that_alternate_do_not_churn_the_path() {
    // A browser flapping between its two pairs, sending from each as it nominates it: the path moves
    // once, then holds for the hold-down (docs/security-and-nat.md §4 layer 4).
    let call = Call::selected_on_loopback("renominate-flap").await;
    call.interface_nominates(30).await;
    let _ = heard_through(
        &call,
        &call.interface,
        call.engine_near,
        &call.phone_b,
        STREAM,
    )
    .await;
    assert_eq!(call.selected(), Some(call.addr_interface), "the first move");
    let mut transaction = 31u8;
    for _ in 0..3 {
        call.loopback
            .send_to(
                &call.nomination(transaction, &call.engine_password()),
                call.engine_near,
            )
            .await
            .expect("nominate back");
        call.drive(&call.loopback, true, 10).await;
        let _ = heard_through(
            &call,
            &call.loopback,
            call.engine_near,
            &call.phone_b,
            STREAM,
        )
        .await;
        assert_eq!(
            call.selected(),
            Some(call.addr_interface),
            "no second move inside the hold-down"
        );
        call.interface_nominates(transaction + 1).await;
        let _ = heard_through(
            &call,
            &call.interface,
            call.engine_near,
            &call.phone_b,
            STREAM,
        )
        .await;
        assert_eq!(call.selected(), Some(call.addr_interface));
        transaction += 2;
    }
}

/// The browser's next frame of its stream, sealed under its SDES key.
fn sealed(leg: &mut SecureLeg, sequence: &mut u16) -> Vec<u8> {
    let packet = g711_rtp(0, *sequence, STREAM, 0x00);
    *sequence = sequence.wrapping_add(1);
    let mut datagram = Vec::new();
    leg.protect(&packet, &mut datagram)
        .expect("the browser seals");
    datagram
}

/// A leg the engine keys, under the full agent: the agent's proposal moves nothing, nor does a forged
/// frame or a frame the old pair already carried replayed from the new one; the browser's next genuine
/// frame from there, verified with the leg's key on the ICE tick, commits the move, and the engine
/// follows it end to end (the sweep confirms it with the agent and re-points the leg's egress).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_keyed_leg_follows_the_full_agents_move_only_on_a_probe_its_key_authenticates() {
    let key = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("key");
    let call = Call::selected_with("renominate-keyed", Some(&key)).await;
    assert_eq!(
        call.engine
            .calls
            .get("renominate-keyed")
            .expect("call")
            .pipeline,
        PipelineKind::SrtpOffererMedia
    );
    let engines = call.near.crypto.first().expect("the engine's key toward A");
    let mut leg = SecureLeg::new(&key.key, &engines.key);
    let mut sequence = 1000u16;
    for _ in 0..5 {
        let datagram = sealed(&mut leg, &mut sequence);
        call.loopback
            .send_to(&datagram, call.engine_near)
            .await
            .expect("media");
        call.engine.drive_ice_agents(call.tick()).await;
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(
        b_reaches(&call, &call.loopback, &mut leg, &mut sequence).await,
        "control: B's media reaches the browser on its first pair"
    );
    let replay = sealed(&mut leg, &mut sequence);
    call.loopback
        .send_to(&replay, call.engine_near)
        .await
        .expect("media");
    call.drive(&call.loopback, true, 3).await;

    // The browser renominates its other interface's pair: the agent proposes, nothing moves.
    let mut moved = browser_on(&call.near, call.addr_interface, 32767);
    let _ = run_ice(
        &call.engine,
        &mut moved,
        &call.interface,
        call.addr_interface,
        call.near_rtp,
    )
    .await;
    call.drive(&call.interface, true, 10).await;
    assert_eq!(
        call.selected(),
        Some(call.addr_loopback),
        "the proposal alone"
    );

    let mut forged = sealed(&mut leg, &mut sequence);
    let last = forged.len() - 1;
    forged[last] ^= 0xFF;
    for (datagram, what) in [(&forged, "a forged frame"), (&replay, "a replayed frame")] {
        call.interface
            .send_to(datagram, call.engine_near)
            .await
            .expect("send");
        call.drive(&call.interface, true, 3).await;
        assert_eq!(call.selected(), Some(call.addr_loopback), "{what}");
    }

    let genuine = sealed(&mut leg, &mut sequence);
    call.interface
        .send_to(&genuine, call.engine_near)
        .await
        .expect("send");
    call.drive(&call.interface, true, 3).await;
    assert_eq!(
        call.selected(),
        Some(call.addr_interface),
        "a frame the leg's key authenticates commits the move"
    );
    let counters = call.engine.datapath().ice_move_counters(call.near_rtp);
    assert_eq!((counters.refusals, counters.probes_capped), (0, 0));

    // Followed, not reverted: B's media reaches the browser on its new pair.
    assert!(
        b_reaches(&call, &call.interface, &mut leg, &mut sequence).await,
        "the leg's egress follows the move"
    );
    assert_eq!(call.selected(), Some(call.addr_interface));
}

/// Whether B's media, through the media actor, reaches the browser's `socket` while the browser keeps
/// sending from it.
async fn b_reaches(
    call: &Call,
    socket: &UdpSocket,
    leg: &mut SecureLeg,
    sequence: &mut u16,
) -> bool {
    for frame in 0..25u16 {
        call.phone_b
            .send_to(&g711_rtp(0, frame, 0x0B0B_0B0B, 0x00), call.engine_far)
            .await
            .expect("b media");
        let datagram = sealed(leg, sequence);
        socket
            .send_to(&datagram, call.engine_near)
            .await
            .expect("a media");
        call.engine.drive_ice_agents(call.tick()).await;
        if super::ice_move_kinds::receives_rtp(socket, Duration::from_millis(20)).await {
            return true;
        }
    }
    false
}

#[tokio::test]
async fn a_revert_puts_the_path_back_on_the_agents_pair_and_one_with_no_pair_keeps_the_move() {
    use crate::ice::driver::CommittedMove;
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let datapath = engine.datapath();
    let endpoint = datapath.alloc_endpoint().await.expect("alloc").id;
    datapath.set_ice(
        endpoint,
        Some(IceConfig {
            local_ufrag: "ENG".into(),
            local_pwd: "engpass".into(),
        }),
    );
    let session = datapath.ice_generation(endpoint);
    let selected: SocketAddr = "192.0.2.10:40000".parse().expect("selected");
    let moved: SocketAddr = "192.0.2.20:40000".parse().expect("moved");
    // The committed move, as the datapath wrote it.
    assert!(datapath.adopt_source_in_session(endpoint, moved, session));

    // An agent with no pair selected has nothing to put back: the proven move stands.
    engine.settle_committed_move(endpoint, moved, CommittedMove::Revert { to: None, session });
    assert_eq!(datapath.ice_validated_source(endpoint), Some(moved));
    // One with a pair selected puts the datapath back on it.
    engine.settle_committed_move(
        endpoint,
        moved,
        CommittedMove::Revert {
            to: Some(selected),
            session,
        },
    );
    assert_eq!(datapath.ice_validated_source(endpoint), Some(selected));
}
