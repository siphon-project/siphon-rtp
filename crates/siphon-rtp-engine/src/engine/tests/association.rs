#![cfg(test)]

//! A phone call on the transport of a data-only call (`association` on `offer` and `answer`), end to
//! end on the UDP-loopback datapath.
//!
//! The app is the in-process browser of the data channel tests: a DTLS session with an SCTP
//! association, an SRTP context of its own keyed from its own handshake's exporter (RFC 5764 §4.2),
//! and ICE checks over the same socket. The desk is a plain RTP socket. The engine's DTLS driver,
//! ICE responder, channel router, media actor and event queues are the production ones.
//!
//! The session offers are built from the shapes a browser-based app sends (a data-only session
//! first, then the same session with a bundled `m=audio` section added), with credentials,
//! fingerprints and addresses generated for the test.

use super::data_only::{
    answer_local, bound, chat_both_ways, check_for, data_only_offer, engine_fingerprint,
    full_agent_engine, near_endpoint, nominate, nominate_via, run_over_browser, PEER_PWD,
    PEER_UFRAG, QUIET, RESTARTED_PWD, RESTARTED_UFRAG,
};
use super::webrtc_data_channels::{connected, error_reason, opened, CALL, LEG};
use super::webrtc_floor_channel::{engine_with_dispatcher, fingerprint_line, Browser};
use super::*;
use siphon_rtp_dtls::{DtlsCertificate, DtlsRole};
use siphon_rtp_proto::{Association, AssociationSide, Event as ControlEvent};

pub(super) const PHONE: &str = "phone-call";
pub(super) const DESK: &str = "desk";

/// The media the app and the desk exchange: G.711 mu-law, 20 ms.
pub(super) const PAYLOAD_TYPE: u8 = 0;

pub(super) fn association() -> Association {
    Association {
        call_id: CALL.into(),
        from_tag: LEG.into(),
        side: AssociationSide::Near,
    }
}

pub(super) fn desk_profile() -> ProfileFlags {
    ProfileFlags {
        transport_protocol: Some("RTP/AVP".into()),
        ice: Some("remove".into()),
        ..Default::default()
    }
}

/// An RTP packet (RFC 3550 §5.1): version 2, no padding, extension or CSRC.
pub(super) fn rtp_packet(ssrc: u32, sequence: u16, payload_type: u8, fill: u8) -> Vec<u8> {
    let mut packet = vec![0x80, payload_type];
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(&(u32::from(sequence) * 160).to_be_bytes());
    packet.extend_from_slice(&ssrc.to_be_bytes());
    packet.extend(std::iter::repeat_n(fill, 160));
    packet
}

/// The session the app offers: its data channel first (it came first in the session), then the
/// audio of a phone call, bundled (RFC 8843 §7.1). `direction` is the audio's own attribute.
pub(super) fn session_offer(
    address: SocketAddr,
    fingerprint: &str,
    ice: Option<(&str, &str)>,
    direction: &str,
) -> String {
    let (ice_lines, candidate) = match ice {
        Some((ufrag, pwd)) => (
            format!(
                "a=ice-ufrag:{ufrag}\r\na=ice-pwd:{pwd}\r\na=ice-options:trickle renomination\r\n"
            ),
            format!(
                "a=candidate:1 1 udp 2113937151 {} {} typ host generation 0\r\n",
                address.ip(),
                address.port()
            ),
        ),
        None => (String::new(), String::new()),
    };
    format!(
        concat!(
            "v=0\r\n",
            "o=- 4611731400430051337 3 IN IP4 127.0.0.1\r\n",
            "s=-\r\n",
            "t=0 0\r\n",
            "a=group:BUNDLE 0 1\r\n",
            "m=application {port} UDP/DTLS/SCTP webrtc-datachannel\r\n",
            "c=IN IP4 {ip}\r\n",
            "{candidate}{ice}{fingerprint}",
            "a=setup:actpass\r\n",
            "a=mid:0\r\n",
            "a=sctp-port:5000\r\n",
            "a=max-message-size:262144\r\n",
            "m=audio {port} UDP/TLS/RTP/SAVPF 111 9 0 8\r\n",
            "c=IN IP4 {ip}\r\n",
            "{candidate}{ice}{fingerprint}",
            "a=setup:actpass\r\n",
            "a=mid:1\r\n",
            "a={direction}\r\n",
            "a=rtcp-mux\r\n",
            "a=rtpmap:111 opus/48000/2\r\n",
            "a=fmtp:111 minptime=10;useinbandfec=1\r\n",
            "a=rtpmap:9 G722/8000\r\n",
            "a=rtpmap:0 PCMU/8000\r\n",
            "a=rtpmap:8 PCMA/8000\r\n",
        ),
        ip = address.ip(),
        port = address.port(),
        candidate = candidate,
        ice = ice_lines,
        fingerprint = fingerprint,
        direction = direction,
    )
}

/// A data-only session that is up: answered by the engine, handshaken, a `chat` channel open.
pub(super) struct Session {
    pub(super) engine: Arc<Engine<UdpLoopbackDatapath>>,
    pub(super) events: ConnectionEvents,
    /// The STUN responses the peer's socket received, for checks sent through it.
    pub(super) stun: flume::Receiver<(SocketAddr, Vec<u8>)>,
    pub(super) inbox: crate::data_events::DataEventReceiver,
    pub(super) browser: Browser,
    pub(super) address: SocketAddr,
    pub(super) fingerprint: String,
    pub(super) certificate: DtlsCertificate,
    pub(super) ice: Option<(&'static str, &'static str)>,
    /// The app's `a=tls-id` (RFC 8842 §4), repeated in every offer on the association.
    pub(super) tls_id: Option<&'static str>,
    /// The engine's answer to the data-only offer.
    pub(super) answer: sdp::DataOnlyOffer,
}

/// `sdp` with `a=tls-id:<tls_id>` after each `a=setup` line, when there is one.
pub(super) fn with_tls_id(sdp: String, tls_id: Option<&str>) -> String {
    match tls_id {
        Some(tls_id) => sdp.replace(
            "a=setup:actpass\r\n",
            &format!("a=setup:actpass\r\na=tls-id:{tls_id}\r\n"),
        ),
        None => sdp,
    }
}

pub(super) async fn connect(engine: Arc<Engine<UdpLoopbackDatapath>>, ice: bool) -> Session {
    connect_with(engine, ice, None).await
}

pub(super) async fn connect_with(
    engine: Arc<Engine<UdpLoopbackDatapath>>,
    ice: bool,
    tls_id: Option<&'static str>,
) -> Session {
    let events = engine.register_client(CLIENT);
    let inbox = engine.data_event_receiver(CLIENT).expect("data queue");
    let (socket, address) = bound().await;
    let certificate = DtlsCertificate::generate().expect("certificate");
    let fingerprint = fingerprint_line(&certificate);
    let ice = ice.then_some((PEER_UFRAG, PEER_PWD));
    let answer = answer_local(
        &engine,
        with_tls_id(
            data_only_offer(address, &certificate, "actpass", ice),
            tls_id,
        ),
    )
    .await;
    if ice.is_some() {
        assert!(nominate(&socket, &answer.info, PEER_UFRAG, 100, 1).await);
    }
    let (stun_sink, stun) = flume::unbounded();
    let browser = Browser::start_with(
        socket,
        answer.info.remote_rtp,
        (
            certificate.clone(),
            &engine_fingerprint(&answer),
            DtlsRole::Server,
        ),
        super::webrtc_floor_channel::BrowserOptions {
            stun: Some(stun_sink),
            ..Default::default()
        },
    );
    connected(&browser).await;
    opened(&browser, "chat").await;
    Session {
        engine,
        events,
        stun,
        inbox,
        browser,
        address,
        fingerprint,
        certificate,
        ice,
        tls_id,
        answer,
    }
}

pub(super) fn plain_engine() -> Arc<Engine<UdpLoopbackDatapath>> {
    Arc::new(engine_with_dispatcher())
}

impl Session {
    pub(super) fn offer(&self, direction: &str) -> String {
        with_tls_id(
            session_offer(self.address, &self.fingerprint, self.ice, direction),
            self.tls_id,
        )
    }

    pub(super) async fn phone_offer(&self, call_id: &str, direction: &str) -> CmdResult {
        self.phone_offer_with(call_id, self.offer(direction), Some(association()))
            .await
    }

    pub(super) async fn phone_offer_profiled(
        &self,
        call_id: &str,
        sdp: String,
        profile: ProfileFlags,
    ) -> CmdResult {
        self.engine
            .handle(
                CLIENT,
                Command::Offer {
                    call_id: call_id.into(),
                    from_tag: "app".into(),
                    sdp,
                    profile,
                    association: Some(association()),
                },
            )
            .await
    }

    pub(super) async fn phone_offer_with(
        &self,
        call_id: &str,
        sdp: String,
        association: Option<Association>,
    ) -> CmdResult {
        self.engine
            .handle(
                CLIENT,
                Command::Offer {
                    call_id: call_id.into(),
                    from_tag: "app".into(),
                    sdp,
                    profile: desk_profile(),
                    association,
                },
            )
            .await
    }

    pub(super) async fn desk_answer(&self, call_id: &str, desk: SocketAddr) -> CmdResult {
        self.desk_answer_with(call_id, sdp_for(desk, true)).await
    }

    pub(super) async fn desk_answer_with(&self, call_id: &str, sdp: String) -> CmdResult {
        self.engine
            .handle(
                CLIENT,
                Command::Answer {
                    call_id: call_id.into(),
                    from_tag: "app".into(),
                    to_tag: DESK.into(),
                    sdp,
                    profile: ProfileFlags::default(),
                    association: Some(association()),
                },
            )
            .await
    }

    /// The app calls the desk: the session re-offer, the far offer it becomes, the desk's answer.
    /// Returns the session answer and where the engine takes the desk's media.
    pub(super) async fn call_out(&self, call_id: &str, desk: SocketAddr) -> (String, SocketAddr) {
        let far_offer = ok_sdp_text(&self.phone_offer(call_id, "sendrecv").await);
        let engine_far = sdp::parse(&far_offer).expect("far offer").remote_rtp;
        let answered = self.desk_answer(call_id, desk).await;
        (ok_sdp_text(&answered), engine_far)
    }

    /// The engine's own address for the association, where the app's media goes.
    pub(super) fn engine_media(&self) -> SocketAddr {
        self.answer.info.remote_rtp
    }
}

/// Both directions of the audio of a connected phone call: the app's packet reaches the desk in the
/// clear and the desk's reaches the app, which unprotects it with its own context.
pub(super) async fn media_both_ways(
    session: &Session,
    desk: &UdpSocket,
    engine_far: SocketAddr,
    ssrc: u32,
) {
    let mut buffer = [0u8; 2048];
    let mut heard_at_desk = false;
    for sequence in 0..10u16 {
        session
            .browser
            .order(super::webrtc_floor_channel::Order::Media(rtp_packet(
                ssrc,
                sequence,
                PAYLOAD_TYPE,
                0x55,
            )));
        if let Ok(Ok((length, _))) =
            timeout(Duration::from_millis(100), desk.recv_from(&mut buffer)).await
        {
            assert_eq!(buffer[1] & 0x7F, PAYLOAD_TYPE);
            assert_eq!(length, 12 + 160);
            assert_eq!(buffer[12], 0x55, "the payload the app sent");
            heard_at_desk = true;
            break;
        }
    }
    assert!(heard_at_desk, "the app's audio reached the desk");
    let mut heard_at_app = None;
    for sequence in 0..10u16 {
        desk.send_to(
            &rtp_packet(0xDE5C, sequence, PAYLOAD_TYPE, 0x33),
            engine_far,
        )
        .await
        .expect("desk send");
        if let Some(packet) = session
            .browser
            .receive_media(Duration::from_millis(100))
            .await
        {
            heard_at_app = Some(packet);
            break;
        }
    }
    let packet = heard_at_app.expect("the desk's audio reached the app");
    assert_eq!(packet[1] & 0x7F, PAYLOAD_TYPE);
    assert_eq!(packet.len(), 12 + 160);
    assert_eq!(packet[12], 0x33, "the payload the desk sent");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_app_calls_out_over_its_data_only_association_and_the_channels_keep_working() {
    let session = connect(plain_engine(), false).await;
    chat_both_ways(&session.engine, &session.browser, &session.inbox, "before").await;
    let (desk, desk_address) = phone().await;
    let dtls_before = session.engine.dtls_bridge().session_count();
    assert_eq!(dtls_before, 1);

    let (answer, engine_far) = session.call_out(PHONE, desk_address).await;

    // The session answer keeps the order the app offered: the data channel, then the audio.
    let lines: Vec<&str> = answer.split("\r\n").collect();
    let application = lines
        .iter()
        .position(|line| line.starts_with("m=application"))
        .expect("the data channel section");
    let audio = lines
        .iter()
        .position(|line| line.starts_with("m=audio"))
        .expect("the audio section");
    assert!(application < audio, "{answer}");
    let engine_port = session.engine_media().port();
    assert_eq!(
        lines[application],
        format!("m=application {engine_port} UDP/DTLS/SCTP webrtc-datachannel"),
        "{answer}"
    );
    assert_eq!(
        lines[audio],
        format!("m=audio {engine_port} UDP/TLS/RTP/SAVPF 0"),
        "one transport: the audio shares the association's port"
    );
    assert!(lines.contains(&"a=group:BUNDLE 0 1"), "{answer}");
    assert!(lines[application..audio].contains(&"a=mid:0"), "{answer}");
    assert!(lines[audio..].contains(&"a=mid:1"), "{answer}");
    assert!(lines[audio..].contains(&"a=rtcp-mux"), "{answer}");
    assert!(lines[audio..].contains(&"a=rtpmap:0 PCMU/8000"), "{answer}");
    assert!(
        lines[application..audio].contains(&"a=sctp-port:5000"),
        "{answer}"
    );
    // One handshake, one association: the same fingerprint and role in both sections.
    let fingerprint = lines
        .iter()
        .find(|line| line.starts_with("a=fingerprint:"))
        .expect("the engine's fingerprint");
    assert_eq!(
        lines.iter().filter(|line| *line == fingerprint).count(),
        2,
        "{answer}"
    );
    assert_eq!(
        lines
            .iter()
            .filter(|line| **line == "a=setup:active")
            .count(),
        2
    );

    media_both_ways(&session, &desk, engine_far, 0xA11C).await;
    // The channels carried on beside the audio.
    chat_both_ways(&session.engine, &session.browser, &session.inbox, "during").await;
    assert_eq!(
        session.engine.dtls_bridge().session_count(),
        dtls_before,
        "no second handshake, no second association"
    );
    assert_eq!(session.engine.calls.len(), 2);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audio_added_to_an_association_that_negotiated_a_tls_id_keeps_it() {
    // RFC 8842 §5.5: the app's session re-offer repeats the association's fingerprint, role and
    // `a=tls-id`, so the phone call rides the association the data-only call runs: no second
    // handshake, audio both ways, and the channels go on.
    let session = connect_with(plain_engine(), false, Some("0123456789abcdefghij")).await;
    assert!(
        session.answer.info.tls_id.is_some(),
        "the engine answered the app's tls-id with its own"
    );
    let (desk, desk_address) = phone().await;
    assert_eq!(session.engine.dtls_bridge().session_count(), 1);
    let (_, engine_far) = session.call_out(PHONE, desk_address).await;
    media_both_ways(&session, &desk, engine_far, 0xA11D).await;
    chat_both_ways(&session.engine, &session.browser, &session.inbox, "after").await;
    assert_eq!(
        session.engine.dtls_bridge().session_count(),
        1,
        "the association is kept, not handshaken again"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_association_that_names_no_call_of_this_controller_is_refused_and_allocates_nothing() {
    let session = connect(plain_engine(), false).await;
    let calls = session.engine.calls.len();
    let before = session.engine.endpoint_calls.len();
    // A call-id that does not exist.
    let unknown = session
        .phone_offer_with(
            PHONE,
            session.offer("sendrecv"),
            Some(Association {
                call_id: "no-such-call".into(),
                ..association()
            }),
        )
        .await;
    assert!(
        error_reason(&unknown).contains("association-not-found"),
        "{unknown:?}"
    );
    // The right call, another from-tag.
    let wrong_tag = session
        .phone_offer_with(
            PHONE,
            session.offer("sendrecv"),
            Some(Association {
                from_tag: "someone-else".into(),
                ..association()
            }),
        )
        .await;
    assert!(
        error_reason(&wrong_tag).contains("association-not-found"),
        "{wrong_tag:?}"
    );
    // Another controller: the call is unknown to it, exactly as for every verb.
    let other = ClientId(2);
    let _other_events = session.engine.register_client(other);
    let stranger = session
        .engine
        .handle(
            other,
            Command::Offer {
                call_id: "stranger-call".into(),
                from_tag: "app".into(),
                sdp: session.offer("sendrecv"),
                profile: desk_profile(),
                association: Some(association()),
            },
        )
        .await;
    assert!(
        error_reason(&stranger).contains("association-not-found"),
        "{stranger:?}"
    );
    assert_eq!(session.engine.calls.len(), calls);
    assert_eq!(session.engine.endpoint_calls.len(), before);
    assert!(session.engine.association_registries_are_empty());
    chat_both_ways(
        &session.engine,
        &session.browser,
        &session.inbox,
        "still up",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_association_on_a_call_that_is_not_data_only_is_refused_by_name() {
    let session = connect(plain_engine(), false).await;
    let (desk, desk_address) = phone().await;
    let (_second, second_address) = phone().await;
    let ordinary = session
        .engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: "ordinary".into(),
                from_tag: "caller".into(),
                sdp: sdp_for(desk_address, true),
                profile: ProfileFlags::default(),
                association: None,
            },
        )
        .await;
    assert!(matches!(ordinary, CmdResult::Ok { .. }), "{ordinary:?}");
    let _ = (desk, second_address);
    let refused = session
        .phone_offer_with(
            PHONE,
            session.offer("sendrecv"),
            Some(Association {
                call_id: "ordinary".into(),
                from_tag: "caller".into(),
                side: AssociationSide::Near,
            }),
        )
        .await;
    assert!(
        error_reason(&refused).contains("association-not-data-only"),
        "{refused:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_association_whose_handshake_negotiated_no_use_srtp_refuses_audio_by_name() {
    let engine = plain_engine();
    let _events = engine.register_client(CLIENT);
    let (socket, address) = bound().await;
    let certificate = DtlsCertificate::generate().expect("certificate");
    let fingerprint = fingerprint_line(&certificate);
    let answer = answer_local(
        &engine,
        data_only_offer(address, &certificate, "active", None),
    )
    .await;
    let browser = Browser::start_with(
        socket,
        answer.info.remote_rtp,
        (certificate, &engine_fingerprint(&answer), DtlsRole::Client),
        super::webrtc_floor_channel::BrowserOptions {
            keyless: true,
            ..Default::default()
        },
    );
    connected(&browser).await;
    assert!(!browser.is_keyed(), "the peer negotiated no SRTP keys");
    let endpoint = near_endpoint(&engine);
    assert_eq!(
        engine.dtls_bridge().association_keying(endpoint),
        Some(crate::dtls_bridge::AssociationKeying::Unkeyed)
    );
    let calls = engine.calls.len();
    let refused = engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: PHONE.into(),
                from_tag: "app".into(),
                sdp: session_offer(address, &fingerprint, None, "sendrecv")
                    .replace("a=setup:actpass", "a=setup:active"),
                profile: desk_profile(),
                association: Some(association()),
            },
        )
        .await;
    let reason = error_reason(&refused);
    assert!(reason.contains("dtls-association-unkeyed"), "{reason}");
    assert!(
        reason.contains("offer: dtls-association-unkeyed:"),
        "the token is a prefix a controller can relay verbatim: {reason}"
    );
    assert_eq!(engine.calls.len(), calls, "nothing was allocated");
    assert!(engine.association_registries_are_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_phone_call_on_a_busy_association_is_refused_and_the_first_is_untouched() {
    let session = connect(plain_engine(), false).await;
    let (desk, desk_address) = phone().await;
    let (_, engine_far) = session.call_out(PHONE, desk_address).await;
    let calls = session.engine.calls.len();

    let busy = session
        .phone_offer_with(
            "second-phone",
            session.offer("sendrecv"),
            Some(association()),
        )
        .await;
    assert!(error_reason(&busy).contains("association-busy"), "{busy:?}");
    assert_eq!(session.engine.calls.len(), calls);
    // The first call's audio carries on.
    media_both_ways(&session, &desk, engine_far, 0xB0B).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_offer_before_the_first_is_answered_is_refused_as_a_pending_offer() {
    let session = connect(plain_engine(), false).await;
    let (_desk, desk_address) = phone().await;
    let far_offer = session.phone_offer(PHONE, "sendrecv").await;
    assert!(matches!(far_offer, CmdResult::Ok { .. }), "{far_offer:?}");
    let again = session.phone_offer(PHONE, "sendrecv").await;
    assert!(
        error_reason(&again).contains("association-offer-pending"),
        "{again:?}"
    );
    // The data-only call's own re-offer is the same session's offer: also pending.
    let reoffered = session
        .engine
        .handle(
            CLIENT,
            Command::Reoffer {
                call_id: CALL.into(),
                from_tag: LEG.into(),
                sdp: session.offer("sendrecv"),
                profile: ProfileFlags::default(),
            },
        )
        .await;
    assert!(
        error_reason(&reoffered).contains("association-offer-pending"),
        "{reoffered:?}"
    );
    let answered = session.desk_answer(PHONE, desk_address).await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_offer_with_another_dtls_identity_or_no_audio_is_refused_by_name() {
    let session = connect(plain_engine(), false).await;
    let other = DtlsCertificate::generate().expect("certificate");
    let changed = session
        .phone_offer_with(
            PHONE,
            session_offer(
                session.address,
                &fingerprint_line(&other),
                session.ice,
                "sendrecv",
            ),
            Some(association()),
        )
        .await;
    assert!(
        error_reason(&changed).contains("association-dtls-changed"),
        "{changed:?}"
    );
    let data_only = data_only_offer(
        session.address,
        &DtlsCertificate::generate().expect("certificate"),
        "actpass",
        None,
    );
    let no_audio = session
        .phone_offer_with(PHONE, data_only, Some(association()))
        .await;
    assert!(
        error_reason(&no_audio).contains("association-sdp-invalid"),
        "{no_audio:?}"
    );
    assert!(session.engine.association_registries_are_empty());
    assert_eq!(session.engine.calls.len(), 1);
}

impl Session {
    pub(super) async fn delete_phone(&self, call_id: &str) {
        let deleted = self
            .engine
            .handle(
                CLIENT,
                Command::Delete {
                    call_id: call_id.into(),
                    from_tag: "app".into(),
                    to_tag: None,
                },
            )
            .await;
        assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");
    }

    /// The engine's media actor owns the association's endpoint: a phone call is riding it.
    pub(super) fn phone_rides(&self) -> bool {
        self.engine.media().owns(near_endpoint(&self.engine))
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ending_the_phone_call_frees_its_audio_and_the_next_call_recycles_the_mline() {
    let session = connect(plain_engine(), false).await;
    let (desk, desk_address) = phone().await;
    let (first_answer, engine_far) = session.call_out(PHONE, desk_address).await;
    media_both_ways(&session, &desk, engine_far, 0xA11C).await;
    assert!(session.phone_rides());

    session.delete_phone(PHONE).await;

    // The phone call is gone, the data-only call and its channels are not.
    assert!(!session.phone_rides(), "the audio's actor is gone");
    assert_eq!(session.engine.calls.len(), 1);
    assert!(session.engine.calls.contains_key(CALL));
    chat_both_ways(
        &session.engine,
        &session.browser,
        &session.inbox,
        "after the call",
    )
    .await;
    // Audio the app still sends reaches nobody.
    let mut buffer = [0u8; 2048];
    session
        .browser
        .order(super::webrtc_floor_channel::Order::Media(rtp_packet(
            7,
            99,
            PAYLOAD_TYPE,
            0x11,
        )));
    assert!(
        timeout(QUIET, desk.recv_from(&mut buffer)).await.is_err(),
        "nothing is relayed after the call"
    );

    // The next call recycles the m-line: the same mid, the same port, the same transport.
    let (desk_two, desk_two_address) = phone().await;
    let (second_answer, engine_far_two) = session.call_out("phone-two", desk_two_address).await;
    let audio_of = |answer: &str| -> Vec<String> {
        let lines: Vec<&str> = answer.split("\r\n").collect();
        let start = lines
            .iter()
            .position(|line| line.starts_with("m=audio"))
            .expect("audio");
        lines[start..]
            .iter()
            .take_while(|line| !line.is_empty())
            .filter(|line| line.starts_with("m=audio") || line.starts_with("a=mid:"))
            .map(|line| (*line).to_string())
            .collect()
    };
    assert_eq!(audio_of(&first_answer), audio_of(&second_answer));
    media_both_ways(&session, &desk_two, engine_far_two, 0xB22D).await;
    chat_both_ways(
        &session.engine,
        &session.browser,
        &session.inbox,
        "second call",
    )
    .await;
    assert_eq!(session.engine.dtls_bridge().session_count(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_inactive_reoffer_after_the_phone_call_is_answered_inactive_on_the_freed_mline() {
    let session = connect(plain_engine(), false).await;
    let (_desk, desk_address) = phone().await;
    let (_, _) = session.call_out(PHONE, desk_address).await;
    session.delete_phone(PHONE).await;
    let calls = session.engine.calls.len();

    // The app ends the call and then re-offers the session with the audio inactive, to the data-only
    // call's own key, as it has no phone call to name any more.
    let reoffered = session
        .engine
        .handle(
            CLIENT,
            Command::Reoffer {
                call_id: CALL.into(),
                from_tag: LEG.into(),
                sdp: session.offer("inactive"),
                profile: ProfileFlags::default(),
            },
        )
        .await;
    let answer = ok_sdp_text(&reoffered);
    let lines: Vec<&str> = answer.split("\r\n").collect();
    let port = session.engine_media().port();
    let application = lines
        .iter()
        .position(|line| line.starts_with("m=application"))
        .expect("the data channel section");
    let audio = lines
        .iter()
        .position(|line| line.starts_with("m=audio"))
        .expect("the audio section");
    assert!(application < audio, "{answer}");
    assert_eq!(
        lines[application],
        format!("m=application {port} UDP/DTLS/SCTP webrtc-datachannel"),
        "the data channel section is answered unchanged: {answer}"
    );
    assert!(lines.contains(&"a=group:BUNDLE 0 1"), "{answer}");
    assert!(
        lines[audio].starts_with(&format!("m=audio {port} UDP/TLS/RTP/SAVPF ")),
        "the port is the association's: {answer}"
    );
    assert!(lines[audio..].contains(&"a=mid:1"), "{answer}");
    assert!(lines[audio..].contains(&"a=inactive"), "{answer}");
    assert_eq!(
        session.engine.calls.len(),
        calls,
        "no call, no pipeline behind it"
    );
    assert!(!session.phone_rides());
    chat_both_ways(
        &session.engine,
        &session.browser,
        &session.inbox,
        "after the close",
    )
    .await;

    // And the next call recycles that m-line.
    let (desk_two, desk_two_address) = phone().await;
    let (_, engine_far) = session.call_out("phone-two", desk_two_address).await;
    media_both_ways(&session, &desk_two, engine_far, 0xC33E).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_active_reoffer_that_adds_audio_with_no_phone_call_is_refused_by_name() {
    let session = connect(plain_engine(), false).await;
    let reoffered = session
        .engine
        .handle(
            CLIENT,
            Command::Reoffer {
                call_id: CALL.into(),
                from_tag: LEG.into(),
                sdp: session.offer("sendrecv"),
                profile: ProfileFlags::default(),
            },
        )
        .await;
    assert!(
        error_reason(&reoffered).contains("data-only-audio-needs-association"),
        "{reoffered:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_the_data_only_call_ends_the_phone_call_and_closes_every_channel() {
    let mut session = connect(plain_engine(), false).await;
    let (desk, desk_address) = phone().await;
    let (_, engine_far) = session.call_out(PHONE, desk_address).await;
    media_both_ways(&session, &desk, engine_far, 0xA11C).await;
    let endpoint = near_endpoint(&session.engine);

    let deleted = session
        .engine
        .handle(
            CLIENT,
            Command::Delete {
                call_id: CALL.into(),
                from_tag: LEG.into(),
                to_tag: None,
            },
        )
        .await;
    assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");

    // Every channel closes, and the phone call's media ends with its transport.
    loop {
        if let ControlEvent::DataChannelClosed { reason, .. } =
            super::webrtc_data_channels::next_data(&session.inbox).await
        {
            assert_eq!(
                reason,
                siphon_rtp_proto::DataChannelCloseReason::AssociationLost
            );
            break;
        }
    }
    let mut ended = None;
    while let Ok(event) = session.events.try_recv() {
        if let ControlEvent::CallSummary {
            call_id, reason, ..
        } = event
        {
            if call_id == PHONE {
                ended = Some(reason);
            }
        }
    }
    assert_eq!(ended.as_deref(), Some("association_lost"));
    assert!(session.engine.calls.is_empty(), "both calls are gone");
    assert!(session.engine.endpoint_calls.is_empty());
    assert!(!session.engine.media().owns(endpoint));
    assert_eq!(session.engine.dtls_bridge().session_count(), 0);
    assert_eq!(session.engine.dtls_bridge().floor_channel_count(), 0);
    assert!(session.engine.association_registries_are_empty());
    assert_eq!(session.engine.client_call_count(CLIENT), 0);
    // Deleting the phone call afterwards names an unknown call, as for any ended call.
    let late = session
        .engine
        .handle(
            CLIENT,
            Command::Delete {
                call_id: PHONE.into(),
                from_tag: "app".into(),
                to_tag: None,
            },
        )
        .await;
    assert!(error_reason(&late).contains("unknown call"), "{late:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn registries_drain_after_many_calls_on_one_association() {
    let session = connect(plain_engine(), false).await;
    let dtls_before = session.engine.dtls_bridge().session_count();
    for round in 0..5u32 {
        let (desk, desk_address) = phone().await;
        let call_id = format!("phone-{round}");
        let (_, engine_far) = session.call_out(&call_id, desk_address).await;
        media_both_ways(&session, &desk, engine_far, 0x1000 + round).await;
        session.delete_phone(&call_id).await;
        assert_eq!(session.engine.calls.len(), 1);
        assert!(!session.phone_rides());
    }
    assert_eq!(session.engine.dtls_bridge().session_count(), dtls_before);
    assert_eq!(
        session.engine.endpoint_calls.len(),
        1,
        "only the association's own"
    );
    assert_eq!(session.engine.associations_in_flight(), 0);
    chat_both_ways(
        &session.engine,
        &session.browser,
        &session.inbox,
        "after five",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_apps_hold_is_honoured_on_the_phone_calls_far_leg_and_in_the_answer() {
    let session = connect(plain_engine(), false).await;
    let (desk, desk_address) = phone().await;
    let (_, engine_far) = session.call_out(PHONE, desk_address).await;

    // The app puts the call on hold: a re-offer of the session, the same association.
    let far_reoffer = ok_sdp_text(&session.phone_offer(PHONE, "sendonly").await);
    assert!(far_reoffer.contains("a=sendonly"), "{far_reoffer}");
    assert!(
        !far_reoffer.contains("m=application"),
        "the desk never sees the channel: {far_reoffer}"
    );
    let answered = session
        .desk_answer_with(
            PHONE,
            sdp_for(desk_address, true).replace("a=rtcp-mux\r\n", "a=rtcp-mux\r\na=recvonly\r\n"),
        )
        .await;
    let answer = ok_sdp_text(&answered);
    let lines: Vec<&str> = answer.split("\r\n").collect();
    let audio = lines
        .iter()
        .position(|line| line.starts_with("m=audio"))
        .expect("audio");
    assert!(lines[audio..].contains(&"a=recvonly"), "{answer}");
    assert!(
        lines
            .iter()
            .position(|line| line.starts_with("m=application"))
            < Some(audio),
        "{answer}"
    );
    chat_both_ways(&session.engine, &session.browser, &session.inbox, "on hold").await;

    // Resumed: media flows again both ways.
    let resumed = ok_sdp_text(&session.phone_offer(PHONE, "sendrecv").await);
    assert!(!resumed.contains("a=sendonly"), "{resumed}");
    let answered = session.desk_answer(PHONE, desk_address).await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
    media_both_ways(&session, &desk, engine_far, 0xD44F).await;
}

/// The ICE credentials of the section of `answer` that starts with `prefix`.
pub(super) fn credentials_of(answer: &str, prefix: &str) -> (String, String) {
    let lines: Vec<&str> = answer.split("\r\n").collect();
    let start = lines
        .iter()
        .position(|line| line.starts_with(prefix))
        .expect("section");
    let value = |name: &str| {
        lines[start..]
            .iter()
            .take_while(|line| !line.is_empty())
            .skip(1)
            .take_while(|line| !line.starts_with("m="))
            .find_map(|line| line.strip_prefix(name))
            .expect("attribute")
            .to_string()
    };
    (value("a=ice-ufrag:"), value("a=ice-pwd:"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_session_answer_carries_one_set_of_ice_credentials_in_both_sections() {
    let session = connect(plain_engine(), true).await;
    let (_desk, desk_address) = phone().await;
    let (answer, _) = session.call_out(PHONE, desk_address).await;
    let application = credentials_of(&answer, "m=application");
    let audio = credentials_of(&answer, "m=audio");
    assert_eq!(
        application, audio,
        "one ICE session, one transport (RFC 8843 §7.3)"
    );
    assert_eq!(
        Some(application.0.as_str()),
        session.answer.info.ice_ufrag.as_deref(),
        "the credentials the data-only call answered with, not new ones"
    );
    assert!(answer.contains("a=ice-lite"), "{answer}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ice_restart_in_the_session_re_offer_keeps_the_audio_and_the_association() {
    let session = connect(plain_engine(), true).await;
    let (desk, desk_address) = phone().await;
    let (first, engine_far) = session.call_out(PHONE, desk_address).await;
    media_both_ways(&session, &desk, engine_far, 0xA11C).await;
    let before = credentials_of(&first, "m=audio");

    // RFC 8445 §9: the app restarts ICE with the phone call up, keeping its DTLS identity.
    let restarted_offer = session_offer(
        session.address,
        &session.fingerprint,
        Some((RESTARTED_UFRAG, RESTARTED_PWD)),
        "sendrecv",
    );
    let far_reoffer = session
        .phone_offer_with(PHONE, restarted_offer, Some(association()))
        .await;
    assert!(
        matches!(far_reoffer, CmdResult::Ok { .. }),
        "{far_reoffer:?}"
    );
    let answer = ok_sdp_text(&session.desk_answer(PHONE, desk_address).await);
    let after = credentials_of(&answer, "m=audio");
    assert_ne!(
        after, before,
        "a restart is answered with fresh local credentials"
    );
    assert_eq!(credentials_of(&answer, "m=application"), after);
    let info = sdp::parse(
        &sdp::split_session_offer(&answer)
            .expect("a session")
            .audio_only,
    )
    .expect("the audio section");
    // The old credentials no longer authenticate the peer's checks, the new ones do.
    assert!(
        !nominate_via(
            &session.browser,
            &session.stun,
            &session.answer.info,
            PEER_UFRAG,
            (300, 2)
        )
        .await,
        "a check under the previous session is refused"
    );
    assert!(
        nominate_via(
            &session.browser,
            &session.stun,
            &info,
            RESTARTED_UFRAG,
            (300, 3)
        )
        .await
    );

    // The audio and the channels carried on, on the one association.
    media_both_ways(&session, &desk, engine_far, 0xA11D).await;
    chat_both_ways(
        &session.engine,
        &session.browser,
        &session.inbox,
        "after restart",
    )
    .await;
    assert_eq!(session.engine.dtls_bridge().session_count(), 1);
    assert!(
        timeout(QUIET, session.inbox.recv()).await.is_err(),
        "no channel closed across the restart"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_renomination_moves_the_audio_to_the_new_pair_and_a_stranger_is_dropped() {
    let session = connect(plain_engine(), true).await;
    let (desk, desk_address) = phone().await;
    let (_, engine_far) = session.call_out(PHONE, desk_address).await;
    media_both_ways(&session, &desk, engine_far, 0xA11C).await;
    let engine_port = session.engine_media();

    // RTPbleed: a source no check validated cannot inject audio into the call, nor steal it.
    let (stranger, _) = bound().await;
    let forged = session
        .browser
        .protect_rtp(&rtp_packet(0xBAD, 5, PAYLOAD_TYPE, 0x66))
        .expect("protected");
    stranger.send_to(&forged, engine_port).await.expect("send");
    let mut buffer = [0u8; 2048];
    assert!(
        timeout(QUIET, desk.recv_from(&mut buffer)).await.is_err(),
        "a stranger's packet is not relayed to the desk"
    );
    desk.send_to(&rtp_packet(0xDE5C, 50, PAYLOAD_TYPE, 0x33), engine_far)
        .await
        .expect("desk send");
    let mut heard = [0u8; 2048];
    assert!(
        timeout(QUIET, stranger.recv_from(&mut heard))
            .await
            .is_err(),
        "and the desk's audio does not go to it"
    );

    // The app renominates another of its signalled candidates (the renomination ice-option, RFC
    // 8445 §8.1.1) and sends from there (docs/security-and-nat.md §4 layer 4, "a later nomination").
    let (moved, moved_address) = bound().await;
    session.engine.datapath().set_ice_remote_candidates(
        near_endpoint(&session.engine),
        vec![session.address, moved_address],
    );
    let check = check_for(&session.answer.info, PEER_UFRAG, 500, 9);
    moved.send_to(&check, engine_port).await.expect("check");
    let mut response = [0u8; 2048];
    let (length, _) = timeout(Duration::from_secs(2), moved.recv_from(&mut response))
        .await
        .expect("a response")
        .expect("recv");
    assert!(siphon_rtp_stun::parse(&response[..length])
        .is_ok_and(|message| message.message_type == siphon_rtp_stun::BINDING_SUCCESS));
    assert_eq!(
        session
            .engine
            .datapath()
            .ice_validated_source(near_endpoint(&session.engine)),
        Some(session.address),
        "a nomination alone moves nothing"
    );
    // The app's audio from the new pair, which the association's key authenticates, commits the move
    // once the engine has checked it (the leg is keyed: the datapath only copies it as a probe).
    let wire = session
        .browser
        .protect_rtp(&rtp_packet(0xA11C, 150, PAYLOAD_TYPE, 0x70))
        .expect("protected");
    moved.send_to(&wire, engine_port).await.expect("send");
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(
        session
            .engine
            .datapath()
            .ice_validated_source(near_endpoint(&session.engine)),
        Some(session.address),
        "the probe waits for the engine"
    );
    session.engine.drive_ice_agents(0).await;
    assert_eq!(
        session
            .engine
            .datapath()
            .ice_validated_source(near_endpoint(&session.engine)),
        Some(moved_address),
        "the move commits once the association's key authenticated the probe"
    );

    // The desk's audio now goes to the new pair, and the app unprotects it with its own context.
    let mut arrived = None;
    for sequence in 0..20u16 {
        desk.send_to(
            &rtp_packet(0xDE5C, 100 + sequence, PAYLOAD_TYPE, 0x44),
            engine_far,
        )
        .await
        .expect("desk send");
        if let Ok(Ok((length, _))) =
            timeout(Duration::from_millis(100), moved.recv_from(&mut response)).await
        {
            if response[0] >= 128 {
                arrived = session.browser.unprotect_rtp(&response[..length]);
                if arrived.is_some() {
                    break;
                }
            }
        }
    }
    let packet = arrived.expect("the desk's audio reaches the renominated pair");
    assert_eq!(packet[12], 0x44);
    // What the app sends from the new pair reaches the desk; what comes from the old one no longer
    // does (the layer-4 gate admits only the nominated pair).
    let mut reached = false;
    for sequence in 0..20u16 {
        let wire = session
            .browser
            .protect_rtp(&rtp_packet(0xA11C, 200 + sequence, PAYLOAD_TYPE, 0x77))
            .expect("protected");
        moved.send_to(&wire, engine_port).await.expect("send");
        if timeout(Duration::from_millis(100), desk.recv_from(&mut buffer))
            .await
            .is_ok_and(|received| received.is_ok())
        {
            reached = buffer[12] == 0x77;
            if reached {
                break;
            }
        }
    }
    assert!(reached, "the new pair's audio reaches the desk");
    session
        .browser
        .order(super::webrtc_floor_channel::Order::Media(rtp_packet(
            0xA11C,
            300,
            PAYLOAD_TYPE,
            0x88,
        )));
    assert!(
        timeout(QUIET, desk.recv_from(&mut buffer)).await.is_err() || buffer[12] != 0x88,
        "the old pair's audio is dropped"
    );
}

/// A session on an engine that runs the full RFC 8445 agent: the peer runs one too, over its socket.
pub(super) async fn connect_full() -> Session {
    use super::full_ice_roles::browser_agent;
    let engine = full_agent_engine();
    let events = engine.register_client(CLIENT);
    let inbox = engine.data_event_receiver(CLIENT).expect("data queue");
    let (socket, address) = bound().await;
    let certificate = DtlsCertificate::generate().expect("certificate");
    let fingerprint = fingerprint_line(&certificate);
    let ice = Some((PEER_UFRAG, PEER_PWD));
    let answer = answer_local(
        &engine,
        data_only_offer(address, &certificate, "actpass", ice),
    )
    .await;
    let (stun_sink, stun) = flume::unbounded();
    let browser = Browser::start_with(
        socket,
        answer.info.remote_rtp,
        (
            certificate.clone(),
            &engine_fingerprint(&answer),
            DtlsRole::Server,
        ),
        super::webrtc_floor_channel::BrowserOptions {
            stun: Some(stun_sink),
            ..Default::default()
        },
    );
    let mut agent = browser_agent(&answer.info, address, (PEER_UFRAG, PEER_PWD), true);
    let endpoint = near_endpoint(&engine);
    assert!(
        run_over_browser(&engine, &mut agent, &browser, &stun, address, endpoint).await,
        "both agents select a pair"
    );
    connected(&browser).await;
    opened(&browser, "chat").await;
    Session {
        engine,
        events,
        stun,
        inbox,
        browser,
        address,
        fingerprint,
        certificate,
        ice,
        tls_id: None,
        answer,
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn under_the_full_agent_the_call_runs_and_an_ice_restart_keeps_audio_and_association() {
    use super::full_ice_roles::browser_agent;
    let session = connect_full().await;
    let (desk, desk_address) = phone().await;
    let (answer, engine_far) = session.call_out(PHONE, desk_address).await;
    assert!(
        !answer.contains("a=ice-lite"),
        "a full agent never advertises lite (RFC 8445 §5.1.1): {answer}"
    );
    media_both_ways(&session, &desk, engine_far, 0xA11C).await;
    chat_both_ways(&session.engine, &session.browser, &session.inbox, "before").await;

    let restarted_offer = session_offer(
        session.address,
        &session.fingerprint,
        Some((RESTARTED_UFRAG, RESTARTED_PWD)),
        "sendrecv",
    );
    let far_reoffer = session
        .phone_offer_with(PHONE, restarted_offer, Some(association()))
        .await;
    assert!(
        matches!(far_reoffer, CmdResult::Ok { .. }),
        "{far_reoffer:?}"
    );
    let restarted = ok_sdp_text(&session.desk_answer(PHONE, desk_address).await);
    assert_ne!(
        credentials_of(&restarted, "m=audio"),
        credentials_of(&answer, "m=audio")
    );
    let info = sdp::parse(
        &sdp::split_session_offer(&restarted)
            .expect("session")
            .audio_only,
    )
    .expect("audio");
    let mut agent = browser_agent(
        &info,
        session.address,
        (RESTARTED_UFRAG, RESTARTED_PWD),
        true,
    );
    assert!(
        run_over_browser(
            &session.engine,
            &mut agent,
            &session.browser,
            &session.stun,
            session.address,
            near_endpoint(&session.engine),
        )
        .await,
        "the new session selects a pair"
    );
    media_both_ways(&session, &desk, engine_far, 0xA11D).await;
    chat_both_ways(&session.engine, &session.browser, &session.inbox, "after").await;
    assert_eq!(session.engine.dtls_bridge().session_count(), 1);
    session.delete_phone(PHONE).await;
    chat_both_ways(
        &session.engine,
        &session.browser,
        &session.inbox,
        "after the call",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_desk_phone_is_keyed_apart_from_the_apps_association() {
    use super::dtls_sdes_transcrypt::DeskPhone;
    use siphon_rtp_srtp::sdes::{CryptoAttribute, CryptoSuite};
    let session = connect(plain_engine(), false).await;
    let (desk, desk_address) = phone().await;
    let desk_key =
        CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("the desk's key");
    let offered = session
        .engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: PHONE.into(),
                from_tag: "app".into(),
                sdp: session.offer("sendrecv"),
                profile: ProfileFlags {
                    transport_protocol: Some("RTP/SAVP".into()),
                    ice: Some("remove".into()),
                    ..Default::default()
                },
                association: Some(association()),
            },
        )
        .await;
    let far_offer = sdp::parse(&ok_sdp_text(&offered)).expect("the offer toward the desk");
    assert!(
        far_offer.secure && !far_offer.dtls,
        "SDES toward the desk: {far_offer:?}"
    );
    let engine_far = far_offer.remote_rtp;
    let key_toward_desk = *far_offer
        .crypto
        .first()
        .expect("the engine's key toward the desk");
    let desk_sdp = format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/SAVP 0\r\na=rtpmap:0 PCMU/8000\r\na=rtcp-mux\r\na={crypto}\r\n",
        ip = desk_address.ip(),
        port = desk_address.port(),
        crypto = desk_key.to_attribute_value(),
    );
    let answered = session.desk_answer_with(PHONE, desk_sdp).await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
    assert_eq!(
        session.engine.calls.get(PHONE).map(|call| call.pipeline),
        Some(PipelineKind::DtlsOffererTranscryptMedia)
    );
    let mut desk_phone = DeskPhone::new(&desk_key, &key_toward_desk);

    // The app's SRTP, under its association's keys, reaches the desk under the desk's own.
    let mut buffer = [0u8; 2048];
    let mut opened = None;
    for sequence in 0..10u16 {
        session
            .browser
            .order(super::webrtc_floor_channel::Order::Media(rtp_packet(
                0xA11C,
                sequence,
                PAYLOAD_TYPE,
                0x55,
            )));
        if let Ok(Ok((length, _))) =
            timeout(Duration::from_millis(100), desk.recv_from(&mut buffer)).await
        {
            opened = desk_phone.open(&buffer[..length]);
            break;
        }
    }
    let clear = opened.expect("the desk opens what the engine sent it");
    assert_eq!(clear[12], 0x55);
    // And the desk's, under its keys, reaches the app under the association's.
    let mut heard = None;
    for sequence in 0..10u16 {
        let sealed = desk_phone.seal(&rtp_packet(0xDE5C, sequence, PAYLOAD_TYPE, 0x33));
        desk.send_to(&sealed, engine_far).await.expect("desk send");
        if let Some(packet) = session
            .browser
            .receive_media(Duration::from_millis(100))
            .await
        {
            heard = Some(packet);
            break;
        }
    }
    assert_eq!(heard.expect("the app hears the desk")[12], 0x33);
    assert_eq!(session.engine.dtls_bridge().session_count(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_phone_calls_profile_does_not_widen_the_source_gate_of_the_apps_transport() {
    let session = connect(plain_engine(), false).await;
    let (desk, desk_address) = phone().await;
    let far_offer = ok_sdp_text(&session.phone_offer(PHONE, "sendrecv").await);
    let engine_far = sdp::parse(&far_offer).expect("far offer").remote_rtp;
    // The desk's leg asks to latch to wherever its packets come from: for the desk's leg only.
    let answered = session
        .engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: PHONE.into(),
                from_tag: "app".into(),
                to_tag: DESK.into(),
                sdp: sdp_for(desk_address, true),
                profile: ProfileFlags {
                    flags: vec!["symmetric".into()],
                    ..Default::default()
                },
                association: Some(association()),
            },
        )
        .await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");

    // A host that is not the app's, holding valid SRTP, is refused on the app's transport before the
    // app has sent a packet to latch (docs/security-and-nat.md: the gate is the data-only call's,
    // not the phone call's), so it cannot take the call over.
    let stranger = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
        .await
        .expect("bind");
    let wire = session
        .browser
        .protect_rtp(&rtp_packet(0xBAD, 77, PAYLOAD_TYPE, 0x99))
        .expect("protected");
    let mut buffer = [0u8; 2048];
    for _ in 0..5 {
        stranger
            .send_to(&wire, session.engine_media())
            .await
            .expect("send");
    }
    assert!(
        timeout(QUIET, desk.recv_from(&mut buffer)).await.is_err(),
        "the gate stayed the data-only call's"
    );
    // The app is not locked out by it, and the desk's audio goes to the app, not to the stranger.
    media_both_ways(&session, &desk, engine_far, 0xA11C).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_that_names_another_association_is_refused_and_leaves_the_call_pending() {
    let session = connect(plain_engine(), false).await;
    let (_desk, desk_address) = phone().await;
    let offered = session.phone_offer(PHONE, "sendrecv").await;
    assert!(matches!(offered, CmdResult::Ok { .. }), "{offered:?}");
    let refused = session
        .engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: PHONE.into(),
                from_tag: "app".into(),
                to_tag: DESK.into(),
                sdp: sdp_for(desk_address, true),
                profile: ProfileFlags::default(),
                association: Some(Association {
                    call_id: "another-session".into(),
                    ..association()
                }),
            },
        )
        .await;
    assert!(
        error_reason(&refused).contains("association-not-found"),
        "{refused:?}"
    );
    // The right association answers it.
    let answered = session.desk_answer(PHONE, desk_address).await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_association_from_the_apps_re_offer_ends_the_phone_call_that_rode_the_old_one() {
    let mut session = connect(plain_engine(), false).await;
    let (_desk, desk_address) = phone().await;
    let _ = session.call_out(PHONE, desk_address).await;

    // The app re-offers the session with another certificate: a new association (RFC 8842 §3.1).
    let other = DtlsCertificate::generate().expect("certificate");
    let replaced = session
        .engine
        .handle(
            CLIENT,
            Command::Reoffer {
                call_id: CALL.into(),
                from_tag: LEG.into(),
                sdp: session_offer(session.address, &fingerprint_line(&other), None, "sendrecv"),
                profile: ProfileFlags::default(),
            },
        )
        .await;
    assert!(
        error_reason(&replaced).contains("association-lost"),
        "the refusal names why the audio section cannot be answered: {replaced:?}"
    );
    let mut ended = None;
    while let Ok(event) = session.events.try_recv() {
        if let ControlEvent::CallSummary {
            call_id, reason, ..
        } = event
        {
            if call_id == PHONE {
                ended = Some(reason);
            }
        }
    }
    assert_eq!(ended.as_deref(), Some("association_lost"));
    assert!(!session.engine.calls.contains_key(PHONE));
    assert_eq!(session.engine.associations_in_flight(), 0);
    assert!(!session.phone_rides());
}

/// The datapath refuses the far endpoint's redirect after the install registered its owners.
async fn failed_install_leaves_the_data_only_call_whole(sdes: bool) {
    let session = connect(plain_engine(), false).await;
    let (desk, desk_address) = phone().await;
    let endpoint = near_endpoint(&session.engine);
    let mut profile = desk_profile();
    let desk_key = siphon_rtp_srtp::sdes::CryptoAttribute::generate(
        1,
        siphon_rtp_srtp::sdes::CryptoSuite::AesCm128HmacSha1_80,
    )
    .expect("key");
    if sdes {
        profile.transport_protocol = Some("RTP/SAVP".into());
    }
    let offered = session
        .phone_offer_profiled(PHONE, session.offer("sendrecv"), profile)
        .await;
    assert!(matches!(offered, CmdResult::Ok { .. }), "{offered:?}");
    let far = session
        .engine
        .calls
        .get(PHONE)
        .expect("call")
        .far_leg()
        .rtp
        .id;
    *session.engine.redirect_fault.lock().expect("hook") = Some(far);
    let answer_sdp = if sdes {
        format!(
            "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
             m=audio {port} RTP/SAVP 0\r\na=rtpmap:0 PCMU/8000\r\na=rtcp-mux\r\na={crypto}\r\n",
            ip = desk_address.ip(),
            port = desk_address.port(),
            crypto = desk_key.to_attribute_value(),
        )
    } else {
        sdp_for(desk_address, true)
    };
    let failed = session.desk_answer_with(PHONE, answer_sdp).await;
    assert!(matches!(failed, CmdResult::Error { .. }), "{failed:?}");
    *session.engine.redirect_fault.lock().expect("hook") = None;

    // The data-only call kept its association, key and channels.
    assert_eq!(session.engine.dtls_bridge().session_count(), 1);
    assert_eq!(
        session.engine.dtls_bridge().association_keying(endpoint),
        Some(crate::dtls_bridge::AssociationKeying::Keyed)
    );
    assert!(session.engine.dtls_bridge().holds_key(endpoint));
    chat_both_ways(
        &session.engine,
        &session.browser,
        &session.inbox,
        "after the failure",
    )
    .await;
    // And a later phone call still rides it.
    session.delete_phone(PHONE).await;
    let (_, engine_far) = session.call_out("phone-two", desk_address).await;
    media_both_ways(&session, &desk, engine_far, 0xE55E).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_install_of_a_plain_phone_call_leaves_the_data_only_call_whole() {
    failed_install_leaves_the_data_only_call_whole(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_install_of_an_sdes_phone_call_leaves_the_data_only_call_whole() {
    failed_install_leaves_the_data_only_call_whole(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_phone_reoffer_leaves_the_data_only_ice_session_as_it_was() {
    let session = connect(plain_engine(), true).await;
    let (desk, desk_address) = phone().await;
    let (_, engine_far) = session.call_out(PHONE, desk_address).await;
    media_both_ways(&session, &desk, engine_far, 0xA11C).await;

    // An ICE restart that also drops the codec the call negotiated: the phone call refuses it.
    let restarted = session_offer(
        session.address,
        &session.fingerprint,
        Some((RESTARTED_UFRAG, RESTARTED_PWD)),
        "sendrecv",
    )
    .replace("UDP/TLS/RTP/SAVPF 111 9 0 8", "UDP/TLS/RTP/SAVPF 111");
    let refused = session
        .phone_offer_with(PHONE, restarted, Some(association()))
        .await;
    assert!(matches!(refused, CmdResult::Error { .. }), "{refused:?}");

    // The controller never got new credentials, so the old ones must still be the session's.
    assert!(
        nominate_via(
            &session.browser,
            &session.stun,
            &session.answer.info,
            PEER_UFRAG,
            (300, 4)
        )
        .await,
        "the previous credentials still authenticate the peer"
    );
    chat_both_ways(
        &session.engine,
        &session.browser,
        &session.inbox,
        "after the refusal",
    )
    .await;
    media_both_ways(&session, &desk, engine_far, 0xA11D).await;
    // The offer is not left pending by the refusal.
    let again = session.phone_offer(PHONE, "sendrecv").await;
    assert!(matches!(again, CmdResult::Ok { .. }), "{again:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_live_session_reoffer_that_holds_or_drops_the_codec_is_refused_by_name() {
    let session = connect(plain_engine(), true).await;
    let (desk, desk_address) = phone().await;
    let (_, engine_far) = session.call_out(PHONE, desk_address).await;
    let reoffer = |sdp: String| {
        session.engine.handle(
            CLIENT,
            Command::Reoffer {
                call_id: CALL.into(),
                from_tag: LEG.into(),
                sdp,
                profile: ProfileFlags::default(),
            },
        )
    };
    let restarted = || {
        session_offer(
            session.address,
            &session.fingerprint,
            Some((RESTARTED_UFRAG, RESTARTED_PWD)),
            "sendrecv",
        )
    };
    let held = reoffer(restarted().replace("a=sendrecv", "a=inactive")).await;
    assert!(
        error_reason(&held).contains("association-audio-changed"),
        "{held:?}"
    );
    let dropped =
        reoffer(restarted().replace("UDP/TLS/RTP/SAVPF 111 9 0 8", "UDP/TLS/RTP/SAVPF 111")).await;
    assert!(
        error_reason(&dropped).contains("association-audio-changed"),
        "{dropped:?}"
    );
    // Nothing moved: the old credentials work, the audio flows, and the session is not pending.
    assert!(
        nominate_via(
            &session.browser,
            &session.stun,
            &session.answer.info,
            PEER_UFRAG,
            (300, 5)
        )
        .await
    );
    media_both_ways(&session, &desk, engine_far, 0xA11E).await;
    let same = reoffer(restarted()).await;
    assert!(
        matches!(same, CmdResult::Ok { .. }),
        "an ICE restart still is: {same:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_disabled_audio_section_stays_disabled_and_the_next_call_recycles_the_line() {
    let session = connect(plain_engine(), false).await;
    let (_desk, desk_address) = phone().await;
    let _ = session.call_out(PHONE, desk_address).await;
    session.delete_phone(PHONE).await;

    // RFC 3264 §8.2: the app disables the section (port 0, out of the bundle).
    let disabled = session
        .offer("inactive")
        .replace(
            &format!("m=audio {} ", session.address.port()),
            "m=audio 0 ",
        )
        .replace("a=group:BUNDLE 0 1", "a=group:BUNDLE 0");
    let answered = session
        .engine
        .handle(
            CLIENT,
            Command::Reoffer {
                call_id: CALL.into(),
                from_tag: LEG.into(),
                sdp: disabled,
                profile: ProfileFlags::default(),
            },
        )
        .await;
    let answer = ok_sdp_text(&answered);
    let lines: Vec<&str> = answer.split("\r\n").collect();
    assert!(
        lines.iter().any(|line| line.starts_with("m=audio 0 ")),
        "port 0 stays 0: {answer}"
    );
    assert!(lines.contains(&"a=group:BUNDLE 0"), "{answer}");

    // The next call recycles the line: live again, on the association's port.
    let (desk_two, desk_two_address) = phone().await;
    let (answer, engine_far) = session.call_out("phone-two", desk_two_address).await;
    assert!(
        answer.contains(&format!("m=audio {} ", session.engine_media().port())),
        "{answer}"
    );
    media_both_ways(&session, &desk_two, engine_far, 0xC44F).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn audio_outside_the_data_channels_bundle_is_refused_by_name() {
    let session = connect(plain_engine(), false).await;
    let calls = session.engine.calls.len();
    let unbundled = session
        .offer("sendrecv")
        .replace("a=group:BUNDLE 0 1\r\n", "");
    let refused = session
        .phone_offer_with(PHONE, unbundled, Some(association()))
        .await;
    assert!(
        error_reason(&refused).contains("association-audio-not-bundled"),
        "{refused:?}"
    );
    assert_eq!(session.engine.calls.len(), calls);
    assert!(session.engine.association_registries_are_empty());
}

/// Park the next offer that reserves the session, and hand back the means to let it go.
pub(super) fn park_next_reservation(
    engine: &Engine<UdpLoopbackDatapath>,
) -> (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
    let (reached, proceed) = (
        Arc::new(tokio::sync::Notify::new()),
        Arc::new(tokio::sync::Notify::new()),
    );
    *engine.reservation_gate.lock().expect("hook") = Some((reached.clone(), proceed.clone()));
    (reached, proceed)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_data_only_ice_restart_and_a_phone_offer_cannot_interleave_either_way() {
    let session = Arc::new(connect(plain_engine(), true).await);
    // The data-only restart holds the session: a phone offer that arrives meanwhile is refused,
    // not built on the credentials about to change.
    let (reached, proceed) = park_next_reservation(&session.engine);
    let holder = {
        let session = session.clone();
        tokio::spawn(async move { data_only_restart(&session).await })
    };
    reached.notified().await;
    let refused = session.phone_offer(PHONE, "sendrecv").await;
    assert!(
        error_reason(&refused).contains("association-offer-pending"),
        "{refused:?}"
    );
    assert!(
        !session.engine.calls.contains_key(PHONE),
        "nothing was built"
    );
    proceed.notify_one();
    let restarted = holder.await.expect("restart task");
    assert!(matches!(restarted, CmdResult::Ok { .. }), "{restarted:?}");

    // And the other way round: a phone offer holds the session, and the restart is refused.
    let (reached, proceed) = park_next_reservation(&session.engine);
    let offer = {
        let session = session.clone();
        tokio::spawn(async move {
            session
                .phone_offer_with(
                    PHONE,
                    session_offer(
                        session.address,
                        &session.fingerprint,
                        Some((RESTARTED_UFRAG, RESTARTED_PWD)),
                        "sendrecv",
                    ),
                    Some(association()),
                )
                .await
        })
    };
    reached.notified().await;
    let refused = data_only_restart(&session).await;
    assert!(
        error_reason(&refused).contains("association-offer-pending"),
        "{refused:?}"
    );
    proceed.notify_one();
    let offered = offer.await.expect("offer task");
    assert!(matches!(offered, CmdResult::Ok { .. }), "{offered:?}");
}

/// The app's ICE restart of its data-only session alone (the same certificate).
async fn data_only_restart(session: &Session) -> CmdResult {
    session
        .engine
        .handle(
            CLIENT,
            Command::Reoffer {
                call_id: CALL.into(),
                from_tag: LEG.into(),
                sdp: data_only_offer(
                    session.address,
                    &session.certificate,
                    "actpass",
                    Some((RESTARTED_UFRAG, RESTARTED_PWD)),
                ),
                profile: ProfileFlags::default(),
            },
        )
        .await
}
