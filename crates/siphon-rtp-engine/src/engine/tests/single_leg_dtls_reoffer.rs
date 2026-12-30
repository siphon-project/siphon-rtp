#![cfg(test)]

//! A reoffer of a call the engine answered itself (`answer_local`, no far leg), from a browser on
//! DTLS-SRTP. The engine is the answerer: it restates its own certificate fingerprint and the
//! `a=setup` of the role the association runs (RFC 8842 §5.5, RFC 5763 §5), never the browser's
//! own, answers the complement of the offered direction (RFC 3264 §6.1) and stops the egress toward
//! a caller that does not receive. A re-offer that would need another association is refused by
//! name (`reoffer-dtls-changed`).

use super::ice_lite_local::{
    answer_local_plain, datagrams_within, lite_engine, nominate, play_prompt, rtp_from, Browser,
};
use super::*;

const QUIET: Duration = Duration::from_millis(500);

/// A call answered by the engine, handshaken with the browser as the DTLS server.
struct Established {
    call_id: String,
    engine: Engine<UdpLoopbackDatapath>,
    events: ConnectionEvents,
    browser: Browser,
    certificate: siphon_rtp_dtls::DtlsCertificate,
    leg: siphon_rtp_srtp::leg::SecureLeg,
    engine_media: SocketAddr,
    first_answer: String,
    /// DTLS records (RFC 7983 §7: first byte 20..=63) the browser has received since the counter
    /// was last reset.
    dtls_records: usize,
    next_sequence: u16,
}

async fn establish(call_id: &str) -> Established {
    let engine = lite_engine();
    let events = engine.register_client(CLIENT);
    let browser = Browser::new().await;
    let certificate = siphon_rtp_dtls::DtlsCertificate::generate().expect("browser certificate");
    let result = engine
        .handle(
            CLIENT,
            Command::AnswerLocal {
                call_id: call_id.into(),
                from_tag: "tag-a".into(),
                sdp: browser.dtls_offer(&certificate.fingerprint(), "passive"),
                profile: Default::default(),
            },
        )
        .await;
    let first_answer = ok_sdp_text(&result);
    let answer = sdp::parse(&first_answer).expect("answer");
    let engine_media = answer.remote_rtp;
    let engine_fingerprint = answer.fingerprint.clone().expect("engine fingerprint");
    nominate(&browser.reflexive, &answer, 100, 1).await;
    let leg = peer_dtls_handshake_server(
        browser.reflexive.clone(),
        browser.reflexive_address,
        engine_media,
        &certificate,
        &engine_fingerprint,
    )
    .await;
    Established {
        call_id: call_id.into(),
        engine,
        events,
        browser,
        certificate,
        leg,
        engine_media,
        first_answer,
        dtls_records: 0,
        next_sequence: 100,
    }
}

impl Established {
    /// The browser's reoffer, restating its own DTLS keying under `setup` and `direction`.
    fn offer(&self, setup: &str, direction: &str) -> String {
        self.browser
            .dtls_offer(&self.certificate.fingerprint(), setup)
            .replace(
                "a=rtcp-mux\r\n",
                &format!("a=rtcp-mux\r\na={direction}\r\n"),
            )
    }

    async fn handle_reoffer(&self, sdp: String, profile: ProfileFlags) -> CmdResult {
        self.engine
            .handle(
                CLIENT,
                Command::Reoffer {
                    call_id: self.call_id.clone(),
                    from_tag: "tag-a".into(),
                    sdp,
                    profile,
                },
            )
            .await
    }

    async fn reoffer(&self, sdp: String) -> String {
        ok_sdp_text(&self.handle_reoffer(sdp, Default::default()).await)
    }

    /// Read what reaches the browser for `window` (or until the engine's SRTP has opened, with
    /// `stop_when_heard`): counts DTLS records, and returns `(engine RTP seen, one opened under the
    /// first handshake's keys)`.
    async fn listen(&mut self, window: Duration, stop_when_heard: bool) -> (usize, bool) {
        let deadline = tokio::time::Instant::now() + window;
        let mut buffer = [0u8; 2048];
        let (mut seen, mut opened) = (0, false);
        while let Ok(Ok((length, from))) =
            tokio::time::timeout_at(deadline, self.browser.reflexive.recv_from(&mut buffer)).await
        {
            let first = buffer[0];
            if (20..=63).contains(&first) {
                self.dtls_records += 1;
            }
            let rtp = (128..=191).contains(&first) && !matches!(buffer[1] & 0x7F, 72..=76);
            if from != self.engine_media || !rtp {
                continue;
            }
            seen += 1;
            let mut clear = Vec::new();
            if self.leg.unprotect(&buffer[..length], &mut clear).is_ok() {
                opened = true;
                if stop_when_heard {
                    break;
                }
            }
        }
        (seen, opened)
    }

    /// Whether SRTP the engine sends reaches the browser and opens under the keys of the first
    /// handshake.
    async fn engine_is_heard(&mut self) -> bool {
        self.listen(Duration::from_secs(3), true).await.1
    }

    /// How many RTP packets the engine sends the browser within `window`.
    async fn engine_sends_within(&mut self, window: Duration) -> usize {
        self.listen(window, false).await.0
    }

    /// Whether the engine decodes SRTP the browser seals under the keys of the first handshake: the
    /// audio reaches the call's recording.
    async fn engine_hears_the_browser(&mut self) -> bool {
        let first = self.next_sequence;
        self.next_sequence += 10;
        let (socket, engine_media) = (self.browser.reflexive.clone(), self.engine_media);
        let leg = &mut self.leg;
        let samples = record_caller_while(&self.engine, &mut self.events, &self.call_id, async {
            for sequence in first..first + 10 {
                let mut sealed = Vec::new();
                leg.protect(&ulaw_rtp_packet(sequence, 0x0C0C_0C0C, 0xA0), &mut sealed)
                    .expect("browser SRTP");
                socket.send_to(&sealed, engine_media).await.expect("send");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        samples.iter().any(|&sample| sample > 1000)
    }
}

fn lines(description: &str) -> Vec<&str> {
    description.split("\r\n").collect()
}

fn reason_of(result: CmdResult) -> String {
    match result {
        CmdResult::Error { reason } => reason,
        other => panic!("expected an error, got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_answer_restates_the_engines_identity_not_the_browsers() {
    let rig = establish("single-dtls-identity").await;
    let first = sdp::parse(&rig.first_answer).expect("first answer");
    let browser_fingerprint = rig.certificate.fingerprint();
    for setup in ["passive", "actpass"] {
        let text = rig.reoffer(rig.offer(setup, "sendrecv")).await;
        let answer = sdp::parse(&text).expect("answer");
        let fingerprint = answer.fingerprint.as_ref().expect("a fingerprint");
        assert_eq!(
            fingerprint.bytes,
            first.fingerprint.as_ref().expect("first").bytes,
            "the engine's own certificate (RFC 8842 §5.5): {text}"
        );
        assert_ne!(fingerprint.bytes, browser_fingerprint.bytes, "{text}");
        assert_eq!(
            answer.setup,
            Some(sdp::Setup::Active),
            "the role the association runs (RFC 5763 §5), offered {setup}: {text}"
        );
        assert_eq!(
            lines(&text)
                .iter()
                .filter(|line| line.starts_with("a=fingerprint:"))
                .count(),
            1,
            "{text}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_association_survives_the_reoffer_on_the_same_keys() {
    let mut rig = establish("single-dtls-keys").await;
    assert!(rig.engine_is_heard().await, "keyed before the reoffer");

    assert!(
        rig.engine_hears_the_browser().await,
        "the engine decodes the browser's SRTP before the reoffer"
    );
    rig.dtls_records = 0;
    let _ = rig.reoffer(rig.offer("passive", "sendrecv")).await;
    assert!(
        rig.engine_is_heard().await,
        "the engine's SRTP still opens under the first handshake's keys"
    );
    assert!(
        rig.engine_hears_the_browser().await,
        "the engine still decodes the browser's SRTP under those keys (ingress, via the recording)"
    );
    // A new handshake would put DTLS records toward the browser; counted from the reoffer on.
    let _ = rig.listen(QUIET, false).await;
    assert_eq!(rig.dtls_records, 0, "no new handshake");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_answer_is_the_complement_of_the_offered_direction() {
    let rig = establish("single-dtls-direction").await;
    for (offered, answered) in [
        ("sendonly", "recvonly"),
        ("recvonly", "sendonly"),
        ("inactive", "inactive"),
        ("sendrecv", "sendrecv"),
    ] {
        let text = rig.reoffer(rig.offer("passive", offered)).await;
        let audio: Vec<&str> = lines(&text)
            .into_iter()
            .skip_while(|line| !line.starts_with("m=audio"))
            .collect();
        assert!(
            audio.contains(&format!("a={answered}").as_str()),
            "{offered} is answered {answered}: {text}"
        );
        for other in ["sendonly", "recvonly", "inactive", "sendrecv"] {
            assert!(
                other == answered || !audio.contains(&format!("a={other}").as_str()),
                "{offered} answered {answered} only: {text}"
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hold_stops_the_egress_toward_the_browser_and_the_unhold_resumes_it() {
    for held in ["sendonly", "inactive"] {
        let mut rig = establish(&format!("single-dtls-hold-{held}")).await;
        play_prompt(&rig.engine, &rig.call_id).await;
        assert!(rig.engine_is_heard().await, "media before the hold");

        let _ = rig.reoffer(rig.offer("passive", held)).await;
        let _ = datagrams_within(&rig.browser.reflexive, Duration::from_millis(200)).await;
        assert_eq!(
            rig.engine_sends_within(Duration::from_millis(800)).await,
            0,
            "a browser that offered {held} is sent no media (RFC 3264 §6.1)"
        );

        let _ = rig.reoffer(rig.offer("passive", "sendrecv")).await;
        assert!(
            rig.engine_is_heard().await,
            "media resumes under the same keys after {held}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_declined_video_section_carries_no_keying_of_the_browser() {
    let rig = establish("single-dtls-video").await;
    let hex = rig
        .certificate
        .fingerprint()
        .bytes
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    let offer = format!(
        "{}m=video 0 UDP/TLS/RTP/SAVPF 96\r\na=rtpmap:96 VP8/90000\r\na=mid:1\r\n\
         a=setup:passive\r\na=fingerprint:sha-256 {hex}\r\na=ice-ufrag:VIDU\r\na=ice-pwd:videopasswordvideopass\r\n",
        rig.offer("passive", "sendrecv")
    );
    let text = rig.reoffer(offer).await;
    let video: Vec<&str> = lines(&text)
        .into_iter()
        .skip_while(|line| !line.starts_with("m=video"))
        .collect();
    assert!(video[0].starts_with("m=video 0 "), "{text}");
    for line in &video {
        assert!(
            !line.starts_with("a=fingerprint:")
                && !line.starts_with("a=setup:")
                && !line.starts_with("a=ice-"),
            "the declined section echoes {line}: {text}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffer_for_another_association_is_refused_by_name_and_changes_nothing() {
    let mut rig = establish("single-dtls-refused").await;
    let other = siphon_rtp_dtls::DtlsCertificate::generate().expect("another certificate");
    let mut sdes = rig.browser.plain_offer().replace("RTP/AVP", "RTP/SAVP");
    sdes = sdes.replace(
        "a=rtcp-mux\r\n",
        "a=rtcp-mux\r\na=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:WVNfX19zZW1jdGwgKCkgewkyMjA7fQp9CnVubGVz\r\n",
    );
    let cases = [
        (
            "a new fingerprint",
            rig.browser
                .dtls_offer(&other.fingerprint(), "passive")
                .replace("a=rtcp-mux\r\n", "a=rtcp-mux\r\na=sendonly\r\n"),
        ),
        (
            "active against the engine's active",
            rig.offer("active", "sendonly"),
        ),
        (
            "plain RTP",
            rig.browser
                .plain_offer()
                .replace("a=rtcp-mux\r\n", "a=rtcp-mux\r\na=sendonly\r\n"),
        ),
        (
            "SDES",
            sdes.replace("a=rtcp-mux\r\n", "a=rtcp-mux\r\na=sendonly\r\n"),
        ),
    ];
    for (name, offer) in cases {
        let reason = reason_of(rig.handle_reoffer(offer, Default::default()).await);
        assert!(reason.contains("reoffer-dtls-changed"), "{name}: {reason}");
    }
    // Nothing was written: the direction is the answered one, and the association carries media.
    assert_eq!(
        rig.engine
            .calls
            .get("single-dtls-refused")
            .map(|call| call.near_direction),
        Some(sdp::MediaDirection::SendRecv)
    );
    play_prompt(&rig.engine, "single-dtls-refused").await;
    assert!(rig.engine_is_heard().await, "no egress was gated");
    // actpass and the restated role are taken.
    for setup in ["actpass", "passive"] {
        let _ = rig.reoffer(rig.offer(setup, "sendrecv")).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffer_refused_after_it_was_recorded_leaves_the_direction_and_the_egress() {
    let mut rig = establish("single-dtls-late-refusal").await;
    play_prompt(&rig.engine, &rig.call_id).await;
    assert!(rig.engine_is_heard().await);
    // A receiver-format table that is no payload-type table fails the rewrite after the re-offer
    // recorded its direction.
    let profile = ProfileFlags {
        receiver_formats: vec![siphon_rtp_proto::AgreedFormat {
            payload_type: 200,
            encoding: "PCMU".into(),
            clock_rate: 8000,
            channels: 1,
        }],
        ..Default::default()
    };
    let refused = rig
        .handle_reoffer(rig.offer("passive", "sendonly"), profile)
        .await;
    assert!(matches!(refused, CmdResult::Error { .. }), "{refused:?}");
    assert_eq!(
        rig.engine
            .calls
            .get("single-dtls-late-refusal")
            .map(|call| call.near_direction),
        Some(sdp::MediaDirection::SendRecv),
        "the refused hold is not recorded"
    );
    let _ = datagrams_within(&rig.browser.reflexive, Duration::from_millis(200)).await;
    assert!(
        rig.engine_sends_within(Duration::from_secs(2)).await > 0,
        "and the egress toward the caller is not gated"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plain_single_leg_hold_is_answered_recvonly_and_stops_the_egress() {
    let engine = lite_engine();
    let _events = engine.register_client(CLIENT);
    let browser = Browser::new().await;
    let answer = answer_local_plain(&engine, "single-plain-hold", browser.plain_offer()).await;
    let engine_media = answer.remote_rtp;
    nominate(&browser.reflexive, &answer, 100, 1).await;
    play_prompt(&engine, "single-plain-hold").await;
    assert!(
        rtp_from(&browser.reflexive, engine_media, Duration::from_secs(3))
            .await
            .is_some(),
        "media before the hold"
    );

    let reoffer = |direction: &str| {
        let offer = browser.plain_offer().replace(
            "a=rtcp-mux\r\n",
            &format!("a=rtcp-mux\r\na={direction}\r\n"),
        );
        engine.handle(
            CLIENT,
            Command::Reoffer {
                call_id: "single-plain-hold".into(),
                from_tag: "tag-a".into(),
                sdp: offer,
                profile: Default::default(),
            },
        )
    };
    let held = ok_sdp_text(&reoffer("sendonly").await);
    assert!(held.contains("a=recvonly"), "{held}");
    assert!(!held.contains("a=sendonly"), "{held}");
    let _ = datagrams_within(&browser.reflexive, Duration::from_millis(200)).await;
    assert!(
        rtp_from(&browser.reflexive, engine_media, Duration::from_millis(800))
            .await
            .is_none(),
        "no media toward a sendonly browser"
    );

    let resumed = ok_sdp_text(&reoffer("sendrecv").await);
    assert!(resumed.contains("a=sendrecv"), "{resumed}");
    assert!(
        rtp_from(&browser.reflexive, engine_media, Duration::from_secs(3))
            .await
            .is_some(),
        "the unhold resumes the egress"
    );
}

/// A caller with no ICE: a zero connection address is the older way to hold (RFC 3264 §8.4).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_zero_address_hold_gates_the_egress_and_a_refresh_does_not_reopen_it() {
    let engine = lite_engine();
    let _events = engine.register_client(CLIENT);
    let (phone, address) = bound_on_phone().await;
    let offer = |ip: &str, direction: &str| {
        format!(
            "v=0\r\no=- 1 1 IN IP4 {a}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
             m=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na={direction}\r\n",
            a = address.ip(),
            port = address.port(),
        )
    };
    let answered = engine
        .handle(
            CLIENT,
            Command::AnswerLocal {
                call_id: "single-zero-hold".into(),
                from_tag: "tag-a".into(),
                sdp: offer(&address.ip().to_string(), "sendrecv"),
                profile: Default::default(),
            },
        )
        .await;
    let engine_media = sdp::parse(&ok_sdp_text(&answered))
        .expect("answer")
        .remote_rtp;
    play_prompt(&engine, "single-zero-hold").await;
    assert!(
        rtp_from(&phone, engine_media, Duration::from_secs(3))
            .await
            .is_some(),
        "media before the hold"
    );
    let reoffer = |sdp: String| {
        engine.handle(
            CLIENT,
            Command::Reoffer {
                call_id: "single-zero-hold".into(),
                from_tag: "tag-a".into(),
                sdp,
                profile: Default::default(),
            },
        )
    };
    for (step, text) in [
        ("the hold", offer("0.0.0.0", "sendrecv")),
        ("the refresh that restates it", offer("0.0.0.0", "sendrecv")),
    ] {
        let result = reoffer(text).await;
        assert!(matches!(result, CmdResult::Ok { .. }), "{step}: {result:?}");
        let _ = datagrams_within(&phone, Duration::from_millis(200)).await;
        assert!(
            rtp_from(&phone, engine_media, Duration::from_millis(800))
                .await
                .is_none(),
            "no media after {step}"
        );
    }
    let resumed = reoffer(offer(&address.ip().to_string(), "sendrecv")).await;
    assert!(matches!(resumed, CmdResult::Ok { .. }), "{resumed:?}");
    assert!(
        rtp_from(&phone, engine_media, Duration::from_secs(3))
            .await
            .is_some(),
        "a real address resumes the egress"
    );
}

async fn bound_on_phone() -> (UdpSocket, SocketAddr) {
    super::ice_lite_local::bound_on(1).await
}
