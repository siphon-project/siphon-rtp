//! While a switch to T.38 is being made on a call (an engine offer binding its endpoint, an answer
//! starting the terminal, the peer's own switch), the other switch verbs are refused
//! `fax-t38-busy` instead of interleaving with it; once it is over they run again.

use super::*;

const FAX_CALL: &str = "fax-busy";

fn audio_offer(address: std::net::SocketAddr) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=sendrecv\r\n",
        ip = address.ip(),
        port = address.port(),
    )
}

fn t38_offer(address: std::net::SocketAddr) -> String {
    format!(
        "v=0\r\no=- 1 2 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=image {port} udptl t38\r\na=T38FaxVersion:2\r\n\
         a=T38FaxRateManagement:transferredTCF\r\na=T38FaxUdpEC:t38UDPRedundancy\r\n",
        ip = address.ip(),
        port = address.port(),
    )
}

fn refused_busy(result: &CmdResult, verb: &str) {
    let prefix = format!("{verb}: fax-t38-busy:");
    assert!(
        matches!(result, CmdResult::Error { reason } if reason.starts_with(&prefix)),
        "expected {prefix}, got {result:?}"
    );
}

#[tokio::test]
async fn the_switch_verbs_wait_out_a_switch_being_made() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (_phone, audio) = phone().await;
    let directory = std::env::temp_dir().join(format!("fax-busy-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let answered = engine
        .handle(
            CLIENT,
            Command::AnswerLocal {
                call_id: FAX_CALL.into(),
                from_tag: "caller".into(),
                sdp: audio_offer(audio),
                profile: ProfileFlags::default(),
            },
        )
        .await;
    assert!(
        matches!(answered, CmdResult::Ok { sdp: Some(_), .. }),
        "{answered:?}"
    );
    let armed = engine
        .handle(
            CLIENT,
            Command::FaxReceive {
                call_id: FAX_CALL.into(),
                from_tag: "caller".into(),
                path: directory.join("in.tif").display().to_string(),
                local_station_id: None,
                ecm: None,
                max_rate_bps: None,
                sip_call_id: None,
            },
        )
        .await;
    assert!(matches!(armed, CmdResult::Ok { .. }), "{armed:?}");
    let offered = engine
        .handle(
            CLIENT,
            Command::FaxT38Offer {
                call_id: FAX_CALL.into(),
                from_tag: "caller".into(),
            },
        )
        .await;
    assert!(
        matches!(offered, CmdResult::Ok { sdp: Some(_), .. }),
        "{offered:?}"
    );
    assert!(engine.begin_t38_switch(FAX_CALL), "nothing was being made");
    assert!(!engine.begin_t38_switch(FAX_CALL), "one switch at a time");
    let answer = "v=0\r\no=gw 1 1 IN IP4 127.0.0.1\r\ns=-\r\nc=IN IP4 127.0.0.1\r\nt=0 0\r\n\
                  m=audio 0 RTP/AVP 0\r\nm=image 5004 udptl t38\r\n";
    refused_busy(
        &engine
            .handle(
                CLIENT,
                Command::FaxT38Answer {
                    call_id: FAX_CALL.into(),
                    from_tag: "caller".into(),
                    sdp: answer.into(),
                    profile: ProfileFlags::default(),
                },
            )
            .await,
        "fax_t38_answer",
    );
    refused_busy(
        &engine
            .handle(
                CLIENT,
                Command::FaxT38Cancel {
                    call_id: FAX_CALL.into(),
                    from_tag: "caller".into(),
                },
            )
            .await,
        "fax_t38_cancel",
    );
    refused_busy(
        &engine
            .handle(
                CLIENT,
                Command::AnswerLocal {
                    call_id: FAX_CALL.into(),
                    from_tag: "caller".into(),
                    sdp: t38_offer("127.0.0.1:5006".parse().unwrap()),
                    profile: ProfileFlags::default(),
                },
            )
            .await,
        "answer_local",
    );
    engine.end_t38_switch(FAX_CALL);
    let cancelled = engine
        .handle(
            CLIENT,
            Command::FaxT38Cancel {
                call_id: FAX_CALL.into(),
                from_tag: "caller".into(),
            },
        )
        .await;
    assert!(
        matches!(cancelled, CmdResult::Ok { sdp: Some(_), .. }),
        "{cancelled:?}"
    );
    assert!(engine.begin_t38_switch(FAX_CALL));
    refused_busy(
        &engine
            .handle(
                CLIENT,
                Command::FaxT38Offer {
                    call_id: FAX_CALL.into(),
                    from_tag: "caller".into(),
                },
            )
            .await,
        "fax_t38_offer",
    );
    engine.end_t38_switch(FAX_CALL);
    let _ = std::fs::remove_dir_all(&directory);
}
