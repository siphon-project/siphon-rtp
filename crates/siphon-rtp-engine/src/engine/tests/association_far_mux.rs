#![cfg(test)]

//! A phone call the app places (`side: near`) toward a far party whose half the controller shapes
//! with `rtcp_mux` and codec flags. The offer's profile describes the far party; the app's half
//! always takes its transport from the association (one port, multiplexed RTCP, RFC 8843 §7.3).
//! A DTLS (WebRTC) far party on the borrowed leg is not supported yet and is refused by name.

use super::association::{connect, plain_engine, rtp_packet, PAYLOAD_TYPE, PHONE};
use super::dtls_both::{opus, opus_packet, OPUS};
use super::dtls_sdes_transcrypt::{on_big_stack, DeskPhone};
use super::webrtc_floor_channel::Order;
use super::*;
use siphon_rtp_codec::factory::encoder_for;
use siphon_rtp_srtp::sdes::{CryptoAttribute, CryptoSuite};

fn muxing_profile(transport: &str) -> ProfileFlags {
    ProfileFlags {
        transport_protocol: Some(transport.into()),
        ice: Some("remove".into()),
        rtcp_mux: vec!["require".into()],
        ..Default::default()
    }
}

fn refusal_reason(result: &CmdResult) -> String {
    match result {
        CmdResult::Error { reason } => reason.clone(),
        other => panic!("a refusal: {other:?}"),
    }
}

/// The offer toward the far party: it is one multiplexed port, however the app's half is laid out.
fn assert_far_muxes(offer: &sdp::MediaInfo) {
    assert!(offer.rtcp_mux, "a=rtcp-mux toward the far party: {offer:?}");
    assert_eq!(
        offer.remote_rtcp, offer.remote_rtp,
        "RTCP rides the RTP port"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_plain_far_party_is_offered_multiplexed_rtcp_and_the_app_half_is_unchanged() {
    let session = connect(plain_engine(), false).await;
    let (desk, desk_address) = phone().await;
    let offered = session
        .phone_offer_profiled(PHONE, session.offer("sendrecv"), muxing_profile("RTP/AVP"))
        .await;
    let far_offer = sdp::parse(&ok_sdp_text(&offered)).expect("the offer toward the far party");
    assert_far_muxes(&far_offer);
    let engine_far = far_offer.remote_rtp;
    let answered = session
        .desk_answer_with(PHONE, sdp_for(desk_address, true))
        .await;
    // The app's half is the association's: one port, multiplexed RTCP, SAVPF.
    let answer = ok_sdp_text(&answered);
    let port = session.engine_media().port();
    assert!(
        answer.contains(&format!("m=audio {port} UDP/TLS/RTP/SAVPF")),
        "{answer}"
    );
    assert!(answer.contains("a=rtcp-mux"), "{answer}");

    super::association::media_both_ways(&session, &desk, engine_far, 0xA11C).await;

    // RTCP from the far party reaches the app through the RTP port (RFC 5761 §4).
    let mut heard = None;
    for _ in 0..10 {
        desk.send_to(&rtcp_sr(0xDE5C), engine_far)
            .await
            .expect("desk rtcp");
        if let Some(packet) = session
            .browser
            .receive_rtcp(Duration::from_millis(100))
            .await
        {
            heard = Some(packet);
            break;
        }
    }
    assert_eq!(heard.expect("RTCP reached the app")[1], 200);

    // RTPbleed: a source the far party never signalled injects nothing toward the app.
    let (stranger, _) = phone_at(Ipv4Addr::new(127, 0, 0, 9)).await;
    for sequence in 0..10u16 {
        stranger
            .send_to(
                &rtp_packet(0x0BAD, sequence, PAYLOAD_TYPE, 0x66),
                engine_far,
            )
            .await
            .expect("send");
    }
    let heard = session
        .browser
        .receive_media(Duration::from_millis(300))
        .await;
    assert!(
        heard.is_none(),
        "the stranger's media is not relayed: {heard:?}"
    );
    super::association::media_both_ways(&session, &desk, engine_far, 0xA11D).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_far_party_is_offered_multiplexed_rtcp_and_keyed_apart_from_the_association() {
    let session = connect(plain_engine(), false).await;
    let (desk, desk_address) = phone().await;
    let desk_key =
        CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("the desk's key");
    let offered = session
        .phone_offer_profiled(PHONE, session.offer("sendrecv"), muxing_profile("RTP/SAVP"))
        .await;
    let far_offer = sdp::parse(&ok_sdp_text(&offered)).expect("the offer toward the far party");
    assert!(far_offer.secure && !far_offer.dtls, "{far_offer:?}");
    assert_far_muxes(&far_offer);
    let engine_far = far_offer.remote_rtp;
    let key_toward_desk = *far_offer.crypto.first().expect("the engine's key");
    let desk_sdp = format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/SAVP 0\r\na=rtpmap:0 PCMU/8000\r\na=rtcp-mux\r\na={crypto}\r\n",
        ip = desk_address.ip(),
        port = desk_address.port(),
        crypto = desk_key.to_attribute_value(),
    );
    let answered = session.desk_answer_with(PHONE, desk_sdp).await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
    let mut desk_phone = DeskPhone::new(&desk_key, &key_toward_desk);

    let mut buffer = [0u8; 2048];
    let mut opened = None;
    for sequence in 0..10u16 {
        session.browser.order(Order::Media(rtp_packet(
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
    assert_eq!(opened.expect("the desk opens it")[12], 0x55);
    let mut heard = None;
    for sequence in 0..10u16 {
        let sealed = desk_phone.seal(&rtp_packet(0xDE5C, sequence, PAYLOAD_TYPE, 0x33));
        desk.send_to(&sealed, engine_far).await.expect("desk send");
        heard = session
            .browser
            .receive_media(Duration::from_millis(100))
            .await;
        if heard.is_some() {
            break;
        }
    }
    assert_eq!(heard.expect("the app hears the desk")[12], 0x33);

    // A stranger sealing under the desk's own keys is still not the desk.
    let (stranger, _) = phone_at(Ipv4Addr::new(127, 0, 0, 9)).await;
    for sequence in 20..30u16 {
        let sealed = desk_phone.seal(&rtp_packet(0x0BAD, sequence, PAYLOAD_TYPE, 0x66));
        stranger.send_to(&sealed, engine_far).await.expect("send");
    }
    assert!(
        session
            .browser
            .receive_media(Duration::from_millis(300))
            .await
            .is_none(),
        "the stranger's media is not relayed"
    );
    assert_eq!(session.engine.dtls_bridge().session_count(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dtls_far_party_on_the_apps_borrowed_leg_is_refused_by_name() {
    let session = connect(plain_engine(), false).await;
    let offered = session
        .phone_offer_profiled(
            PHONE,
            session.offer("sendrecv"),
            muxing_profile("UDP/TLS/RTP/SAVPF"),
        )
        .await;
    let reason = refusal_reason(&offered);
    assert!(
        reason.contains("secure-offerer-unsupported")
            && reason.contains("DTLS-SRTP far party on an app's borrowed leg is not yet supported"),
        "{reason}"
    );
    assert!(!reason.contains("association-profile"), "{reason}");
    assert_eq!(session.engine.calls.len(), 1, "nothing was left allocated");
}

async fn transcodes_opus(call_id: &'static str) {
    let session = connect(plain_engine(), false).await;
    let (desk, desk_address) = phone().await;
    let profile = ProfileFlags {
        transport_protocol: Some("RTP/AVP".into()),
        ice: Some("remove".into()),
        // The far half is offered the G.711 and G.722 codecs only; the app keeps Opus.
        flags: vec!["codec-mask-opus".into()],
        ..Default::default()
    };
    let offered = session
        .phone_offer_profiled(call_id, session.offer("sendrecv"), profile)
        .await;
    let far_offer = sdp::parse(&ok_sdp_text(&offered)).expect("the offer toward the far party");
    assert!(!far_offer.payload_types.contains(&OPUS), "{far_offer:?}");
    let engine_far = far_offer.remote_rtp;
    let answered = session
        .desk_answer_with(call_id, sdp_for(desk_address, true))
        .await;
    let answer = ok_sdp_text(&answered);
    assert!(
        answer.contains("UDP/TLS/RTP/SAVPF 111")
            && answer.to_lowercase().contains("a=rtpmap:111 opus/48000/2"),
        "the app still speaks Opus: {answer}"
    );

    let mut encoder = encoder_for(&opus()).expect("opus encoder");
    let mut buffer = [0u8; 2048];
    let mut at_desk = None;
    for sequence in 0..150u16 {
        session
            .browser
            .order(Order::Media(opus_packet(&mut encoder, sequence, 0xA11C)));
        if let Ok(Ok((length, _))) =
            timeout(Duration::from_millis(30), desk.recv_from(&mut buffer)).await
        {
            at_desk = Some(buffer[..length].to_vec());
            break;
        }
    }
    let at_desk = at_desk.expect("the desk hears the app, transcoded");
    assert_eq!(at_desk[1] & 0x7f, 0, "PCMU toward the desk");
    let mut at_app = None;
    for sequence in 0..150u16 {
        desk.send_to(&rtp_packet(0xDE5C, sequence, 0, 0x33), engine_far)
            .await
            .expect("desk send");
        if let Some(packet) = session
            .browser
            .receive_media(Duration::from_millis(30))
            .await
        {
            at_app = Some(packet);
            break;
        }
    }
    assert_eq!(
        at_app.expect("the app hears the desk, transcoded")[1] & 0x7f,
        OPUS,
        "Opus toward the app"
    );
}

#[test]
fn the_apps_opus_is_transcoded_to_the_far_partys_g711_on_a_borrowed_leg() {
    on_big_stack(transcodes_opus("transcode-borrowed"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ringing_apps_offer_half_still_refuses_an_rtcp_mux_directive() {
    // `side: far`: the offer faces the app, whose half is the association's (RFC 8843 section 7.3).
    let session = connect(plain_engine(), false).await;
    let (_desk, desk_address) = phone().await;
    let profile = ProfileFlags {
        rtcp_mux: vec!["require".into()],
        ..Default::default()
    };
    let rung = session
        .ring_with(
            PHONE,
            super::association_far::desk_offer(desk_address),
            profile,
        )
        .await;
    assert!(
        refusal_reason(&rung).contains("association-profile"),
        "{rung:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_rtcp_mux_reject_shapes_the_far_half_only_and_the_app_keeps_its_one_port() {
    let session = connect(plain_engine(), false).await;
    let (desk, desk_address) = phone().await;
    let (desk_rtcp, desk_rtcp_address) = phone().await;
    let mut profile = muxing_profile("RTP/AVP");
    profile.rtcp_mux = vec!["reject".into()];
    let offered = session
        .phone_offer_profiled(PHONE, session.offer("sendrecv"), profile)
        .await;
    let far_offer = sdp::parse(&ok_sdp_text(&offered)).expect("the offer toward the far party");
    assert!(!far_offer.rtcp_mux, "{far_offer:?}");
    assert_ne!(
        far_offer.remote_rtcp, far_offer.remote_rtp,
        "the far half has an RTCP port of its own"
    );
    let engine_far = far_offer.remote_rtp;
    let desk_sdp = format!(
        "{}a=rtcp:{}\r\n",
        sdp_for(desk_address, false),
        desk_rtcp_address.port()
    );
    let answered = session.desk_answer_with(PHONE, desk_sdp).await;
    // The app's half is still the association's one multiplexed port (RFC 8843 section 7.3).
    let answer = ok_sdp_text(&answered);
    let port = session.engine_media().port();
    assert!(
        answer.contains(&format!("m=audio {port} UDP/TLS/RTP/SAVPF")),
        "{answer}"
    );
    assert!(answer.contains("a=rtcp-mux"), "{answer}");

    super::association::media_both_ways(&session, &desk, engine_far, 0xA11C).await;
    // A plain far party's separate RTCP port is not yet relayed on this install
    // (`install_dtls_offerer_media` redirects only the two RTP endpoints), so far RTCP on its own
    // port is not asserted here.
    drop(desk_rtcp);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dtls_caller_ringing_the_app_is_refused_by_name_and_allocates_nothing() {
    let session = connect(plain_engine(), false).await;
    let (_, address) = phone().await;
    let certificate = siphon_rtp_dtls::DtlsCertificate::generate().expect("certificate");
    let rung = session
        .ring_with(
            PHONE,
            super::dtls_both::webrtc_sdp(address, &certificate, "actpass", None, "sendrecv"),
            ProfileFlags::default(),
        )
        .await;
    let reason = refusal_reason(&rung);
    assert!(
        reason.contains("secure-offerer-unsupported")
            && reason.contains("DTLS-SRTP caller ringing an app"),
        "{reason}"
    );
    assert_eq!(session.engine.calls.len(), 1, "nothing was left allocated");
}
