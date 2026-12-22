#![cfg(test)]

//! A phone call that rings the app on the transport of its data-only call (`association` with
//! `side: far` on `offer` and `answer`), end to end on the UDP-loopback datapath.
//!
//! The desk is an independent plain RTP socket that offers; the app is the in-process browser of the
//! data channel tests, with an SRTP context of its own keyed from its own handshake's exporter
//! (RFC 5764 §4.2). The engine's session re-offer toward the app is read back as text and answered
//! with the app's own SDP, built here from the same shapes a browser-based app answers with
//! (generated credentials and fingerprints, RFC 5737 / loopback addresses).

use super::association::{
    connect, connect_full, credentials_of, media_both_ways, park_next_reservation, plain_engine,
    rtp_packet, session_offer, Session, DESK, PAYLOAD_TYPE, PHONE,
};
use super::data_only::{
    bound, chat_both_ways, engine_fingerprint, near_endpoint, nominate_via, QUIET, RESTARTED_PWD,
    RESTARTED_UFRAG,
};
use super::webrtc_data_channels::{error_reason, next_data, CALL, LEG};
use super::*;
use siphon_rtp_proto::{Association, AssociationSide, Event as ControlEvent};

/// The tag of the app, the far party of the phone call.
const APP: &str = "app";

fn far_association() -> Association {
    Association {
        call_id: CALL.into(),
        from_tag: LEG.into(),
        side: AssociationSide::Far,
    }
}

/// What the app answers a session re-offer with.
struct AppAnswer<'a> {
    /// The engine's session re-offer being answered.
    offer: &'a str,
    /// The credentials the app answers with, when the session runs ICE.
    ice: Option<(&'a str, &'a str)>,
    /// The audio section's direction attribute.
    direction: &'a str,
    /// Decline the audio section (port 0, RFC 3264 §6).
    decline_audio: bool,
}

impl Session {
    /// The desk calls: `desk_sdp` is its offer, and the result is the engine's session re-offer
    /// toward the app.
    pub(super) async fn ring(&self, call_id: &str, desk_sdp: String) -> CmdResult {
        self.ring_with(call_id, desk_sdp, desk_profile_far()).await
    }

    pub(super) async fn ring_with(
        &self,
        call_id: &str,
        desk_sdp: String,
        profile: ProfileFlags,
    ) -> CmdResult {
        self.engine
            .handle(
                CLIENT,
                Command::Offer {
                    call_id: call_id.into(),
                    from_tag: DESK.into(),
                    sdp: desk_sdp,
                    profile,
                    association: Some(far_association()),
                },
            )
            .await
    }

    /// The app's answer to the engine's session re-offer, as the controller relays it.
    pub(super) async fn app_answers(&self, call_id: &str, sdp: String) -> CmdResult {
        self.engine
            .handle(
                CLIENT,
                Command::Answer {
                    call_id: call_id.into(),
                    from_tag: DESK.into(),
                    to_tag: APP.into(),
                    sdp,
                    profile: ProfileFlags::default(),
                    association: Some(far_association()),
                },
            )
            .await
    }

    /// The whole ring: the desk's offer, the engine's re-offer, the app's answer. Returns the
    /// session re-offer, the answer for the desk and where the engine takes the desk's media.
    pub(super) async fn ring_through(
        &self,
        call_id: &str,
        desk: SocketAddr,
    ) -> (String, String, SocketAddr) {
        let offer = ok_sdp_text(&self.ring(call_id, sdp_for(desk, true)).await);
        let answer = self.answer_text(&offer, "sendrecv");
        let for_desk = ok_sdp_text(&self.app_answers(call_id, answer).await);
        let engine_near = sdp::parse(&for_desk).expect("the desk's answer").remote_rtp;
        (offer, for_desk, engine_near)
    }

    pub(super) fn answer_text(&self, offer: &str, direction: &str) -> String {
        app_answer(
            self,
            &AppAnswer {
                offer,
                ice: self.ice,
                direction,
                decline_audio: false,
            },
        )
    }
}

fn desk_profile_far() -> ProfileFlags {
    ProfileFlags::default()
}

impl Session {
    /// The desk hangs up, or the controller ends the ring: `delete` on the phone call's key.
    pub(super) async fn delete_ring(&self, call_id: &str) {
        let deleted = self
            .engine
            .handle(
                CLIENT,
                Command::Delete {
                    call_id: call_id.into(),
                    from_tag: DESK.into(),
                    to_tag: None,
                },
            )
            .await;
        assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");
    }

    /// A re-offer of the app's own session, on the data-only call's key.
    async fn app_reoffers(&self, sdp: String) -> CmdResult {
        self.engine
            .handle(
                CLIENT,
                Command::Reoffer {
                    call_id: CALL.into(),
                    from_tag: LEG.into(),
                    sdp,
                    profile: ProfileFlags::default(),
                },
            )
            .await
    }
}

/// The text of the engine's fingerprint attribute, as it is written in a section.
fn fingerprint_text(session: &Session) -> String {
    let fingerprint = engine_fingerprint(&session.answer);
    let hex = fingerprint
        .bytes
        .iter()
        .map(|byte| format!("{byte:02X}"))
        .collect::<Vec<_>>()
        .join(":");
    format!("a=fingerprint:{} {hex}\r\n", fingerprint.hash_function)
}

/// The session id the engine wrote in an `o=` line.
fn origin_id(description: &str) -> String {
    description
        .lines()
        .find_map(|line| line.strip_prefix("o=- "))
        .and_then(|rest| rest.split(' ').next())
        .expect("an origin")
        .to_string()
}

/// A desk offer: G.711 mu-law and a-law on a plain port, multiplexing RTCP.
pub(super) fn desk_offer(desk: SocketAddr) -> String {
    sdp_for(desk, true)
}

/// The app's answer to `offer`, section for section in the order the engine offered them
/// (RFC 3264 §6), `a=setup:passive` because the engine kept its DTLS role (RFC 8842 §5.5).
fn app_answer(session: &Session, answer: &AppAnswer<'_>) -> String {
    let cut = sdp::split_session_offer(answer.offer).expect("the engine's session re-offer");
    let address = session.address;
    let (ice_lines, candidate) = match answer.ice {
        Some((ufrag, pwd)) => (
            format!("a=ice-ufrag:{ufrag}\r\na=ice-pwd:{pwd}\r\n"),
            format!(
                "a=candidate:1 1 udp 2113937151 {} {} typ host generation 0\r\n",
                address.ip(),
                address.port()
            ),
        ),
        None => (String::new(), String::new()),
    };
    let mids: Vec<String> = cut
        .layout
        .sections
        .iter()
        .filter_map(|section| section.mid.clone())
        .collect();
    let mut text = format!(
        "v=0\r\no=- 4611731400430051338 1 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n\
         a=group:BUNDLE {}\r\n",
        mids.join(" ")
    );
    for section in &cut.layout.sections {
        let mid = section.mid.clone().expect("a mid");
        match section.kind {
            sdp::SectionKind::Application => text.push_str(&format!(
                "m=application {port} UDP/DTLS/SCTP webrtc-datachannel\r\nc=IN IP4 {ip}\r\n\
                 {candidate}{ice_lines}{fingerprint}a=setup:passive\r\na=mid:{mid}\r\n\
                 a=sctp-port:5000\r\na=max-message-size:262144\r\n",
                port = address.port(),
                ip = address.ip(),
                fingerprint = session.fingerprint,
            )),
            sdp::SectionKind::Audio => {
                let port = if answer.decline_audio {
                    0
                } else {
                    address.port()
                };
                text.push_str(&format!(
                    "m=audio {port} UDP/TLS/RTP/SAVPF 0\r\nc=IN IP4 {ip}\r\n\
                     {candidate}{ice_lines}{fingerprint}a=setup:passive\r\na=mid:{mid}\r\n\
                     a={direction}\r\na=rtcp-mux\r\na=rtpmap:0 PCMU/8000\r\n",
                    ip = address.ip(),
                    fingerprint = session.fingerprint,
                    direction = answer.direction,
                ));
            }
        }
    }
    text
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ringing_the_app_over_its_association_keeps_the_channels_and_carries_audio_both_ways() {
    let session = connect(plain_engine(), false).await;
    chat_both_ways(&session.engine, &session.browser, &session.inbox, "before").await;
    let (desk, desk_address) = phone().await;
    let handshakes = session.engine.dtls_bridge().session_count();

    let (offer, for_desk, engine_near) = session.ring_through(PHONE, desk_address).await;

    // The session re-offer toward the app: its data channel first, then the bundled audio.
    let lines: Vec<&str> = offer.split("\r\n").collect();
    assert!(
        lines
            .iter()
            .position(|line| line.starts_with("m=application"))
            < lines.iter().position(|line| line.starts_with("m=audio")),
        "{offer}"
    );
    assert!(lines.contains(&"a=group:BUNDLE 0 1"), "{offer}");
    assert!(sdp::parse(&for_desk).is_ok(), "{for_desk}");
    assert!(
        !for_desk.contains("a=mid:"),
        "the app's bundle mid is not the desk's: {for_desk}"
    );

    media_both_ways(&session, &desk, engine_near, 0xA11C).await;
    chat_both_ways(&session.engine, &session.browser, &session.inbox, "during").await;
    assert_eq!(
        session.engine.dtls_bridge().session_count(),
        handshakes,
        "no second handshake, no second association"
    );
    assert!(timeout(QUIET, session.inbox.recv()).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_session_reoffer_is_the_data_channel_unchanged_plus_a_bundled_audio_section() {
    let session = connect(plain_engine(), false).await;
    let (_desk, desk_address) = phone().await;
    let offer = ok_sdp_text(&session.ring(PHONE, desk_offer(desk_address)).await);
    let port = session.engine_media().port();
    let fingerprint = fingerprint_text(&session);
    // RFC 3264 §8, RFC 8843 §7: the m=application section keeps its mid and port, the audio is
    // appended with a mid the session does not use, and every live mid is in the one bundle group.
    // RFC 8842 §5.5: a subsequent offer that keeps the association MUST carry a=setup:actpass, the
    // same fingerprint, and the previously assigned tls-id. RFC 8843 §7.3: the transport attributes
    // are identical across the bundle.
    let expected = format!(
        concat!(
            "v=0\r\n",
            "o=- {id} 2 IN IP4 127.0.0.1\r\n",
            "s=-\r\n",
            "t=0 0\r\n",
            "a=group:BUNDLE 0 1\r\n",
            "m=application {port} UDP/DTLS/SCTP webrtc-datachannel\r\n",
            "c=IN IP4 127.0.0.1\r\n",
            "a=mid:0\r\n",
            "{fingerprint}",
            "a=setup:actpass\r\n",
            "a=sctp-port:5000\r\n",
            "a=max-message-size:65536\r\n",
            "m=audio {port} UDP/TLS/RTP/SAVPF 0 8\r\n",
            "c=IN IP4 127.0.0.1\r\n",
            "a=mid:1\r\n",
            "a=rtpmap:0 PCMU/8000\r\n",
            "a=rtcp-mux\r\n",
            "{fingerprint}",
            "a=setup:actpass\r\n",
        ),
        id = origin_id(&offer),
        port = port,
        fingerprint = fingerprint,
    );
    assert_eq!(offer, expected);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_session_reoffer_keeps_the_ice_credentials_and_carries_the_candidates_once_per_section()
{
    let session = connect(plain_engine(), true).await;
    let (_desk, desk_address) = phone().await;
    let offer = ok_sdp_text(&session.ring(PHONE, desk_offer(desk_address)).await);
    let kept = credentials_of(&offer, "m=application");
    assert_eq!(credentials_of(&offer, "m=audio"), kept, "one ICE session");
    assert_eq!(
        Some(kept.0.as_str()),
        session.answer.info.ice_ufrag.as_deref(),
        "no restart: the credentials the data-only call answered with"
    );
    let lines: Vec<&str> = offer.split("\r\n").collect();
    assert!(lines.contains(&"a=ice-lite"), "{offer}");
    assert!(lines.contains(&"a=group:BUNDLE 0 1"), "{offer}");
    let audio = lines
        .iter()
        .position(|line| line.starts_with("m=audio"))
        .expect("audio");
    // Both sections carry the engine's candidate and its end (RFC 8838 §4.1, RFC 8445 §5.1.1).
    for section in [&lines[..audio], &lines[audio..]] {
        assert_eq!(
            section
                .iter()
                .filter(|line| line.starts_with("a=candidate:"))
                .count(),
            1,
            "{offer}"
        );
        assert!(section.contains(&"a=end-of-candidates"), "{offer}");
        assert!(section.contains(&"a=setup:actpass"), "{offer}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_app_answering_with_new_ice_credentials_keeps_the_association_and_the_audio() {
    let session = connect(plain_engine(), true).await;
    let (desk, desk_address) = phone().await;
    let offer = ok_sdp_text(&session.ring(PHONE, desk_offer(desk_address)).await);
    let engine_info = sdp::parse(
        &sdp::split_session_offer(&offer)
            .expect("a session")
            .audio_only,
    )
    .expect("the audio section");

    // The app's edge restarted ICE server-side: its answer carries credentials it did not offer with.
    let answer = app_answer(
        &session,
        &AppAnswer {
            offer: &offer,
            ice: Some((RESTARTED_UFRAG, RESTARTED_PWD)),
            direction: "sendrecv",
            decline_audio: false,
        },
    );
    let for_desk = ok_sdp_text(&session.app_answers(PHONE, answer).await);
    let engine_near = sdp::parse(&for_desk).expect("desk answer").remote_rtp;
    assert_eq!(
        session
            .engine
            .calls
            .get(CALL)
            .and_then(|call| call.near_remote_ice.clone())
            .map(|credentials| credentials.ufrag),
        Some(RESTARTED_UFRAG.to_string()),
        "the app's new credentials are the association's peer"
    );
    // The new session's checks authenticate, and the audio and the channels carry on over it.
    assert!(
        nominate_via(
            &session.browser,
            &session.stun,
            &engine_info,
            RESTARTED_UFRAG,
            (300, 3)
        )
        .await
    );
    media_both_ways(&session, &desk, engine_near, 0xA11C).await;
    chat_both_ways(
        &session.engine,
        &session.browser,
        &session.inbox,
        "after the new credentials",
    )
    .await;
    assert_eq!(session.engine.dtls_bridge().session_count(), 1);
    assert!(
        timeout(QUIET, session.inbox.recv()).await.is_err(),
        "no channel closed: the association was kept"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_app_declining_the_audio_ends_the_phone_call_and_frees_the_mline() {
    let session = connect(plain_engine(), false).await;
    let (desk, desk_address) = phone().await;
    let offer = ok_sdp_text(&session.ring(PHONE, desk_offer(desk_address)).await);
    let declined = session
        .app_answers(
            PHONE,
            app_answer(
                &session,
                &AppAnswer {
                    offer: &offer,
                    ice: None,
                    direction: "sendrecv",
                    decline_audio: true,
                },
            ),
        )
        .await;
    assert!(
        error_reason(&declined).contains("association-audio-rejected"),
        "{declined:?}"
    );
    // RFC 3264 §6: the phone call ended; the data-only call and its channels did not.
    assert!(!session.engine.calls.contains_key(PHONE));
    assert_eq!(session.engine.associations_in_flight(), 0);
    assert!(!session.phone_rides());
    chat_both_ways(&session.engine, &session.browser, &session.inbox, "after").await;
    assert_eq!(session.engine.client_call_count(CLIENT), 1);

    // The m-line is free: the next ring recycles it, same mid and port (RFC 3264 §8.2).
    let (second_desk, second_address) = phone().await;
    let _ = desk;
    let second = ok_sdp_text(&session.ring("phone-two", desk_offer(second_address)).await);
    let audio_of = |text: &str| -> Vec<String> {
        text.lines()
            .skip_while(|line| !line.starts_with("m=audio"))
            .filter(|line| line.starts_with("m=audio") || line.starts_with("a=mid:"))
            .map(str::to_string)
            .collect()
    };
    assert_eq!(audio_of(&offer), audio_of(&second));
    let for_desk = ok_sdp_text(
        &session
            .app_answers("phone-two", session.answer_text(&second, "sendrecv"))
            .await,
    );
    let engine_near = sdp::parse(&for_desk).expect("desk answer").remote_rtp;
    media_both_ways(&session, &second_desk, engine_near, 0xB22D).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_app_reoffer_while_the_session_offer_waits_for_its_answer_is_refused_as_pending() {
    let session = Arc::new(connect(plain_engine(), true).await);
    let (_desk, desk_address) = phone().await;

    // RFC 3264 §4: one offer at a time. The ring holds the session while the engine's offer is out.
    let offer = ok_sdp_text(&session.ring(PHONE, desk_offer(desk_address)).await);
    let restart = session_offer(
        session.address,
        &session.fingerprint,
        Some((RESTARTED_UFRAG, RESTARTED_PWD)),
        "sendrecv",
    );
    let refused = session.app_reoffers(restart.clone()).await;
    assert!(
        error_reason(&refused).contains("association-offer-pending"),
        "{refused:?}"
    );
    let data_only_only = super::data_only::data_only_offer(
        session.address,
        &session.certificate,
        "actpass",
        Some((RESTARTED_UFRAG, RESTARTED_PWD)),
    );
    let refused = session.app_reoffers(data_only_only).await;
    assert!(
        error_reason(&refused).contains("association-offer-pending"),
        "{refused:?}"
    );
    // The answer settles the exchange, and the session takes offers again.
    let answered = session
        .app_answers(PHONE, session.answer_text(&offer, "sendrecv"))
        .await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
    let accepted = session.app_reoffers(restart).await;
    assert!(matches!(accepted, CmdResult::Ok { .. }), "{accepted:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_ring_and_an_app_reoffer_cannot_interleave_either_way() {
    let session = Arc::new(connect(plain_engine(), false).await);
    let (_desk, desk_address) = phone().await;

    // The ring holds the session at its reservation: the app's re-offer arriving then is refused.
    let (reached, proceed) = park_next_reservation(&session.engine);
    let ring = {
        let session = session.clone();
        tokio::spawn(async move { session.ring(PHONE, desk_offer(desk_address)).await })
    };
    reached.notified().await;
    let restart = session_offer(session.address, &session.fingerprint, None, "sendrecv");
    let refused = session.app_reoffers(restart).await;
    assert!(
        error_reason(&refused).contains("association-offer-pending"),
        "{refused:?}"
    );
    proceed.notify_one();
    let offer = ok_sdp_text(&ring.await.expect("ring task"));

    // And the other way round: the app's re-offer holds the session, a second ring is refused.
    let answered = session
        .app_answers(PHONE, session.answer_text(&offer, "sendrecv"))
        .await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
    session.delete_ring(PHONE).await;
    let (reached, proceed) = park_next_reservation(&session.engine);
    let reoffer = {
        let session = session.clone();
        tokio::spawn(async move {
            session
                .app_reoffers(super::data_only::data_only_offer(
                    session.address,
                    &session.certificate,
                    "actpass",
                    None,
                ))
                .await
        })
    };
    reached.notified().await;
    let (_second, second_address) = phone().await;
    let refused = session.ring("phone-two", desk_offer(second_address)).await;
    assert!(
        error_reason(&refused).contains("association-offer-pending"),
        "{refused:?}"
    );
    assert!(!session.engine.calls.contains_key("phone-two"));
    proceed.notify_one();
    let reoffered = reoffer.await.expect("re-offer task");
    assert!(matches!(reoffered, CmdResult::Ok { .. }), "{reoffered:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_server_side_hangup_is_an_inactive_session_reoffer_and_a_late_inactive_one_is_answered() {
    let session = connect(plain_engine(), false).await;
    let (desk, desk_address) = phone().await;
    let (first, _, engine_near) = session.ring_through(PHONE, desk_address).await;
    media_both_ways(&session, &desk, engine_near, 0xA11C).await;

    // The server ends the call: the desk's SDP says inactive (RFC 3264 §8.4).
    let hangup = ok_sdp_text(
        &session
            .ring(PHONE, format!("{}a=inactive\r\n", desk_offer(desk_address)))
            .await,
    );
    let audio_of = |text: &str| -> Vec<String> {
        text.lines()
            .skip_while(|line| !line.starts_with("m=audio"))
            .filter(|line| {
                line.starts_with("m=audio")
                    || line.starts_with("a=mid:")
                    || line.starts_with("a=sendrecv")
                    || line.starts_with("a=inactive")
            })
            .map(str::to_string)
            .collect()
    };
    let port_and_mid = |lines: Vec<String>| -> Vec<String> {
        lines
            .into_iter()
            .filter(|line| !line.starts_with("a=sendrecv") && !line.starts_with("a=inactive"))
            .map(|line| line.split(' ').take(2).collect::<Vec<_>>().join(" "))
            .collect()
    };
    assert_eq!(
        port_and_mid(audio_of(&first)),
        port_and_mid(audio_of(&hangup)),
        "the port and the mid are kept"
    );
    assert!(
        audio_of(&hangup).contains(&"a=inactive".to_string()),
        "{hangup}"
    );
    assert!(hangup.contains("a=group:BUNDLE 0 1"), "{hangup}");
    let answered = session
        .app_answers(PHONE, session.answer_text(&hangup, "inactive"))
        .await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
    session.delete_ring(PHONE).await;
    chat_both_ways(
        &session.engine,
        &session.browser,
        &session.inbox,
        "after the hangup",
    )
    .await;

    // 30 ms later the app's own end-of-call arrives as an inactive re-offer of the session: answered
    // inactive on the freed m-line, port and mid kept, nothing behind it (RFC 3264 §6.1).
    let late = session
        .app_reoffers(session_offer(
            session.address,
            &session.fingerprint,
            None,
            "inactive",
        ))
        .await;
    let late = ok_sdp_text(&late);
    assert!(
        audio_of(&late).contains(&"a=inactive".to_string()),
        "{late}"
    );
    assert_eq!(
        port_and_mid(audio_of(&first)),
        port_and_mid(audio_of(&late)),
        "{late}"
    );
    assert!(!session.phone_rides());
}

/// `offer`'s session with the audio section first, as an app that added audio before its data
/// channel would write it.
fn audio_first(offer: &str) -> String {
    let lines: Vec<&str> = offer.split("\r\n").collect();
    let application = lines
        .iter()
        .position(|line| line.starts_with("m=application"))
        .expect("application");
    let audio = lines
        .iter()
        .position(|line| line.starts_with("m=audio"))
        .expect("audio");
    let (head, rest) = lines.split_at(application);
    let (data, media) = rest.split_at(audio - application);
    let media: Vec<&str> = media
        .iter()
        .copied()
        .filter(|line| !line.is_empty())
        .collect();
    format!(
        "{}\r\n{}\r\n{}\r\n",
        head.join("\r\n").trim_end_matches("\r\n"),
        media.join("\r\n"),
        data.join("\r\n").trim_end_matches("\r\n"),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_mline_a_call_frees_is_recycled_by_the_next_call_on_either_side_in_its_place() {
    let session = connect(plain_engine(), false).await;
    let sections_of = |text: &str| -> Vec<String> {
        text.lines()
            .filter(|line| {
                line.starts_with("m=")
                    || line.starts_with("a=mid:")
                    || line.starts_with("a=group:BUNDLE")
            })
            .map(|line| line.split(' ').take(1).collect::<Vec<_>>().join(" "))
            .collect()
    };

    // 1. The app calls out with its audio line first: the session is [audio, application].
    let (desk_one, desk_one_address) = phone().await;
    let near_offer = audio_first(&session.offer("sendrecv"));
    let far_offer = ok_sdp_text(
        &session
            .phone_offer_with(PHONE, near_offer, Some(near_association()))
            .await,
    );
    let engine_far = sdp::parse(&far_offer).expect("far offer").remote_rtp;
    let answered = ok_sdp_text(&session.desk_answer(PHONE, desk_one_address).await);
    media_both_ways(&session, &desk_one, engine_far, 0xA11C).await;
    let near_order = sections_of(&answered);
    assert!(
        answered.find("m=audio") < answered.find("m=application"),
        "{answered}"
    );
    session.delete_phone(PHONE).await;

    // 2. The desk rings the app: the freed line is recycled where it was, with its mid.
    let (desk_two, desk_two_address) = phone().await;
    let (ring, _, engine_near) = session.ring_through("ring-two", desk_two_address).await;
    assert_eq!(sections_of(&ring), near_order, "{ring}");
    assert!(ring.find("m=audio") < ring.find("m=application"), "{ring}");
    media_both_ways(&session, &desk_two, engine_near, 0xB22D).await;
    session.delete_ring("ring-two").await;

    // 3. And the app calls out again on the line the ring freed.
    let (desk_three, desk_three_address) = phone().await;
    let near_again = ok_sdp_text(
        &session
            .phone_offer_with(
                "phone-three",
                audio_first(&session.offer("sendrecv")),
                Some(near_association()),
            )
            .await,
    );
    let engine_far_three = sdp::parse(&near_again).expect("far offer").remote_rtp;
    let again = ok_sdp_text(&session.desk_answer("phone-three", desk_three_address).await);
    assert_eq!(sections_of(&again), near_order, "{again}");
    media_both_ways(&session, &desk_three, engine_far_three, 0xC33E).await;
    chat_both_ways(&session.engine, &session.browser, &session.inbox, "after").await;
    assert_eq!(session.engine.dtls_bridge().session_count(), 1);
}

/// The association of a call whose app offers (`side: near`), as the app calling out names it.
fn near_association() -> Association {
    Association {
        side: AssociationSide::Near,
        ..far_association()
    }
}

/// Delete the data-only call, then read what the controller was told: every channel closes
/// `association_lost`, and the phone call ends with the reason `association_lost`.
async fn delete_data_only_and_expect_the_phone_call_lost(session: &mut Session) {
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
    loop {
        if let ControlEvent::DataChannelClosed { reason, .. } = next_data(&session.inbox).await {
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
    assert_eq!(session.engine.dtls_bridge().session_count(), 0);
    assert_eq!(session.engine.dtls_bridge().floor_channel_count(), 0);
    assert!(session.engine.association_registries_are_empty());
    assert!(session.engine.associations_described().eq(&0));
    assert_eq!(session.engine.client_call_count(CLIENT), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_the_data_only_call_while_the_app_is_rung_ends_the_phone_call_lost() {
    let mut session = connect(plain_engine(), false).await;
    let (_desk, desk_address) = phone().await;
    // Mid-ring: the session offer is out and the app has not answered.
    let offer = ok_sdp_text(&session.ring(PHONE, desk_offer(desk_address)).await);
    assert!(!offer.is_empty());
    assert_eq!(session.engine.associations_in_flight(), 1);
    delete_data_only_and_expect_the_phone_call_lost(&mut session).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deleting_the_data_only_call_while_the_app_talks_ends_the_phone_call_lost() {
    let mut session = connect(plain_engine(), false).await;
    let (desk, desk_address) = phone().await;
    let (_, _, engine_near) = session.ring_through(PHONE, desk_address).await;
    media_both_ways(&session, &desk, engine_near, 0xA11C).await;
    let endpoint = near_endpoint(&session.engine);
    delete_data_only_and_expect_the_phone_call_lost(&mut session).await;
    assert!(!session.engine.media().owns(endpoint));
    // Deleting the phone call afterwards names an unknown call, as for any ended call.
    let late = session
        .engine
        .handle(
            CLIENT,
            Command::Delete {
                call_id: PHONE.into(),
                from_tag: DESK.into(),
                to_tag: None,
            },
        )
        .await;
    assert!(error_reason(&late).contains("unknown call"), "{late:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stranger_on_the_shared_endpoint_cannot_inject_into_or_steal_a_ringing_call() {
    let session = connect(plain_engine(), true).await;
    let (desk, desk_address) = phone().await;
    let (_, _, engine_near) = session.ring_through(PHONE, desk_address).await;
    media_both_ways(&session, &desk, engine_near, 0xA11C).await;
    let engine_port = session.engine_media();

    // RTPbleed: a source no check validated cannot inject audio into the call, nor receive it.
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
    desk.send_to(&rtp_packet(0xDE5C, 50, PAYLOAD_TYPE, 0x33), engine_near)
        .await
        .expect("desk send");
    let mut heard = [0u8; 2048];
    assert!(
        timeout(QUIET, stranger.recv_from(&mut heard))
            .await
            .is_err(),
        "and the desk's audio does not go to it"
    );
    media_both_ways(&session, &desk, engine_near, 0xA11D).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stranger_cannot_inject_when_the_session_runs_no_ice_either() {
    // Without ICE the gate is the app's exact signalled address (docs/security-and-nat.md §4 layer 2),
    // whatever the answer's profile asks of the gate.
    let session = connect(plain_engine(), false).await;
    let (desk, desk_address) = phone().await;
    let offer = ok_sdp_text(&session.ring(PHONE, desk_offer(desk_address)).await);
    let widened = ProfileFlags {
        flags: vec!["symmetric".to_string()],
        ..ProfileFlags::default()
    };
    let answered = session
        .engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: PHONE.into(),
                from_tag: DESK.into(),
                to_tag: APP.into(),
                sdp: session.answer_text(&offer, "sendrecv"),
                profile: widened,
                association: Some(far_association()),
            },
        )
        .await;
    let engine_near = sdp::parse(&ok_sdp_text(&answered))
        .expect("desk answer")
        .remote_rtp;
    let engine_port = session.engine_media();
    // The gate is on the source address (docs/security-and-nat.md §4 layer 2): a stranger comes from
    // another one.
    let (stranger, _) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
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
    media_both_ways(&session, &desk, engine_near, 0xA11C).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_refusals_of_a_ring_are_the_same_named_tokens_as_for_the_app_calling_out() {
    let session = connect(plain_engine(), false).await;
    let (desk, desk_address) = phone().await;
    let calls = session.engine.calls.len();
    let before = session.engine.endpoint_calls.len();
    let unknown = session
        .engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: PHONE.into(),
                from_tag: DESK.into(),
                sdp: desk_offer(desk_address),
                profile: ProfileFlags::default(),
                association: Some(Association {
                    call_id: "no-such-call".into(),
                    ..far_association()
                }),
            },
        )
        .await;
    assert!(
        error_reason(&unknown).contains("association-not-found"),
        "{unknown:?}"
    );
    let other = ClientId(2);
    let _other_events = session.engine.register_client(other);
    let stranger = session
        .engine
        .handle(
            other,
            Command::Offer {
                call_id: "stranger-call".into(),
                from_tag: DESK.into(),
                sdp: desk_offer(desk_address),
                profile: ProfileFlags::default(),
                association: Some(far_association()),
            },
        )
        .await;
    assert!(
        error_reason(&stranger).contains("association-not-found"),
        "{stranger:?}"
    );
    // A session as the desk's offer is not one audio section.
    let session_as_offer = session.ring(PHONE, session.offer_for_ring()).await;
    assert!(
        error_reason(&session_as_offer).contains("association-sdp-invalid"),
        "{session_as_offer:?}"
    );
    assert_eq!(session.engine.calls.len(), calls);
    assert_eq!(session.engine.endpoint_calls.len(), before);
    assert!(session.engine.association_registries_are_empty());

    // Busy: one phone call at a time, the first one untouched.
    let (_, _, engine_near) = session.ring_through(PHONE, desk_address).await;
    let busy = session.ring("second", desk_offer(desk_address)).await;
    assert!(error_reason(&busy).contains("association-busy"), "{busy:?}");
    assert!(!session.engine.calls.contains_key("second"));
    media_both_ways(&session, &desk, engine_near, 0xA11C).await;
    // The side cannot change under a live call.
    let other_side = session
        .engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: PHONE.into(),
                from_tag: "app".into(),
                sdp: session.offer("sendrecv"),
                profile: ProfileFlags::default(),
                association: Some(near_association()),
            },
        )
        .await;
    assert!(
        error_reason(&other_side).contains("association-side-changed"),
        "{other_side:?}"
    );
}

impl Session {
    /// A session (two sections), which a desk never offers.
    fn offer_for_ring(&self) -> String {
        self.offer("sendrecv")
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_on_another_dtls_identity_or_in_the_wrong_order_is_refused_and_the_call_stays_pending(
) {
    let session = connect(plain_engine(), false).await;
    let (desk, desk_address) = phone().await;
    let offer = ok_sdp_text(&session.ring(PHONE, desk_offer(desk_address)).await);
    let good = session.answer_text(&offer, "sendrecv");
    // Another certificate: a new association, which the call cannot ride (RFC 8842 §5.5).
    let other = siphon_rtp_dtls::DtlsCertificate::generate().expect("certificate");
    let other_line = super::webrtc_floor_channel::fingerprint_line(&other);
    let changed = good.replace(&session.fingerprint, &other_line);
    let refused = session.app_answers(PHONE, changed).await;
    assert!(
        error_reason(&refused).contains("association-dtls-changed"),
        "{refused:?}"
    );
    // The same role as the engine's: the roles would collide.
    let colliding = good.replace("a=setup:passive", "a=setup:active");
    let refused = session.app_answers(PHONE, colliding).await;
    assert!(
        error_reason(&refused).contains("association-dtls-changed"),
        "{refused:?}"
    );
    // Sections in another order than offered (RFC 3264 §6).
    let reordered = audio_first(&good);
    let refused = session.app_answers(PHONE, reordered).await;
    assert!(
        error_reason(&refused).contains("association-sdp-invalid"),
        "{refused:?}"
    );
    // None of it moved the transport: the call is still waiting, and the right answer completes it.
    assert_eq!(session.engine.associations_in_flight(), 1);
    let answered = session.app_answers(PHONE, good).await;
    let engine_near = sdp::parse(&ok_sdp_text(&answered))
        .expect("desk answer")
        .remote_rtp;
    media_both_ways(&session, &desk, engine_near, 0xA11C).await;
    chat_both_ways(&session.engine, &session.browser, &session.inbox, "after").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn under_the_full_agent_the_app_is_rung_and_an_answer_with_new_credentials_is_adopted() {
    use super::full_ice_roles::browser_agent;
    let session = connect_full().await;
    let (desk, desk_address) = phone().await;
    let offer = ok_sdp_text(&session.ring(PHONE, desk_offer(desk_address)).await);
    assert!(
        !offer.contains("a=ice-lite"),
        "a full agent never advertises lite (RFC 8445 §5.1.1): {offer}"
    );
    let answer = app_answer(
        &session,
        &AppAnswer {
            offer: &offer,
            ice: Some((RESTARTED_UFRAG, RESTARTED_PWD)),
            direction: "sendrecv",
            decline_audio: false,
        },
    );
    let for_desk = ok_sdp_text(&session.app_answers(PHONE, answer).await);
    let engine_near = sdp::parse(&for_desk).expect("desk answer").remote_rtp;
    let info = sdp::parse(
        &sdp::split_session_offer(&offer)
            .expect("a session")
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
        super::data_only::run_over_browser(
            &session.engine,
            &mut agent,
            &session.browser,
            &session.stun,
            session.address,
            near_endpoint(&session.engine),
        )
        .await,
        "the app's new session selects a pair"
    );
    media_both_ways(&session, &desk, engine_near, 0xA11C).await;
    chat_both_ways(&session.engine, &session.browser, &session.inbox, "after").await;
    assert_eq!(session.engine.dtls_bridge().session_count(), 1);
    session.delete_ring(PHONE).await;
    chat_both_ways(
        &session.engine,
        &session.browser,
        &session.inbox,
        "after the call",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_desk_rings_the_app_and_each_is_keyed_apart() {
    use super::dtls_sdes_transcrypt::DeskPhone;
    use siphon_rtp_srtp::sdes::{CryptoAttribute, CryptoSuite};
    let session = connect(plain_engine(), false).await;
    let (desk, desk_address) = phone().await;
    let desk_key =
        CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("the desk's key");
    let desk_sdp = format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/SAVP 0\r\na=rtpmap:0 PCMU/8000\r\na=rtcp-mux\r\na={crypto}\r\n",
        ip = desk_address.ip(),
        port = desk_address.port(),
        crypto = desk_key.to_attribute_value(),
    );
    let offer = ok_sdp_text(&session.ring(PHONE, desk_sdp).await);
    let answered = session
        .app_answers(PHONE, session.answer_text(&offer, "sendrecv"))
        .await;
    let for_desk = sdp::parse(&ok_sdp_text(&answered)).expect("the answer for the desk");
    assert!(
        for_desk.secure && !for_desk.dtls,
        "SDES toward the desk: {for_desk:?}"
    );
    assert_eq!(
        session.engine.calls.get(PHONE).map(|call| call.pipeline),
        Some(PipelineKind::DtlsTranscryptMedia)
    );
    let key_toward_desk = *for_desk
        .crypto
        .first()
        .expect("the engine's key toward the desk");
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
    assert_eq!(
        opened.expect("the desk opens what the engine sent it")[12],
        0x55
    );
    // And the desk's, under its keys, reaches the app under the association's.
    let mut heard = None;
    for sequence in 0..10u16 {
        let sealed = desk_phone.seal(&rtp_packet(0xDE5C, sequence, PAYLOAD_TYPE, 0x33));
        desk.send_to(&sealed, for_desk.remote_rtp)
            .await
            .expect("desk send");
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
    chat_both_ways(&session.engine, &session.browser, &session.inbox, "during").await;
    assert_eq!(session.engine.dtls_bridge().session_count(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ringing_over_an_ice_lite_session_keeps_its_credentials_and_carries_audio_both_ways() {
    let session = connect(plain_engine(), true).await;
    let (desk, desk_address) = phone().await;
    let (offer, _, engine_near) = session.ring_through(PHONE, desk_address).await;
    assert_eq!(
        credentials_of(&offer, "m=audio"),
        credentials_of(&offer, "m=application")
    );
    media_both_ways(&session, &desk, engine_near, 0xA11C).await;
    chat_both_ways(&session.engine, &session.browser, &session.inbox, "during").await;
    assert_eq!(session.engine.dtls_bridge().session_count(), 1);
    session.delete_ring(PHONE).await;
    chat_both_ways(&session.engine, &session.browser, &session.inbox, "after").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ice_restart_of_the_app_while_it_talks_keeps_the_ringing_calls_audio_and_the_association(
) {
    let session = connect(plain_engine(), true).await;
    let (desk, desk_address) = phone().await;
    let (offer, _, engine_near) = session.ring_through(PHONE, desk_address).await;
    media_both_ways(&session, &desk, engine_near, 0xA11C).await;
    let before = credentials_of(&offer, "m=audio");

    // RFC 8445 §9: the app restarts ICE with the phone call up, keeping its DTLS identity.
    let restarted = ok_sdp_text(
        &session
            .app_reoffers(session_offer(
                session.address,
                &session.fingerprint,
                Some((RESTARTED_UFRAG, RESTARTED_PWD)),
                "sendrecv",
            ))
            .await,
    );
    let after = credentials_of(&restarted, "m=audio");
    assert_ne!(
        after, before,
        "a restart is answered with fresh local credentials"
    );
    assert_eq!(credentials_of(&restarted, "m=application"), after);
    let info = sdp::parse(
        &sdp::split_session_offer(&restarted)
            .expect("a session")
            .audio_only,
    )
    .expect("the audio section");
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
    media_both_ways(&session, &desk, engine_near, 0xA11D).await;
    chat_both_ways(
        &session.engine,
        &session.browser,
        &session.inbox,
        "after restart",
    )
    .await;
    assert_eq!(session.engine.dtls_bridge().session_count(), 1);
    assert!(timeout(QUIET, session.inbox.recv()).await.is_err());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_reoffer_verb_on_a_ringing_phone_call_names_the_verb_that_serves_it() {
    let session = connect(plain_engine(), false).await;
    let (_desk, desk_address) = phone().await;
    let (_, _, _) = session.ring_through(PHONE, desk_address).await;
    let reoffer = |from_tag: &str| {
        session.engine.handle(
            CLIENT,
            Command::Reoffer {
                call_id: PHONE.into(),
                from_tag: from_tag.into(),
                sdp: desk_offer(desk_address),
                profile: ProfileFlags::default(),
            },
        )
    };
    let from_desk = reoffer(DESK).await;
    assert!(
        error_reason(&from_desk).contains("association-reoffer-via-offer"),
        "{from_desk:?}"
    );
    let from_app = reoffer(APP).await;
    assert!(
        error_reason(&from_app).contains("association-reoffer-unsupported"),
        "{from_app:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn registries_drain_after_many_alternating_calls_on_one_association() {
    let session = connect(plain_engine(), false).await;
    for round in 0..6u16 {
        let (desk, desk_address) = phone().await;
        let call = format!("call-{round}");
        if round % 2 == 0 {
            let (_, _, engine_near) = session.ring_through(&call, desk_address).await;
            media_both_ways(&session, &desk, engine_near, 0xA000 + u32::from(round)).await;
            session.delete_ring(&call).await;
        } else {
            let far_offer = ok_sdp_text(
                &session
                    .phone_offer_with(&call, session.offer("sendrecv"), Some(near_association()))
                    .await,
            );
            let engine_far = sdp::parse(&far_offer).expect("far offer").remote_rtp;
            let answered = session
                .desk_answer_with(&call, sdp_for(desk_address, true))
                .await;
            assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
            media_both_ways(&session, &desk, engine_far, 0xB000 + u32::from(round)).await;
            session.delete_phone(&call).await;
        }
        assert_eq!(session.engine.calls.len(), 1);
        assert_eq!(session.engine.associations_in_flight(), 0);
        assert!(!session.phone_rides());
    }
    assert_eq!(session.engine.associations_described(), 1);
    delete_data_only_and_expect_the_phone_call_lost_none(&session).await;
}

/// Delete the data-only call with no phone call on it: every registry drains.
async fn delete_data_only_and_expect_the_phone_call_lost_none(session: &Session) {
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
    assert!(session.engine.calls.is_empty());
    assert!(session.engine.association_registries_are_empty());
    assert_eq!(session.engine.associations_described(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_app_picking_a_codec_the_desk_did_not_offer_is_transcoded_on_the_association() {
    let session = connect(plain_engine(), false).await;
    let (desk, desk_address) = phone().await;
    // The desk offers G.711; the controller adds G.722 to what the app is offered (the profile's own
    // codec directive, so the offer is the same for the same inputs).
    let profile = ProfileFlags {
        flags: vec!["codec-transcode-G722".to_string()],
        ..ProfileFlags::default()
    };
    let offer = ok_sdp_text(
        &session
            .ring_with(PHONE, desk_offer(desk_address), profile)
            .await,
    );
    let formats = offer
        .lines()
        .find(|line| line.starts_with("m=audio"))
        .expect("audio")
        .to_string();
    assert!(formats.ends_with("UDP/TLS/RTP/SAVPF 0 8 9"), "{offer}");
    assert!(offer.contains("a=rtpmap:9 G722/8000"), "{offer}");

    // The app answers G.722 only.
    let answer = session
        .answer_text(&offer, "sendrecv")
        .replace("UDP/TLS/RTP/SAVPF 0", "UDP/TLS/RTP/SAVPF 9")
        .replace("a=rtpmap:0 PCMU/8000", "a=rtpmap:9 G722/8000");
    let for_desk = ok_sdp_text(&session.app_answers(PHONE, answer).await);
    let desk_side = sdp::parse(&for_desk).expect("desk answer");
    assert_eq!(
        desk_side.primary_codec().map(|codec| codec.encoding_name),
        Some("PCMU".to_string()),
        "the desk keeps the codec it offered: {for_desk}"
    );
    assert_eq!(
        session.engine.calls.get(PHONE).map(|call| call.pipeline),
        Some(PipelineKind::DtlsMedia)
    );

    // The desk's G.711 reaches the app as G.722, and the app's G.722 reaches the desk as G.711.
    let mut buffer = [0u8; 2048];
    let mut at_desk = None;
    for sequence in 0..20u16 {
        session
            .browser
            .order(super::webrtc_floor_channel::Order::Media(rtp_packet(
                0xA11C, sequence, 9, 0x55,
            )));
        if let Ok(Ok((length, _))) =
            timeout(Duration::from_millis(100), desk.recv_from(&mut buffer)).await
        {
            at_desk = Some((buffer[1] & 0x7F, length));
            break;
        }
    }
    assert_eq!(
        at_desk,
        Some((0, 12 + 160)),
        "the app's G.722 arrives as PCMU"
    );
    let mut at_app = None;
    for sequence in 0..20u16 {
        desk.send_to(&rtp_packet(0xDE5C, sequence, 0, 0xD5), desk_side.remote_rtp)
            .await
            .expect("desk send");
        if let Some(packet) = session
            .browser
            .receive_media(Duration::from_millis(100))
            .await
        {
            at_app = Some((packet[1] & 0x7F, packet.len()));
            break;
        }
    }
    assert_eq!(
        at_app,
        Some((9, 12 + 160)),
        "the desk's PCMU arrives as G.722"
    );
    chat_both_ways(&session.engine, &session.browser, &session.inbox, "during").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn verbs_that_would_move_the_borrowed_transport_are_refused_by_name() {
    let session = connect(plain_engine(), false).await;
    let (desk, desk_address) = phone().await;
    let (_, _, engine_near) = session.ring_through(PHONE, desk_address).await;
    let checkpoint = session
        .engine
        .handle(
            CLIENT,
            Command::Checkpoint {
                call_id: PHONE.into(),
                from_tag: DESK.into(),
            },
        )
        .await;
    assert!(
        error_reason(&checkpoint).contains("association-call"),
        "{checkpoint:?}"
    );
    // The call is untouched.
    media_both_ways(&session, &desk, engine_near, 0xA11C).await;
}

/// Park the next ring of `engine` at `point` ("before-reserve" or "after-build").
fn park_ring_at(
    engine: &Engine<UdpLoopbackDatapath>,
    point: &'static str,
) -> (Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>) {
    let reached = Arc::new(tokio::sync::Notify::new());
    let proceed = Arc::new(tokio::sync::Notify::new());
    engine
        .ring_gates
        .lock()
        .expect("hook")
        .insert(point, (reached.clone(), proceed.clone()));
    (reached, proceed)
}

async fn delete_data_only(session: &Session) {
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
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_data_only_call_deleted_while_the_ring_holds_the_session_fails_the_ring_cleanly() {
    let session = Arc::new(connect(plain_engine(), false).await);
    let (_desk, desk_address) = phone().await;
    // The ring has reserved the session and is about to build the phone call on its endpoint.
    let (reached, proceed) = super::association::park_next_reservation(&session.engine);
    let ring = {
        let session = session.clone();
        tokio::spawn(async move { session.ring(PHONE, desk_offer(desk_address)).await })
    };
    reached.notified().await;
    delete_data_only(&session).await;
    proceed.notify_one();
    let result = ring.await.expect("ring task");
    assert!(
        error_reason(&result).contains("association-"),
        "the ring fails by name: {result:?}"
    );
    assert!(session.engine.calls.is_empty(), "no orphan phone call");
    assert!(session.engine.endpoint_calls.is_empty());
    assert!(session.engine.association_registries_are_empty());
    assert_eq!(session.engine.client_call_count(CLIENT), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_data_only_call_deleted_while_the_phone_call_is_built_fails_the_ring_and_frees_it() {
    let session = Arc::new(connect(plain_engine(), false).await);
    let (_desk, desk_address) = phone().await;
    let (reached, proceed) = park_ring_at(&session.engine, "after-build");
    let ring = {
        let session = session.clone();
        tokio::spawn(async move { session.ring(PHONE, desk_offer(desk_address)).await })
    };
    reached.notified().await;
    delete_data_only(&session).await;
    proceed.notify_one();
    let result = ring.await.expect("ring task");
    assert!(
        error_reason(&result).contains("association-"),
        "the ring fails by name: {result:?}"
    );
    assert!(session.engine.calls.is_empty(), "no orphan phone call");
    assert!(session.engine.endpoint_calls.is_empty());
    assert!(session.engine.association_registries_are_empty());
    assert_eq!(session.engine.client_call_count(CLIENT), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_install_leaves_the_ringing_phone_call_reserved_and_reachable() {
    let mut session = connect(plain_engine(), false).await;
    let (_desk, desk_address) = phone().await;
    let offer = ok_sdp_text(&session.ring(PHONE, desk_offer(desk_address)).await);
    let desk_endpoint = session.engine.calls.get(PHONE).expect("call").near.rtp.id;
    *session.engine.redirect_fault.lock().expect("hook") = Some(desk_endpoint);
    let failed = session
        .app_answers(PHONE, session.answer_text(&offer, "sendrecv"))
        .await;
    *session.engine.redirect_fault.lock().expect("hook") = None;
    assert!(matches!(failed, CmdResult::Error { .. }), "{failed:?}");

    // The phone call is still in the table, so it is still the association's: no second one takes
    // the transport under it, and the data-only call's end reaches it.
    assert!(session.engine.calls.contains_key(PHONE));
    assert_eq!(session.engine.associations_in_flight(), 1);
    let (_second, second_address) = phone().await;
    let busy = session.ring("second", desk_offer(second_address)).await;
    assert!(error_reason(&busy).contains("association-busy"), "{busy:?}");
    delete_data_only_and_expect_the_phone_call_lost(&mut session).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_install_leaves_the_calling_out_phone_call_reserved_and_reachable() {
    let mut session = connect(plain_engine(), false).await;
    let (_desk, desk_address) = phone().await;
    let offered = session
        .phone_offer_with(PHONE, session.offer("sendrecv"), Some(near_association()))
        .await;
    assert!(matches!(offered, CmdResult::Ok { .. }), "{offered:?}");
    let desk_endpoint = session
        .engine
        .calls
        .get(PHONE)
        .expect("call")
        .far_leg()
        .rtp
        .id;
    *session.engine.redirect_fault.lock().expect("hook") = Some(desk_endpoint);
    let failed = session.desk_answer(PHONE, desk_address).await;
    *session.engine.redirect_fault.lock().expect("hook") = None;
    assert!(matches!(failed, CmdResult::Error { .. }), "{failed:?}");
    assert!(session.engine.calls.contains_key(PHONE));
    assert_eq!(session.engine.associations_in_flight(), 1);
    let busy = session
        .phone_offer_with(
            "second",
            session.offer("sendrecv"),
            Some(near_association()),
        )
        .await;
    assert!(error_reason(&busy).contains("association-busy"), "{busy:?}");
    delete_data_only_and_expect_the_phone_call_lost(&mut session).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ice_restart_that_completes_before_the_ring_reserves_is_the_one_it_offers() {
    let session = Arc::new(connect(plain_engine(), true).await);
    let (_desk, desk_address) = phone().await;
    let (reached, proceed) = park_ring_at(&session.engine, "before-reserve");
    let ring = {
        let session = session.clone();
        tokio::spawn(async move { session.ring(PHONE, desk_offer(desk_address)).await })
    };
    reached.notified().await;
    // The app restarts ICE of its data-only session: it completes, the ring has reserved nothing.
    let restarted = ok_sdp_text(
        &session
            .app_reoffers(super::data_only::data_only_offer(
                session.address,
                &session.certificate,
                "actpass",
                Some((RESTARTED_UFRAG, RESTARTED_PWD)),
            ))
            .await,
    );
    proceed.notify_one();
    let offer = ok_sdp_text(&ring.await.expect("ring task"));
    let fresh = credentials_of(&restarted, "m=application");
    assert_eq!(credentials_of(&offer, "m=application"), fresh);
    assert_eq!(credentials_of(&offer, "m=audio"), fresh);
}

/// The audio section of `text`, as its attribute lines.
fn audio_lines(text: &str) -> Vec<&str> {
    text.split("\r\n")
        .skip_while(|line| !line.starts_with("m=audio"))
        .collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_app_restarting_ice_is_answered_with_the_complement_of_its_own_direction_when_rung() {
    // RFC 3264 §6.1: the answer to a sendonly offer is recvonly and the reverse, whichever way the
    // app first answered.
    for (own, answered) in [("recvonly", "sendonly"), ("sendonly", "recvonly")] {
        let session = connect(plain_engine(), true).await;
        let (_desk, desk_address) = phone().await;
        let offer = ok_sdp_text(&session.ring(PHONE, desk_offer(desk_address)).await);
        let answered_by_desk = session
            .app_answers(PHONE, session.answer_text(&offer, own))
            .await;
        assert!(
            matches!(answered_by_desk, CmdResult::Ok { .. }),
            "{answered_by_desk:?}"
        );
        let restarted = ok_sdp_text(
            &session
                .app_reoffers(session_offer(
                    session.address,
                    &session.fingerprint,
                    Some((RESTARTED_UFRAG, RESTARTED_PWD)),
                    own,
                ))
                .await,
        );
        let lines = audio_lines(&restarted);
        assert!(
            lines.contains(&format!("a={answered}").as_str()),
            "{own}: {restarted}"
        );
        assert!(
            !lines.contains(&format!("a={own}").as_str()),
            "{own}: {restarted}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_app_restarting_ice_is_answered_with_the_complement_of_its_own_direction_when_it_called(
) {
    for (own, desk_says, answered) in [
        ("sendonly", "recvonly", "recvonly"),
        ("recvonly", "sendonly", "sendonly"),
    ] {
        let session = connect(plain_engine(), true).await;
        let (_desk, desk_address) = phone().await;
        let far_offer = ok_sdp_text(&session.phone_offer(PHONE, own).await);
        assert!(far_offer.contains("a="), "{far_offer}");
        let for_app = session
            .desk_answer_with(
                PHONE,
                sdp_for(desk_address, true).replace(
                    "a=rtcp-mux\r\n",
                    &format!("a=rtcp-mux\r\na={desk_says}\r\n"),
                ),
            )
            .await;
        assert!(matches!(for_app, CmdResult::Ok { .. }), "{for_app:?}");
        let restarted = ok_sdp_text(
            &session
                .phone_offer_with(
                    PHONE,
                    session_offer(
                        session.address,
                        &session.fingerprint,
                        Some((RESTARTED_UFRAG, RESTARTED_PWD)),
                        own,
                    ),
                    Some(near_association()),
                )
                .await,
        );
        let _ = restarted;
        let answer = ok_sdp_text(
            &session
                .desk_answer_with(
                    PHONE,
                    sdp_for(desk_address, true).replace(
                        "a=rtcp-mux\r\n",
                        &format!("a=rtcp-mux\r\na={desk_says}\r\n"),
                    ),
                )
                .await,
        );
        let lines = audio_lines(&answer);
        assert!(
            lines.contains(&format!("a={answered}").as_str()),
            "{own}: {answer}"
        );
    }
}

/// What crosses between the app and the desk, counted at the two independent peers: whether one RTP
/// packet from the app reaches the desk and one from the desk reaches the app, and the same for an
/// RTCP receiver report. Distinct `ssrc` and `base` keep the attempts apart.
async fn heard_both_ways(
    session: &Session,
    desk: &UdpSocket,
    engine_desk_port: SocketAddr,
    (ssrc, base): (u32, u16),
) -> Heard {
    let mut buffer = [0u8; 2048];
    let mut rtp_to_desk = false;
    for step in 0..6u16 {
        session
            .browser
            .order(super::webrtc_floor_channel::Order::Media(rtp_packet(
                ssrc,
                base + step,
                PAYLOAD_TYPE,
                0x55,
            )));
        if let Ok(Ok((length, _))) =
            timeout(Duration::from_millis(60), desk.recv_from(&mut buffer)).await
        {
            if length == 12 + 160 && buffer[12] == 0x55 {
                rtp_to_desk = true;
                break;
            }
        }
    }
    let mut rtp_to_app = false;
    for step in 0..6u16 {
        desk.send_to(
            &rtp_packet(ssrc ^ 0xFF, base + step, PAYLOAD_TYPE, 0x33),
            engine_desk_port,
        )
        .await
        .expect("desk send");
        if let Some(packet) = session
            .browser
            .receive_media(Duration::from_millis(60))
            .await
        {
            if packet[12] == 0x33 {
                rtp_to_app = true;
                break;
            }
        }
    }
    // RFC 3264 §5.1: "RTCP is still sent and received for sendonly, recvonly, and inactive
    // streams", so a receiver report (RFC 3550 §6.4.2) crosses whatever the direction.
    let report = |ssrc: u32| {
        let mut packet = vec![0x80, 201, 0, 1];
        packet.extend_from_slice(&ssrc.to_be_bytes());
        packet
    };
    let mut rtcp_to_desk = false;
    for _ in 0..4 {
        session
            .browser
            .order(super::webrtc_floor_channel::Order::Media(report(0xA11C)));
        if let Ok(Ok((length, _))) =
            timeout(Duration::from_millis(60), desk.recv_from(&mut buffer)).await
        {
            if length >= 8 && (200..=204).contains(&buffer[1]) {
                rtcp_to_desk = true;
                break;
            }
        }
    }
    let mut rtcp_to_app = false;
    for _ in 0..4 {
        desk.send_to(&report(0xDE5C), engine_desk_port)
            .await
            .expect("desk send");
        if session
            .browser
            .receive_rtcp(Duration::from_millis(60))
            .await
            .is_some()
        {
            rtcp_to_app = true;
            break;
        }
    }
    Heard {
        rtp: (rtp_to_desk, rtp_to_app),
        rtcp: (rtcp_to_desk, rtcp_to_app),
    }
}

/// The result of [`heard_both_ways`]: each pair is (app to desk, desk to app).
#[derive(Debug, PartialEq, Eq)]
struct Heard {
    rtp: (bool, bool),
    rtcp: (bool, bool),
}

impl Heard {
    /// RTP as the directions allow it, RTCP both ways whatever they are.
    fn rtp_only(rtp: (bool, bool)) -> Self {
        Self {
            rtp,
            rtcp: (true, true),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rung_calls_media_follows_the_negotiated_directions_and_resumes() {
    let session = connect(plain_engine(), false).await;
    let (desk, desk_address) = phone().await;
    let (_, _, engine_near) = session.ring_through(PHONE, desk_address).await;
    assert_eq!(
        heard_both_ways(&session, &desk, engine_near, (0xA100, 0)).await,
        Heard::rtp_only((true, true))
    );

    // The app answers recvonly: it only receives (RFC 3264 §5.1), so nothing it sends is relayed.
    for (step, (app_says, expected)) in [
        ("recvonly", Heard::rtp_only((false, true))),
        ("sendonly", Heard::rtp_only((true, false))),
        ("inactive", Heard::rtp_only((false, false))),
        ("sendrecv", Heard::rtp_only((true, true))),
    ]
    .into_iter()
    .enumerate()
    {
        let desk_sdp = match app_says {
            "inactive" => format!("{}a=inactive\r\n", desk_offer(desk_address)),
            _ => desk_offer(desk_address),
        };
        let reoffer = ok_sdp_text(&session.ring(PHONE, desk_sdp).await);
        let answered = session
            .app_answers(PHONE, session.answer_text(&reoffer, app_says))
            .await;
        assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
        assert_eq!(
            heard_both_ways(
                &session,
                &desk,
                engine_near,
                (0xA200 + step as u32, 100 * (step as u16 + 1))
            )
            .await,
            expected,
            "app is {app_says}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_called_out_calls_media_follows_the_negotiated_directions_and_resumes() {
    let session = connect(plain_engine(), false).await;
    let (desk, desk_address) = phone().await;
    let (_, engine_far) = {
        let far_offer = ok_sdp_text(&session.phone_offer(PHONE, "sendrecv").await);
        let engine_far = sdp::parse(&far_offer).expect("far offer").remote_rtp;
        let answered = session.desk_answer(PHONE, desk_address).await;
        (ok_sdp_text(&answered), engine_far)
    };
    assert_eq!(
        heard_both_ways(&session, &desk, engine_far, (0xB100, 0)).await,
        Heard::rtp_only((true, true))
    );
    for (step, (app_says, desk_says, expected)) in [
        ("sendonly", "recvonly", Heard::rtp_only((true, false))),
        ("recvonly", "sendonly", Heard::rtp_only((false, true))),
        ("inactive", "inactive", Heard::rtp_only((false, false))),
        ("sendrecv", "sendrecv", Heard::rtp_only((true, true))),
    ]
    .into_iter()
    .enumerate()
    {
        let far_offer = session.phone_offer(PHONE, app_says).await;
        assert!(matches!(far_offer, CmdResult::Ok { .. }), "{far_offer:?}");
        let answered = session
            .desk_answer_with(
                PHONE,
                sdp_for(desk_address, true).replace(
                    "a=rtcp-mux\r\n",
                    &format!("a=rtcp-mux\r\na={desk_says}\r\n"),
                ),
            )
            .await;
        assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
        assert_eq!(
            heard_both_ways(
                &session,
                &desk,
                engine_far,
                (0xB200 + step as u32, 100 * (step as u16 + 1))
            )
            .await,
            expected,
            "app is {app_says}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_phone_call_deleted_while_the_ring_is_built_releases_the_reservation() {
    let session = Arc::new(connect(plain_engine(), false).await);
    let (_desk, desk_address) = phone().await;
    let (reached, proceed) = park_ring_at(&session.engine, "after-build");
    let ring = {
        let session = session.clone();
        tokio::spawn(async move { session.ring(PHONE, desk_offer(desk_address)).await })
    };
    reached.notified().await;
    // The phone call exists, its mapping does not yet: the desk hangs up right now.
    session.delete_ring(PHONE).await;
    proceed.notify_one();
    let result = ring.await.expect("ring task");
    assert!(
        error_reason(&result).contains("association-"),
        "the ring fails by name: {result:?}"
    );
    assert!(!session.engine.calls.contains_key(PHONE));
    assert!(session.engine.association_registries_are_empty());
    // And the association is free: the next ring is not refused busy for ever.
    let (desk, second) = phone().await;
    let (_, _, engine_near) = session.ring_through("next", second).await;
    media_both_ways(&session, &desk, engine_near, 0xA11C).await;
}

/// An SDES desk's offer: `a=crypto` under `key`, and the direction line `direction` when given.
fn sdes_desk_offer(desk: SocketAddr, key: &str, direction: Option<&str>) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/SAVP 0\r\na=rtpmap:0 PCMU/8000\r\na=rtcp-mux\r\na={key}\r\n{direction}",
        ip = desk.ip(),
        port = desk.port(),
        direction = direction.map_or(String::new(), |direction| format!("a={direction}\r\n")),
    )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_desk_can_hold_and_resume_a_call_that_rings_the_app() {
    use siphon_rtp_srtp::sdes::{CryptoAttribute, CryptoSuite};
    let session = connect(plain_engine(), false).await;
    let (_desk, desk_address) = phone().await;
    let key = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("key");
    let line = key.to_attribute_value();
    let offer = ok_sdp_text(
        &session
            .ring(PHONE, sdes_desk_offer(desk_address, &line, None))
            .await,
    );
    let answered = session
        .app_answers(PHONE, session.answer_text(&offer, "sendrecv"))
        .await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
    // The desk holds the call, then resumes it: the same codec, so the same pipeline kind.
    for (desk_says, app_says) in [("sendonly", "recvonly"), ("sendrecv", "sendrecv")] {
        let reoffer = ok_sdp_text(
            &session
                .ring(PHONE, sdes_desk_offer(desk_address, &line, Some(desk_says)))
                .await,
        );
        let answered = session
            .app_answers(PHONE, session.answer_text(&reoffer, app_says))
            .await;
        assert!(
            matches!(answered, CmdResult::Ok { .. }),
            "{desk_says}: {answered:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_sdes_desk_can_be_held_and_resumed_by_the_app_that_called_it() {
    use siphon_rtp_srtp::sdes::{CryptoAttribute, CryptoSuite};
    let session = connect(plain_engine(), false).await;
    let (_desk, desk_address) = phone().await;
    let desk_key = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("key");
    let profile = ProfileFlags {
        transport_protocol: Some("RTP/SAVP".into()),
        ice: Some("remove".into()),
        ..Default::default()
    };
    let offered = session
        .engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: PHONE.into(),
                from_tag: "app".into(),
                sdp: session.offer("sendrecv"),
                profile: profile.clone(),
                association: Some(near_association()),
            },
        )
        .await;
    assert!(matches!(offered, CmdResult::Ok { .. }), "{offered:?}");
    let desk_answer = |direction: Option<&str>| {
        sdes_desk_offer(desk_address, &desk_key.to_attribute_value(), direction)
    };
    let answered = session.desk_answer_with(PHONE, desk_answer(None)).await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
    for (app_says, desk_says) in [("sendonly", "recvonly"), ("sendrecv", "sendrecv")] {
        let reoffered = session
            .engine
            .handle(
                CLIENT,
                Command::Offer {
                    call_id: PHONE.into(),
                    from_tag: "app".into(),
                    sdp: session.offer(app_says),
                    profile: profile.clone(),
                    association: Some(near_association()),
                },
            )
            .await;
        assert!(matches!(reoffered, CmdResult::Ok { .. }), "{reoffered:?}");
        let answered = session
            .desk_answer_with(PHONE, desk_answer(Some(desk_says)))
            .await;
        assert!(
            matches!(answered, CmdResult::Ok { .. }),
            "{app_says}: {answered:?}"
        );
    }
}

/// `text` with its media-level direction attribute moved to session level.
fn direction_at_session_level(text: &str, direction: &str) -> String {
    let media_level = format!("a={direction}\r\n");
    text.replacen(&media_level, "", 1)
        .replacen("t=0 0\r\n", &format!("t=0 0\r\n{media_level}"), 1)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_level_direction_in_the_apps_answer_is_the_one_the_engine_complements() {
    let session = connect(plain_engine(), true).await;
    let (_desk, desk_address) = phone().await;
    let offer = ok_sdp_text(&session.ring(PHONE, desk_offer(desk_address)).await);
    let answer = direction_at_session_level(&session.answer_text(&offer, "recvonly"), "recvonly");
    let answered = session.app_answers(PHONE, answer).await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
    let restarted = ok_sdp_text(
        &session
            .app_reoffers(session_offer(
                session.address,
                &session.fingerprint,
                Some((RESTARTED_UFRAG, RESTARTED_PWD)),
                "recvonly",
            ))
            .await,
    );
    assert!(
        audio_lines(&restarted).contains(&"a=sendonly"),
        "RFC 3264 §6.1: {restarted}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_level_direction_in_the_desks_answer_reaches_the_app_in_the_session_answer() {
    let session = connect(plain_engine(), true).await;
    let (_desk, desk_address) = phone().await;
    let far_offer = session.phone_offer(PHONE, "sendonly").await;
    assert!(matches!(far_offer, CmdResult::Ok { .. }), "{far_offer:?}");
    let desk_sdp = direction_at_session_level(
        &sdp_for(desk_address, true).replace("a=rtcp-mux\r\n", "a=rtcp-mux\r\na=recvonly\r\n"),
        "recvonly",
    );
    let answer = ok_sdp_text(&session.desk_answer_with(PHONE, desk_sdp).await);
    assert!(
        audio_lines(&answer).contains(&"a=recvonly"),
        "the app is answered recvonly (RFC 3264 §6.1): {answer}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_actor_starts_with_the_negotiated_gate_already_drawn() {
    // Rung: the desk holds (inactive) and the app answers inactive.
    let session = connect(plain_engine(), false).await;
    let (_desk, desk_address) = phone().await;
    session.ring_through(PHONE, desk_address).await;
    assert_eq!(
        session.engine.media().started_withholding_egress(PHONE),
        Some(false)
    );
    let reoffer = ok_sdp_text(
        &session
            .ring(PHONE, format!("{}a=inactive\r\n", desk_offer(desk_address)))
            .await,
    );
    let answered = session
        .app_answers(PHONE, session.answer_text(&reoffer, "inactive"))
        .await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
    assert_eq!(
        session.engine.media().started_withholding_egress(PHONE),
        Some(true),
        "no RTP can reach either party in the window before a control message would land"
    );

    // Calling out: the app holds (inactive) and the desk answers inactive.
    let (_desk, second_address) = phone().await;
    let held = session.phone_offer("second-call", "inactive").await;
    assert!(error_reason(&held).contains("association-busy"), "{held:?}");
    session.delete_ring(PHONE).await;
    let offered = session.phone_offer("second-call", "inactive").await;
    assert!(matches!(offered, CmdResult::Ok { .. }), "{offered:?}");
    let answered = session
        .desk_answer_with(
            "second-call",
            sdp_for(second_address, true).replace("a=rtcp-mux\r\n", "a=rtcp-mux\r\na=inactive\r\n"),
        )
        .await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
    assert_eq!(
        session
            .engine
            .media()
            .started_withholding_egress("second-call"),
        Some(true)
    );
}
