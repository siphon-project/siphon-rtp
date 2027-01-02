#![cfg(test)]

//! `reoffer` on a joined call (the lender or the host): the restricted form the join allows. Each
//! party is answered as its own call, hold and ICE restart reach the relay, an SDES rekey keeps the
//! audio going, and what would move the relay's codec or the association is refused by name with both
//! calls left exactly as they were.

use super::dtls_sdes_transcrypt::on_big_stack;
use super::ice_lite_local::{bound_on, datagrams_within, try_nominate, BROWSER_PWD, BROWSER_UFRAG};
use super::join_leg::{
    rig, two_leg_rig, unjoin_command, HostKeying, Rig, BROWSER_CALL, BROWSER_TAG, CALLEE_TAG,
    CALLER_CALL, CALLER_TAG,
};
use super::*;
use crate::engine::join_leg::JoinPoint;
use siphon_rtp_proto::JoinEndReason;

const RESTARTED_UFRAG: &str = "BRWSR2";
const RESTARTED_PWD: &str = "browserpasswordrestarted";

/// The audio section of the browser's re-offers: Opus over DTLS-SRTP, as its first offer was.
fn browser_audio(
    rig: &Rig,
    direction: &str,
    fingerprint: &str,
    setup: &str,
    extra: &str,
) -> String {
    format!(
        "m=audio {} UDP/TLS/RTP/SAVPF 111\r\na=rtpmap:111 opus/48000/2\r\n\
         a=fmtp:111 minptime=10;useinbandfec=1\r\na=rtcp-mux\r\na={direction}\r\n\
         a=setup:{setup}\r\na=fingerprint:{fingerprint}\r\n{extra}",
        rig.browser.signalled_address.port(),
    )
}

fn reoffer(call_id: &str, tag: &str, sdp: String) -> Command {
    Command::Reoffer {
        call_id: call_id.into(),
        from_tag: tag.into(),
        sdp,
        profile: Default::default(),
    }
}

impl Rig {
    /// The browser's re-offer as it would send it, restating its own association and ICE session.
    fn browser_reoffer(&self, direction: &str) -> Command {
        self.browser_reoffer_in(
            (BROWSER_UFRAG, BROWSER_PWD),
            &browser_audio(self, direction, &self.browser_fingerprint, "passive", ""),
        )
    }

    fn browser_reoffer_in(&self, credentials: (&str, &str), media: &str) -> Command {
        reoffer(
            BROWSER_CALL,
            BROWSER_TAG,
            self.browser.offer_with(credentials.0, credentials.1, media),
        )
    }

    /// The caller's re-offer: plain PCMU, `direction`, from the address it first signalled.
    fn caller_reoffer(&self, direction: &str) -> Command {
        // A DTLS host restates its own association, as the browser does.
        if let Some(host) = &self.host_browser {
            return super::join_leg_dtls_both::host_reoffer(
                self,
                direction,
                &host.fingerprint,
                "passive",
            );
        }
        let address = self.caller.local_addr().expect("caller address");
        reoffer(
            &self.caller_call,
            CALLER_TAG,
            format!("{}a={direction}\r\n", sdp_for(address, true)),
        )
    }

    /// Whatever both parties' sockets still hold, read and dropped: a datagram sent before a change
    /// must not be mistaken for one sent after it.
    async fn drain(&self) {
        let (_, _, _) = tokio::join!(
            datagrams_within(&self.caller, Duration::from_millis(200)),
            datagrams_within(&self.browser.reflexive, Duration::from_millis(200)),
            datagrams_within(&self.browser.moved, Duration::from_millis(200)),
        );
    }

    /// How many media datagrams (RTP, not RTCP, STUN or DTLS) the sockets of the browser receive
    /// within `window`: what the relay sends toward the browser.
    async fn media_toward_browser(&self, window: Duration) -> usize {
        let (first, second) = tokio::join!(
            media_datagrams(&self.browser.reflexive, window),
            media_datagrams(&self.browser.moved, window),
        );
        first + second
    }

    /// How many media datagrams the caller receives within `window`.
    async fn media_toward_caller(&self, window: Duration) -> usize {
        media_datagrams(&self.caller, window).await
    }

    /// A stranger (and, with `old_pair`, the pair a restart superseded) sprays the engine's port with
    /// authentic SRTP sealed under the browser's own keys, from `first` on.
    async fn spray(&mut self, stranger: &UdpSocket, first: u16, count: u16, old_pair: bool) {
        let mut encoder =
            siphon_rtp_codec::factory::encoder_for(&super::dtls_both::opus()).expect("encoder");
        for sequence in first..first + count {
            let packet = super::dtls_both::opus_packet(
                &mut encoder,
                sequence,
                super::join_leg::BROWSER_SSRC,
            );
            let mut sealed = Vec::new();
            self.browser_leg
                .protect(&packet, &mut sealed)
                .expect("seal");
            stranger
                .send_to(&sealed, self.browser_media)
                .await
                .expect("spray");
            if old_pair {
                self.browser
                    .reflexive
                    .send_to(&sealed, self.browser_media)
                    .await
                    .expect("old pair");
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn answered(&self, command: Command) -> sdp::MediaInfo {
        let result = self.engine.handle(CLIENT, command).await;
        sdp::parse(&ok_sdp_text(&result)).expect("answer")
    }

    /// Both calls and their media owners as a refused re-offer must leave them.
    fn standing(&self) -> String {
        let call = |id: &str| {
            let call = self.engine.calls.get(id).expect("call");
            format!(
                "{:?} {:?} {:?} {:?} {:?} {:?} {:?}",
                call.pipeline,
                call.local_origin,
                call.ice,
                call.near_remote_ice,
                call.near_direction,
                call.near_codec.as_ref().map(|codec| &codec.encoding_name),
                call.near.remote_rtp,
            )
        };
        format!(
            "{} | {} | actor {:?} | joins {}",
            call(&self.caller_call),
            call(BROWSER_CALL),
            self.engine.media().registration_of(&self.caller_call),
            self.engine.joins.len(),
        )
    }

    /// Whether audio goes both ways through the join, and no DTLS record crossed the browser's socket.
    async fn talks_both_ways(&mut self, first: u16) -> bool {
        let mut dtls_records = 0;
        let mut browser_heard = false;
        for round in 0..3u16 {
            self.caller_sends(first + round * 20, 20).await;
            if self
                .browser_hears_loud(Duration::from_millis(300), &mut dtls_records)
                .await
                == Some(true)
            {
                browser_heard = true;
                break;
            }
        }
        let mut caller_heard = false;
        for round in 0..3u16 {
            self.browser_sends(first + 200 + round * 20, 20).await;
            if self.caller_hears_loud(Duration::from_millis(300)).await {
                caller_heard = true;
                break;
            }
        }
        browser_heard && caller_heard && dtls_records == 0
    }
}

/// Datagrams on `socket` within `window` that are RTP (RFC 7983: first byte 128..=191) and not RTCP
/// (payload types 72..=76 once the marker bit is dropped).
async fn media_datagrams(socket: &UdpSocket, window: Duration) -> usize {
    let deadline = tokio::time::Instant::now() + window;
    let mut buffer = [0u8; 2048];
    let mut count = 0;
    while let Ok(Ok((length, _))) =
        tokio::time::timeout_at(deadline, socket.recv_from(&mut buffer)).await
    {
        if length >= 12
            && (128..=191).contains(&buffer[0])
            && !(72..=76).contains(&(buffer[1] & 0x7F))
        {
            count += 1;
        }
    }
    count
}

fn origin_of(description: &str) -> (u64, u64) {
    let origin = crate::engine::local_origin::LocalOrigin::of(description).expect("o= line");
    (origin.session_id(), origin.session_version())
}

fn reason_of(result: CmdResult) -> String {
    match result {
        CmdResult::Error { reason } => reason,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

/// siphon-sip 1.28.0's contract for the lender: a `reoffer` answers the browser as its own call
/// (own `o=` with the version raised, own ICE session, own DTLS identity), leaves the join standing
/// and the relay's actor in place, and the browser never handshakes again.
#[test]
fn a_reoffer_of_the_lender_answers_the_browser_as_its_own_call_and_keeps_the_join() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        let actor = rig.engine.media().registration_of(CALLER_CALL);
        let first = sdp::parse(&rig.browser_answer).expect("first answer");
        let result = rig
            .engine
            .handle(CLIENT, rig.browser_reoffer("sendrecv"))
            .await;
        let text = ok_sdp_text(&result);
        let answer = sdp::parse(&text).expect("answer");
        let (first_id, first_version) = origin_of(&rig.browser_answer);
        assert_eq!(
            origin_of(&text),
            (first_id, first_version + 1),
            "the browser's own session, version raised by one (RFC 3264 §8)"
        );
        assert_ne!(origin_of(&text).0, origin_of(&rig.caller_answer).0);
        assert_eq!(answer.ice_ufrag, first.ice_ufrag, "its own ICE credentials");
        assert_eq!(answer.ice_pwd, first.ice_pwd);
        assert_eq!(
            answer.fingerprint, first.fingerprint,
            "the engine's own certificate, as the first answer carried it"
        );
        let browser_hex = rig.browser_fingerprint.split(' ').nth(1).expect("hex");
        assert!(
            !text.contains(browser_hex),
            "never the browser's own fingerprint echoed back: {text}"
        );
        assert_eq!(answer.setup, first.setup, "the role the association runs");
        assert_eq!(answer.tls_id, first.tls_id);
        assert_eq!(answer.remote_rtp, first.remote_rtp, "on its own port");
        assert_eq!(
            answer.audio_codecs().len(),
            1,
            "the negotiated codec alone: {text}"
        );
        // A browser's later offers say `actpass`; the answer keeps the role the association runs.
        let again = rig
            .answered(rig.browser_reoffer_in(
                (BROWSER_UFRAG, BROWSER_PWD),
                &browser_audio(&rig, "sendrecv", &rig.browser_fingerprint, "actpass", ""),
            ))
            .await;
        assert_eq!(again.setup, first.setup);
        assert_eq!(rig.kinds(), (PipelineKind::Joined, PipelineKind::Lent));
        assert_eq!(
            rig.engine.media().registration_of(CALLER_CALL),
            actor,
            "the relay's actor is the one the join built"
        );
        assert!(rig.talks_both_ways(100).await);
    });
}

/// The same for the host: its own `o=` (not the browser's), no ICE it never had, its own plain RTP.
#[test]
fn a_reoffer_of_the_host_answers_the_caller_as_its_own_call_and_keeps_the_join() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        let actor = rig.engine.media().registration_of(CALLER_CALL);
        let result = rig
            .engine
            .handle(CLIENT, rig.caller_reoffer("sendrecv"))
            .await;
        let text = ok_sdp_text(&result);
        let (first_id, first_version) = origin_of(&rig.caller_answer);
        assert_eq!(origin_of(&text), (first_id, first_version + 1));
        assert_ne!(origin_of(&text).0, origin_of(&rig.browser_answer).0);
        let answer = sdp::parse(&text).expect("answer");
        assert_eq!(answer.remote_rtp, rig.caller_media, "on its own port");
        assert!(
            answer.ice_ufrag.is_none() && answer.fingerprint.is_none(),
            "{text}"
        );
        assert_eq!(rig.kinds(), (PipelineKind::Joined, PipelineKind::Lent));
        assert_eq!(rig.engine.media().registration_of(CALLER_CALL), actor);
        // The lender is answered after the host, from its own version.
        let browser = rig
            .engine
            .handle(CLIENT, rig.browser_reoffer("sendrecv"))
            .await;
        assert_eq!(
            origin_of(&ok_sdp_text(&browser)).1,
            origin_of(&rig.browser_answer).1 + 1,
            "the host's re-offer used none of the browser's versions"
        );
        assert!(rig.talks_both_ways(100).await);
    });
}

/// Test 10 of the design: a browser `sendonly` hold stops the media toward the browser and nothing
/// else; the unhold resumes it. The caller's stream toward the browser is the only one gated.
#[test]
fn a_browser_hold_stops_the_media_toward_it_and_the_unhold_resumes_it() {
    on_big_stack(async {
        for keying in super::join_leg::PLAIN_AND_DTLS {
            let mut rig = rig(keying).await;
            rig.join_ok().await;
            assert!(rig.talks_both_ways(100).await);
            let held = rig.answered(rig.browser_reoffer("sendonly")).await;
            assert_eq!(
                held.direction,
                sdp::MediaDirection::RecvOnly,
                "RFC 3264 §6.1: a hold offered sendonly is answered recvonly"
            );
            // What was in flight before the hold is drained, then nothing more may arrive.
            rig.drain().await;
            rig.caller_sends(400, 40).await;
            assert_eq!(
                rig.media_toward_browser(Duration::from_millis(300)).await,
                0,
                "no RTP at all is sent toward a party that does not receive"
            );
            // The browser still sends, and the caller still hears it.
            rig.browser_sends(500, 40).await;
            assert!(
                rig.caller_hears_loud(Duration::from_millis(400)).await,
                "the other direction is unaffected throughout"
            );
            let resumed = rig.answered(rig.browser_reoffer("sendrecv")).await;
            assert_eq!(resumed.direction, sdp::MediaDirection::SendRecv);
            assert!(
                rig.talks_both_ways(600).await,
                "media resumes after the unhold"
            );
            assert_eq!(rig.kinds(), (PipelineKind::Joined, PipelineKind::Lent));
        }
    });
}

/// The caller's hold is its own: the browser stops hearing nothing it should, and the caller stops
/// receiving while the browser's own gate stays open.
#[test]
fn a_caller_hold_stops_the_media_toward_the_caller_only() {
    on_big_stack(async {
        for keying in super::join_leg::PLAIN_AND_DTLS {
            let mut rig = rig(keying).await;
            rig.join_ok().await;
            assert!(rig.talks_both_ways(100).await);
            let held = rig.answered(rig.caller_reoffer("sendonly")).await;
            assert_eq!(held.direction, sdp::MediaDirection::RecvOnly);
            rig.drain().await;
            rig.browser_sends(400, 40).await;
            assert_eq!(
                rig.media_toward_caller(Duration::from_millis(300)).await,
                0,
                "no RTP at all is sent toward the held caller"
            );
            let mut dtls_records = 0;
            rig.caller_sends(500, 40).await;
            assert_eq!(
                rig.browser_hears_loud(Duration::from_millis(500), &mut dtls_records)
                    .await,
                Some(true),
                "the browser still hears the caller"
            );
            rig.answered(rig.caller_reoffer("sendrecv")).await;
            assert!(rig.talks_both_ways(600).await);
        }
    });
}

/// An ICE restart of the lent leg (RFC 8445 §9): the answer carries fresh credentials on the same
/// port, media stays on the pair in force until the new session nominates one, then the relay follows
/// the new pair alone. The old pair and a stranger are dropped, before and after.
#[test]
fn an_ice_restart_of_the_lent_leg_moves_the_relay_to_the_new_pair_only() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        let actor = rig.engine.media().registration_of(CALLER_CALL);
        let first = sdp::parse(&rig.browser_answer).expect("first answer");
        let restarted = rig
            .answered(rig.browser_reoffer_in(
                (RESTARTED_UFRAG, RESTARTED_PWD),
                &browser_audio(&rig, "sendrecv", &rig.browser_fingerprint, "passive", ""),
            ))
            .await;
        assert_ne!(
            restarted.ice_ufrag, first.ice_ufrag,
            "a restart answers with fresh credentials (RFC 8445 §9.1.1.1)"
        );
        assert_eq!(restarted.remote_rtp, rig.browser_media, "on the same port");
        // RFC 8445 §9.3: until the new session nominates a pair, the one in force still carries media.
        assert!(
            rig.talks_both_ways(100).await,
            "media continues on the old pair"
        );
        rig.drain().await;
        // Before the restarted session nominates anything, a stranger sprays the engine's port.
        let (stranger, _) = bound_on(77).await;
        rig.spray(&stranger, 600, 20, false).await;
        assert!(
            !rig.caller_hears_loud(Duration::from_millis(300)).await,
            "a stranger is not relayed before the restart nominates (RFC 8445 section 7.3)"
        );
        rig.drain().await;
        // The restarted session nominates the browser's second transport.
        let moved = rig.browser.moved.clone();
        assert!(
            try_nominate(&moved, &restarted, RESTARTED_UFRAG, 100, 3).await,
            "the engine answers the restarted session's check"
        );
        // The stranger and the old pair, now superseded, keep spraying.
        rig.spray(&stranger, 700, 30, true).await;
        assert!(
            !rig.caller_hears_loud(Duration::from_millis(300)).await,
            "neither the stranger nor the superseded pair reaches the caller"
        );
        // The new pair does, and the engine sends to it.
        rig.browser_sends_from(&moved, 800, 40).await;
        assert!(
            rig.caller_hears_loud(Duration::from_millis(500)).await,
            "the new pair is relayed"
        );
        let mut dtls_records = 0;
        let mut heard = None;
        for round in 0..3u16 {
            rig.caller_sends(900 + round * 20, 20).await;
            heard = rig
                .browser_hears_loud_on(&moved, Duration::from_millis(300), &mut dtls_records)
                .await;
            if heard == Some(true) {
                break;
            }
        }
        assert_eq!(heard, Some(true), "the relay sends to the new pair");
        assert_eq!(dtls_records, 0, "no new handshake");
        assert_eq!(rig.engine.media().registration_of(CALLER_CALL), actor);
        assert_eq!(rig.kinds(), (PipelineKind::Joined, PipelineKind::Lent));
    });
}

/// An SDES host's rekey works in place through the key the relay shares: the caller re-keys its
/// sending direction in a re-offer and its audio goes on under the new key.
#[test]
fn an_sdes_rekey_of_the_host_keeps_the_audio_going_under_the_new_key() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Sdes).await;
        rig.join_ok().await;
        let shared = rig
            .engine
            .calls
            .get(CALLER_CALL)
            .and_then(|call| call.near_secure_key.clone())
            .expect("the host's shared key");
        assert!(rig.talks_both_ways(100).await);
        let engine_key = sdp::parse(&rig.caller_answer).expect("answer").crypto[0];
        let new_key = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("key");
        let address = rig.caller.local_addr().expect("address");
        let answer = rig
            .answered(reoffer(
                CALLER_CALL,
                CALLER_TAG,
                savp_answer_sdp(address, &new_key),
            ))
            .await;
        assert_eq!(
            answer.crypto[0].key, engine_key.key,
            "the engine's own key is restated"
        );
        let after = rig
            .engine
            .calls
            .get(CALLER_CALL)
            .and_then(|call| call.near_secure_key.clone())
            .expect("the host's shared key");
        assert!(
            Arc::ptr_eq(&shared.0, &after.0),
            "re-keyed in place, not replaced"
        );
        rig.caller_leg = Some(SecureLeg::new(&new_key.key, &answer.crypto[0].key));
        assert!(
            rig.talks_both_ways(300).await,
            "audio continues under the new key"
        );
        assert_eq!(rig.kinds(), (PipelineKind::Joined, PipelineKind::Lent));
    });
}

/// Each refusal names its token and leaves both calls as they were: the same actor, the same
/// origins and ICE sessions, the same directions, and audio still going.
#[test]
fn what_would_move_the_relay_is_refused_by_name_and_changes_nothing() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        let other_fingerprint = format!("sha-256 {}", ["AA"; 32].join(":"));
        let address = rig.caller.local_addr().expect("address");
        let cases: Vec<(&str, Command, &str)> = vec![
            (
                "the browser's codec changes",
                rig.browser_reoffer_in(
                    (BROWSER_UFRAG, BROWSER_PWD),
                    &format!(
                        "m=audio {} UDP/TLS/RTP/SAVPF 0\r\na=rtpmap:0 PCMU/8000\r\na=rtcp-mux\r\n\
                         a=setup:passive\r\na=fingerprint:{}\r\n",
                        rig.browser.signalled_address.port(),
                        rig.browser_fingerprint
                    ),
                ),
                "join-leg-codec-changed",
            ),
            (
                "the caller's codec changes",
                reoffer(
                    CALLER_CALL,
                    CALLER_TAG,
                    format!(
                        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
                         m=audio {port} RTP/AVP 8\r\na=rtpmap:8 PCMA/8000\r\na=rtcp-mux\r\n",
                        ip = address.ip(),
                        port = address.port()
                    ),
                ),
                "join-leg-codec-changed",
            ),
            (
                "the fingerprint changes",
                rig.browser_reoffer_in(
                    (BROWSER_UFRAG, BROWSER_PWD),
                    &browser_audio(&rig, "sendrecv", &other_fingerprint, "passive", ""),
                ),
                "join-leg-dtls-changed",
            ),
            (
                "the roles swap",
                rig.browser_reoffer_in(
                    (BROWSER_UFRAG, BROWSER_PWD),
                    &browser_audio(&rig, "sendrecv", &rig.browser_fingerprint, "active", ""),
                ),
                "join-leg-dtls-changed",
            ),
            (
                "a tls-id appears",
                rig.browser_reoffer_in(
                    (BROWSER_UFRAG, BROWSER_PWD),
                    &browser_audio(
                        &rig,
                        "sendrecv",
                        &rig.browser_fingerprint,
                        "passive",
                        "a=tls-id:abcdef0123456789\r\n",
                    ),
                ),
                "join-leg-dtls-changed",
            ),
            (
                "a text stream is added",
                rig.browser_reoffer_in(
                    (BROWSER_UFRAG, BROWSER_PWD),
                    &browser_audio(
                        &rig,
                        "sendrecv",
                        &rig.browser_fingerprint,
                        "passive",
                        "m=text 4444 RTP/AVP 98\r\na=rtpmap:98 t140/1000\r\n",
                    ),
                ),
                "join-leg-media-kinds",
            ),
        ];
        for (what, command, token) in cases {
            let before = rig.standing();
            let reason = reason_of(rig.engine.handle(CLIENT, command).await);
            assert!(
                reason.starts_with(&format!("reoffer: {token}:")),
                "{what}: {reason}"
            );
            assert_eq!(
                rig.standing(),
                before,
                "{what}: both calls are as they were"
            );
        }
        // A re-answer is still the controller's to refuse: `call-joined`, as before.
        let reason = reason_of(
            rig.engine
                .handle(
                    CLIENT,
                    Command::AnswerLocal {
                        call_id: BROWSER_CALL.into(),
                        from_tag: BROWSER_TAG.into(),
                        sdp: rig.browser.offer_with(
                            BROWSER_UFRAG,
                            BROWSER_PWD,
                            &browser_audio(
                                &rig,
                                "sendrecv",
                                &rig.browser_fingerprint,
                                "passive",
                                "",
                            ),
                        ),
                        profile: Default::default(),
                    },
                )
                .await,
        );
        assert!(reason.contains("call-joined"), "{reason}");
        assert!(rig.talks_both_ways(100).await, "audio never stopped");
    });
}

/// An unjoin that arrives while a re-offer holds the pair waits for it and is refused busy rather
/// than ending the join under the verb; once the verb is done the unjoin ends it, once.
#[test]
fn an_unjoin_during_a_reoffer_is_refused_busy_and_ends_the_join_after_it() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        let (reached, resume) = rig.engine.join_pause.arm(JoinPoint::InJoinedReoffer);
        let reoffering = rig.engine.handle(CLIENT, rig.browser_reoffer("sendrecv"));
        let driver = async {
            timeout(Duration::from_secs(20), reached.notified())
                .await
                .expect("the re-offer reaches its pause");
            let unjoined = rig.engine.handle(CLIENT, unjoin_command()).await;
            resume.notify_one();
            unjoined
        };
        let (reoffered, unjoined) = tokio::join!(reoffering, driver);
        assert!(matches!(reoffered, CmdResult::Ok { .. }), "{reoffered:?}");
        assert!(
            reason_of(unjoined).contains("join-leg-busy"),
            "the join stands while the re-offer holds the pair"
        );
        assert_eq!(rig.kinds(), (PipelineKind::Joined, PipelineKind::Lent));
        let unjoined = rig.engine.handle(CLIENT, unjoin_command()).await;
        assert!(matches!(unjoined, CmdResult::Ok { .. }), "{unjoined:?}");
        let ended: Vec<_> = rig
            .events_of()
            .into_iter()
            .filter(|event| {
                matches!(
                    event,
                    Event::JoinEnded {
                        reason: JoinEndReason::Unjoined,
                        ..
                    }
                )
            })
            .collect();
        assert_eq!(ended.len(), 2, "one join_ended for each call, once");
        assert_eq!(rig.kinds(), (PipelineKind::Media, PipelineKind::Media));
    });
}

/// A re-offer that arrives while the join is being ended is refused busy, never run against a pair
/// that is being put back; the join ends once and both calls are on their own pipelines.
#[test]
fn a_reoffer_during_the_end_of_a_join_is_refused_busy() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        let (reached, resume) = rig.engine.join_pause.arm(JoinPoint::BeforeRestore);
        let unjoining = rig.engine.handle(CLIENT, unjoin_command());
        let driver = async {
            timeout(Duration::from_secs(20), reached.notified())
                .await
                .expect("the re-offer reaches its pause");
            let reoffered = rig
                .engine
                .handle(CLIENT, rig.browser_reoffer("sendrecv"))
                .await;
            resume.notify_one();
            reoffered
        };
        let (unjoined, reoffered) = tokio::join!(unjoining, driver);
        assert!(matches!(unjoined, CmdResult::Ok { .. }), "{unjoined:?}");
        let reason = reason_of(reoffered);
        assert!(
            reason.contains("call-joined") && reason.contains("retry"),
            "{reason}"
        );
        assert_eq!(rig.kinds(), (PipelineKind::Media, PipelineKind::Media));
        assert!(rig.engine.joins.is_empty());
        // Back on its own pipeline, the browser's call answers a re-offer as any single-leg call.
        let answered = rig
            .engine
            .handle(CLIENT, rig.browser_reoffer("sendrecv"))
            .await;
        assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
    });
}

fn delete_browser() -> Command {
    Command::Delete {
        call_id: BROWSER_CALL.into(),
        from_tag: BROWSER_TAG.into(),
        to_tag: None,
    }
}

fn host_told_once(rig: &mut Rig) {
    let ended: Vec<_> = rig
        .events_of()
        .into_iter()
        .filter_map(|event| match event {
            Event::JoinEnded {
                call_id, reason, ..
            } => Some((call_id, reason)),
            _ => None,
        })
        .collect();
    assert_eq!(
        ended,
        vec![(CALLER_CALL.to_string(), JoinEndReason::PeerDeleted)],
        "the host is told once"
    );
}

/// The lender is deleted while the host's re-offer is in flight, and the re-offer resumes while the
/// delete is still waiting for the pair: the re-offer is answered as a joined call (the host's own
/// session, version raised), then the delete ends the join once and the host is back on a pipeline of
/// its own with an actor that runs.
#[test]
fn a_reoffer_that_resumes_while_a_delete_waits_is_answered_and_then_the_delete_ends_the_join() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        let (reached, resume) = rig.engine.join_pause.arm(JoinPoint::InJoinedReoffer);
        let reoffering = rig.engine.handle(CLIENT, rig.caller_reoffer("sendrecv"));
        let driver = async {
            timeout(Duration::from_secs(20), reached.notified())
                .await
                .expect("the re-offer reaches its pause");
            let deleting = rig.engine.handle(CLIENT, delete_browser());
            let resuming = async {
                // Well inside the delete's wait for the pair.
                tokio::time::sleep(Duration::from_millis(30)).await;
                resume.notify_one();
            };
            let (deleted, ()) = tokio::join!(deleting, resuming);
            deleted
        };
        let (reoffered, deleted) = tokio::join!(reoffering, driver);
        let text = ok_sdp_text(&reoffered);
        let (first_id, first_version) = origin_of(&rig.caller_answer);
        assert_eq!(
            origin_of(&text),
            (first_id, first_version + 1),
            "answered as the joined host's own call"
        );
        assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");
        assert!(rig.engine.joins.is_empty());
        host_told_once(&mut rig);
        assert_eq!(
            rig.engine.calls.get(CALLER_CALL).expect("host").pipeline,
            PipelineKind::Media
        );
        assert!(rig.engine.media().is_media_call(CALLER_CALL));
    });
}

/// The re-offer outlasts the delete's wait: the end of the deleted call ends the join regardless, and
/// the re-offer, which checks the join still stands right before its first write, answers
/// `join-leg-ended` having written nothing. The hold it asked for is refused, not half applied, and
/// the survivor is settled on a pipeline of its own.
#[test]
fn a_reoffer_that_outlasts_a_delete_answers_join_ended_and_the_survivor_is_settled() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        let before = rig
            .engine
            .calls
            .get(CALLER_CALL)
            .map(|call| format!("{:?} {:?}", call.near_direction, call.local_origin))
            .expect("host");
        let (reached, resume) = rig.engine.join_pause.arm(JoinPoint::JoinedReofferCommit);
        let reoffering = rig.engine.handle(CLIENT, rig.caller_reoffer("sendonly"));
        let driver = async {
            timeout(Duration::from_secs(20), reached.notified())
                .await
                .expect("the re-offer reaches its commit");
            // The delete waits out its tries, ends the join regardless and returns.
            let deleted = rig.engine.handle(CLIENT, delete_browser()).await;
            resume.notify_one();
            deleted
        };
        let (reoffered, deleted) = tokio::join!(reoffering, driver);
        assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");
        let reason = reason_of(reoffered);
        assert!(reason.contains("join-leg-ended"), "{reason}");
        assert!(rig.engine.joins.is_empty());
        host_told_once(&mut rig);
        let after = rig
            .engine
            .calls
            .get(CALLER_CALL)
            .map(|call| format!("{:?} {:?}", call.near_direction, call.local_origin))
            .expect("host");
        assert_eq!(after, before, "the refused re-offer wrote nothing");
        assert_eq!(
            rig.engine.calls.get(CALLER_CALL).expect("host").pipeline,
            PipelineKind::Media
        );
        assert!(
            rig.engine.media().is_media_call(CALLER_CALL),
            "settled, no dead actor"
        );
    });
}

/// A re-offer of a leg that runs no ICE and names another media address is refused: the relay keeps
/// sending to the one the join was made with. A hold written the old way (`0.0.0.0`) is not a move,
/// and neither is the way back.
#[test]
fn a_host_reoffer_that_moves_its_address_is_refused_and_a_hold_is_not_a_move() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        let before = rig.standing();
        let (elsewhere, elsewhere_address) = bound_on(9).await;
        let reason = reason_of(
            rig.engine
                .handle(
                    CLIENT,
                    reoffer(
                        &rig.caller_call,
                        CALLER_TAG,
                        sdp_for(elsewhere_address, true),
                    ),
                )
                .await,
        );
        assert!(
            reason.starts_with("reoffer: join-leg-address-changed:"),
            "{reason}"
        );
        assert_eq!(rig.standing(), before, "nothing was written");
        drop(elsewhere);
        let own = rig.caller.local_addr().expect("address");
        let held = format!(
            "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nc=IN IP4 0.0.0.0\r\nt=0 0\r\n\
             m=audio {} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=rtcp-mux\r\n",
            own.port()
        );
        let result = rig
            .engine
            .handle(CLIENT, reoffer(&rig.caller_call, CALLER_TAG, held))
            .await;
        assert!(matches!(result, CmdResult::Ok { .. }), "{result:?}");
        rig.drain().await;
        rig.browser_sends(900, 40).await;
        assert_eq!(
            rig.media_toward_caller(Duration::from_millis(300)).await,
            0,
            "no RTP toward the caller while its 0.0.0.0 hold is in force"
        );
        let back = rig
            .engine
            .handle(CLIENT, rig.caller_reoffer("sendrecv"))
            .await;
        assert!(matches!(back, CmdResult::Ok { .. }), "{back:?}");
        assert!(rig.talks_both_ways(1000).await);
    });
}

/// A video section a re-offer adds is declined with port 0 (RFC 3264 section 6); the audio is
/// answered as before and the browser's own port, fingerprint and setup are not echoed back.
#[test]
fn a_video_section_added_to_a_joined_reoffer_is_declined_and_the_audio_kept() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        let video = format!(
            "m=video {} UDP/TLS/RTP/SAVPF 96\r\na=rtpmap:96 VP8/90000\r\na=rtcp-mux\r\n\
             a=setup:passive\r\na=fingerprint:{}\r\n",
            rig.browser.signalled_address.port(),
            rig.browser_fingerprint
        );
        let result = rig
            .engine
            .handle(
                CLIENT,
                rig.browser_reoffer_in(
                    (BROWSER_UFRAG, BROWSER_PWD),
                    &browser_audio(
                        &rig,
                        "sendrecv",
                        &rig.browser_fingerprint,
                        "passive",
                        &video,
                    ),
                ),
            )
            .await;
        let text = ok_sdp_text(&result);
        assert!(text.contains("m=video 0 "), "video declined: {text}");
        let browser_hex = rig.browser_fingerprint.split(' ').nth(1).expect("hex");
        assert!(!text.contains(browser_hex), "no echoed fingerprint: {text}");
        let answer = sdp::parse(&text).expect("answer");
        assert_eq!(answer.remote_rtp, rig.browser_media, "audio kept");
        assert!(rig.talks_both_ways(100).await);
        assert_eq!(rig.kinds(), (PipelineKind::Joined, PipelineKind::Lent));
    });
}

/// The host's keying cannot change under the relay: a plain host offering SRTP, and an SDES host
/// dropping its key, are refused by name with both calls untouched.
#[test]
fn a_host_reoffer_that_changes_its_keying_is_refused_by_name() {
    on_big_stack(async {
        let rig_plain = rig(HostKeying::Plain).await;
        rig_plain.join_ok().await;
        let key = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("key");
        let address = rig_plain.caller.local_addr().expect("address");
        let before = rig_plain.standing();
        let reason = reason_of(
            rig_plain
                .engine
                .handle(
                    CLIENT,
                    reoffer(
                        &rig_plain.caller_call,
                        CALLER_TAG,
                        savp_answer_sdp(address, &key),
                    ),
                )
                .await,
        );
        assert!(
            reason.starts_with("reoffer: join-leg-keying-changed:"),
            "{reason}"
        );
        assert_eq!(rig_plain.standing(), before);

        let rig_sdes = rig(HostKeying::Sdes).await;
        rig_sdes.join_ok().await;
        let address = rig_sdes.caller.local_addr().expect("address");
        let before = rig_sdes.standing();
        let reason = reason_of(
            rig_sdes
                .engine
                .handle(
                    CLIENT,
                    reoffer(&rig_sdes.caller_call, CALLER_TAG, sdp_for(address, true)),
                )
                .await,
        );
        assert!(
            reason.starts_with("reoffer: join-leg-keying-changed:"),
            "{reason}"
        );
        assert_eq!(rig_sdes.standing(), before);
    });
}

/// A two-leg host keeps the session the kept party was last handed: the first joined re-offer
/// raises that version instead of minting a new session (RFC 3264 section 8).
#[test]
fn a_two_leg_host_keeps_its_session_in_the_first_joined_reoffer_when_the_caller_is_kept() {
    on_big_stack(async {
        let rig = two_leg_rig().await;
        rig.join_ok().await;
        let handed = origin_of(&rig.caller_answer);
        let result = rig
            .engine
            .handle(CLIENT, rig.caller_reoffer("sendrecv"))
            .await;
        assert_eq!(origin_of(&ok_sdp_text(&result)), (handed.0, handed.1 + 1));
    });
}

/// The same when the callee is the leg that stays.
#[test]
fn a_two_leg_host_keeps_its_session_in_the_first_joined_reoffer_when_the_callee_is_kept() {
    on_big_stack(async {
        let rig = two_leg_rig().await;
        let joined = rig
            .engine
            .handle(
                CLIENT,
                Command::JoinLeg {
                    call_id: CALLER_CALL.into(),
                    from_tag: CALLEE_TAG.into(),
                    leg: siphon_rtp_proto::JoinedLeg {
                        call_id: BROWSER_CALL.into(),
                        from_tag: BROWSER_TAG.into(),
                    },
                },
            )
            .await;
        assert!(matches!(joined, CmdResult::Ok { .. }), "{joined:?}");
        let handed = origin_of(rig.callee_offer.as_deref().expect("the callee's offer"));
        let callee = rig
            .callee
            .as_ref()
            .expect("callee")
            .0
            .local_addr()
            .expect("address");
        let result = rig
            .engine
            .handle(
                CLIENT,
                reoffer(&rig.caller_call, CALLEE_TAG, sdp_for(callee, true)),
            )
            .await;
        assert_eq!(origin_of(&ok_sdp_text(&result)), (handed.0, handed.1 + 1));
    });
}

/// A refused re-offer of a joined hold leaves the gate open and everything else as it was: the
/// refusal is decided before the first write (the fingerprint moved, the ICE credentials restarted).
#[test]
fn a_refused_joined_hold_leaves_the_gate_open_and_the_credentials_unchanged() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        let before = rig.standing();
        let other_fingerprint = format!("sha-256 {}", ["AA"; 32].join(":"));
        let reason = reason_of(
            rig.engine
                .handle(
                    CLIENT,
                    rig.browser_reoffer_in(
                        (RESTARTED_UFRAG, RESTARTED_PWD),
                        &browser_audio(&rig, "sendonly", &other_fingerprint, "passive", ""),
                    ),
                )
                .await,
        );
        assert!(reason.contains("join-leg-dtls-changed"), "{reason}");
        assert_eq!(rig.standing(), before);
        assert!(rig.talks_both_ways(100).await, "the gate is open both ways");
    });
}

/// A hold taken before the join is honoured by the join's relay, and the unhold while joined lifts
/// it.
#[test]
fn a_hold_before_the_join_holds_in_the_join_and_the_unhold_lifts_it() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        let held = rig
            .engine
            .handle(CLIENT, rig.caller_reoffer("sendonly"))
            .await;
        assert!(matches!(held, CmdResult::Ok { .. }), "{held:?}");
        rig.join_ok().await;
        rig.drain().await;
        rig.browser_sends(100, 40).await;
        assert_eq!(
            rig.media_toward_caller(Duration::from_millis(300)).await,
            0,
            "no RTP toward the caller that held before the join"
        );
        let resumed = rig
            .engine
            .handle(CLIENT, rig.caller_reoffer("sendrecv"))
            .await;
        assert!(matches!(resumed, CmdResult::Ok { .. }), "{resumed:?}");
        assert!(rig.talks_both_ways(300).await, "the unhold lifts it");
    });
}

/// A hold taken while joined survives the unjoin: the survivor's call still records it.
#[test]
fn a_hold_while_joined_is_still_recorded_on_the_survivor_after_the_unjoin() {
    on_big_stack(async {
        let rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        rig.answered(rig.caller_reoffer("sendonly")).await;
        let unjoined = rig.engine.handle(CLIENT, unjoin_command()).await;
        assert!(matches!(unjoined, CmdResult::Ok { .. }), "{unjoined:?}");
        assert_eq!(
            rig.engine
                .calls
                .get(CALLER_CALL)
                .expect("host")
                .near_direction,
            sdp::MediaDirection::SendOnly
        );
        assert_eq!(rig.kinds(), (PipelineKind::Media, PipelineKind::Media));
    });
}

/// The browser holds, then the caller re-offers: the browser stays held, the caller is unaffected.
#[test]
fn a_hold_on_the_lender_survives_a_reoffer_of_the_host() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        rig.answered(rig.browser_reoffer("sendonly")).await;
        rig.answered(rig.caller_reoffer("sendrecv")).await;
        rig.drain().await;
        rig.caller_sends(100, 40).await;
        assert_eq!(
            rig.media_toward_browser(Duration::from_millis(300)).await,
            0,
            "the browser is still held"
        );
        rig.browser_sends(300, 40).await;
        assert!(
            rig.caller_hears_loud(Duration::from_millis(500)).await,
            "the caller still hears the browser"
        );
    });
}

/// Two re-offers meet: the second answers `join-leg-busy`, the first succeeds, and the gates are
/// what the first one asked for.
#[test]
fn a_reoffer_against_a_reoffer_is_busy_and_the_first_one_wins() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        let (reached, resume) = rig.engine.join_pause.arm(JoinPoint::InJoinedReoffer);
        let first = rig.engine.handle(CLIENT, rig.caller_reoffer("sendonly"));
        let driver = async {
            timeout(Duration::from_secs(20), reached.notified())
                .await
                .expect("the first re-offer reaches its pause");
            let second = rig
                .engine
                .handle(CLIENT, rig.browser_reoffer("sendonly"))
                .await;
            resume.notify_one();
            second
        };
        let (first, second) = tokio::join!(first, driver);
        assert!(matches!(first, CmdResult::Ok { .. }), "{first:?}");
        assert!(reason_of(second).contains("join-leg-busy"));
        rig.drain().await;
        rig.browser_sends(100, 40).await;
        assert_eq!(
            rig.media_toward_caller(Duration::from_millis(300)).await,
            0,
            "the first re-offer's hold holds"
        );
        rig.caller_sends(300, 40).await;
        let mut dtls_records = 0;
        assert_eq!(
            rig.browser_hears_loud(Duration::from_millis(500), &mut dtls_records)
                .await,
            Some(true),
            "the browser, whose own re-offer was refused, still hears the caller"
        );
    });
}

/// A browser-shaped offer (bundled audio and video, a `mid` on each) is answered with the video
/// declined at port 0, none of the offerer's transport attributes in that section, and the BUNDLE
/// group listing the audio alone (RFC 8843 section 7.3.3); the audio keeps flowing.
#[test]
fn a_bundled_video_section_is_declined_and_leaves_the_bundle_group() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        let fingerprint = &rig.browser_fingerprint;
        let port = rig.browser.signalled_address.port();
        let media = format!(
            "a=group:BUNDLE 0 1\r\n\
             m=audio {port} UDP/TLS/RTP/SAVPF 111\r\na=rtpmap:111 opus/48000/2\r\n\
             a=fmtp:111 minptime=10;useinbandfec=1\r\na=mid:0\r\na=rtcp-mux\r\na=sendrecv\r\n\
             a=setup:passive\r\na=fingerprint:{fingerprint}\r\n\
             m=video {port} UDP/TLS/RTP/SAVPF 96\r\na=rtpmap:96 VP8/90000\r\na=mid:1\r\n\
             a=rtcp-mux\r\na=sendrecv\r\na=setup:passive\r\na=fingerprint:{fingerprint}\r\n"
        );
        let result = rig
            .engine
            .handle(
                CLIENT,
                rig.browser_reoffer_in((BROWSER_UFRAG, BROWSER_PWD), &media),
            )
            .await;
        let text = ok_sdp_text(&result);
        let (before, video) = text.split_once("m=video").expect("a video section");
        assert!(video.starts_with(" 0 "), "declined at port 0: {text}");
        for attribute in [
            "a=fingerprint",
            "a=setup",
            "a=ice-",
            "a=candidate",
            "a=crypto",
        ] {
            assert!(
                !video.contains(attribute),
                "no {attribute} in the declined section: {text}"
            );
        }
        for line in before.split("\r\n").filter(|l| l.starts_with("a=group:")) {
            assert_eq!(line, "a=group:BUNDLE 0", "the audio alone: {text}");
        }
        assert!(rig.talks_both_ways(100).await);
    });
}

/// A plain host that restates `RTP/AVP` with an unused `a=crypto` is not changing its keying: it is
/// answered plain, with no key echoed.
#[test]
fn a_plain_host_restating_an_unused_crypto_line_is_answered_plain() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        let key = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("key");
        let address = rig.caller.local_addr().expect("address");
        let offer = format!(
            "{}a={}\r\n",
            sdp_for(address, true),
            key.to_attribute_value()
        );
        let result = rig
            .engine
            .handle(CLIENT, reoffer(&rig.caller_call, CALLER_TAG, offer))
            .await;
        let text = ok_sdp_text(&result);
        assert!(!text.contains("a=crypto"), "{text}");
        assert!(text.contains("RTP/AVP"), "{text}");
        assert!(rig.talks_both_ways(100).await);
    });
}

/// B re-offers and A answers (the answer arrives with the dialog's tags reversed): the description
/// A last received is B's re-offer as relayed, the one B last received is A's answer as relayed.
/// Returns those two descriptions, A's first. The parties' own sessions differ, so a description
/// filed under the wrong party shows.
async fn crossed_exchange(rig: &Rig) -> (String, String) {
    let caller = rig.caller.local_addr().expect("caller address");
    let callee = rig
        .callee
        .as_ref()
        .expect("callee")
        .0
        .local_addr()
        .expect("callee address");
    let with_session = |description: String, session: &str| {
        description.replacen("o=- 1 1", &format!("o=- {session}"), 1)
    };
    let to_caller = rig
        .engine
        .handle(
            CLIENT,
            reoffer(
                &rig.caller_call,
                CALLEE_TAG,
                with_session(sdp_for(callee, true), "7770 5"),
            ),
        )
        .await;
    let to_callee = rig
        .engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: rig.caller_call.clone(),
                from_tag: CALLEE_TAG.into(),
                to_tag: CALLER_TAG.into(),
                sdp: with_session(sdp_for(caller, true), "8880 9"),
                profile: Default::default(),
                association: None,
            },
        )
        .await;
    (ok_sdp_text(&to_caller), ok_sdp_text(&to_callee))
}

#[test]
fn a_reversed_answer_is_filed_under_the_party_it_went_to_when_the_caller_is_kept() {
    on_big_stack(async {
        let rig = two_leg_rig().await;
        let (received_by_caller, received_by_callee) = crossed_exchange(&rig).await;
        assert_ne!(
            origin_of(&received_by_caller).0,
            origin_of(&received_by_callee).0
        );
        rig.join_ok().await;
        let result = rig
            .engine
            .handle(CLIENT, rig.caller_reoffer("sendrecv"))
            .await;
        let handed = origin_of(&received_by_caller);
        assert_eq!(origin_of(&ok_sdp_text(&result)), (handed.0, handed.1 + 1));
    });
}

#[test]
fn a_reversed_answer_is_filed_under_the_party_it_went_to_when_the_callee_is_kept() {
    on_big_stack(async {
        let rig = two_leg_rig().await;
        let (received_by_caller, received_by_callee) = crossed_exchange(&rig).await;
        assert_ne!(
            origin_of(&received_by_caller).0,
            origin_of(&received_by_callee).0
        );
        let joined = rig
            .engine
            .handle(
                CLIENT,
                Command::JoinLeg {
                    call_id: CALLER_CALL.into(),
                    from_tag: CALLEE_TAG.into(),
                    leg: siphon_rtp_proto::JoinedLeg {
                        call_id: BROWSER_CALL.into(),
                        from_tag: BROWSER_TAG.into(),
                    },
                },
            )
            .await;
        assert!(matches!(joined, CmdResult::Ok { .. }), "{joined:?}");
        let callee = rig
            .callee
            .as_ref()
            .expect("callee")
            .0
            .local_addr()
            .expect("address");
        let result = rig
            .engine
            .handle(
                CLIENT,
                reoffer(&rig.caller_call, CALLEE_TAG, sdp_for(callee, true)),
            )
            .await;
        let handed = origin_of(&received_by_callee);
        assert_eq!(origin_of(&ok_sdp_text(&result)), (handed.0, handed.1 + 1));
    });
}

/// On a leg that runs ICE, `0.0.0.0` with port 9 is the trickle placeholder (RFC 8840 section 4.1),
/// not a hold: a browser's `sendrecv` refresh with it keeps the media flowing toward the browser, and
/// a later re-offer of the host does not close it.
#[test]
fn a_trickle_placeholder_address_on_the_lent_leg_is_not_a_hold() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        let placeholder = format!(
            "m=audio 9 UDP/TLS/RTP/SAVPF 111\r\nc=IN IP4 0.0.0.0\r\na=rtpmap:111 opus/48000/2\r\n\
             a=fmtp:111 minptime=10;useinbandfec=1\r\na=rtcp-mux\r\na=sendrecv\r\n\
             a=setup:passive\r\na=fingerprint:{}\r\n",
            rig.browser_fingerprint
        );
        let result = rig
            .engine
            .handle(
                CLIENT,
                rig.browser_reoffer_in((BROWSER_UFRAG, BROWSER_PWD), &placeholder),
            )
            .await;
        assert!(matches!(result, CmdResult::Ok { .. }), "{result:?}");
        rig.drain().await;
        rig.caller_sends(100, 40).await;
        assert!(
            rig.media_toward_browser(Duration::from_millis(400)).await > 0,
            "RTP keeps flowing toward the browser"
        );
        rig.answered(rig.caller_reoffer("sendrecv")).await;
        rig.drain().await;
        rig.caller_sends(300, 40).await;
        assert!(
            rig.media_toward_browser(Duration::from_millis(400)).await > 0,
            "a later host re-offer keeps it open"
        );
    });
}

/// A `0.0.0.0` hold taken on a leg without ICE before the join is a hold in the join: nothing is sent
/// to the caller until it restores a real address.
#[test]
fn a_zero_address_hold_before_the_join_holds_in_the_join_until_a_real_address() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        // The caller sends first, so the engine has latched its source (the destination the relay
        // would keep using if only the gate stood in the way).
        rig.caller_sends(50, 5).await;
        let own = rig.caller.local_addr().expect("address");
        let held = format!(
            "v=0\r\no=- 1 1 IN IP4 0.0.0.0\r\ns=-\r\nc=IN IP4 0.0.0.0\r\nt=0 0\r\n\
             m=audio {} RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\na=rtcp-mux\r\n",
            own.port()
        );
        let result = rig
            .engine
            .handle(CLIENT, reoffer(&rig.caller_call, CALLER_TAG, held))
            .await;
        assert!(matches!(result, CmdResult::Ok { .. }), "{result:?}");
        rig.join_ok().await;
        rig.drain().await;
        rig.browser_sends(100, 40).await;
        assert_eq!(
            rig.media_toward_caller(Duration::from_millis(300)).await,
            0,
            "no RTP reaches the caller held before the join"
        );
        rig.answered(rig.caller_reoffer("sendrecv")).await;
        assert!(rig.talks_both_ways(400).await, "a real address lifts it");
    });
}

/// An LF-only re-offer of a plain host that carries an unused `a=crypto` is answered without one.
#[test]
fn an_lf_only_plain_host_reoffer_with_an_unused_crypto_is_answered_without_it() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        let key = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("key");
        let address = rig.caller.local_addr().expect("address");
        let offer = format!(
            "{}a={}\r\n",
            sdp_for(address, true),
            key.to_attribute_value()
        )
        .replace("\r\n", "\n");
        let result = rig
            .engine
            .handle(CLIENT, reoffer(&rig.caller_call, CALLER_TAG, offer))
            .await;
        assert!(!ok_sdp_text(&result).contains("a=crypto"), "{result:?}");
        assert!(rig.talks_both_ways(100).await);
    });
}

#[test]
fn the_declined_video_and_crypto_cleanups_keep_an_lf_only_description_lf_only() {
    let lf = "v=0\nm=audio 5 RTP/AVP 0\na=crypto:1 AES_CM_128_HMAC_SHA1_80 inline:x\n\
              a=group:BUNDLE 0 1\nm=video 0 UDP/TLS/RTP/SAVPF 96\na=mid:1\na=fingerprint:sha-256 AA\n";
    let reply = CmdResult::Ok {
        sdp: Some(lf.to_string()),
        duration_ms: None,
        play_id: None,
        recording_id: None,
        to_tag: None,
        stats: None,
        streams: vec![],
        video_declined: None,
        stream_id: None,
        fax_id: None,
        fax: None,
    };
    let cleaned = crate::engine::join_leg::reoffer::without_crypto(
        crate::engine::join_leg::reoffer::with_bare_declined_video(reply),
    );
    let text = ok_sdp_text(&cleaned);
    assert!(!text.contains('\r'), "{text:?}");
    assert!(
        !text.contains("a=crypto") && !text.contains("a=fingerprint"),
        "{text:?}"
    );
    assert!(text.contains("a=group:BUNDLE 0\n"), "{text:?}");
}
