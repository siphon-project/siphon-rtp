#![cfg(test)]

//! An SDES-keyed WebSocket takeover whose far end renegotiates its `a=crypto` mid-call
//! (RFC 4568 §6, RFC 3711 §3.3.1 / §9.1). The caller's own `SecureLeg` is the independent party: a
//! packet crosses only if the engine keyed the takeover leg the way the re-offer said.

use super::answer_local_video::engine_with_dispatcher;
use super::offer_local::{caller_answer, complete, offer_local, profile, CALL, CALLER_TAG};
use super::*;
use siphon_rtp_srtp::sdes::CryptoSuite;
use tokio_tungstenite::tungstenite::Message;

const SSRC: u32 = 0x0A0A_0A0A;

struct Rig {
    engine: Engine<UdpLoopbackDatapath>,
    caller: UdpSocket,
    caller_addr: SocketAddr,
    engine_addr: SocketAddr,
    engine_key: CryptoAttribute,
    caller_key: CryptoAttribute,
    caller_leg: SecureLeg,
    frames: flume::Receiver<Message>,
    downlink: flume::Sender<Vec<u8>>,
}

fn crypto_line(key: &CryptoAttribute) -> String {
    format!("a={}\r\n", key.to_attribute_value())
}

/// The engine offers SDES with a `ws_uri`, the caller answers under `caller_key`, and the takeover
/// is dialled. With `anchored` the call is answered on the engine's own pipeline first and the bot
/// is attached afterwards (the anchored path).
async fn rig(anchored: bool) -> Rig {
    let (ws_uri, frames, downlink) = takeover_ws_server().await;
    let engine = engine_with_dispatcher();
    let (caller, caller_addr) = phone().await;
    let mut secure = profile(Some("RTP/SAVP"), &["PCMU"]);
    if !anchored {
        secure.ws_uri = Some(ws_uri.clone());
    }
    let offer = ok_sdp_text(&offer_local(&engine, CALL, secure).await);
    let info = sdp::parse(&offer).expect("offer");
    let engine_key = info.crypto[0];
    let caller_key = CryptoAttribute::answer_to(&engine_key).expect("caller key");
    let answer = caller_answer(
        caller_addr,
        "RTP/SAVP",
        0,
        "PCMU",
        &crypto_line(&caller_key),
    );
    let completed = complete(&engine, CALL, answer, ProfileFlags::default()).await;
    assert!(matches!(completed, CmdResult::Ok { .. }), "{completed:?}");
    if anchored {
        attach(&engine, &ws_uri).await;
    }
    assert_eq!(engine.ws().secure_state(CALL), Some(true));
    expect_ws_start(&frames).await;
    Rig {
        engine,
        caller,
        caller_addr,
        engine_addr: info.remote_rtp,
        engine_key,
        caller_leg: SecureLeg::new(&caller_key.key, &engine_key.key),
        caller_key,
        frames,
        downlink,
    }
}

async fn attach(engine: &Engine<UdpLoopbackDatapath>, ws_uri: &str) {
    let attached = engine
        .handle(
            CLIENT,
            Command::AttachWsBridge {
                call_id: CALL.into(),
                from_tag: CALLER_TAG.into(),
                ws_uri: ws_uri.into(),
                profile: None,
                metadata: None,
            },
        )
        .await;
    assert!(matches!(attached, CmdResult::Ok { .. }), "{attached:?}");
}

impl Rig {
    /// Send `sequences` as SRTP under the caller's current leg and count the frames that reach the
    /// bot.
    async fn uplink(&mut self, sequences: impl Iterator<Item = u16>) -> usize {
        for sequence in sequences {
            let mut sealed = Vec::new();
            self.caller_leg
                .protect(&ulaw_rtp_packet(sequence, SSRC, 0xFF), &mut sealed)
                .expect("protect");
            self.caller
                .send_to(&sealed, self.engine_addr)
                .await
                .expect("send");
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        let mut delivered = 0;
        while let Ok(message) = self.frames.try_recv() {
            if matches!(message, Message::Binary(_)) {
                delivered += 1;
            }
        }
        delivered
    }

    /// The caller re-offers with `lines`, from the same address.
    async fn reoffer(&self, lines: &str, transport: &str) -> CmdResult {
        let sdp = caller_answer(self.caller_addr, transport, 0, "PCMU", lines);
        self.engine
            .handle(
                CLIENT,
                Command::Reoffer {
                    call_id: CALL.into(),
                    from_tag: CALLER_TAG.into(),
                    sdp,
                    profile: ProfileFlags::default(),
                },
            )
            .await
    }

    /// One downlink frame from the bot, and whether the caller opens what the engine sends with its
    /// current leg.
    async fn downlink_opens(&mut self) -> bool {
        let mut l16 = [0u8; 320];
        siphon_rtp_media::bridge::pcm_to_l16_le(&[2000i16; 160], &mut l16);
        self.downlink.send(l16.to_vec()).expect("queue downlink");
        let mut buffer = [0u8; 2048];
        for _ in 0..20 {
            let Ok(Ok((len, _))) = timeout(
                Duration::from_millis(200),
                self.caller.recv_from(&mut buffer),
            )
            .await
            else {
                continue;
            };
            let mut clear = Vec::new();
            if self
                .caller_leg
                .unprotect(&buffer[..len], &mut clear)
                .is_ok()
            {
                return true;
            }
        }
        false
    }

    fn auth_drops(&self) -> u64 {
        let endpoint = self.engine.ws().endpoint_of(CALL).expect("takeover");
        self.engine
            .ws()
            .drop_reasons(endpoint)
            .into_iter()
            .find_map(|(name, count)| (name == "auth").then_some(count))
            .unwrap_or(0)
    }
}

/// The engine's own key as the reply to a re-offer restates it (RFC 4568 §6: a re-offer re-presents
/// the key the answerer already holds), by master key and salt.
fn answered_key(result: &CmdResult) -> CryptoAttribute {
    let reply = sdp::parse(&ok_sdp_text(result)).expect("reply sdp");
    assert!(reply.secure && !reply.dtls, "the reply stays SDES-SRTP");
    reply.crypto[0]
}

async fn rekeys_the_takeover(anchored: bool) {
    let mut rig = rig(anchored).await;
    assert!(rig.uplink(0..5).await > 0, "audio reaches the bot first");
    assert!(rig.downlink_opens().await);

    // The caller re-offers a new key (RFC 4568 §6) and sends under it from then on.
    let new_key = CryptoAttribute::answer_to(&rig.engine_key).expect("new key");
    let reply = rig.reoffer(&crypto_line(&new_key), "RTP/SAVP").await;
    assert!(matches!(reply, CmdResult::Ok { .. }), "{reply:?}");
    let answered = answered_key(&reply);
    assert_eq!(
        answered.key.to_inline_bytes(),
        rig.engine_key.key.to_inline_bytes(),
        "the engine restates its own key; it is not re-minted"
    );
    let old_leg = SecureLeg::new(&rig.caller_key.key, &rig.engine_key.key);
    rig.caller_leg = SecureLeg::new(&new_key.key, &rig.engine_key.key);
    assert!(
        rig.uplink(5..10).await > 0,
        "packets under the re-offered key reach the bot"
    );
    assert!(
        rig.downlink_opens().await,
        "the downlink is protected under the key the caller opens it with"
    );

    // The old inbound key no longer authenticates: the leg moved, it did not widen.
    let before = rig.auth_drops();
    let mut stale = old_leg;
    let mut sealed = Vec::new();
    stale
        .protect(&ulaw_rtp_packet(10, SSRC, 0xFF), &mut sealed)
        .expect("protect");
    rig.caller
        .send_to(&sealed, rig.engine_addr)
        .await
        .expect("send");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(rig.frames.try_recv().is_err(), "the old key reaches no bot");
    assert!(rig.auth_drops() > before, "and is refused as `auth`");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffered_key_rekeys_the_negotiated_takeover() {
    rekeys_the_takeover(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffered_key_rekeys_the_anchored_takeover() {
    rekeys_the_takeover(true).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffer_that_repeats_the_key_keeps_the_stream_state_both_ways() {
    let mut rig = rig(false).await;
    // Cross the 16-bit sequence wrap (RFC 3711 §3.3.1): the rollover counter belongs to the stream.
    assert!(rig.uplink(65_520..=65_535).await > 0);
    assert!(rig.downlink_opens().await);
    let reply = rig.reoffer(&crypto_line(&rig.caller_key), "RTP/SAVP").await;
    assert!(matches!(reply, CmdResult::Ok { .. }), "{reply:?}");
    assert!(
        rig.uplink(0..10).await > 0,
        "the rollover counter survives a re-offer that repeats the key"
    );
    assert!(
        rig.downlink_opens().await,
        "the send window survives: no index is sent twice under one key"
    );
    assert_eq!(rig.auth_drops(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffer_that_drops_sdes_is_refused_by_name_and_the_leg_keeps_its_key() {
    let mut rig = rig(false).await;
    assert!(rig.uplink(0..5).await > 0);
    let refused = rig.reoffer("", "RTP/AVP").await;
    assert!(
        matches!(&refused, CmdResult::Error { reason } if reason.contains("SDES-SRTP")
            && reason.contains("not supported on a live call")),
        "{refused:?}"
    );
    assert!(rig.uplink(5..10).await > 0, "the leg still opens its key");
    assert!(rig.downlink_opens().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reoffered_key_rekeys_the_engines_own_pipeline_leg_too() {
    // The leg a bot is later attached to is this very one, so a re-offer before the attach must
    // land on it as well.
    let engine = engine_with_dispatcher();
    let (caller, caller_addr) = phone().await;
    let offer =
        ok_sdp_text(&offer_local(&engine, CALL, profile(Some("RTP/SAVP"), &["PCMU"])).await);
    let info = sdp::parse(&offer).expect("offer");
    let engine_key = info.crypto[0];
    let caller_key = CryptoAttribute::answer_to(&engine_key).expect("caller key");
    let answer = caller_answer(
        caller_addr,
        "RTP/SAVP",
        0,
        "PCMU",
        &crypto_line(&caller_key),
    );
    assert!(matches!(
        complete(&engine, CALL, answer, ProfileFlags::default()).await,
        CmdResult::Ok { .. }
    ));
    let new_key = CryptoAttribute::answer_to(&engine_key).expect("new key");
    let reoffer = engine
        .handle(
            CLIENT,
            Command::Reoffer {
                call_id: CALL.into(),
                from_tag: CALLER_TAG.into(),
                sdp: caller_answer(caller_addr, "RTP/SAVP", 0, "PCMU", &crypto_line(&new_key)),
                profile: ProfileFlags::default(),
            },
        )
        .await;
    assert!(matches!(reoffer, CmdResult::Ok { .. }), "{reoffer:?}");
    let mut caller_leg = SecureLeg::new(&new_key.key, &engine_key.key);
    for sequence in 0..20u16 {
        let mut sealed = Vec::new();
        caller_leg
            .protect(&ulaw_rtp_packet(sequence, SSRC, 0xFF), &mut sealed)
            .expect("protect");
        caller
            .send_to(&sealed, info.remote_rtp)
            .await
            .expect("send");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let near = engine.calls.get(CALL).map(|call| call.near.rtp.id);
    let stats = near
        .and_then(|endpoint| engine.datapath().stats(endpoint))
        .expect("stats");
    assert_eq!(stats.packets_in, 20, "{stats:?}");
    assert_eq!(stats.packets_dropped, 0, "{stats:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_reply_to_a_reoffer_answers_the_crypto_line_it_accepted() {
    // RFC 4568 §5.1.3: the answer's tag names the offered line it accepted. A re-offer that lists an
    // unkeyable suite first and the keyable line under tag 2 is answered with tag 2.
    let mut rig = rig(false).await;
    assert!(rig.uplink(0..5).await > 0);
    let unkeyable = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_32).expect("line");
    let accepted = CryptoAttribute::generate(2, CryptoSuite::AesCm128HmacSha1_80).expect("line");
    let lines = format!("{}{}", crypto_line(&unkeyable), crypto_line(&accepted));
    let reply = rig.reoffer(&lines, "RTP/SAVP").await;
    assert!(matches!(reply, CmdResult::Ok { .. }), "{reply:?}");
    let answered = answered_key(&reply);
    assert_eq!(answered.tag, 2, "the answer names the accepted line");
    assert_eq!(
        answered.key.to_inline_bytes(),
        rig.engine_key.key.to_inline_bytes()
    );
    rig.caller_leg = SecureLeg::new(&accepted.key, &rig.engine_key.key);
    assert!(rig.uplink(5..10).await > 0);

    // A bumped tag over a new key is answered under the bumped tag too.
    let bumped = CryptoAttribute::generate(7, CryptoSuite::AesCm128HmacSha1_80).expect("line");
    let reply = rig.reoffer(&crypto_line(&bumped), "RTP/SAVP").await;
    assert_eq!(answered_key(&reply).tag, 7);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_key_from_the_same_address_carries_the_rollover() {
    // RFC 4568 §7.1.4 asks for a fresh context only when the sender's address or port moves; RFC 4568
    // §6.4 starts ROC at zero when an SSRC starts. Here the same SSRC keeps sending from the same
    // port under a new key, so its index carries on across the wrap.
    let mut rig = rig(false).await;
    assert!(rig.uplink(65_520..=65_535).await > 0);
    assert!(rig.uplink(0..5).await > 0);
    let new_key = CryptoAttribute::answer_to(&rig.engine_key).expect("new key");
    let reply = rig.reoffer(&crypto_line(&new_key), "RTP/SAVP").await;
    assert!(matches!(reply, CmdResult::Ok { .. }), "{reply:?}");
    rig.caller_leg.rekey(Some(&new_key.key), None);
    assert!(
        rig.uplink(5..15).await > 0,
        "the rollover counter carries across a re-key from the same address"
    );
    assert_eq!(rig.auth_drops(), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_key_from_a_new_port_starts_a_fresh_context() {
    // RFC 4568 §7.1.4: a re-offer that moves the sender's port brings a new key and a new context
    // with ROC zero, which the caller starts at sequence 100 here.
    let mut rig = rig(false).await;
    assert!(rig.uplink(65_520..=65_535).await > 0);
    assert!(rig.uplink(0..5).await > 0);
    let (moved, moved_addr) = phone().await;
    let new_key = CryptoAttribute::answer_to(&rig.engine_key).expect("new key");
    let sdp = caller_answer(moved_addr, "RTP/SAVP", 0, "PCMU", &crypto_line(&new_key));
    let reply = rig
        .engine
        .handle(
            CLIENT,
            Command::Reoffer {
                call_id: CALL.into(),
                from_tag: CALLER_TAG.into(),
                sdp,
                profile: ProfileFlags::default(),
            },
        )
        .await;
    assert!(matches!(reply, CmdResult::Ok { .. }), "{reply:?}");
    rig.caller = moved;
    rig.caller_addr = moved_addr;
    rig.caller_leg = SecureLeg::new(&new_key.key, &rig.engine_key.key);
    assert!(
        rig.uplink(100..110).await > 0,
        "a stream that restarts at ROC 0 from a new port authenticates"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refused_reoffer_keeps_the_old_keys() {
    // RFC 4568 §7.1.4: if the new offer is rejected the old crypto parameters remain in place. A
    // re-offer that drops the negotiated codec is refused, and its new key must not have been taken.
    let mut rig = rig(false).await;
    assert!(rig.uplink(0..5).await > 0);
    let new_key = CryptoAttribute::answer_to(&rig.engine_key).expect("new key");
    let sdp = format!(
        "v=0\r\no=caller 10 10 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/SAVP 8\r\na=rtpmap:8 PCMA/8000\r\na=sendrecv\r\n{key}",
        ip = rig.caller_addr.ip(),
        port = rig.caller_addr.port(),
        key = crypto_line(&new_key),
    );
    let refused = rig
        .engine
        .handle(
            CLIENT,
            Command::Reoffer {
                call_id: CALL.into(),
                from_tag: CALLER_TAG.into(),
                sdp,
                profile: ProfileFlags::default(),
            },
        )
        .await;
    assert!(matches!(refused, CmdResult::Error { .. }), "{refused:?}");
    assert!(
        rig.uplink(5..10).await > 0,
        "the old inbound key still opens"
    );
    assert!(rig.downlink_opens().await);
}

/// An SDES call answered on the engine's own pipeline whose shared leg has been taken off the call,
/// as it is for a moment while a bot is attached (`attach_to_anchor` takes it before the bridge route
/// is registered). Returns the engine, the caller's key and its socket address.
async fn call_between_owners() -> (
    Engine<UdpLoopbackDatapath>,
    (CryptoAttribute, CryptoAttribute),
    SocketAddr,
) {
    let engine = engine_with_dispatcher();
    let (_caller, caller_addr) = phone().await;
    let offer =
        ok_sdp_text(&offer_local(&engine, CALL, profile(Some("RTP/SAVP"), &["PCMU"])).await);
    let engine_key = sdp::parse(&offer).expect("offer").crypto[0];
    let caller_key = CryptoAttribute::answer_to(&engine_key).expect("caller key");
    let answer = caller_answer(
        caller_addr,
        "RTP/SAVP",
        0,
        "PCMU",
        &crypto_line(&caller_key),
    );
    let completed = complete(&engine, CALL, answer, ProfileFlags::default()).await;
    assert!(matches!(completed, CmdResult::Ok { .. }), "{completed:?}");
    engine
        .calls
        .get_mut(CALL)
        .expect("call")
        .near_secure_key
        .take()
        .expect("the pipeline's shared leg");
    (engine, (engine_key, caller_key), caller_addr)
}

async fn reoffer_from(
    engine: &Engine<UdpLoopbackDatapath>,
    addr: SocketAddr,
    key: &CryptoAttribute,
    direction: &str,
) -> CmdResult {
    let sdp = caller_answer(addr, "RTP/SAVP", 0, "PCMU", &crypto_line(key))
        .replace("a=sendrecv", direction);
    engine
        .handle(
            CLIENT,
            Command::Reoffer {
                call_id: CALL.into(),
                from_tag: CALLER_TAG.into(),
                sdp,
                profile: ProfileFlags::default(),
            },
        )
        .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_key_with_no_live_leg_is_refused_before_any_state_moves() {
    let (engine, (_, _), _) = call_between_owners().await;
    let snapshot = || {
        let call = engine.calls.get(CALL).expect("call");
        (
            call.near_local_crypto.map(|key| key.key.to_inline_bytes()),
            call.near_remote_crypto.map(|key| key.key.to_inline_bytes()),
            call.near.remote_rtp,
            format!("{:?}", call.near_direction),
        )
    };
    let before = snapshot();
    let (_other, moved_addr) = phone().await;
    let new_key = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("key");
    let refused = reoffer_from(&engine, moved_addr, &new_key, "a=sendonly").await;
    assert!(
        matches!(&refused, CmdResult::Error { reason } if reason.contains("sdes-rekey-unavailable")),
        "{refused:?}"
    );
    assert_eq!(snapshot(), before, "nothing moved on the refused re-offer");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_same_key_refresh_with_no_live_leg_is_answered_ok() {
    let (engine, (engine_key, caller_key), caller_addr) = call_between_owners().await;
    let mut refresh = caller_key;
    refresh.tag = 3;
    let answered = reoffer_from(&engine, caller_addr, &refresh, "a=sendrecv").await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
    let answer = answered_key(&answered);
    assert_eq!(answer.tag, 3, "the accepted line's tag");
    assert_eq!(
        answer.key.to_inline_bytes(),
        engine_key.key.to_inline_bytes(),
        "the engine's held key"
    );
}

fn with_mki(key: &CryptoAttribute) -> CryptoAttribute {
    let mut keyed = *key;
    keyed.key.mki = Some(siphon_rtp_srtp::sdes::Mki::new(5, 2).expect("mki"));
    keyed
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_mki_only_change_with_no_live_leg_is_refused() {
    let (engine, (_, caller_key), caller_addr) = call_between_owners().await;
    let refused = reoffer_from(&engine, caller_addr, &with_mki(&caller_key), "a=sendrecv").await;
    assert!(
        matches!(&refused, CmdResult::Error { reason } if reason.contains("sdes-rekey-unavailable")),
        "{refused:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reoffer_that_only_adds_an_mki_reaches_the_live_leg() {
    // The master key and salt repeat, so the leg keeps its context, but it must now expect the MKI
    // the caller emits (RFC 3711 §3.4).
    let mut rig = rig(false).await;
    assert!(rig.uplink(0..5).await > 0);
    let keyed = with_mki(&rig.caller_key);
    let reply = rig.reoffer(&crypto_line(&keyed), "RTP/SAVP").await;
    assert!(matches!(reply, CmdResult::Ok { .. }), "{reply:?}");
    rig.caller_leg.rekey(Some(&keyed.key), None);
    assert!(
        rig.uplink(5..10).await > 0,
        "packets carrying the new MKI authenticate"
    );
    assert_eq!(rig.auth_drops(), 0);
}

impl Rig {
    /// A re-offer from `addr` whose connection address is `connection` (`0.0.0.0` is the old-style
    /// hold of RFC 3264 §8.4), carrying `key`.
    async fn reoffer_at(
        &self,
        (addr, connection): (SocketAddr, &str),
        key: &CryptoAttribute,
    ) -> CmdResult {
        let sdp = caller_answer(addr, "RTP/SAVP", 0, "PCMU", &crypto_line(key)).replace(
            &format!("c=IN IP4 {}", addr.ip()),
            &format!("c=IN IP4 {connection}"),
        );
        self.engine
            .handle(
                CLIENT,
                Command::Reoffer {
                    call_id: CALL.into(),
                    from_tag: CALLER_TAG.into(),
                    sdp,
                    profile: ProfileFlags::default(),
                },
            )
            .await
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unhold_from_a_new_port_with_a_new_key_starts_a_fresh_context() {
    // The hold names no address, so the unhold is judged against the last real one (RFC 4568
    // §7.1.4): a new port with a new key restarts the stream at ROC 0.
    let mut rig = rig(false).await;
    assert!(rig.uplink(65_520..=65_535).await > 0);
    assert!(rig.uplink(0..5).await > 0);
    let held = rig
        .reoffer_at((rig.caller_addr, "0.0.0.0"), &rig.caller_key)
        .await;
    assert!(matches!(held, CmdResult::Ok { .. }), "{held:?}");
    let (moved, moved_addr) = phone().await;
    let new_key = CryptoAttribute::answer_to(&rig.engine_key).expect("new key");
    let unheld = rig
        .reoffer_at((moved_addr, &moved_addr.ip().to_string()), &new_key)
        .await;
    assert!(matches!(unheld, CmdResult::Ok { .. }), "{unheld:?}");
    rig.caller = moved;
    rig.caller_addr = moved_addr;
    rig.caller_leg = SecureLeg::new(&new_key.key, &rig.engine_key.key);
    assert!(
        rig.uplink(100..110).await > 0,
        "the restarted stream authenticates after the unhold"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unhold_from_the_same_address_with_a_new_key_carries_the_rollover() {
    let mut rig = rig(false).await;
    assert!(rig.uplink(65_520..=65_535).await > 0);
    assert!(rig.uplink(0..5).await > 0);
    let held = rig
        .reoffer_at((rig.caller_addr, "0.0.0.0"), &rig.caller_key)
        .await;
    assert!(matches!(held, CmdResult::Ok { .. }), "{held:?}");
    let new_key = CryptoAttribute::answer_to(&rig.engine_key).expect("new key");
    let ip = rig.caller_addr.ip().to_string();
    let unheld = rig.reoffer_at((rig.caller_addr, &ip), &new_key).await;
    assert!(matches!(unheld, CmdResult::Ok { .. }), "{unheld:?}");
    rig.caller_leg.rekey(Some(&new_key.key), None);
    assert!(
        rig.uplink(5..15).await > 0,
        "the same sender keeps its index across hold and unhold"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_refusal_leaves_the_address_so_the_retry_is_still_a_move() {
    // `receiver_formats` naming payload type 200 is refused while the answer is built, after the
    // re-offer's address has been recorded. The refusal must not leave the new port behind, or the
    // retry from it would be judged unmoved and carry the old rollover (RFC 4568 §7.1.4).
    let mut rig = rig(false).await;
    assert!(rig.uplink(65_520..=65_535).await > 0);
    assert!(rig.uplink(0..5).await > 0);
    let (moved, moved_addr) = phone().await;
    let new_key = CryptoAttribute::answer_to(&rig.engine_key).expect("new key");
    let sdp = caller_answer(moved_addr, "RTP/SAVP", 0, "PCMU", &crypto_line(&new_key));
    let command = |profile: ProfileFlags| Command::Reoffer {
        call_id: CALL.into(),
        from_tag: CALLER_TAG.into(),
        sdp: sdp.clone(),
        profile,
    };
    let invalid = ProfileFlags {
        receiver_formats: vec![siphon_rtp_proto::AgreedFormat {
            payload_type: 200,
            encoding: "PCMU".into(),
            clock_rate: 8000,
            channels: 1,
        }],
        ..Default::default()
    };
    let refused = rig.engine.handle(CLIENT, command(invalid)).await;
    assert!(matches!(refused, CmdResult::Error { .. }), "{refused:?}");
    assert_eq!(
        rig.engine.calls.get(CALL).expect("call").near.remote_rtp,
        Some(rig.caller_addr),
        "the refused re-offer moved nothing"
    );
    let retried = rig
        .engine
        .handle(CLIENT, command(ProfileFlags::default()))
        .await;
    assert!(matches!(retried, CmdResult::Ok { .. }), "{retried:?}");
    rig.caller = moved;
    rig.caller_addr = moved_addr;
    rig.caller_leg = SecureLeg::new(&new_key.key, &rig.engine_key.key);
    assert!(
        rig.uplink(100..110).await > 0,
        "the retry from the new port opens a fresh context"
    );
}
