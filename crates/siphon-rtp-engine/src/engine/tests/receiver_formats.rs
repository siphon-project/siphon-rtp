//! A party's agreed payload-type numbers stay stable across a bridge (RFC 3264 §8.3.2): what
//! `receiver_formats` on a command's profile does to the SDP the engine hands the party and to the
//! translation it keeps between the two parties' numbers.
//!
//! The SDP is read here line by line, never through `sdp::parse`: the engine's reader agreeing with
//! its own writer says nothing about either. Every case has its positive control beside it, the same
//! command without `receiver_formats`, which must present the numbers it always did.

use super::*;
use siphon_rtp_proto::AgreedFormat;

fn agreed(payload_type: u8, encoding: &str, clock_rate: u32) -> AgreedFormat {
    AgreedFormat {
        payload_type,
        encoding: encoding.into(),
        clock_rate,
        channels: if encoding.eq_ignore_ascii_case("opus") {
            2
        } else {
            1
        },
    }
}

fn profile_with(formats: Vec<AgreedFormat>) -> ProfileFlags {
    ProfileFlags {
        receiver_formats: formats,
        ..Default::default()
    }
}

/// The caller's SDP: PCMU and an event stream on `event`.
fn caller_sdp(rtp: SocketAddr, event: u8) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 0 {event}\r\na=rtpmap:0 PCMU/8000\r\n\
         a=rtpmap:{event} telephone-event/8000\r\na=fmtp:{event} 0-15\r\n",
        ip = rtp.ip(),
        port = rtp.port(),
    )
}

async fn send(engine: &Engine<UdpLoopbackDatapath>, command: Command) -> CmdResult {
    engine.handle(CLIENT, command).await
}

async fn offer(
    engine: &Engine<UdpLoopbackDatapath>,
    call_id: &str,
    sdp: String,
    profile: ProfileFlags,
) -> CmdResult {
    send(
        engine,
        Command::Offer {
            call_id: call_id.into(),
            from_tag: "a".into(),
            sdp,
            profile,
            association: None,
        },
    )
    .await
}

/// The answer of the phone (tags `a` to `b`), delivered to the caller.
async fn answer(
    engine: &Engine<UdpLoopbackDatapath>,
    call_id: &str,
    sdp: String,
    profile: ProfileFlags,
) -> CmdResult {
    send(
        engine,
        Command::Answer {
            call_id: call_id.into(),
            from_tag: "a".into(),
            to_tag: "b".into(),
            sdp,
            profile,
            association: None,
        },
    )
    .await
}

async fn reoffer(
    engine: &Engine<UdpLoopbackDatapath>,
    call_id: &str,
    tag: &str,
    sdp: String,
    profile: ProfileFlags,
) -> CmdResult {
    send(
        engine,
        Command::Reoffer {
            call_id: call_id.into(),
            from_tag: tag.into(),
            sdp,
            profile,
        },
    )
    .await
}

/// The format list of the `m=audio` line, read off the text.
fn formats(sdp: &str) -> String {
    let media = sdp
        .lines()
        .find(|line| line.starts_with("m=audio "))
        .expect("an m=audio line");
    media.splitn(4, ' ').nth(3).unwrap_or_default().to_string()
}

fn rtpmaps(sdp: &str) -> Vec<&str> {
    sdp.lines()
        .filter_map(|line| line.strip_prefix("a=rtpmap:"))
        .collect()
}

fn fmtps(sdp: &str) -> Vec<&str> {
    sdp.lines()
        .filter_map(|line| line.strip_prefix("a=fmtp:"))
        .collect()
}

/// What a relay does to the number of a packet that `from` sent, read off the stored map.
fn translated(engine: &Engine<UdpLoopbackDatapath>, call_id: &str, from: Party, number: u8) -> u8 {
    engine
        .calls
        .get(call_id)
        .expect("the call")
        .payload_type_map
        .translate(from, number)
}

fn identity_map(engine: &Engine<UdpLoopbackDatapath>, call_id: &str) -> bool {
    engine
        .calls
        .get(call_id)
        .expect("the call")
        .payload_type_map
        .is_identity()
}

/// A bridged call set up the way a controller does it: the caller (event on 101) offered to a phone
/// that agreed its event on 96, the phone answering in its own numbers and the caller answered on its
/// own. The call translates 101 and 96 into each other.
async fn bridged(engine: &Engine<UdpLoopbackDatapath>, call_id: &str) {
    let (_caller, caller_addr) = phone().await;
    let (_phone, phone_addr) = phone().await;
    let phone_formats = vec![agreed(0, "PCMU", 8000), agreed(96, "telephone-event", 8000)];
    let offered = offer(
        engine,
        call_id,
        caller_sdp(caller_addr, 101),
        profile_with(phone_formats),
    )
    .await;
    assert_eq!(formats(&ok_sdp_text(&offered)), "0 96");
    let answered = answer(
        engine,
        call_id,
        caller_sdp(phone_addr, 96),
        profile_with(vec![
            agreed(0, "PCMU", 8000),
            agreed(101, "telephone-event", 8000),
        ]),
    )
    .await;
    assert_eq!(formats(&ok_sdp_text(&answered)), "0 101");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offer_is_presented_in_the_numbers_the_phone_agreed() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (_caller, caller_addr) = phone().await;
    let phone_formats = vec![agreed(0, "PCMU", 8000), agreed(96, "telephone-event", 8000)];

    let result = offer(
        &engine,
        "offer",
        caller_sdp(caller_addr, 101),
        profile_with(phone_formats),
    )
    .await;
    let presented = ok_sdp_text(&result);
    assert_eq!(formats(&presented), "0 96", "{presented}");
    assert_eq!(
        rtpmaps(&presented),
        ["0 PCMU/8000", "96 telephone-event/8000"]
    );
    assert_eq!(fmtps(&presented), ["96 0-15"]);
    // The caller sends 101 and the phone expects 96, and back.
    assert_eq!(translated(&engine, "offer", Party::Near, 101), 96);
    assert_eq!(translated(&engine, "offer", Party::Far, 96), 101);
    assert_eq!(translated(&engine, "offer", Party::Near, 0), 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offer_without_receiver_formats_presents_the_callers_numbers() {
    // The positive control of the case above: nothing agreed, nothing renumbered, nothing stored.
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (_caller, caller_addr) = phone().await;
    let result = offer(
        &engine,
        "control",
        caller_sdp(caller_addr, 101),
        ProfileFlags::default(),
    )
    .await;
    let presented = ok_sdp_text(&result);
    assert_eq!(formats(&presented), "0 101", "{presented}");
    assert!(identity_map(&engine, "control"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_is_presented_in_the_numbers_the_caller_agreed() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (_caller, caller_addr) = phone().await;
    let (_phone, phone_addr) = phone().await;
    offer(
        &engine,
        "answer",
        caller_sdp(caller_addr, 101),
        profile_with(vec![
            agreed(0, "PCMU", 8000),
            agreed(96, "telephone-event", 8000),
        ]),
    )
    .await;

    // The phone answers on its 96. The caller agreed 101, and is told 101.
    let result = answer(
        &engine,
        "answer",
        caller_sdp(phone_addr, 96),
        profile_with(vec![
            agreed(0, "PCMU", 8000),
            agreed(101, "telephone-event", 8000),
        ]),
    )
    .await;
    let presented = ok_sdp_text(&result);
    assert_eq!(formats(&presented), "0 101", "{presented}");
    assert_eq!(fmtps(&presented), ["101 0-15"]);
    assert_eq!(translated(&engine, "answer", Party::Far, 96), 101);
    assert_eq!(translated(&engine, "answer", Party::Near, 101), 96);
    let stored = engine.calls.get("answer").expect("the call");
    assert_eq!(
        stored.near_telephone_event.map(|event| event.payload_type),
        Some(101),
        "the stored event number is the one the caller was shown"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_without_receiver_formats_presents_the_phones_numbers() {
    // The positive control: without `receiver_formats` the caller is told the phone's 96, as before,
    // and the call translates nothing.
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (_caller, caller_addr) = phone().await;
    let (_phone, phone_addr) = phone().await;
    offer(
        &engine,
        "control",
        caller_sdp(caller_addr, 101),
        ProfileFlags::default(),
    )
    .await;
    let result = answer(
        &engine,
        "control",
        caller_sdp(phone_addr, 96),
        ProfileFlags::default(),
    )
    .await;
    let presented = ok_sdp_text(&result);
    assert_eq!(formats(&presented), "0 96", "{presented}");
    assert!(identity_map(&engine, "control"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reoffer_keeps_the_receivers_numbers_and_replaces_the_map() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    bridged(&engine, "hold").await;
    let (_caller, caller_addr) = phone().await;
    let phone_formats = vec![agreed(0, "PCMU", 8000), agreed(96, "telephone-event", 8000)];

    // The caller re-offers on its 101; the phone is shown 96 again.
    let result = reoffer(
        &engine,
        "hold",
        "a",
        caller_sdp(caller_addr, 101),
        profile_with(phone_formats),
    )
    .await;
    let presented = ok_sdp_text(&result);
    assert_eq!(formats(&presented), "0 96", "{presented}");
    assert_eq!(rtpmaps(&presented)[1], "96 telephone-event/8000");
    assert_eq!(translated(&engine, "hold", Party::Near, 101), 96);

    // The positive control: the same re-offer with nothing agreed shows the caller's numbers and the
    // call goes back to translating nothing.
    let control = reoffer(
        &engine,
        "hold",
        "a",
        caller_sdp(caller_addr, 101),
        ProfileFlags::default(),
    )
    .await;
    assert_eq!(formats(&ok_sdp_text(&control)), "0 101");
    assert!(identity_map(&engine, "hold"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reoffer_from_the_phone_is_presented_in_the_callers_numbers() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    bridged(&engine, "from-phone").await;
    let (_phone, phone_addr) = phone().await;

    let result = reoffer(
        &engine,
        "from-phone",
        "b",
        caller_sdp(phone_addr, 96),
        profile_with(vec![
            agreed(0, "PCMU", 8000),
            agreed(101, "telephone-event", 8000),
        ]),
    )
    .await;
    let presented = ok_sdp_text(&result);
    assert_eq!(formats(&presented), "0 101", "{presented}");
    assert_eq!(translated(&engine, "from-phone", Party::Far, 96), 101);
    assert_eq!(translated(&engine, "from-phone", Party::Near, 101), 96);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_caller_answer_to_a_phone_reoffer_is_presented_in_the_phones_numbers() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    bridged(&engine, "reversed").await;
    let (_caller, caller_addr) = phone().await;
    let (_phone, phone_addr) = phone().await;
    reoffer(
        &engine,
        "reversed",
        "b",
        caller_sdp(phone_addr, 96),
        ProfileFlags::default(),
    )
    .await;

    // The caller answers on its 101; the phone is told 96, the number it agreed.
    let result = send(
        &engine,
        Command::Answer {
            call_id: "reversed".into(),
            from_tag: "b".into(),
            to_tag: "a".into(),
            sdp: caller_sdp(caller_addr, 101),
            profile: profile_with(vec![
                agreed(0, "PCMU", 8000),
                agreed(96, "telephone-event", 8000),
            ]),
            association: None,
        },
    )
    .await;
    let presented = ok_sdp_text(&result);
    assert_eq!(formats(&presented), "0 96", "{presented}");
    assert_eq!(translated(&engine, "reversed", Party::Near, 101), 96);
    assert_eq!(translated(&engine, "reversed", Party::Far, 96), 101);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_codec_new_to_the_phone_takes_a_free_number_not_one_it_agreed() {
    // The caller carries its event on 96 and a second event stream at 16 kHz on 97 that the phone has
    // never seen. The phone agreed its 8 kHz event on 97: that stream takes 97, so the new one takes the
    // lowest number the phone does not hold, 96, which the first just left.
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (_caller, caller_addr) = phone().await;
    let sdp = format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 0 96 97\r\na=rtpmap:0 PCMU/8000\r\n\
         a=rtpmap:96 telephone-event/8000\r\na=rtpmap:97 telephone-event/16000\r\n",
        ip = caller_addr.ip(),
        port = caller_addr.port(),
    );
    let result = offer(
        &engine,
        "collide",
        sdp,
        profile_with(vec![
            agreed(0, "PCMU", 8000),
            agreed(97, "telephone-event", 8000),
        ]),
    )
    .await;
    let presented = ok_sdp_text(&result);
    assert_eq!(formats(&presented), "0 97 96", "{presented}");
    assert_eq!(
        rtpmaps(&presented),
        [
            "0 PCMU/8000",
            "97 telephone-event/8000",
            "96 telephone-event/16000"
        ]
    );
}

/// An Opus caller with an event stream at Opus's clock: the transcoded side of the same rule.
fn opus_caller_sdp(rtp: SocketAddr) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 111 110\r\na=rtpmap:111 opus/48000/2\r\n\
         a=rtpmap:110 telephone-event/48000\r\na=fmtp:110 0-15\r\n",
        ip = rtp.ip(),
        port = rtp.port(),
    )
}

fn alaw_phone_sdp(rtp: SocketAddr) -> String {
    format!(
        "v=0\r\no=- 2 2 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 8 101\r\na=rtpmap:8 PCMA/8000\r\n\
         a=rtpmap:101 telephone-event/8000\r\na=fmtp:101 0-15\r\n",
        ip = rtp.ip(),
        port = rtp.port(),
    )
}

/// An Opus caller bridged to an A-law phone, the profile transcoding to A-law; `agreed` is what the
/// caller agreed. Returns what the caller was answered.
async fn transcoded(
    engine: &Engine<UdpLoopbackDatapath>,
    call_id: &str,
    caller_formats: Vec<AgreedFormat>,
) -> String {
    use crate::srtp_bridge::run_redirect_dispatcher;
    tokio::spawn(run_redirect_dispatcher(
        engine.datapath().rx(),
        engine.bridge(),
        engine.media(),
        engine.ws(),
        engine.conference(),
        None,
    ));
    let (_caller, caller_addr) = phone().await;
    let (_phone, phone_addr) = phone().await;
    offer(
        engine,
        call_id,
        opus_caller_sdp(caller_addr),
        ProfileFlags {
            flags: vec!["codec-transcode-PCMA".into()],
            ..Default::default()
        },
    )
    .await;
    let answered = answer(
        engine,
        call_id,
        alaw_phone_sdp(phone_addr),
        profile_with(caller_formats),
    )
    .await;
    assert!(engine.media().is_media_call(call_id), "the call transcodes");
    ok_sdp_text(&answered)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_transcoded_caller_is_answered_and_stored_on_the_numbers_it_agreed() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let presented = transcoded(
        &engine,
        "transcode",
        vec![
            agreed(100, "opus", 48_000),
            agreed(102, "telephone-event", 48_000),
        ],
    )
    .await;
    assert_eq!(formats(&presented), "100 102", "{presented}");
    assert_eq!(
        rtpmaps(&presented),
        ["100 OPUS/48000/2", "102 telephone-event/48000"]
    );
    let stored = engine.calls.get("transcode").expect("the call");
    assert_eq!(
        stored.near_codec.as_ref().map(|codec| codec.payload_type),
        Some(100),
        "the codec the caller sends is stored on the number it was shown"
    );
    assert_eq!(
        stored.near_telephone_event.map(|event| event.payload_type),
        Some(102)
    );
    assert_eq!(
        stored.far_codec.as_ref().map(|codec| codec.payload_type),
        Some(8),
        "the phone's own codec stays on its number"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_transcoded_caller_without_receiver_formats_keeps_the_numbers_it_offered() {
    // The positive control of the case above.
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let presented = transcoded(&engine, "control", Vec::new()).await;
    assert_eq!(formats(&presented), "111 110", "{presented}");
    let stored = engine.calls.get("control").expect("the call");
    assert_eq!(
        stored.near_codec.as_ref().map(|codec| codec.payload_type),
        Some(111)
    );
    assert_eq!(
        stored.near_telephone_event.map(|event| event.payload_type),
        Some(110)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_table_that_is_not_one_is_refused_and_leaves_no_call_behind() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (_caller, caller_addr) = phone().await;
    let result = offer(
        &engine,
        "refused",
        caller_sdp(caller_addr, 101),
        profile_with(vec![agreed(200, "PCMU", 8000)]),
    )
    .await;
    assert!(
        matches!(&result, CmdResult::Error { reason } if reason.contains("above 127")),
        "{result:?}"
    );
    assert!(engine.calls.get("refused").is_none());
}

/// The checkpoint of `call_id`, as the blob a controller stores.
async fn checkpoint_of(engine: &Engine<UdpLoopbackDatapath>, call_id: &str) -> String {
    match send(
        engine,
        Command::Checkpoint {
            call_id: call_id.into(),
            from_tag: "a".into(),
        },
    )
    .await
    {
        CmdResult::Checkpoint { snapshot } => snapshot,
        other => panic!("expected a checkpoint, got {other:?}"),
    }
}

async fn delete(engine: &Engine<UdpLoopbackDatapath>, call_id: &str) {
    let deleted = send(
        engine,
        Command::Delete {
            call_id: call_id.into(),
            from_tag: "a".into(),
            to_tag: None,
        },
    )
    .await;
    assert!(matches!(deleted, CmdResult::Ok { .. }), "{deleted:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_checkpoint_carries_the_payload_type_map_and_a_restore_keeps_it() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    bridged(&engine, "ha").await;
    let blob = checkpoint_of(&engine, "ha").await;
    let parsed = crate::ha::CallSnapshot::from_json(&blob).expect("a valid blob");
    assert_eq!(
        parsed.payload_type_map,
        crate::ha::PayloadTypeMapSnapshot {
            from_near: vec![(101, 96)],
            from_far: vec![(96, 101)],
        }
    );

    delete(&engine, "ha").await;
    let restored = send(&engine, Command::Restore { snapshot: blob }).await;
    assert!(matches!(restored, CmdResult::Ok { .. }), "{restored:?}");
    assert_eq!(translated(&engine, "ha", Party::Near, 101), 96);
    assert_eq!(translated(&engine, "ha", Party::Far, 96), 101);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_call_that_translates_nothing_checkpoints_without_the_field() {
    // The positive control, and the wire compatibility of the snapshot: a standby from before the
    // field reads exactly the blob it always did.
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (_caller, caller_addr) = phone().await;
    let (_phone, phone_addr) = phone().await;
    offer(
        &engine,
        "plain",
        caller_sdp(caller_addr, 101),
        ProfileFlags::default(),
    )
    .await;
    answer(
        &engine,
        "plain",
        caller_sdp(phone_addr, 101),
        ProfileFlags::default(),
    )
    .await;
    let blob = checkpoint_of(&engine, "plain").await;
    assert!(!blob.contains("payload_type_map"), "{blob}");
    delete(&engine, "plain").await;
    let restored = send(&engine, Command::Restore { snapshot: blob }).await;
    assert!(matches!(restored, CmdResult::Ok { .. }), "{restored:?}");
    assert!(identity_map(&engine, "plain"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_checkpoint_whose_map_is_not_a_payload_type_table_is_refused_and_frees_its_ports() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    bridged(&engine, "bad").await;
    let blob = checkpoint_of(&engine, "bad").await;
    delete(&engine, "bad").await;
    let mut value: serde_json::Value = serde_json::from_str(&blob).expect("JSON");
    value["payload_type_map"]["from_near"] = serde_json::json!([[96, 200]]);
    let refused = send(
        &engine,
        Command::Restore {
            snapshot: value.to_string(),
        },
    )
    .await;
    assert!(
        matches!(&refused, CmdResult::Error { reason } if reason.contains("payload type map")),
        "{refused:?}"
    );
    assert!(engine.calls.get("bad").is_none());
    // The ports the refused restore bound were given back: the good blob restores onto them.
    let restored = send(&engine, Command::Restore { snapshot: blob }).await;
    assert!(matches!(restored, CmdResult::Ok { .. }), "{restored:?}");
}
