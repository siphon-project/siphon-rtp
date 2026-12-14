//! What the relay does with packets once the two parties number a format differently (RFC 3264
//! §8.3.2): every packet leaves on the number its receiver expects, over real UDP sockets.
//!
//! The caller agreed its event stream on 101 and the phone on 96. Each test has its positive control
//! beside it: the same call without `receiver_formats`, which relays the numbers as it always did.

use super::*;
use siphon_rtp_proto::AgreedFormat;

const MARKER: u8 = 0x80;

fn agreed(payload_type: u8, encoding: &str) -> AgreedFormat {
    AgreedFormat {
        payload_type,
        encoding: encoding.into(),
        clock_rate: 8000,
        channels: 1,
    }
}

fn formats_of(event: u8) -> ProfileFlags {
    ProfileFlags {
        receiver_formats: vec![agreed(0, "PCMU"), agreed(event, "telephone-event")],
        ..Default::default()
    }
}

fn sdp_with_event(rtp: SocketAddr, event: u8) -> String {
    format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 0 {event}\r\na=rtpmap:0 PCMU/8000\r\n\
         a=rtpmap:{event} telephone-event/8000\r\na=fmtp:{event} 0-15\r\na=rtcp-mux\r\n",
        ip = rtp.ip(),
        port = rtp.port(),
    )
}

/// A telephone-event packet (RFC 4733) on `payload_type`, with the marker bit when `marker`.
fn event_packet(sequence: u16, payload_type: u8, marker: bool) -> Vec<u8> {
    let mut packet = vec![0x80, payload_type | if marker { MARKER } else { 0 }];
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(&[0, 0, 0, 160, 0x0C, 0x0D, 0x0E, 0x0F]);
    packet.extend_from_slice(&[1, 0x0a, 0, 160]);
    packet
}

fn audio_packet(sequence: u16) -> Vec<u8> {
    let mut packet = vec![0x80, 0x00];
    packet.extend_from_slice(&sequence.to_be_bytes());
    packet.extend_from_slice(&[0, 0, 0, 160, 0x0C, 0x0D, 0x0E, 0x0F]);
    packet.extend_from_slice(&[0xFF; 160]);
    packet
}

fn spawn_dispatcher(engine: &Engine<UdpLoopbackDatapath>) {
    use crate::srtp_bridge::run_redirect_dispatcher;
    tokio::spawn(run_redirect_dispatcher(
        engine.datapath().rx(),
        engine.bridge(),
        engine.media(),
        engine.ws(),
        engine.conference(),
        None,
    ));
}

/// A bridged plain call: the two sockets and the engine's two addresses.
struct Live {
    caller: UdpSocket,
    phone: UdpSocket,
    /// Where the caller sends (the engine's A-facing endpoint).
    near: SocketAddr,
    /// Where the phone sends (the engine's B-facing endpoint).
    far: SocketAddr,
    /// The SDP the phone was shown, and the one the caller was shown.
    offered: String,
    answered: String,
}

/// The caller (event on 101) bridged to a phone that agreed its event on 96. With `numbered` the
/// controller names what each party agreed; without it the call is set up as it always was, so the
/// phone answers on 96 although it was shown 101.
async fn live(engine: &Engine<UdpLoopbackDatapath>, call_id: &str, numbered: bool) -> Live {
    spawn_dispatcher(engine);
    let (caller, caller_addr) = phone().await;
    let (phone, phone_addr) = phone().await;
    let offered = engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: call_id.into(),
                from_tag: "a".into(),
                sdp: sdp_with_event(caller_addr, 101),
                profile: if numbered {
                    formats_of(96)
                } else {
                    ProfileFlags::default()
                },
                association: None,
            },
        )
        .await;
    let far = sdp::parse(&ok_sdp_text(&offered))
        .expect("far side")
        .remote_rtp;
    let answered = engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: call_id.into(),
                from_tag: "a".into(),
                to_tag: "b".into(),
                sdp: sdp_with_event(phone_addr, 96),
                profile: if numbered {
                    formats_of(101)
                } else {
                    ProfileFlags::default()
                },
                association: None,
            },
        )
        .await;
    let near = sdp::parse(&ok_sdp_text(&answered))
        .expect("near side")
        .remote_rtp;
    Live {
        caller,
        phone,
        near,
        far,
        offered: ok_sdp_text(&offered),
        answered: ok_sdp_text(&answered),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relayed_event_leaves_on_the_receivers_own_number_both_ways() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let call = live(&engine, "numbers", true).await;
    assert!(
        engine.media().is_relay_call("numbers"),
        "a call that translates is held in the userspace relay"
    );

    // Caller to phone: its 101 arrives as the phone's 96, with the marker bit it was sent with.
    call.caller
        .send_to(&event_packet(1, 101, true), call.near)
        .await
        .expect("caller sends");
    let arrived = next_rtp_with_payload_type(&call.phone, 96).await;
    assert_eq!(arrived[1], MARKER | 96, "the marker bit is the sender's");
    assert_eq!(&arrived[2..], &event_packet(1, 101, true)[2..]);

    // Phone to caller: its 96 arrives as 101, no marker.
    call.phone
        .send_to(&event_packet(2, 96, false), call.far)
        .await
        .expect("phone sends");
    let arrived = next_rtp_with_payload_type(&call.caller, 101).await;
    assert_eq!(arrived[1], 101);
    assert_eq!(&arrived[2..], &event_packet(2, 101, false)[2..]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn audio_on_a_static_number_crosses_the_translating_relay_untouched() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let call = live(&engine, "audio", true).await;
    call.caller
        .send_to(&audio_packet(7), call.near)
        .await
        .expect("caller sends");
    let arrived = next_rtp_with_payload_type(&call.phone, 0).await;
    assert_eq!(arrived, audio_packet(7));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_receiver_formats_the_relay_forwards_the_numbers_it_always_did() {
    // The positive control: nothing is translated, the call stays on the in-kernel path and the
    // callers' event number reaches the phone unchanged.
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let call = live(&engine, "control", false).await;
    assert!(
        !engine.media().is_media_call("control"),
        "a call that translates nothing is not promoted"
    );
    call.caller
        .send_to(&event_packet(1, 101, true), call.near)
        .await
        .expect("caller sends");
    let arrived = next_rtp_with_payload_type(&call.phone, 101).await;
    assert_eq!(arrived, event_packet(1, 101, true));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reoffer_that_makes_the_numbers_agree_puts_the_call_back_on_the_kernel_path() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let call = live(&engine, "agree", true).await;
    assert!(engine.media().is_relay_call("agree"));

    // The caller re-offers with nothing named, so the phone is shown the caller's 101 and answers on
    // it: from here on both parties use 101.
    let (_caller, caller_addr) = phone().await;
    let (phone_b, phone_addr) = phone().await;
    drop(phone_b);
    let reoffered = engine
        .handle(
            CLIENT,
            Command::Reoffer {
                call_id: "agree".into(),
                from_tag: "a".into(),
                sdp: sdp_with_event(caller_addr, 101),
                profile: ProfileFlags::default(),
            },
        )
        .await;
    assert!(matches!(reoffered, CmdResult::Ok { .. }), "{reoffered:?}");
    let answered = engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: "agree".into(),
                from_tag: "a".into(),
                to_tag: "b".into(),
                sdp: sdp_with_event(phone_addr, 101),
                profile: ProfileFlags::default(),
                association: None,
            },
        )
        .await;
    assert!(matches!(answered, CmdResult::Ok { .. }), "{answered:?}");
    assert!(
        !engine.media().is_media_call("agree"),
        "the identity map releases the hold and the call returns to the kernel path"
    );
    drop(call);
}

/// A plain caller bridged to an SDES phone, with the keys each side holds.
struct SdesLive {
    caller: UdpSocket,
    phone: UdpSocket,
    near: SocketAddr,
    far: SocketAddr,
    engine_key: CryptoAttribute,
    phone_key: CryptoAttribute,
}

async fn sdes_live(
    engine: &Engine<UdpLoopbackDatapath>,
    call_id: &str,
    numbered: bool,
) -> SdesLive {
    spawn_dispatcher(engine);
    let (caller, caller_addr) = phone().await;
    let (phone, phone_addr) = phone().await;
    let offered = engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: call_id.into(),
                from_tag: "a".into(),
                sdp: sdp_with_event(caller_addr, 101),
                profile: ProfileFlags {
                    transport_protocol: Some("RTP/SAVP".into()),
                    receiver_formats: if numbered {
                        formats_of(96).receiver_formats
                    } else {
                        Vec::new()
                    },
                    ..Default::default()
                },
                association: None,
            },
        )
        .await;
    let offer_reply = sdp::parse(&ok_sdp_text(&offered)).expect("offer reply");
    let engine_key = *offer_reply
        .crypto
        .first()
        .expect("engine key toward the phone");
    let far = offer_reply.remote_rtp;
    let phone_key = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("key");
    let phone_sdp = format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/SAVP 0 96\r\na=rtpmap:0 PCMU/8000\r\n\
         a=rtpmap:96 telephone-event/8000\r\na=fmtp:96 0-15\r\na=rtcp-mux\r\na={key}\r\n",
        ip = phone_addr.ip(),
        port = phone_addr.port(),
        key = phone_key.to_attribute_value(),
    );
    let answered = engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: call_id.into(),
                from_tag: "a".into(),
                to_tag: "b".into(),
                sdp: phone_sdp,
                profile: if numbered {
                    formats_of(101)
                } else {
                    ProfileFlags::default()
                },
                association: None,
            },
        )
        .await;
    let near = sdp::parse(&ok_sdp_text(&answered))
        .expect("answer reply")
        .remote_rtp;
    SdesLive {
        caller,
        phone,
        near,
        far,
        engine_key,
        phone_key,
    }
}

/// The payload type the phone finds on the event the caller sends (authenticated under the key the
/// engine sealed it with), and the marker bit it carries.
async fn event_to_the_phone(call: &SdesLive, sequence: u16) -> (u8, u8) {
    use siphon_rtp_srtp::SrtpContext;
    let sent = event_packet(sequence, 101, true);
    call.caller
        .send_to(&sent, call.near)
        .await
        .expect("caller sends");
    let (sealed, _) = recv(&call.phone).await;
    let mut phone_context = SrtpContext::from_key_material(&call.engine_key.key);
    let mut opened = Vec::new();
    phone_context
        .unprotect(&sealed, &mut opened)
        .expect("the phone authenticates what the engine sealed");
    // A bridge that took a held call back continues the stream, so only the payload is compared.
    assert_eq!(&opened[12..], &sent[12..], "the payload is untouched");
    (opened[1] & 0x7f, opened[1] & MARKER)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_relayed_event_crosses_an_sdes_bridge_on_the_receivers_number() {
    use siphon_rtp_srtp::SrtpContext;
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let call = sdes_live(&engine, "sdes", true).await;

    // Caller (plain) to phone (SRTP): the phone decrypts what the engine sealed and finds its 96.
    assert_eq!(event_to_the_phone(&call, 1).await, (96, MARKER));

    // Phone (SRTP) to caller (plain): its 96 arrives as the caller's 101.
    let mut phone_sender = SrtpContext::from_key_material(&call.phone_key.key);
    let mut sealed = Vec::new();
    phone_sender
        .protect(&event_packet(2, 96, false), &mut sealed)
        .expect("phone seals");
    call.phone
        .send_to(&sealed, call.far)
        .await
        .expect("phone sends");
    let arrived = next_rtp_with_payload_type(&call.caller, 101).await;
    assert_eq!(&arrived[2..], &event_packet(2, 101, false)[2..]);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_translating_sdes_bridge_keeps_its_numbers_after_a_hold_and_its_release() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let call = sdes_live(&engine, "held", true).await;
    assert_eq!(event_to_the_phone(&call, 1).await, (96, MARKER));

    engine
        .hold_secure("held")
        .await
        .expect("the bridge is held in the actor");
    assert!(engine.is_secure_held("held"));
    engine
        .release_secure_hold("held")
        .await
        .expect("the bridge takes the call back");
    assert!(!engine.is_secure_held("held"));

    assert_eq!(
        event_to_the_phone(&call, 2).await,
        (96, MARKER),
        "the bridge that took the call back still carries the phone's own number"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_receiver_formats_a_held_and_released_sdes_bridge_keeps_the_original_numbers() {
    // The positive control: nothing is translated before or after the hold.
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let call = sdes_live(&engine, "held-control", false).await;
    assert_eq!(event_to_the_phone(&call, 1).await, (101, MARKER));
    engine.hold_secure("held-control").await.expect("held");
    engine
        .release_secure_hold("held-control")
        .await
        .expect("released");
    assert_eq!(event_to_the_phone(&call, 2).await, (101, MARKER));
}

/// A DTLS-SRTP offerer carrying an event stream on 101.
fn dtls_offerer_with_event(addr: SocketAddr, fingerprint: &siphon_rtp_dtls::Fingerprint) -> String {
    dtls_offerer_sdp(addr, fingerprint, "actpass")
        .replace("SAVPF 0\r\n", "SAVPF 0 101\r\n")
        .replace(
            "a=rtcp-mux\r\n",
            "a=rtpmap:101 telephone-event/8000\r\na=rtcp-mux\r\n",
        )
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_dtls_offerer_terminated_on_both_legs_can_be_carried_on_other_numbers() {
    // A DTLS offerer is terminated on both legs, so the engine holds each party's SRTP keys and
    // stamps each party's own number under its own key (RFC 3711 §3.4 authenticates the header it
    // seals, not the sender's). The callee is shown its own number and the engine's fingerprint.
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (_caller, caller_addr) = phone().await;
    let certificate = siphon_rtp_dtls::DtlsCertificate::generate().expect("certificate");
    let offered = engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: "dtls-moved".into(),
                from_tag: "a".into(),
                sdp: dtls_offerer_with_event(caller_addr, &certificate.fingerprint()),
                profile: formats_of(96),
                association: None,
            },
        )
        .await;
    let CmdResult::Ok { sdp: Some(sdp), .. } = offered else {
        panic!("expected the offer to be accepted, got {offered:?}");
    };
    assert!(sdp.contains("UDP/TLS/RTP/SAVPF 0 96\r\n"), "{sdp}");
    assert!(
        sdp.contains("a=rtpmap:96 telephone-event/8000\r\n"),
        "{sdp}"
    );
    assert!(
        !sdp.contains(&certificate.fingerprint().hex()),
        "the caller's fingerprint is never presented to the callee: {sdp}"
    );
    assert_eq!(engine.session_count(), 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_transcoded_call_sends_its_event_on_the_numbers_each_party_agreed() {
    // A transcoded call stamps the number of its own codec and event stream, which the answer set
    // to what the party was shown: here the caller agreed 105 for the event stream.
    let engine = Engine::new(UdpLoopbackDatapath::new());
    spawn_dispatcher(&engine);
    let (caller, caller_addr) = phone().await;
    let (phone, phone_addr) = phone().await;
    let offered = engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: "transcoded".into(),
                from_tag: "a".into(),
                sdp: sdp_with_event(caller_addr, 101),
                profile: ProfileFlags {
                    flags: vec!["codec-transcode-PCMA".into()],
                    ..Default::default()
                },
                association: None,
            },
        )
        .await;
    let far = sdp::parse(&ok_sdp_text(&offered)).expect("far").remote_rtp;
    let phone_sdp = format!(
        "v=0\r\no=- 1 1 IN IP4 {ip}\r\ns=-\r\nc=IN IP4 {ip}\r\nt=0 0\r\n\
         m=audio {port} RTP/AVP 8 96\r\na=rtpmap:8 PCMA/8000\r\n\
         a=rtpmap:96 telephone-event/8000\r\na=fmtp:96 0-15\r\na=rtcp-mux\r\n",
        ip = phone_addr.ip(),
        port = phone_addr.port(),
    );
    let answered = engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: "transcoded".into(),
                from_tag: "a".into(),
                to_tag: "b".into(),
                sdp: phone_sdp,
                profile: ProfileFlags {
                    receiver_formats: vec![agreed(0, "PCMU"), agreed(105, "telephone-event")],
                    ..Default::default()
                },
                association: None,
            },
        )
        .await;
    assert!(engine.media().is_media_call("transcoded"));
    let near = sdp::parse(&ok_sdp_text(&answered))
        .expect("near")
        .remote_rtp;

    // The caller presses a key (its 105): the phone, which agreed 96, receives it on 96.
    // Audio first so the pipeline has a stream, then the event.
    caller
        .send_to(&audio_packet(1), near)
        .await
        .expect("audio sent");
    caller
        .send_to(&event_packet(2, 105, true), near)
        .await
        .expect("event sent");
    let arrived = next_rtp_with_payload_type(&phone, 96).await;
    assert_eq!(arrived[1] & 0x7f, 96);

    // And the phone's 96 reaches the caller on its own 105.
    phone
        .send_to(&event_packet(3, 96, true), far)
        .await
        .expect("phone sends");
    let arrived = next_rtp_with_payload_type(&caller, 105).await;
    assert_eq!(arrived[1] & 0x7f, 105);
}

/// Wireshark's reading of what the relay produced, so the check does not share our own decoder's
/// view: the two SDP bodies (carried in a SIP message each) and the RTP datagrams the parties
/// received. `None` when `text2pcap` or `tshark` is not installed. The captures are written to
/// `PAYLOAD_TYPE_PCAP_DIR` when it is set, so they can be opened by hand.
fn wireshark_reading(bodies: &[&str], datagrams: &[Vec<u8>]) -> Option<(String, String)> {
    use std::io::Write;
    let kept = std::env::var_os("PAYLOAD_TYPE_PCAP_DIR").map(std::path::PathBuf::from);
    let directory = kept.clone().unwrap_or_else(|| {
        std::env::temp_dir().join(format!("siphon-payload-type-{}", std::process::id()))
    });
    std::fs::create_dir_all(&directory).ok()?;
    let dump = |messages: &[Vec<u8>]| {
        let mut text = String::new();
        for message in messages {
            for (row, chunk) in message.chunks(16).enumerate() {
                let hex: Vec<String> = chunk.iter().map(|octet| format!("{octet:02x}")).collect();
                text.push_str(&format!("{:04x}  {}\n", row * 16, hex.join(" ")));
            }
            text.push('\n');
        }
        text
    };
    let capture = |name: &str, port: u16, messages: &[Vec<u8>]| -> Option<std::path::PathBuf> {
        let (text, pcap) = (
            directory.join(format!("{name}.txt")),
            directory.join(format!("{name}.pcap")),
        );
        std::fs::File::create(&text)
            .ok()?
            .write_all(dump(messages).as_bytes())
            .ok()?;
        let converted = std::process::Command::new("text2pcap")
            .args(["-u", &format!("{port}0,{port}")])
            .arg(&text)
            .arg(&pcap)
            .output()
            .ok()?;
        converted.status.success().then_some(pcap)
    };
    let invites: Vec<Vec<u8>> = bodies
        .iter()
        .map(|body| {
            format!(
                "INVITE sip:callee@example.invalid SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.1:5060;branch=z9hG4bK1\r\n\
                 From: <sip:caller@example.invalid>;tag=a\r\nTo: <sip:callee@example.invalid>\r\n\
                 Call-ID: relay\r\nCSeq: 1 INVITE\r\nContent-Type: application/sdp\r\n\
                 Content-Length: {}\r\n\r\n{body}",
                body.len()
            )
            .into_bytes()
        })
        .collect();
    let signalling = capture("signalling", 5060, &invites)?;
    let media = capture("media", 6002, datagrams)?;
    // Wireshark reads a preferences file from the home directory; the test gives it an empty one.
    let read = |pcap: &std::path::Path, arguments: &[&str]| -> Option<String> {
        // The capture goes in on standard input: Wireshark's AppArmor profile on some hosts refuses
        // to open a capture by path from anywhere but the temporary directory.
        let output = std::process::Command::new("tshark")
            .env("HOME", &directory)
            .env("XDG_CONFIG_HOME", &directory)
            .args(["-r", "-"])
            .args(arguments)
            .stdin(std::fs::File::open(pcap).ok()?)
            .output()
            .ok()?;
        output
            .status
            .success()
            .then(|| String::from_utf8_lossy(&output.stdout).into_owned())
    };
    let formats = read(
        &signalling,
        &["-T", "fields", "-e", "sdp.media", "-e", "sdp.media_attr"],
    );
    let packets = read(
        &media,
        &[
            "-d",
            "udp.port==6002,rtp",
            "-T",
            "fields",
            "-e",
            "rtp.p_type",
            "-e",
            "rtp.marker",
        ],
    );
    if kept.is_none() {
        let _ = std::fs::remove_dir_all(&directory);
    }
    Some((formats?, packets?))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn wireshark_reads_the_presented_sdp_and_the_relayed_packets_on_the_receivers_numbers() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let call = live(&engine, "wireshark", true).await;
    call.caller
        .send_to(&event_packet(1, 101, true), call.near)
        .await
        .expect("caller sends");
    let to_phone = next_rtp_with_payload_type(&call.phone, 96).await;
    call.phone
        .send_to(&event_packet(2, 96, false), call.far)
        .await
        .expect("phone sends");
    let to_caller = next_rtp_with_payload_type(&call.caller, 101).await;

    let Some((formats, packets)) = wireshark_reading(
        &[call.offered.as_str(), call.answered.as_str()],
        &[to_phone, to_caller],
    ) else {
        eprintln!("tshark/text2pcap not installed: the Wireshark cross-check was skipped");
        return;
    };
    // The SDP shown to the phone lists its event on 96, the one shown to the caller its own 101.
    let rows: Vec<&str> = formats.lines().collect();
    assert_eq!(rows.len(), 2, "{formats}");
    assert!(rows[0].contains("RTP/AVP 0 96\t"), "{formats}");
    assert!(
        rows[0].contains("rtpmap:96 telephone-event/8000"),
        "{formats}"
    );
    assert!(rows[0].contains("fmtp:96 0-15"), "{formats}");
    assert!(rows[1].contains("RTP/AVP 0 101\t"), "{formats}");
    assert!(
        rows[1].contains("rtpmap:101 telephone-event/8000"),
        "{formats}"
    );
    // What the phone received is 96 with the marker; what the caller received is 101 without.
    let rows: Vec<Vec<&str>> = packets
        .lines()
        .map(|row| row.split('\t').collect())
        .collect();
    assert_eq!(rows.len(), 2, "{packets}");
    assert_eq!(rows[0][0], "96", "{packets}");
    assert!(["1", "True"].contains(&rows[0][1]), "{packets}");
    assert_eq!(rows[1][0], "101", "{packets}");
    assert!(["0", "False"].contains(&rows[1][1]), "{packets}");
}
