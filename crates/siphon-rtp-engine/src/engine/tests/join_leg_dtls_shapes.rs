#![cfg(test)]

//! The two-leg host shapes `join_leg` admits whose kept leg is DTLS-SRTP, every one of them joined
//! with a browser's lent leg and checked the same way (`check_cell`):
//!
//! | host kind (kept leg)                     | host                                   |
//! |------------------------------------------|----------------------------------------|
//! | `Dtls` / `DtlsMedia` (callee)            | plain caller, DTLS callee              |
//! | `DtlsOfferer` / `DtlsOffererMedia` (caller) | DTLS caller, plain callee           |
//! | `DtlsOffererMedia`, a transcode (caller) | Opus DTLS caller, PCMU plain callee    |
//! | `DtlsTranscrypt` / `…Media` (callee)     | SDES caller, DTLS callee               |
//! | `DtlsOffererTranscrypt` / `…Media` (caller) | DTLS caller, SDES callee            |
//! | `DtlsBoth` / `DtlsBothMedia` (a and b)   | DTLS on both legs, ICE on a or not     |
//!
//! Every cell joins, carries decoded audio both ways under each association's own keys, drops a
//! stranger that holds a valid key but sends from another address on both legs, and after the unjoin
//! gives each call a pipeline of its own again; the same two calls then join again and talk, which
//! proves each association came back keyed.

use super::dtls_both_hold::{dtls_both_on, CallerIce, Twin};
use super::dtls_sdes_transcrypt::on_big_stack;
use super::ice_lite_local::bound_on;
use super::join_leg::{dtls_browser, unjoin_command_of, BROWSER_CALL, BROWSER_TAG};
use super::join_leg_dtls_both::{party_hears_loud, phone_and_browser_talk, square_wave_g711};
use super::secure_hold::{engine_with_dispatcher, Phone};
use super::transcrypt_hold::{dtls_offerer_transcrypt, dtls_transcrypt, Shape};
use super::*;
use siphon_rtp_codec::factory::encoder_for;
use siphon_rtp_dtls::DtlsCertificate;

/// A two-leg host and the party of it whose leg stays.
struct Host {
    engine: Engine<UdpLoopbackDatapath>,
    call_id: &'static str,
    kept_tag: &'static str,
    kept: Phone,
    /// The kept party sends and expects Opus rather than G.711.
    kept_opus: bool,
    /// What the host runs as before the join.
    before: PipelineKind,
    /// The released party keeps its socket for as long as the host is a test subject.
    _released: Phone,
    _events: Option<ConnectionEvents>,
}

fn ephemeral_tone_profile(twin: bool) -> ProfileFlags {
    // Beep detection needs the decoded audio and leaves it as it is: the twin of a bridge kind.
    ProfileFlags {
        beep_detection: twin,
        ..Default::default()
    }
}

/// A plain caller toward a DTLS callee (`Dtls`, or `DtlsMedia` as a twin): the callee's leg stays.
async fn plain_caller_dtls_callee(call_id: &'static str, twin: bool) -> Host {
    let engine = engine_with_dispatcher();
    let (phone_a, addr_a) = super::phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let peer_b = Arc::new(
        UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 3), 0))
            .await
            .expect("bind b"),
    );
    let addr_b = peer_b.local_addr().expect("addr b");
    let offered = offer_from_a(
        &engine,
        call_id,
        sdp_for(addr_a, true),
        ProfileFlags {
            transport_protocol: Some("UDP/TLS/RTP/SAVPF".into()),
            ..Default::default()
        },
    )
    .await;
    let engine_fingerprint = offered.fingerprint.clone().expect("engine fingerprint");
    let certificate = DtlsCertificate::generate().expect("certificate");
    let answered = answer_from_b(
        &engine,
        call_id,
        dtls_answer_sdp(addr_b, 0, "PCMU", &certificate, sdp::Setup::Active),
        ephemeral_tone_profile(twin),
    )
    .await;
    let leg = peer_dtls_handshake(
        peer_b.clone(),
        addr_b,
        offered.remote_rtp,
        &certificate,
        &engine_fingerprint,
    )
    .await;
    Host {
        engine,
        call_id,
        kept_tag: "b",
        kept: Phone::new(peer_b, offered.remote_rtp, Some(leg), 0x0B0B_0B0B),
        kept_opus: false,
        before: if twin {
            PipelineKind::DtlsMedia
        } else {
            PipelineKind::Dtls
        },
        _released: Phone::new(Arc::new(phone_a), answered.remote_rtp, None, 0x0A0A_0A0A),
        _events: None,
    }
}

/// A DTLS caller toward a plain PCMU callee (`DtlsOfferer`, or `DtlsOffererMedia` as a twin, or
/// as the transcode of an Opus caller): the caller's leg stays.
async fn dtls_caller_plain_callee(call_id: &'static str, twin: bool, opus: bool) -> Host {
    let engine = engine_with_dispatcher();
    let socket = Arc::new(
        UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0))
            .await
            .expect("bind a"),
    );
    let address = socket.local_addr().expect("address");
    let (phone_b, addr_b) = super::phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    let certificate = DtlsCertificate::generate().expect("certificate");
    let mut offer = dtls_offerer_sdp(address, &certificate.fingerprint(), "actpass");
    if opus {
        offer = offer.replace(
            "RTP/SAVPF 0\r\na=rtpmap:0 PCMU/8000",
            "RTP/SAVPF 111\r\na=rtpmap:111 opus/48000/2\r\na=fmtp:111 minptime=10;useinbandfec=1",
        );
    }
    let offered = offer_from_a(&engine, call_id, offer, plain_far_leg()).await;
    let answered = answer_from_b(
        &engine,
        call_id,
        sdp_for(addr_b, true),
        ephemeral_tone_profile(twin),
    )
    .await;
    let engine_fingerprint = answered.fingerprint.clone().expect("engine fingerprint");
    let leg = peer_dtls_handshake_server(
        socket.clone(),
        address,
        answered.remote_rtp,
        &certificate,
        &engine_fingerprint,
    )
    .await;
    Host {
        engine,
        call_id,
        kept_tag: "a",
        kept: Phone::new(socket, answered.remote_rtp, Some(leg), 0x0A0A_0A0A),
        kept_opus: opus,
        before: if twin || opus {
            PipelineKind::DtlsOffererMedia
        } else {
            PipelineKind::DtlsOfferer
        },
        _released: Phone::new(Arc::new(phone_b), offered.remote_rtp, None, 0x0B0B_0B0B),
        _events: None,
    }
}

/// A DTLS caller toward an SDES callee (`DtlsOffererTranscrypt`): the caller's leg stays.
async fn dtls_caller_sdes_callee(call_id: &'static str, twin: bool) -> Host {
    let built = dtls_offerer_transcrypt(
        call_id,
        Shape {
            twin,
            ..Shape::default()
        },
    )
    .await;
    let rig = built.rig;
    Host {
        engine: rig.engine,
        call_id,
        kept_tag: "a",
        kept: rig.a,
        kept_opus: false,
        before: rig.original,
        _released: rig.b,
        _events: None,
    }
}

/// An SDES caller toward a DTLS callee (`DtlsTranscrypt`): the callee's leg stays.
async fn sdes_caller_dtls_callee(call_id: &'static str, twin: bool) -> Host {
    let built = dtls_transcrypt(
        call_id,
        Shape {
            twin,
            ..Shape::default()
        },
    )
    .await;
    let rig = built.rig;
    Host {
        engine: rig.engine,
        call_id,
        kept_tag: "b",
        kept: rig.b,
        kept_opus: false,
        before: rig.original,
        _released: rig.a,
        _events: None,
    }
}

/// DTLS on both legs (`DtlsBoth`, or `DtlsBothMedia` as a twin), A on ICE when `ice`: leg `kept`
/// stays.
async fn dtls_on_both_legs(
    call_id: &'static str,
    twin: bool,
    ice: bool,
    kept: &'static str,
) -> Host {
    let both = dtls_both_on(
        engine_with_dispatcher(),
        call_id,
        if twin { Twin::Media } else { Twin::Bridge },
        ice.then_some(CallerIce {
            ufrag: "AAAA",
            pwd: "aaaaaaaaaaaaaaaaaaaaaaaa",
        }),
    )
    .await;
    let before = both.rig.original;
    let (engine, a, b) = (both.rig.engine, both.rig.a, both.rig.b);
    let (kept_phone, released) = if kept == "a" { (a, b) } else { (b, a) };
    Host {
        engine,
        call_id,
        kept_tag: kept,
        kept: kept_phone,
        kept_opus: false,
        before,
        _released: released,
        _events: Some(both.events),
    }
}

/// Valid SRTP sealed under a party's own context but sent from a source the call never signalled:
/// what a peer that learned the key (or a sender behind another NAT binding) would send. It must
/// reach nobody (RFC 3550 §8, docs/security-and-nat.md).
async fn stranger_is_dropped(
    kept: &mut Phone,
    kept_opus: bool,
    lender: &super::ice_lite_local::Browser,
    lender_leg: &mut SecureLeg,
    lender_media: SocketAddr,
) -> bool {
    // What the parties' own talk left in flight is read and dropped first.
    let _ = party_hears_loud(kept, kept_opus, Duration::from_millis(400)).await;
    let mut records = 0;
    let _ = super::join_leg::opus_loud_within(
        &lender.reflexive,
        lender_leg,
        Duration::from_millis(400),
        &mut records,
    )
    .await;
    let (stranger, _) = bound_on(77).await;
    let mut encoder = encoder_for(&super::dtls_both::opus()).expect("encoder");
    for tick in 0..30u16 {
        // As the kept party, toward the kept leg's endpoint: would reach the browser.
        let sequence = kept.next_sequence;
        kept.next_sequence = sequence.wrapping_add(1);
        let packet = if kept_opus {
            super::join_leg::opus_frame(&mut encoder, sequence, kept.ssrc, true)
        } else {
            square_wave_g711(sequence, kept.ssrc)
        };
        let sealed = kept.seal(&packet);
        let _ = stranger.send_to(&sealed, kept.engine).await;
        // As the browser, toward the browser's endpoint: would reach the kept party.
        let packet = super::join_leg::opus_frame(
            &mut encoder,
            400 + tick,
            super::join_leg::BROWSER_SSRC,
            true,
        );
        let mut sealed = Vec::new();
        lender_leg.protect(&packet, &mut sealed).expect("seal");
        let _ = stranger.send_to(&sealed, lender_media).await;
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let at_kept = party_hears_loud(kept, kept_opus, Duration::from_millis(400)).await;
    let at_browser = super::join_leg::opus_loud_within(
        &lender.reflexive,
        lender_leg,
        Duration::from_millis(400),
        &mut records,
    )
    .await
        == Some(true);
    !at_kept && !at_browser
}

/// One cell: the host joins a browser's lent leg, audio crosses both ways with no DTLS record at the
/// browser, a stranger is dropped on both legs, the unjoin gives both calls a pipeline of their own
/// again, and the same two calls join again and talk (which takes each association's key from its
/// own call's pipeline, so it fails if the unjoin did not return it keyed).
async fn check_cell(mut host: Host, name: &str) {
    let engine = &host.engine;
    assert_eq!(
        engine.calls.get(host.call_id).expect("host").pipeline,
        host.before,
        "{name}: the host runs as the cell says"
    );
    let (lender, mut lender_leg, lender_media, _, _) =
        dtls_browser(engine, BROWSER_CALL, BROWSER_TAG).await;
    let join = Command::JoinLeg {
        call_id: host.call_id.into(),
        from_tag: host.kept_tag.into(),
        leg: siphon_rtp_proto::JoinedLeg {
            call_id: BROWSER_CALL.into(),
            from_tag: BROWSER_TAG.into(),
        },
    };
    let joined = engine.handle(CLIENT, join.clone()).await;
    assert!(
        matches!(joined, CmdResult::Ok { .. }),
        "{name}: join: {joined:?}"
    );
    {
        let call = engine.calls.get(host.call_id).expect("host");
        assert_eq!(call.pipeline, PipelineKind::Joined, "{name}");
        assert!(call.far.is_none(), "{name}: the released leg is gone");
    }
    let (at_phone, at_browser, records) = phone_and_browser_talk(
        &mut host.kept,
        host.kept_opus,
        &lender,
        &mut lender_leg,
        lender_media,
        100,
    )
    .await;
    assert!(
        at_phone && at_browser,
        "{name}: audio crosses both ways after the join ({at_phone}, {at_browser})"
    );
    assert_eq!(records, 0, "{name}: no DTLS record reached the browser");
    assert!(
        stranger_is_dropped(
            &mut host.kept,
            host.kept_opus,
            &lender,
            &mut lender_leg,
            lender_media
        )
        .await,
        "{name}: a stranger sending valid SRTP from another source reaches neither party"
    );
    let (at_phone, at_browser, _) = phone_and_browser_talk(
        &mut host.kept,
        host.kept_opus,
        &lender,
        &mut lender_leg,
        lender_media,
        1000,
    )
    .await;
    assert!(
        at_phone && at_browser,
        "{name}: the legitimate parties still talk after the stranger ({at_phone}, {at_browser})"
    );
    let unjoined = engine
        .handle(CLIENT, unjoin_command_of(host.call_id, host.kept_tag))
        .await;
    assert!(
        matches!(unjoined, CmdResult::Ok { .. }),
        "{name}: unjoin: {unjoined:?}"
    );
    for id in [host.call_id, BROWSER_CALL] {
        assert!(
            engine.media().is_media_call(id),
            "{name}: {id} has a pipeline of its own again"
        );
    }
    // The same two calls join again, which takes each association's key from its own call's
    // pipeline: both are keyed there, in both directions.
    let joined = engine.handle(CLIENT, join).await;
    assert!(
        matches!(joined, CmdResult::Ok { .. }),
        "{name}: join again: {joined:?}"
    );
    let (at_phone, at_browser, records) = phone_and_browser_talk(
        &mut host.kept,
        host.kept_opus,
        &lender,
        &mut lender_leg,
        lender_media,
        2000,
    )
    .await;
    assert!(
        at_phone && at_browser,
        "{name}: audio crosses both ways after the unjoin and a second join ({at_phone}, {at_browser})"
    );
    assert_eq!(records, 0, "{name}: still no handshake");
}

#[test]
fn every_two_leg_dtls_host_shape_joins_talks_drops_a_stranger_and_unjoins() {
    on_big_stack(async {
        for twin in [false, true] {
            let suffix = if twin { " (twin)" } else { "" };
            check_cell(
                plain_caller_dtls_callee("cell-dtls", twin).await,
                &format!("Dtls, callee kept{suffix}"),
            )
            .await;
            check_cell(
                dtls_caller_plain_callee("cell-offerer", twin, false).await,
                &format!("DtlsOfferer, caller kept{suffix}"),
            )
            .await;
            check_cell(
                dtls_caller_sdes_callee("cell-offerer-transcrypt", twin).await,
                &format!("DtlsOffererTranscrypt, caller kept{suffix}"),
            )
            .await;
            check_cell(
                sdes_caller_dtls_callee("cell-transcrypt", twin).await,
                &format!("DtlsTranscrypt, callee kept{suffix}"),
            )
            .await;
            for kept in ["a", "b"] {
                check_cell(
                    dtls_on_both_legs("cell-both", twin, false, kept).await,
                    &format!("DtlsBoth, {kept} kept{suffix}"),
                )
                .await;
            }
        }
        // The transcode: an Opus browser toward a G.711 callee is a decoding call from the start.
        check_cell(
            dtls_caller_plain_callee("cell-opus-caller", false, true).await,
            "DtlsOffererMedia, an Opus caller kept (a transcode)",
        )
        .await;
        // ICE on a: the ICE leg kept, then released.
        for kept in ["a", "b"] {
            check_cell(
                dtls_on_both_legs("cell-both-ice", false, true, kept).await,
                &format!("DtlsBoth with ICE on a, {kept} kept"),
            )
            .await;
        }
    });
}
