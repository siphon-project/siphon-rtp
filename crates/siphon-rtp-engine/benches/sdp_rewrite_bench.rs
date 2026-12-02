//! The per-call cost of rewriting an offer's SDP — the control-plane serialize on the call-setup
//! path. `rewrite` runs once per leg per offer/answer, so this is a per-call number, not a
//! per-packet one; it had no baseline until the RFC 4566 §5 section reorder gave it one.
//!
//! The reorder buffers a re-originated section rather than emitting it line by line, which trades a
//! few small `Vec`s per section for the ordering guarantee. Both connection-line layouts are
//! measured (session-level `c=`, the shape every fixture used to have, and media-level `c=`, the
//! shape the reorder exists for), across the configurations that differ in how much the engine
//! contributes: a plain anchor that adds nothing, one that inserts an `a=rtcp`, a forced-mux one,
//! and the largest block — a re-originated ICE-lite offer.
//!
//! All addresses are the RFC 5737 documentation range.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    reason = "bench harness: a panic reports failure"
)]

use std::net::SocketAddr;

use criterion::{black_box, criterion_group, criterion_main, BatchSize, Criterion};
use siphon_rtp_codec::factory::CodecSpec;
use siphon_rtp_engine::sdp::{self, EngineMedia, IceAdvertisement, IceRewrite, TextRewrite};
use siphon_rtp_ice::{Candidate, CandidateKind, GatherConfig, Gatherer};

fn addr(text: &str) -> SocketAddr {
    text.parse().expect("addr")
}

/// A typical mobile-client offer with the connection line at **session** level.
fn session_level_offer() -> String {
    "v=0\r\n\
     o=alice 2890844526 2890844526 IN IP4 host.invalid\r\n\
     s=-\r\n\
     c=IN IP4 192.0.2.10\r\n\
     t=0 0\r\n\
     m=audio 20100 RTP/AVP 18 8 101\r\n\
     a=rtpmap:8 PCMA/8000\r\n\
     a=rtpmap:101 telephone-event/8000\r\n\
     a=fmtp:101 0-15\r\n\
     a=ptime:20\r\n\
     a=sendrecv\r\n"
        .to_string()
}

/// The same offer with the connection line at **media** level (RFC 4566 §5.7), which is the layout
/// the section reorder exists for — here the rewrite has a prelude to keep its additions behind.
fn media_level_offer() -> String {
    "v=0\r\n\
     o=alice 2890844526 2890844526 IN IP4 host.invalid\r\n\
     s=-\r\n\
     t=0 0\r\n\
     m=audio 20100 RTP/AVP 18 8 101\r\n\
     c=IN IP4 192.0.2.10\r\n\
     a=rtpmap:8 PCMA/8000\r\n\
     a=rtpmap:101 telephone-event/8000\r\n\
     a=fmtp:101 0-15\r\n\
     a=ptime:20\r\n\
     a=sendrecv\r\n"
        .to_string()
}

/// An offer carrying the peer's ICE, so `Reoriginate` has something to strip as well as replace.
fn media_level_ice_offer() -> String {
    "v=0\r\n\
     o=alice 2890844526 2890844526 IN IP4 host.invalid\r\n\
     s=-\r\n\
     t=0 0\r\n\
     m=audio 20100 RTP/AVP 8\r\n\
     c=IN IP4 192.0.2.10\r\n\
     a=rtpmap:8 PCMA/8000\r\n\
     a=ice-ufrag:PEERUF\r\n\
     a=ice-pwd:peerpassword01234567\r\n\
     a=candidate:1 1 UDP 2130706431 192.0.2.10 20100 typ host\r\n\
     a=sendrecv\r\n"
        .to_string()
}

fn muxed_engine() -> EngineMedia {
    EngineMedia::new(addr("198.51.100.20:30168"), None)
}

/// A non-adjacent RTCP port, so the rewrite has to insert an `a=rtcp` (RFC 3605 §2.1).
fn demuxed_engine() -> EngineMedia {
    EngineMedia::new(
        addr("198.51.100.20:30168"),
        Some(addr("198.51.100.20:41001")),
    )
}

/// The engine's own host candidate, gathered the way the control path gathers it (host-only, so it
/// completes without touching a socket).
fn host_candidates() -> Vec<Candidate> {
    let mut gatherer = Gatherer::new(GatherConfig::host_only(addr("198.51.100.20:30168")), 0);
    let _ = gatherer.poll(0);
    gatherer.candidates().to_vec()
}

fn sdp_rewrite(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("sdp_rewrite");

    let session_level = session_level_offer();
    let media_level = media_level_offer();
    let ice_offer = media_level_ice_offer();
    let candidates = host_candidates();
    assert_eq!(
        candidates.first().map(|candidate| candidate.kind),
        Some(CandidateKind::Host),
        "the ICE arm must have a candidate to emit"
    );

    // The control: a plain anchor contributing no attribute of its own, on the layout every fixture
    // used to have. This is the floor the reorder must not move.
    group.bench_function("passthrough_session_level_c", |bencher| {
        bencher.iter(|| {
            sdp::rewrite(
                black_box(&session_level),
                muxed_engine(),
                IceRewrite::Keep,
                None,
                None,
                TextRewrite::None,
                sdp::ImageRewrite::None,
            )
            .expect("rewrite")
        });
    });

    group.bench_function("passthrough_media_level_c", |bencher| {
        bencher.iter(|| {
            sdp::rewrite(
                black_box(&media_level),
                muxed_engine(),
                IceRewrite::Keep,
                None,
                None,
                TextRewrite::None,
                sdp::ImageRewrite::None,
            )
            .expect("rewrite")
        });
    });

    // One inserted attribute, on the layout that has a prelude to keep it behind.
    group.bench_function("inserts_rtcp_media_level_c", |bencher| {
        bencher.iter(|| {
            sdp::rewrite(
                black_box(&media_level),
                demuxed_engine(),
                IceRewrite::Keep,
                None,
                None,
                TextRewrite::None,
                sdp::ImageRewrite::None,
            )
            .expect("rewrite")
        });
    });

    // The largest block the engine contributes: ICE-lite re-origination.
    group.bench_function("reoriginates_ice_media_level_c", |bencher| {
        bencher.iter(|| {
            sdp::rewrite(
                black_box(&ice_offer),
                muxed_engine(),
                IceRewrite::Reoriginate(IceAdvertisement {
                    lite: true,
                    ufrag: "ENGUF",
                    pwd: "engpassword01234567",
                    candidates: &candidates,
                }),
                None,
                None,
                TextRewrite::None,
                sdp::ImageRewrite::None,
            )
            .expect("rewrite")
        });
    });

    // The pass an answer the engine writes itself runs after `rewrite`, declining what it does not
    // carry (RFC 3264 §6). The audio-only answer is the common one and has nothing to decline, so it
    // is the floor: one scan of the body, no copy. The input is cloned outside the measured closure
    // because the pass takes its SDP by value.
    group.bench_function("declines_nothing_audio_only", |bencher| {
        bencher.iter_batched(
            || session_level.clone(),
            |answer| sdp::decline_unanswered_media(black_box(answer), false),
            BatchSize::SmallInput,
        );
    });

    let with_video = format!(
        "{session_level}m=video 20200 RTP/AVP 96\r\na=rtpmap:96 H264/90000\r\na=recvonly\r\n"
    );
    group.bench_function("declines_a_video_stream", |bencher| {
        bencher.iter_batched(
            || with_video.clone(),
            |answer| sdp::decline_unanswered_media(black_box(answer), false),
            BatchSize::SmallInput,
        );
    });

    // The pass an engine-written answer runs last: drop the offerer's own `a=ssrc` / `a=msid` /
    // `a=extmap` and name the engine's SSRC. A browser-shaped answer is the case it exists for
    // (several identity and extension lines to drop); the session-level one is the plain floor.
    let browser_shaped = format!(
        "{session_level}a=extmap:1 urn:ietf:params:rtp-hdrext:ssrc-audio-level\r\n\
         a=extmap:4 urn:ietf:params:rtp-hdrext:sdes:mid\r\na=msid:stream-a track-a\r\n\
         a=ssrc:2712110744 cname:offerer-cname\r\na=ssrc:2712110744 msid:stream-a track-a\r\n"
    );
    let own = sdp::OwnSsrc {
        ssrc: 0x3fae_627b,
        cname: "0123456789abcdef01234567".into(),
    };
    group.bench_function("own_stream_identity_browser_shaped", |bencher| {
        bencher.iter(|| sdp::own_stream_identity(black_box(&browser_shaped), Some(&own)));
    });
    group.bench_function("own_stream_identity_nothing_to_drop", |bencher| {
        bencher.iter(|| sdp::own_stream_identity(black_box(&session_level), Some(&own)));
    });

    // The offer a room writes whole for a seat it calls out to (`conference_offer`): no peer SDP to
    // rewrite, so this is the whole SDP cost of that verb. Listed as an always-built room offers it.
    let seat_codecs = [
        CodecSpec::new(111, "opus", 48_000, 2, 20),
        CodecSpec::new(9, "G722", 8000, 1, 20),
        CodecSpec::new(0, "PCMU", 8000, 1, 20),
        CodecSpec::new(8, "PCMA", 8000, 1, 20),
        CodecSpec::new(102, "G726-32", 8000, 1, 20),
        CodecSpec::new(3, "GSM", 8000, 1, 20),
    ];
    let seat_events = [
        sdp::TelephoneEvent {
            payload_type: 110,
            clock_rate_hz: 48_000,
        },
        sdp::TelephoneEvent {
            payload_type: 101,
            clock_rate_hz: 8000,
        },
    ];
    group.bench_function("writes_a_conference_seat_offer", |bencher| {
        bencher.iter(|| {
            sdp::conference_seat_offer(
                black_box(addr("198.51.100.20:30168")),
                black_box(addr("198.51.100.20:30168").ip()),
                42,
                black_box(&seat_codecs),
                black_box(&seat_events),
            )
        });
    });

    // A forward seat's video choice at join (call setup): several H.264 payload types, the matching
    // one third, at a higher level than the room's, so the sub-profile and level checks and the
    // per-seat answer parameters all run.
    let video_offer = sdp::video::parse_video(concat!(
        "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n",
        "m=video 20200 RTP/AVPF 96 97 98\r\n",
        "a=rtpmap:96 H264/90000\r\na=fmtp:96 profile-level-id=640c28;packetization-mode=1\r\n",
        "a=rtpmap:97 H264/90000\r\na=fmtp:97 profile-level-id=42001f;packetization-mode=1\r\n",
        "a=rtpmap:98 H264/90000\r\na=fmtp:98 level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e028\r\n",
        "a=rtcp-fb:* nack\r\na=rtcp-fb:* nack pli\r\na=rtcp-fb:* ccm fir\r\n",
    ))
    .expect("a video offer");
    let room =
        sdp::video::RoomVideoFormat::from_fmtp("profile-level-id=42e01f;packetization-mode=1")
            .expect("a room format");
    group.bench_function("chooses_a_forward_seats_video", |bencher| {
        bencher.iter(|| sdp::video::choose_video(black_box(&video_offer), Some(black_box(&room))));
    });

    // A two-party call's anchored video stream: parse the section, then the separate anchor pass over
    // the presented SDP (port, connection, rtcp), and the passthrough connection fix.
    let call_offer = concat!(
        "v=0\r\no=- 1 1 IN IP4 192.0.2.10\r\ns=-\r\nc=IN IP4 192.0.2.10\r\nt=0 0\r\n",
        "m=audio 20100 RTP/AVP 0\r\na=rtpmap:0 PCMU/8000\r\n",
        "m=video 6000 RTP/AVPF 96\r\na=rtpmap:96 H264/90000\r\n",
        "a=fmtp:96 profile-level-id=42e01f;packetization-mode=1\r\na=rtcp-fb:96 nack pli\r\n",
        "a=rtcp:6005\r\na=sendonly\r\n",
    );
    let engine_video =
        EngineMedia::new(addr("198.51.100.5:30000"), Some(addr("198.51.100.5:30003")));
    group.bench_function("parses_an_anchored_video_stream", |bencher| {
        bencher.iter(|| sdp::parse_video_stream(black_box(call_offer)));
    });
    group.bench_function("anchors_a_video_stream", |bencher| {
        bencher.iter(|| {
            sdp::VideoRewrite::Anchor {
                engine: engine_video,
                keying: sdp::VideoKeying::Plain,
            }
            .apply(black_box(call_offer))
        });
    });
    group.bench_function("keeps_a_passthrough_video_connection", |bencher| {
        let rewritten = call_offer.replace("c=IN IP4 192.0.2.10", "c=IN IP4 198.51.100.5");
        bencher.iter(|| {
            sdp::keep_passthrough_connection(black_box(call_offer), black_box(&rewritten))
        });
    });

    // A data-only session (RFC 8841): parsing the app's offer and writing the engine's answer, once
    // each per call (and per ICE restart).
    let data_only_offer = concat!(
        "v=0\r\no=- 8392038471029384756 2 IN IP4 127.0.0.1\r\ns=-\r\nt=0 0\r\n",
        "a=group:BUNDLE 0\r\nm=application 54321 UDP/DTLS/SCTP webrtc-datachannel\r\n",
        "c=IN IP4 192.0.2.10\r\n",
        "a=candidate:1 1 udp 2113937151 192.0.2.10 54321 typ host generation 0\r\n",
        "a=ice-ufrag:Vq7f\r\na=ice-pwd:b3p9mKxw2TnYcQ8dLhJrZs4e\r\n",
        "a=ice-options:trickle renomination\r\n",
        "a=fingerprint:sha-256 0A:1B:2C:3D:4E:5F:60:71:82:93:A4:B5:C6:D7:E8:F9:",
        "0A:1B:2C:3D:4E:5F:60:71:82:93:A4:B5:C6:D7:E8:F9\r\n",
        "a=setup:actpass\r\na=mid:0\r\na=sctp-port:5000\r\na=max-message-size:262144\r\n",
    );
    group.bench_function("parses_a_data_only_offer", |bencher| {
        bencher.iter(|| sdp::parse_data_only(black_box(data_only_offer)));
    });
    let engine_fingerprint = sdp::Fingerprint {
        hash_function: "sha-256".to_string(),
        bytes: (0..32).collect(),
    };
    let candidates = host_candidates();
    group.bench_function("writes_a_data_only_answer", |bencher| {
        bencher.iter(|| {
            sdp::data_only_description(&sdp::DataOnlyDescription {
                session_id: 4242,
                session_version: 1,
                advertised: "198.51.100.5".parse().unwrap(),
                port: 30000,
                mid: Some("0"),
                bundle: true,
                sctp_port: 5000,
                ice: Some(IceAdvertisement {
                    lite: true,
                    ufrag: "Ek3d",
                    pwd: "Zq9wL2mXc7VtBn4HsRy8Jf5a",
                    candidates: black_box(&candidates),
                }),
                fingerprint: black_box(&engine_fingerprint),
                setup: sdp::Setup::Active,
                tls_id: None,
                max_message_size: 65_536,
            })
        });
    });

    group.finish();
}

criterion_group!(benches, sdp_rewrite);
criterion_main!(benches);
