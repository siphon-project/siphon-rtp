//! A node without a pcap spool refuses a capture request with a reason, before anything is
//! allocated, on the offer flag and on the live-call verb alike.

use super::*;
use siphon_rtp_proto::{
    CaptureCoverage, CapturePayloadPolicy, CaptureRequest, CaptureStart, CaptureStop,
};

fn reason(result: CmdResult) -> String {
    match result {
        CmdResult::Error { reason } => reason,
        other => panic!("expected a refusal, got {other:?}"),
    }
}

fn capture(name: &str) -> CaptureRequest {
    CaptureRequest {
        name: name.into(),
        payload: CapturePayloadPolicy::default(),
        coverage: CaptureCoverage::default(),
    }
}

async fn calls(engine: &Engine<UdpLoopbackDatapath>) -> Vec<String> {
    match engine.handle(CLIENT, Command::List).await {
        CmdResult::List { call_ids } => call_ids,
        other => panic!("expected a list, got {other:?}"),
    }
}

#[tokio::test]
async fn an_offer_asking_for_a_capture_is_refused_and_allocates_nothing() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (_phone, audio) = phone().await;
    let refused = reason(
        engine
            .handle(
                CLIENT,
                Command::Offer {
                    call_id: "c1".into(),
                    from_tag: "a".into(),
                    sdp: sdp_for(audio, false),
                    profile: ProfileFlags {
                        capture: Some(capture("c1")),
                        ..ProfileFlags::default()
                    },
                    association: None,
                },
            )
            .await,
    );
    assert!(refused.contains("no pcap spool"), "{refused}");
    assert!(
        calls(&engine).await.is_empty(),
        "the refused offer left a call behind"
    );
}

#[tokio::test]
async fn an_offer_with_an_unsafe_capture_name_is_refused_for_the_name() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (_phone, audio) = phone().await;
    let refused = reason(
        engine
            .handle(
                CLIENT,
                Command::Offer {
                    call_id: "c1".into(),
                    from_tag: "a".into(),
                    sdp: sdp_for(audio, false),
                    profile: ProfileFlags {
                        capture: Some(capture("../../etc/c1")),
                        ..ProfileFlags::default()
                    },
                    association: None,
                },
            )
            .await,
    );
    assert!(refused.contains("capture name"), "{refused}");
}

#[tokio::test]
async fn the_live_call_verb_is_refused_without_a_spool_and_naming_the_missing_setting() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let start = reason(
        engine
            .handle(
                CLIENT,
                Command::StartCapture(CaptureStart {
                    call_id: "c1".into(),
                    from_tag: "a".into(),
                    capture: capture("c1"),
                }),
            )
            .await,
    );
    assert!(start.contains("pcap_spool_dir"), "{start}");
}

#[tokio::test]
async fn stopping_a_capture_on_a_call_that_does_not_exist_is_an_unknown_call() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let stop = reason(
        engine
            .handle(
                CLIENT,
                Command::StopCapture(CaptureStop {
                    call_id: "c1".into(),
                    from_tag: "a".into(),
                    coverage: CaptureCoverage::default(),
                }),
            )
            .await,
    );
    assert!(stop.starts_with("unknown call"), "{stop}");
}

#[tokio::test]
async fn a_data_only_offer_asking_for_a_capture_is_refused_by_name() {
    let spool = tempfile::tempdir().expect("spool");
    let engine = super::pcap_capture::engine_with_spool(spool.path());
    let refused = reason(
        engine
            .handle(
                CLIENT,
                Command::OfferLocal {
                    call_id: "data".into(),
                    from_tag: "a".into(),
                    profile: ProfileFlags {
                        transport_protocol: Some("UDP/DTLS/SCTP".into()),
                        capture: Some(capture("data")),
                        ..ProfileFlags::default()
                    },
                },
            )
            .await,
    );
    assert!(
        refused.contains("data-only-no-media") && refused.contains("capture"),
        "{refused}"
    );
    assert!(calls(&engine).await.is_empty(), "nothing was allocated");
}
