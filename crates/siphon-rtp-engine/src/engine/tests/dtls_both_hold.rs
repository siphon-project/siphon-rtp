#![cfg(test)]

//! A call keyed by DTLS-SRTP on both legs, held and released through the per-party model: two
//! associations, one per leg, each judged against its own peer's certificate (RFC 8842 §3.1) and
//! each keying the actor for its own party (RFC 5764 §4.2).

use super::*;
use crate::engine::promote::party_keying::{Keying, PartyKeying};
use siphon_rtp_dtls::DtlsCertificate;

fn presented(certificate: &DtlsCertificate) -> sdp::Fingerprint {
    let fingerprint = certificate.fingerprint();
    sdp::Fingerprint {
        hash_function: fingerprint.hash_function.clone(),
        bytes: fingerprint.bytes.clone(),
    }
}

/// A plain caller toward a DTLS callee on `engine` (`PipelineKind::Dtls`), keyed to `certificate`:
/// one association, on the callee's leg. Returns that leg's endpoint.
async fn dtls_callee_association(
    engine: &Engine<UdpLoopbackDatapath>,
    call_id: &str,
    certificate: &DtlsCertificate,
) -> EndpointId {
    let (_phone_a, addr_a) = phone_at(Ipv4Addr::new(127, 0, 0, 2)).await;
    let (_phone_b, addr_b) = phone_at(Ipv4Addr::new(127, 0, 0, 3)).await;
    offer_from_a(
        engine,
        call_id,
        sdp_for(addr_a, true),
        ProfileFlags {
            transport_protocol: Some("UDP/TLS/RTP/SAVPF".into()),
            ..Default::default()
        },
    )
    .await;
    answer_from_b(
        engine,
        call_id,
        dtls_answer_sdp(addr_b, 0, "PCMU", certificate, sdp::Setup::Active),
        Default::default(),
    )
    .await;
    let call = engine.calls.get(call_id).expect("call");
    assert_eq!(call.pipeline, PipelineKind::Dtls);
    call.far.expect("answered").rtp.id
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_dtls_party_is_judged_against_its_own_association_for_a_rehandshake() {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    let (caller, callee) = (
        DtlsCertificate::generate().expect("caller cert"),
        DtlsCertificate::generate().expect("callee cert"),
    );
    // Two associations on one engine, each on its own leg and with its own peer: the near party's on
    // the first, the far party's on the second.
    let near = dtls_callee_association(&engine, "both-rekey-near", &caller).await;
    let far = dtls_callee_association(&engine, "both-rekey-far", &callee).await;
    let both = PartyKeying {
        near: Keying::Dtls,
        far: Keying::Dtls,
    };
    let (from_a, from_b) = (presented(&caller), presented(&callee));

    assert!(
        !engine.dtls_rekeyed(both, (near, far), (Some(&from_b), Some(&from_a))),
        "each party presents the certificate its own association authenticated"
    );
    assert!(
        engine.dtls_rekeyed(both, (near, far), (Some(&from_a), Some(&from_a))),
        "B presenting another certificate is a new association on B's leg"
    );
    assert!(
        engine.dtls_rekeyed(both, (near, far), (Some(&from_b), Some(&from_b))),
        "A presenting another certificate is a new association on A's leg"
    );
    assert!(
        !engine.dtls_rekeyed(both, (near, far), (None, None)),
        "an answer that presents nothing changes no association"
    );
    // One association: only its own party is judged.
    let callee_only = PartyKeying {
        near: Keying::Plain,
        far: Keying::Dtls,
    };
    assert!(!engine.dtls_rekeyed(callee_only, (near, far), (Some(&from_b), Some(&from_b))));
}
