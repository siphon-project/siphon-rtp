//! An SDES-SRTP caller that renegotiates its key (RFC 4568 §5.1.2) on the existing secure kinds:
//! `SrtpOfferer` and `SrtpTranscrypt` (the crypto bridge) and their media twins (`SrtpOffererMedia`,
//! `SrtpTranscryptMedia`, reached by recording the call). The caller's own contexts are the
//! independent party: a packet crosses only if the engine keyed A's leg the way A's SDP said.

use super::*;
use crate::srtp_bridge::run_redirect_dispatcher;
use siphon_rtp_srtp::SrtpContext;

#[derive(Clone, Copy, Debug)]
struct Shape {
    /// B is SDES-SRTP too (else plain RTP).
    secure_callee: bool,
    /// The call is recorded, which moves it to the media actor.
    media: bool,
}

const SHAPES: [Shape; 4] = [
    Shape {
        secure_callee: false,
        media: false,
    },
    Shape {
        secure_callee: false,
        media: true,
    },
    Shape {
        secure_callee: true,
        media: false,
    },
    Shape {
        secure_callee: true,
        media: true,
    },
];

const CALL: &str = "sdes-rekey";

struct Rig {
    engine: Engine<UdpLoopbackDatapath>,
    shape: Shape,
    phone_a: UdpSocket,
    addr_a: SocketAddr,
    phone_b: UdpSocket,
    addr_b: SocketAddr,
    callee_key: CryptoAttribute,
    engine_near: SocketAddr,
    /// What B opens the engine's media with, when B is secure.
    b_in: Option<SrtpContext>,
}

fn answer_profile(shape: Shape) -> ProfileFlags {
    ProfileFlags {
        record_call: shape.media,
        ..Default::default()
    }
}

fn callee_sdp(rig: &Rig) -> String {
    if rig.shape.secure_callee {
        savp_answer_sdp(rig.addr_b, &rig.callee_key)
    } else {
        sdp_for(rig.addr_b, true)
    }
}

/// B's answer to A's offer or re-offer, as the dialog's tags run (A `tag-a`, B `tag-b`).
async fn b_answers(rig: &Rig) -> sdp::MediaInfo {
    let answer = rig
        .engine
        .handle(
            CLIENT,
            Command::Answer {
                call_id: CALL.into(),
                from_tag: "tag-a".into(),
                to_tag: "tag-b".into(),
                sdp: callee_sdp(rig),
                profile: answer_profile(rig.shape),
                association: None,
            },
        )
        .await;
    sdp::parse(&ok_sdp_text(&answer)).expect("the answer A receives")
}

async fn rig(shape: Shape, caller_key: &CryptoAttribute) -> Rig {
    let engine = Engine::new(UdpLoopbackDatapath::new());
    tokio::spawn(run_redirect_dispatcher(
        engine.datapath().rx(),
        engine.bridge(),
        engine.media(),
        engine.ws(),
        engine.conference(),
        None,
    ));
    let (phone_a, addr_a) = phone().await;
    let (phone_b, addr_b) = phone().await;
    let callee_key =
        CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("callee key");
    let offered = engine
        .handle(
            CLIENT,
            Command::Offer {
                call_id: CALL.into(),
                from_tag: "tag-a".into(),
                sdp: sdes_offerer_sdp(addr_a, caller_key),
                profile: ProfileFlags {
                    transport_protocol: shape.secure_callee.then(|| "RTP/SAVP".to_string()),
                    ..Default::default()
                },
                association: None,
            },
        )
        .await;
    let toward_b = sdp::parse(&ok_sdp_text(&offered)).expect("far offer");
    let mut rig = Rig {
        engine,
        shape,
        phone_a,
        addr_a,
        phone_b,
        addr_b,
        callee_key,
        engine_near: addr_a,
        b_in: toward_b
            .crypto
            .first()
            .map(|key| SrtpContext::from_key_material(&key.key)),
    };
    let answered = b_answers(&rig).await;
    rig.engine_near = answered.remote_rtp;
    rig
}

impl Rig {
    /// A sends `sealed`; what B receives of it within the wait, opened if B is secure.
    async fn a_to_b(&mut self, sealed: &[u8], plain: &[u8]) -> bool {
        self.phone_a
            .send_to(sealed, self.engine_near)
            .await
            .expect("send");
        let mut buffer = [0u8; 2048];
        let Ok(Ok((len, _))) = timeout(
            Duration::from_millis(400),
            self.phone_b.recv_from(&mut buffer),
        )
        .await
        else {
            return false;
        };
        match self.b_in.as_mut() {
            None => self.same_media(&buffer[..len], plain),
            Some(context) => {
                let mut opened = Vec::new();
                context.unprotect(&buffer[..len], &mut opened).is_ok()
                    && self.same_media(&opened, plain)
            }
        }
    }

    /// The relay forwards the datagram as is; the media actor re-originates the stream, so only the
    /// payload is the same (RFC 3550 §5.1).
    fn same_media(&self, received: &[u8], sent: &[u8]) -> bool {
        if self.shape.media {
            received.len() == sent.len() && received[12..] == sent[12..]
        } else {
            received == sent
        }
    }

    async fn a_reoffers(&self, key: &CryptoAttribute) -> CryptoAttribute {
        let reoffer = reoffer_from(
            &self.engine,
            CALL,
            "tag-a",
            sdes_offerer_sdp(self.addr_a, key),
            ProfileFlags::default(),
        )
        .await;
        ok_sdp_text(&reoffer);
        let answered = b_answers(self).await;
        *answered.crypto.first().expect("the engine's key toward A")
    }

    async fn b_reoffers_and_a_answers(&self, key: &CryptoAttribute) -> CryptoAttribute {
        let toward_a = reoffer_from(
            &self.engine,
            CALL,
            "tag-b",
            callee_sdp(self),
            ProfileFlags::default(),
        )
        .await;
        let toward_a = sdp::parse(&ok_sdp_text(&toward_a)).expect("re-offer to A");
        let engines = *toward_a.crypto.first().expect("the engine's key to A");
        let answer = self
            .engine
            .handle(
                CLIENT,
                Command::Answer {
                    call_id: CALL.into(),
                    from_tag: "tag-b".into(),
                    to_tag: "tag-a".into(),
                    sdp: sdes_offerer_sdp(self.addr_a, key),
                    profile: answer_profile(self.shape),
                    association: None,
                },
            )
            .await;
        ok_sdp_text(&answer);
        engines
    }

    fn kind(&self) -> PipelineKind {
        self.engine.calls.get(CALL).expect("call").pipeline
    }
}

fn sealed(context: &mut SrtpContext, sequence: u16) -> (Vec<u8>, Vec<u8>) {
    let plain = g711_rtp(0, sequence, 0x0A0A_0A0A, 0x20);
    let mut out = Vec::new();
    context.protect(&plain, &mut out).expect("A seals");
    (out, plain)
}

/// The new key's media is delivered and the old key's is dropped.
async fn assert_rekeyed(rig: &mut Rig, old: &mut SrtpContext, new: &mut SrtpContext, why: &str) {
    let (old_packet, old_plain) = sealed(old, 900);
    assert!(
        !rig.a_to_b(&old_packet, &old_plain).await,
        "{why} {:?}: media under the replaced key is dropped",
        rig.shape
    );
    // The stream goes on under the new key, so its packet index does too (RFC 3711 §3.3.1).
    for sequence in 101..=103u16 {
        let (packet, plain) = sealed(new, sequence);
        assert!(
            rig.a_to_b(&packet, &plain).await,
            "{why} {:?}: media under the new key reaches B (sequence {sequence})",
            rig.shape
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reoffer_with_a_new_key_rekeys_the_callers_leg_on_every_secure_kind() {
    for shape in SHAPES {
        let first = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("key");
        let mut rig = rig(shape, &first).await;
        let mut old = SrtpContext::from_key_material(&first.key);
        let (packet, plain) = sealed(&mut old, 100);
        assert!(rig.a_to_b(&packet, &plain).await, "{shape:?}: baseline");
        let renewed = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("key");
        rig.a_reoffers(&renewed).await;
        let mut new = SrtpContext::from_key_material(&renewed.key);
        assert_rekeyed(&mut rig, &mut old, &mut new, "A re-offers").await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_key_in_the_callers_answer_to_the_re_offer_rekeys_its_leg_on_every_secure_kind() {
    for shape in SHAPES {
        let first = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("key");
        let mut rig = rig(shape, &first).await;
        let mut old = SrtpContext::from_key_material(&first.key);
        let (packet, plain) = sealed(&mut old, 100);
        assert!(rig.a_to_b(&packet, &plain).await, "{shape:?}: baseline");
        let renewed = CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("key");
        rig.b_reoffers_and_a_answers(&renewed).await;
        let mut new = SrtpContext::from_key_material(&renewed.key);
        assert_rekeyed(&mut rig, &mut old, &mut new, "A answers").await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_same_key_under_a_new_tag_keeps_the_callers_contexts_and_rollover_on_every_secure_kind()
{
    for shape in SHAPES {
        for answering in [false, true] {
            let first =
                CryptoAttribute::generate(1, CryptoSuite::AesCm128HmacSha1_80).expect("key");
            let mut rig = rig(shape, &first).await;
            let mut context = SrtpContext::from_key_material(&first.key);
            for sequence in 65_530..=65_535u16 {
                let (packet, plain) = sealed(&mut context, sequence);
                assert!(rig.a_to_b(&packet, &plain).await, "{shape:?}: {sequence}");
            }
            let mut retagged = first;
            retagged.tag = 7;
            if answering {
                rig.b_reoffers_and_a_answers(&retagged).await;
            } else {
                let engines = rig.a_reoffers(&retagged).await;
                assert_eq!(engines.tag, 7, "{shape:?}: the answer echoes A's tag");
            }
            assert_eq!(rig.kind().is_transcode(), shape.media, "{shape:?}");
            for sequence in 0..=5u16 {
                let (packet, plain) = sealed(&mut context, sequence);
                assert!(
                    rig.a_to_b(&packet, &plain).await,
                    "{shape:?} answering={answering}: sequence {sequence} past the wrap \
                     authenticates on the kept leg"
                );
            }
        }
    }
}
