#![cfg(test)]

//! A joined leg keeps the gate, latch and association it had: no RTPbleed. A stranger never steals
//! or injects a stream, before, during or after the join, and an address the browser merely
//! signalled stays closed once ICE selected another pair (RFC 8445 §12, RFC 3550 §8).

use super::dtls_both::{opus, opus_packet};
use super::dtls_sdes_transcrypt::on_big_stack;
use super::ice_lite_local::bound_on;
use super::join_leg::{rig, HostKeying, BROWSER_SSRC};
use super::*;
use siphon_rtp_codec::factory::encoder_for;

/// Anything at all a stranger's socket was sent within `window`.
async fn received_anything(socket: &UdpSocket, window: Duration) -> bool {
    let mut buffer = [0u8; 2048];
    tokio::time::timeout(window, socket.recv_from(&mut buffer))
        .await
        .is_ok()
}

/// The authentic SRTP of the browser's own association, sent from an address the browser signalled
/// (or one it moved to) but ICE did not select, is dropped after the join as before it.
#[test]
fn authentic_srtp_from_an_unselected_address_is_dropped_after_the_join() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        rig.join_ok().await;
        let signalled = rig.browser.signalled.local_addr().expect("address");
        assert_ne!(signalled, rig.browser.reflexive_address);
        let moved = rig.browser.moved.clone();
        // From the signalled address.
        let first = 400;
        let mut encoder = encoder_for(&opus()).expect("opus encoder");
        for sequence in first..first + 30 {
            let packet = opus_packet(&mut encoder, sequence, BROWSER_SSRC);
            let mut sealed = Vec::new();
            rig.browser_leg.protect(&packet, &mut sealed).expect("seal");
            rig.browser
                .signalled
                .send_to(&sealed, rig.browser_media)
                .await
                .expect("send");
            moved
                .send_to(&sealed, rig.browser_media)
                .await
                .expect("send");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(
            !rig.caller_hears_loud(Duration::from_millis(400)).await,
            "authentic SRTP from an unselected address is dropped, not relayed"
        );
        // From the selected pair it flows (the keys were never the problem).
        rig.browser_sends(600, 40).await;
        assert!(rig.caller_hears_loud(Duration::from_millis(500)).await);
    });
}

/// A stranger racing both legs, from before the join through its commit and after, is relayed
/// nowhere, latched nowhere and answered never.
#[test]
fn a_stranger_racing_both_legs_through_the_join_is_never_relayed_or_latched() {
    on_big_stack(async {
        let mut rig = rig(HostKeying::Plain).await;
        let (stranger, stranger_address) = bound_on(77).await;
        let stranger = Arc::new(stranger);
        let (caller_media, browser_media) = (rig.caller_media, rig.browser_media);
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flood = {
            let (stranger, stop) = (stranger.clone(), stop.clone());
            tokio::spawn(async move {
                let mut sequence = 0u16;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let pcmu = ulaw_rtp_packet(sequence, 0x5EAD_BEEF, ulaw_byte(9000));
                    let _ = stranger.send_to(&pcmu, caller_media).await;
                    // Something shaped like SRTP, under a key the browser never negotiated.
                    let mut forged = pcmu.clone();
                    forged.extend_from_slice(&[0xAB; 10]);
                    forged[1] = 111;
                    let _ = stranger.send_to(&forged, browser_media).await;
                    sequence = sequence.wrapping_add(1);
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        rig.join_ok().await;
        // After the commit: nothing of the stranger's reaches either party.
        assert!(
            !rig.caller_hears_loud(Duration::from_millis(400)).await,
            "the stranger's audio never reaches the caller"
        );
        let mut dtls_records = 0;
        assert_ne!(
            rig.browser_hears_loud(Duration::from_millis(300), &mut dtls_records)
                .await,
            Some(true),
            "the stranger's audio never reaches the browser"
        );
        // The legitimate parties still talk, and are answered where they are, not at the stranger.
        rig.caller_sends(100, 30).await;
        assert_eq!(
            rig.browser_hears_loud(Duration::from_millis(500), &mut dtls_records)
                .await,
            Some(true)
        );
        rig.browser_sends(300, 40).await;
        assert!(rig.caller_hears_loud(Duration::from_millis(500)).await);
        stop.store(true, std::sync::atomic::Ordering::Relaxed);
        let _ = flood.await;
        assert!(
            !received_anything(&stranger, Duration::from_millis(300)).await,
            "nothing was ever sent toward the stranger ({stranger_address})"
        );
    });
}

/// The engine signals no `a=ssrc` toward a browser (RFC 5576): the join's relay sends a fresh SSRC
/// after an RTCP BYE (RFC 3550 §6.3.7), so there is no signalled SSRC for it to break.
#[test]
fn the_engines_local_sdp_signals_no_ssrc() {
    on_big_stack(async {
        let engine = super::ice_lite_local::lite_engine();
        let _events = engine.register_client(CLIENT);
        let (_socket, address) = bound_on(8).await;
        let offer = format!("{}a=ssrc:1234 cname:browser\r\n", sdp_for(address, true));
        let answered = engine
            .handle(
                CLIENT,
                Command::AnswerLocal {
                    call_id: "a".into(),
                    from_tag: "a-tag".into(),
                    sdp: offer,
                    profile: Default::default(),
                },
            )
            .await;
        assert!(!ok_sdp_text(&answered).contains("a=ssrc"));
        let offered = engine
            .handle(
                CLIENT,
                Command::OfferLocal {
                    call_id: "b".into(),
                    from_tag: "b-tag".into(),
                    profile: Default::default(),
                },
            )
            .await;
        assert!(!ok_sdp_text(&offered).contains("a=ssrc"));
    });
}
