#![no_main]

//! The receiving terminal fed by a hostile T.38 peer: raw datagrams, arbitrary IFP packets in valid
//! UDPTL (with gaps and repeats), time passing and copy-quality verdicts, in any order. Checks that
//! nothing panics, that every datagram the terminal sends fits the peer's `T38FaxMaxDatagram`, and
//! that page data handed out is never more than one ECM block.

use libfuzzer_sys::fuzz_target;
use siphon_rtp_fax::t30::{PageQuality, ReceiverConfig};
use siphon_rtp_fax::terminal::{LinkConfig, PageData, ReceivingConfig, ReceivingTerminal};
use siphon_rtp_fax::UdptlSender;

const MAX_DATAGRAM: usize = 400;

/// Send everything due by `now`, checking each datagram.
fn transmit(terminal: &mut ReceivingTerminal, out: &mut Vec<u8>, now: u64) {
    // Bounded: the terminal sends what T.30 asked for, never an endless stream at one instant.
    for _ in 0..1_000 {
        out.clear();
        match terminal.poll_transmit(now, out) {
            Ok(true) => assert!(out.len() <= MAX_DATAGRAM, "{} octets", out.len()),
            Ok(false) => return,
            Err(_) => assert!(out.is_empty(), "a refused packet left bytes behind"),
        }
    }
    panic!("more than 1000 datagrams due at one instant");
}

// First octet: T.38 version, UDPTL redundancy of the peer, and whether ECM and CED are offered.
// Then operations, each an opcode and its operands.
fuzz_target!(|data: &[u8]| {
    let [setup, rest @ ..] = data else {
        return;
    };
    let Ok(mut terminal) = ReceivingTerminal::new(ReceivingConfig {
        link: LinkConfig {
            version: setup & 0x03,
            redundancy: 0,
            max_datagram: MAX_DATAGRAM,
        },
        receiver: ReceiverConfig {
            send_ced: setup & 0x04 != 0,
            ecm: setup & 0x08 == 0,
            ..ReceiverConfig::default()
        },
    }) else {
        return;
    };
    let mut peer = UdptlSender::new(usize::from((setup >> 4) & 0x03), 1_400);
    let mut now = 0u64;
    let mut out = Vec::with_capacity(MAX_DATAGRAM);
    let mut datagram = Vec::new();
    terminal.start(now);

    let mut rest = rest;
    while let [opcode, tail @ ..] = rest {
        rest = tail;
        let mut page_ended = false;
        let mut take_page = |data: PageData<'_>| match data {
            PageData::Data(octets) => assert!(octets.len() <= 256 * 256),
            PageData::PageEnded => page_ended = true,
        };
        match opcode % 6 {
            // A raw datagram: length, bytes.
            0 => {
                let [length, tail @ ..] = rest else {
                    break;
                };
                let take = usize::from(*length).min(tail.len());
                let (raw, next) = tail.split_at(take);
                rest = next;
                let _ = terminal.receive(raw, now, &mut take_page);
            }
            // An IFP packet (length, bytes) in the peer's next UDPTL datagram, sent `copies` times.
            1 => {
                let [length, copies, tail @ ..] = rest else {
                    break;
                };
                let take = usize::from(*length).min(tail.len());
                let (ifp, next) = tail.split_at(take);
                rest = next;
                datagram.clear();
                if peer.encode(ifp, &mut datagram).is_ok() {
                    for _ in 0..=copies % 3 {
                        let _ = terminal.receive(&datagram, now, &mut take_page);
                    }
                }
            }
            // The peer's next datagram is lost: a sequence gap.
            2 => {
                datagram.clear();
                let _ = peer.encode(&[0x00], &mut datagram);
            }
            // Time passes by an operand's worth of 20 ms.
            3 => {
                let [step, tail @ ..] = rest else {
                    break;
                };
                rest = tail;
                now += u64::from(*step) * 20;
                terminal.tick(now);
            }
            // Straight to the next deadline.
            4 => {
                if let Some(deadline) = terminal.next_deadline() {
                    now = now.max(deadline);
                    terminal.tick(now);
                }
            }
            _ => {
                let [quality, tail @ ..] = rest else {
                    break;
                };
                rest = tail;
                let quality = match quality % 3 {
                    0 => PageQuality::Good,
                    1 => PageQuality::Degraded,
                    _ => PageQuality::Bad,
                };
                terminal.page_complete(quality, now);
            }
        }
        if page_ended {
            terminal.page_complete(PageQuality::Good, now);
        }
        transmit(&mut terminal, &mut out, now);
        while terminal.poll_event().is_some() {}
        if terminal.is_done() {
            assert!(terminal.next_deadline().is_none());
        }
    }
});
