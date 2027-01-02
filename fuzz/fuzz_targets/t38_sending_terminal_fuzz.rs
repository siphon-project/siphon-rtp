#![no_main]

//! The sending terminal fed by a hostile T.38 peer: raw datagrams, arbitrary IFP packets in valid
//! UDPTL (with gaps and repeats), time passing and pages handed over (wanted or not, of any
//! length), in any order. Checks that nothing panics, that every datagram the terminal sends fits
//! the peer's `T38FaxMaxDatagram`, that only the page asked for is taken, and that a finished
//! terminal has nothing left to do.

use libfuzzer_sys::fuzz_target;
use siphon_rtp_fax::t30::{TransmitterConfig, TransmitterEvent};
use siphon_rtp_fax::terminal::{LinkConfig, SendingConfig, SendingEvent, SendingTerminal};
use siphon_rtp_fax::UdptlSender;

/// Page data to hand over: a prefix of it, as long as an operand says.
static PAGE: [u8; 70_000] = [0x5A; 70_000];

/// Send everything due by `now`, checking each datagram.
fn transmit(terminal: &mut SendingTerminal, out: &mut Vec<u8>, now: u64, max_datagram: usize) {
    // Bounded: at most a few seconds of paced packets fall due at one instant.
    for _ in 0..2_000 {
        out.clear();
        match terminal.poll_transmit(now, out) {
            Ok(true) => assert!(out.len() <= max_datagram, "{} octets", out.len()),
            Ok(false) => return,
            Err(_) => assert!(out.is_empty(), "a refused packet left bytes behind"),
        }
    }
    panic!("more than 2000 datagrams due at one instant");
}

// First octet: T.38 version, the peer's UDPTL redundancy, whether ECM and MMR are offered, and the
// peer's T38FaxMaxDatagram. Then operations, each an opcode and its operands.
fuzz_target!(|data: &[u8]| {
    let [setup, rest @ ..] = data else {
        return;
    };
    let max_datagram = [400, 160, 72, 40][usize::from(setup >> 6)];
    let Ok(mut terminal) = SendingTerminal::new(SendingConfig {
        link: LinkConfig {
            version: setup & 0x03,
            redundancy: usize::from((setup >> 2) & 0x03),
            max_datagram,
        },
        transmitter: TransmitterConfig {
            pages: 2,
            ecm: setup & 0x10 == 0,
            mmr: setup & 0x20 == 0,
            ..TransmitterConfig::default()
        },
    }) else {
        return;
    };
    let mut peer = UdptlSender::new(1, 1_400);
    let mut now = 0u64;
    let mut out = Vec::with_capacity(max_datagram);
    let mut datagram = Vec::new();
    let mut wanted: Option<u32> = None;
    terminal.start(now);

    let mut rest = rest;
    while let [opcode, tail @ ..] = rest {
        rest = tail;
        match opcode % 6 {
            // A raw datagram: length, bytes.
            0 => {
                let [length, tail @ ..] = rest else {
                    break;
                };
                let take = usize::from(*length).min(tail.len());
                let (raw, next) = tail.split_at(take);
                rest = next;
                let _ = terminal.receive(raw, now);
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
                        let _ = terminal.receive(&datagram, now);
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
            // A page handed over: its number (1 to 3) and length in 256-octet units.
            _ => {
                let [page, length, tail @ ..] = rest else {
                    break;
                };
                rest = tail;
                let page = u32::from(page % 3) + 1;
                let data = &PAGE[..(usize::from(*length) * 256).min(PAGE.len())];
                let taken = terminal.supply_page(page, data, now);
                assert_eq!(taken, wanted == Some(page), "page {page}, wanted {wanted:?}");
                if taken {
                    wanted = None;
                }
            }
        }
        transmit(&mut terminal, &mut out, now, max_datagram);
        while let Some(event) = terminal.poll_event() {
            match event {
                SendingEvent::PageWanted(page) => wanted = Some(page),
                // The terminal stops waiting for a page when the session ends.
                SendingEvent::Session(
                    TransmitterEvent::Completed { .. } | TransmitterEvent::Failed { .. },
                ) => wanted = None,
                SendingEvent::Session(_) => {}
            }
        }
        if terminal.is_done() {
            assert!(terminal.next_deadline().is_none());
        }
    }
});
