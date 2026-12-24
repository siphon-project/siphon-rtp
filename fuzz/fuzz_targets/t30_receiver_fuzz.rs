#![no_main]

//! The T.30 receiver driven by a hostile transmitter: any sequence of frames, image data, signal
//! ends and timer expiries, in and out of ECM. Frame numbers, PPS counters and PPR state all come
//! from the peer, so this checks that none of it can index out of the block store, panic, or leave
//! the receiver with an unbounded backlog.

use libfuzzer_sys::fuzz_target;
use siphon_rtp_fax::t30::{Fcf, Frame, PageQuality, Receiver, ReceiverConfig};

/// The v2-ecm fixture's DCS: V.17 14400, fine, ECM with 256-octet frames, T.6.
const ECM_DCS: [u8; 4] = [0x00, 0x46, 0x1F, 0x22];

fn frame(receiver: &mut Receiver, fcf: Fcf, x: bool, fif: &[u8], now: u64) {
    receiver.frame(
        Frame {
            final_frame: true,
            fcf,
            x,
            fif,
        },
        now,
    );
}

// First octet: configuration and whether to start in an ECM page (so the fuzzer spends its time in
// Annex A rather than finding the DCS first). Then operations, each an opcode and its operands.
fuzz_target!(|data: &[u8]| {
    let [setup, rest @ ..] = data else {
        return;
    };
    let Ok(mut receiver) = Receiver::new(ReceiverConfig {
        send_ced: setup & 0x01 != 0,
        ecm: setup & 0x02 == 0,
        t6: setup & 0x04 == 0,
        ..ReceiverConfig::default()
    }) else {
        return;
    };
    let mut now = 0u64;
    receiver.start(now);
    if setup & 0x08 != 0 {
        now = 4_000;
        receiver.tick(now);
        receiver.tick(now);
        frame(&mut receiver, Fcf::Dcs, true, &ECM_DCS, now);
        receiver.image_data(&[0; 2700], now + 100);
        now += 1_600;
        receiver.image_end(now);
    }

    let mut rest = rest;
    while let [opcode, tail @ ..] = rest {
        rest = tail;
        match opcode % 8 {
            // A frame: FCF octet, FIF length, FIF.
            0 => {
                let [code, length, tail @ ..] = rest else {
                    break;
                };
                let take = usize::from(*length).min(tail.len());
                let (fif, next) = tail.split_at(take);
                rest = next;
                if let Ok((fcf, x)) = Fcf::decode(*code) {
                    frame(&mut receiver, fcf, x, fif, now);
                }
            }
            // Image data: length, data.
            1 => {
                let [length, tail @ ..] = rest else {
                    break;
                };
                let take = usize::from(*length).min(tail.len());
                let (chunk, next) = tail.split_at(take);
                rest = next;
                receiver.image_data(chunk, now);
            }
            2 => receiver.image_end(now),
            3 => receiver.carrier(now),
            // Time passes: by an operand's worth of 50 ms, then any timer that expired runs.
            4 => {
                let [step, tail @ ..] = rest else {
                    break;
                };
                rest = tail;
                now += u64::from(*step) * 50;
                receiver.tick(now);
            }
            // Straight to the next deadline.
            5 => {
                if let Some(deadline) = receiver.next_deadline() {
                    now = now.max(deadline);
                    receiver.tick(now);
                }
            }
            6 => {
                let [quality, tail @ ..] = rest else {
                    break;
                };
                rest = tail;
                let quality = match quality % 3 {
                    0 => PageQuality::Good,
                    1 => PageQuality::Degraded,
                    _ => PageQuality::Bad,
                };
                receiver.page_complete(quality, now);
            }
            // An FCD frame in one step, the frame number and length from the operands.
            _ => {
                let [number, length, tail @ ..] = rest else {
                    break;
                };
                rest = tail;
                let mut fif = [0x5Au8; 257];
                fif[0] = *number;
                let end = 1 + usize::from(*length);
                frame(&mut receiver, Fcf::Fcd, false, &fif[..end], now);
            }
        }
        // Every input produces at most a handful of outputs: drain them all, every time.
        let mut outputs = 0;
        while receiver.poll().is_some() {
            outputs += 1;
        }
        assert!(outputs <= 8, "{outputs} outputs from one input");
        assert!(receiver.block_data().len() <= 256 * 256);
        if receiver.is_done() {
            assert_eq!(receiver.next_deadline(), None);
        }
    }
});
