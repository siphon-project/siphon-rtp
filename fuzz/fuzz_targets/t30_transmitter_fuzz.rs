#![no_main]

//! The T.30 transmitter driven by a hostile receiver: any sequence of frames (DIS with any
//! capability field, responses in and out of turn, PPRs with any map), signal starts, transmission
//! reports, page ends, ECM blocks of any size, block ends and timer expiries. Checks that nothing
//! panics, that every input produces a bounded handful of outputs, that the fallback never loops,
//! that every ECM frame handed out is a well-formed FCD or RCP frame of the block asked for, and that
//! a finished session runs no timer.

use libfuzzer_sys::fuzz_target;
use siphon_rtp_fax::t30::{
    FcdFrame, Fcf, Frame, ModemCapability, Transmitter, TransmitterConfig, TransmitterOutput,
};

// The page data ECM blocks are cut from: more than a block of 256-octet frames.
static PAGE: [u8; 70_000] = [0x5A; 70_000];

// First two octets: configuration. Then operations, each an opcode and its operands.
fuzz_target!(|data: &[u8]| {
    let [setup, options, rest @ ..] = data else {
        return;
    };
    let Ok(mut transmitter) = Transmitter::new(TransmitterConfig {
        modems: match setup & 0x03 {
            0 => ModemCapability::V27terV29AndV17,
            1 => ModemCapability::V27terAndV29,
            2 => ModemCapability::V29,
            _ => ModemCapability::V27ter,
        },
        pages: u32::from((setup >> 2) & 0x07),
        fine: setup & 0x20 != 0,
        two_dimensional: setup & 0x40 != 0,
        send_cng: setup & 0x80 != 0,
        ecm: options & 0x01 != 0,
        mmr: options & 0x02 != 0,
        t38: options & 0x04 != 0,
        ..TransmitterConfig::default()
    }) else {
        return;
    };
    let mut now = 0u64;
    transmitter.start(now);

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
                    transmitter.frame(
                        Frame {
                            final_frame: true,
                            fcf,
                            x,
                            fif,
                        },
                        now,
                    );
                }
            }
            1 => transmitter.carrier(now),
            2 => transmitter.transmitted(now),
            3 => transmitter.page_sent(now),
            // An ECM block: the rest of the page is two operand octets' worth of data.
            6 => {
                let [high, low, tail @ ..] = rest else {
                    break;
                };
                rest = tail;
                let length = usize::from(u16::from_be_bytes([*high, *low])).min(PAGE.len());
                let taken = transmitter.load_block(&PAGE[..length], now);
                assert!(taken <= length.min(256 * 256));
            }
            7 => {
                let mut frames = 0;
                for octets in transmitter.block_frames() {
                    frames += 1;
                    let frame = Frame::parse(octets).expect("a frame handed out parses");
                    match frame.fcf {
                        Fcf::Fcd => {
                            let fcd = FcdFrame::parse(frame.fif).expect("an FCD frame parses");
                            assert!(fcd.data.len() <= 256);
                        }
                        Fcf::Rcp => assert!(frame.fif.is_empty()),
                        other => panic!("{other:?} in a partial page"),
                    }
                }
                assert!(frames <= 256 + 3);
                transmitter.block_sent(now);
            }
            // Time passes: by an operand's worth of 50 ms, then any timer that expired runs.
            4 => {
                let [step, tail @ ..] = rest else {
                    break;
                };
                rest = tail;
                now += u64::from(*step) * 50;
                transmitter.tick(now);
            }
            // Straight to the next deadline.
            _ => {
                if let Some(deadline) = transmitter.next_deadline() {
                    now = now.max(deadline);
                    transmitter.tick(now);
                }
            }
        }
        let mut outputs = 0;
        while let Some(output) = transmitter.poll() {
            outputs += 1;
            match output {
                TransmitterOutput::Page { page, .. } | TransmitterOutput::LoadBlock { page, .. } => {
                    assert!(page >= 1 && page <= u32::from((setup >> 2) & 0x07));
                }
                TransmitterOutput::Block { frames, .. } => assert!((1..=256).contains(&frames)),
                _ => {}
            }
        }
        assert!(outputs <= 8, "{outputs} outputs from one input");
        if transmitter.is_done() {
            assert_eq!(transmitter.next_deadline(), None);
        }
    }
});
