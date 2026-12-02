//! `fb_tbe_enc_fx` against the reference encoder running on the conformance inputs
//! (`fn_enc_fb_capture`, a link-time wrap around the reference's own call, so every input and every
//! state is what the encoder really produces). Each record holds the whole encoder state before
//! (`in.`) and after (`st.`) the call and both input vectors; the Rust state is loaded from the
//! first, the call replayed, and the whole state compared with the second (`enc_state_dump.rs`),
//! which covers the band-pass memories, `old_input_fhb`, the energy history, `idx_gain` and the
//! indices pushed.
//!
//! `fb` records every frame of a stride, `fb_scaled` the first frames after rescaling the two input
//! vectors by random powers of two (silence, a single-sample excitation, a quiet or loud ratio), so
//! the gain index sweeps its whole range.

use std::collections::BTreeSet;
use std::path::PathBuf;

use siphon_rtp_codec::evs::cnst::IND_FB_SLOPE;
use siphon_rtp_codec::evs::enc::swb_tbe_enc::fb_tbe_enc;

use crate::common::oracle_binary;
use crate::enc_acelp_modes::{capture, check_state, context, par_map, state_before, Tally};
use crate::evs_enc_cases::{all_cases, required, vectors_dir, EncCase};

struct Setup {
    binary: PathBuf,
    root: PathBuf,
    cases: Vec<EncCase>,
}

fn setup() -> Option<Setup> {
    let binary = oracle_binary("enc_fb_capture")?;
    let Some(root) = vectors_dir() else {
        assert!(
            !required(),
            "SIPHON_RTP_REQUIRE_VECTORS=1 but the test sequences are missing"
        );
        return None;
    };
    let cases = all_cases(&root).expect("the 818 encoder cases parse");
    Some(Setup {
        binary,
        root,
        cases,
    })
}

/// One input of every distinct 48 kHz full-band configuration (`-max_band FB`, the phase e vectors).
fn selected(setup: &Setup) -> Vec<&EncCase> {
    let mut seen = BTreeSet::new();
    setup
        .cases
        .iter()
        .filter(|case| {
            let config = &case.config;
            !config.opt_amr_wb
                && !config.opt_sc_vbr
                && config.input_fs == 48000
                && config.max_bwidth == 3
        })
        .filter(|case| seen.insert(case.args[..case.args.len() - 2].join(" ")))
        .collect()
}

fn replay(setup: &Setup, cases: &[&EncCase], mode: &str, stride: u32, max: u32) -> Vec<usize> {
    let results = par_map(cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(&setup.binary, &setup.root, mode, stride, max, case)
            .iter()
            .enumerate()
        {
            let mut st = state_before(case, record);
            let first = st.last_extl != 11;
            fb_tbe_enc(
                &mut st,
                &record.i16s("input"),
                &record.i16s("fb_exc"),
                record.i16("q_fb_exc"),
            );
            check_state(&mut st, record, &context(case, index));
            tally.add(0, 1);
            tally.add(1, usize::from(first));
            tally.add(2, usize::from(st.codec_mode == 2));
            tally.add(3, usize::from(record.i16s("input").iter().all(|&s| s == 0)));
            // 4..: the gain index of the call (a MODE2 state keeps it, MODE1 pushes it)
            let gain = if st.codec_mode == 2 {
                st.idx_gain
            } else {
                st.ind_list
                    .get(IND_FB_SLOPE as usize)
                    .filter(|slot| slot.nb_bits == 4)
                    .map_or(0, |slot| slot.value as i16)
            };
            tally.add(4 + gain.clamp(0, 15) as usize, 1);
        }
        tally
    });
    Tally::sum(results)
}

#[test]
fn fb_tbe_enc_matches_the_reference_on_the_whole_state() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = selected(&setup);
    let total = replay(&setup, &cases, "fb", 7, 20);
    eprintln!(
        "fb_tbe_enc: {} records from {} cases, {} first FB frames, {} MODE2, {} silent, gain index histogram {:?}",
        total[0],
        cases.len(),
        total[1],
        total[2],
        total[3],
        &total[4..]
    );
    assert!(total[0] > 100, "{total:?}");
    assert!(total[1] > 5, "{total:?}");
}

#[test]
fn fb_tbe_enc_matches_the_reference_on_rescaled_inputs() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = selected(&setup);
    let total = replay(&setup, &cases, "fb_scaled", 1, 24);
    let histogram = &total[4..];
    eprintln!(
        "fb_tbe_enc rescaled: {} records, {} silent, gain index histogram {histogram:?}",
        total[0], total[3]
    );
    assert!(total[0] > 200, "{total:?}");
    assert!(total[3] > 5, "{total:?}");
    assert!(
        histogram.iter().filter(|&&count| count > 0).count() >= 8,
        "{total:?}"
    );
}
