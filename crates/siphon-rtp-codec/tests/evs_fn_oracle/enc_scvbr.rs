//! The SC-VBR coders against the reference encoder running on the 5.9 kbit/s conformance inputs
//! (`fn_enc_scvbr_capture`, link-time wraps around the reference's own calls, so every input and
//! every state is what the encoder really produces): `set_ppp_mode_fx`, `nelp_encoder_fx` (and
//! `quantize_uvg_fx`, `generate_nelp_excitation_fx` and the filters below it), `encod_nelp_fx`,
//! `ppp_quarter_encoder_fx` (and `DTFS_quant_cw_fx`, `erb_diff_fx`, the prototype analysis below
//! it), `ppp_voiced_encoder_fx` and `encod_ppp_fx` (and the open- and closed-loop bump-up decisions
//! of the voiced encoder).
//!
//! Each record holds the whole encoder state before (`in.`) and after (`st.`) the call and every
//! buffer and prototype the function reads and writes; the Rust state is loaded from the first, the
//! call replayed, and the whole state and the buffers compared with the second
//! (`enc_state_dump.rs`).

use std::path::PathBuf;

use siphon_rtp_codec::evs::cnst::{MAXLAG_WI, PIT_MAX};
use siphon_rtp_codec::evs::com::wi::{dtfs_new, DtfsStructure};
use siphon_rtp_codec::evs::enc::enc_nelp::encod_nelp;
use siphon_rtp_codec::evs::enc::enc_ppp::encod_ppp;
use siphon_rtp_codec::evs::enc::nelp_enc::nelp_encoder;
use siphon_rtp_codec::evs::enc::ppp_enc::{ppp_quarter_encoder, set_ppp_mode};
use siphon_rtp_codec::evs::enc::voiced_enc::ppp_voiced_encoder;

use crate::common::{oracle_binary, Case};
use crate::enc_acelp_modes::{
    capture, check, check_state, context, par_map, state_before, Tally, BWE_HIST, EXC_HIST,
    SPEECH_HIST,
};
use crate::evs_enc_cases::{all_cases, required, vectors_dir, EncCase};

const LAG_MAX: usize = MAXLAG_WI as usize;
const TAB: usize = PIT_MAX as usize * 4 + 1;

struct Setup {
    binary: PathBuf,
    root: PathBuf,
    cases: Vec<EncCase>,
}

fn setup() -> Option<Setup> {
    let binary = oracle_binary("enc_scvbr_capture")?;
    let Some(root) = vectors_dir() else {
        assert!(
            !required(),
            "SIPHON_RTP_REQUIRE_VECTORS=1 but the test sequences are missing"
        );
        return None;
    };
    let all = all_cases(&root).expect("the 818 encoder cases parse");
    let cases: Vec<EncCase> = all
        .into_iter()
        .filter(|case| case.config.opt_sc_vbr)
        .collect();
    assert_eq!(cases.len(), 6);
    Some(Setup {
        binary,
        root,
        cases,
    })
}

/// The capture mode of `function`: the encoder's own calls, or the calls on pseudo-randomly mutated
/// states and arguments (see `enc_scvbr_capture.c`).
fn mode(function: &str, mutate: bool) -> String {
    if mutate {
        format!("{function}_mut")
    } else {
        function.to_owned()
    }
}

fn selected(setup: &Setup) -> Vec<&EncCase> {
    setup.cases.iter().collect()
}

fn dtfs_from(a: &[i16], b: &[i16], s: &[i16]) -> DtfsStructure {
    let mut x = dtfs_new();
    x.a.copy_from_slice(&a[..LAG_MAX]);
    x.b.copy_from_slice(&b[..LAG_MAX]);
    x.lag = s[0];
    x.nh = s[1];
    x.nh_4khz = s[2];
    x.upper_cut_off_freq_of_interest = s[3];
    x.upper_cut_off_freq = s[4];
    x.fs = s[5];
    x.q = s[6];
    x
}

fn input_dtfs(case: &Case, prefix: &str) -> DtfsStructure {
    dtfs_from(
        &case.i16s(&format!("{prefix}_a")),
        &case.i16s(&format!("{prefix}_b")),
        &case.i16s(&format!("{prefix}_s")),
    )
}

fn check_dtfs(case: &Case, prefix: &str, rust: &DtfsStructure) {
    let reference = dtfs_from(
        &case.out_i16s(&format!("{prefix}_a")),
        &case.out_i16s(&format!("{prefix}_b")),
        &case.out_i16s(&format!("{prefix}_s")),
    );
    check(case, prefix, rust, &reference);
}

fn run_set_ppp_mode_matches_the_reference_on_the_whole_state(mutate: bool) {
    let Some(setup) = setup() else {
        return;
    };
    let cases = selected(&setup);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(
            &setup.binary,
            &setup.root,
            &mode("ppp_mode", mutate),
            1,
            150,
            case,
        )
        .iter()
        .enumerate()
        {
            let mut st = state_before(case, record);
            let mut coder_type = record.i16("coder_type");
            let mut vad_flag = record.i16("vad_flag");
            set_ppp_mode(
                &mut st,
                &mut coder_type,
                record.i16("noisy_ho"),
                record.i16("clean_ho"),
                record.i16("nb_ho"),
                record.i16("local_vad"),
                record.i16("local_vad_he"),
                &mut vad_flag,
                &record.i16s("t_op"),
                record.i16("sp_aud_decision1"),
            );
            check(
                record,
                "coder_type",
                &coder_type,
                &record.out_i16("coder_type"),
            );
            check(record, "vad_flag", &vad_flag, &record.out_i16("vad_flag"));
            check_state(&mut st, record, &context(case, index));
            tally.add(0, 1);
            tally.add(1, usize::from(st.ppp_mode == 1));
            tally.add(2, usize::from(record.i16("vad_flag") != vad_flag));
            tally.add(3, usize::from(record.i16("coder_type") != coder_type));
            tally.add(4, usize::from(st.core_brate == 7200 && st.ppp_mode == 0));
            tally.add(5, usize::from(st.avoid_hq_vbr_nb == 1));
        }
        tally
    });
    let total = Tally::sum(results);
    eprintln!(
        "set_ppp_mode (mutate {mutate}): {} records, {} PPP, {} vad flags forced, {} coder types changed, {} PPP refused, {} HQ avoided",
        total[0], total[1], total[2], total[3], total[4], total[5]
    );
    assert!(
        total[0] > 500 && total[1] > 20 && total[3] > 20,
        "{total:?}"
    );
}

fn run_nelp_encoder_matches_the_reference_on_the_whole_state(mutate: bool) {
    let Some(setup) = setup() else {
        return;
    };
    let cases = selected(&setup);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(
            &setup.binary,
            &setup.root,
            &mode("nelp", mutate),
            1,
            120,
            case,
        )
        .iter()
        .enumerate()
        {
            let mut st = state_before(case, record);
            let mut exc = vec![0_i16; 256];
            let mut q_in = record.i16("q_in");
            nelp_encoder(
                &mut st,
                &record.i16s("in"),
                &mut exc,
                &mut q_in,
                record.i16("reduce_gains"),
            );
            check(record, "exc", &exc, &record.out_i16s("exc"));
            check(record, "q_in", &q_in, &record.out_i16("q_in"));
            check_state(&mut st, record, &context(case, index));
            tally.add(0, 1);
            tally.add(1, usize::from(st.bwidth == 0));
            tally.add(2, usize::from(st.bwidth != 0));
            tally.add(3, usize::from(record.i16("reduce_gains") == 1));
            tally.add(4, usize::from(st.last_nelp_mode == 1));
            // the filter selection of the wide band frames (written as IND_NELP_FID)
            tally.add(5, usize::from(st.bwidth != 0 && q_in != record.i16("q_in")));
        }
        tally
    });
    let total = Tally::sum(results);
    eprintln!(
        "nelp_encoder (mutate {mutate}): {} records, {} NB, {} WB, {} with reduced gains, {} after a NELP frame",
        total[0], total[1], total[2], total[3], total[4]
    );
    assert!(
        total[1] > 50 && total[2] > 50 && total[3] > 5 && total[4] > 50,
        "{total:?}"
    );
}

fn run_encod_nelp_matches_the_reference_on_the_whole_state(mutate: bool) {
    let Some(setup) = setup() else {
        return;
    };
    let cases = selected(&setup);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(
            &setup.binary,
            &setup.root,
            &mode("encod_nelp", mutate),
            1,
            120,
            case,
        )
        .iter()
        .enumerate()
        {
            let mut st = state_before(case, record);
            let speech = record.i16s("speech");
            let mut res = record.i16s("res");
            let mut syn = vec![0_i16; 256];
            let mut exc = record.i16s("exc");
            let mut exc2 = vec![0_i16; 256];
            let mut bwe_exc = record.i16s("bwe_exc");
            let mut pitch_buf = [0_i16; 5];
            let mut voice_factors = [0_i16; 5];
            let mut tmp_noise = -1;
            encod_nelp(
                &mut st,
                &speech,
                SPEECH_HIST,
                &record.i16s("aw"),
                &record.i16s("aq"),
                &mut res,
                &mut syn,
                &mut tmp_noise,
                &mut exc,
                EXC_HIST,
                &mut exc2,
                &mut pitch_buf,
                &mut voice_factors,
                &mut bwe_exc,
                BWE_HIST,
                record.i16("q_new"),
                record.i16("shift"),
            );
            check(record, "res", &res, &record.out_i16s("res"));
            check(record, "syn", &syn, &record.out_i16s("syn"));
            check(record, "exc", &exc, &record.out_i16s("exc"));
            check(record, "exc2", &exc2, &record.out_i16s("exc2"));
            check(record, "bwe_exc", &bwe_exc, &record.out_i16s("bwe_exc"));
            check(
                record,
                "pitch_buf",
                &pitch_buf[..4].to_vec(),
                &record.out_i16s("pitch_buf"),
            );
            check(
                record,
                "voice_factors",
                &voice_factors.to_vec(),
                &record.out_i16s("voice_factors"),
            );
            check(
                record,
                "tmp_noise",
                &tmp_noise,
                &record.out_i16("tmp_noise"),
            );
            check_state(&mut st, record, &context(case, index));
            tally.add(0, 1);
            tally.add(1, usize::from(st.bwidth == 0));
            tally.add(2, usize::from(st.input_fs >= 16000 && st.bwidth == 0));
        }
        tally
    });
    let total = Tally::sum(results);
    eprintln!(
        "encod_nelp (mutate {mutate}): {} records, {} NB, {} NB from 16 kHz input (low-pass filtered)",
        total[0], total[1], total[2]
    );
    assert!(total[0] > 300 && total[1] > 50, "{total:?}");
}

fn run_ppp_quarter_encoder_matches_the_reference_on_the_whole_state(mutate: bool) {
    let Some(setup) = setup() else {
        return;
    };
    let cases = selected(&setup);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(
            &setup.binary,
            &setup.root,
            &mode("quarter", mutate),
            1,
            150,
            case,
        )
        .iter()
        .enumerate()
        {
            assert_eq!(record.i16("is_state_gains"), 1);
            let mut st = state_before(case, record);
            let mut curr_q = input_dtfs(record, "curr_q");
            let mut target = input_dtfs(record, "target");
            let (mut s, mut c) = (vec![0_i16; TAB], vec![0_i16; TAB]);
            let (mut last_l, mut last_h, mut lasterb) =
                (st.last_lgain_e, st.last_hgain_e, st.lasterb_e);
            let flag = ppp_quarter_encoder(
                &mut curr_q,
                &mut target,
                record.i16("prev_lag"),
                input_dtfs(record, "curr_nq"),
                &record.i16s("lpc"),
                &mut last_l,
                &mut last_h,
                &mut lasterb,
                input_dtfs(record, "prev_cw"),
                &mut s,
                &mut c,
                &mut st,
            );
            st.last_lgain_e = last_l;
            st.last_hgain_e = last_h;
            st.lasterb_e = lasterb;
            check(record, "flag", &flag, &record.out_i16("flag"));
            check_dtfs(record, "curr_q", &curr_q);
            check_dtfs(record, "target", &target);
            let n = 4 * curr_q.lag as usize;
            check(record, "s", &s[..n].to_vec(), &record.out_i16s("s"));
            check(record, "c", &c[..n].to_vec(), &record.out_i16s("c"));
            check_state(&mut st, record, &context(case, index));
            tally.add(0, 1);
            tally.add(1, usize::from(flag == 0));
            tally.add(2, usize::from(curr_q.upper_cut_off_freq > 4000));
        }
        tally
    });
    let total = Tally::sum(results);
    eprintln!(
        "ppp_quarter_encoder (mutate {mutate}): {} records, {} refused (alignment or amplitude), {} wide band",
        total[0], total[1], total[2]
    );
    assert!(total[0] > 100 && total[2] > 10, "{total:?}");
}

fn run_ppp_voiced_encoder_matches_the_reference_on_the_whole_state(mutate: bool) {
    let Some(setup) = setup() else {
        return;
    };
    let cases = selected(&setup);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(
            &setup.binary,
            &setup.root,
            &mode("voiced", mutate),
            1,
            400,
            case,
        )
        .iter()
        .enumerate()
        {
            let mut st = state_before(case, record);
            let mut out = vec![0_i16; 256];
            let mut pitch = [0_i16; 4];
            ppp_voiced_encoder(
                &mut st,
                &record.i16s("in"),
                &mut out,
                record.i16("delay"),
                &record.i16s("lpc1"),
                &record.i16s("lpc2"),
                &record.i16s("exc"),
                EXC_HIST,
                &mut pitch,
                record.i16("vadsnr"),
                record.i16("qres"),
            );
            check(record, "bump_up", &st.bump_up, &record.out_i16("bump_up"));
            if st.bump_up == 0 {
                check(record, "out", &out, &record.out_i16s("out"));
                check(record, "pitch", &pitch.to_vec(), &record.out_i16s("pitch"));
            }
            check_state(&mut st, record, &context(case, index));
            tally.add(0, 1);
            tally.add(1, usize::from(st.bump_up == 1));
            tally.add(2, usize::from(st.bump_up == 0));
            tally.add(3, usize::from(record.i16s("in").iter().all(|&s| s == 0)));
        }
        tally
    });
    let total = Tally::sum(results);
    eprintln!(
        "ppp_voiced_encoder (mutate {mutate}): {} records, {} bumped up, {} coded",
        total[0], total[1], total[2]
    );
    assert!(total[1] > 20 && total[2] > 20, "{total:?}");
}

fn run_encod_ppp_matches_the_reference_on_the_whole_state(mutate: bool) {
    let Some(setup) = setup() else {
        return;
    };
    let cases = selected(&setup);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(
            &setup.binary,
            &setup.root,
            &mode("encod_ppp", mutate),
            1,
            400,
            case,
        )
        .iter()
        .enumerate()
        {
            let mut st = state_before(case, record);
            let speech = record.i16s("speech");
            let mut syn = vec![0_i16; 256];
            let mut exc = record.i16s("exc");
            let mut exc2 = vec![0_i16; 256];
            let mut bwe_exc = record.i16s("bwe_exc");
            let mut pitch_buf = [0_i16; 5];
            let mut voice_factors = [0_i16; 5];
            let mut coder_type = record.i16("coder_type");
            encod_ppp(
                &mut st,
                &speech,
                SPEECH_HIST,
                &record.i16s("aw"),
                &record.i16s("aq"),
                &mut coder_type,
                record.i16("sharp"),
                &record.i16s("t_op"),
                &record.i16s("voicing"),
                &record.i16s("res"),
                &mut syn,
                &mut exc,
                EXC_HIST,
                &mut exc2,
                &mut pitch_buf,
                &mut voice_factors,
                &mut bwe_exc,
                BWE_HIST,
                record.i16("q_new"),
                record.i16("shift"),
            )
            .expect("encod_ppp");
            check(record, "bump_up", &st.bump_up, &record.out_i16("bump_up"));
            check(
                record,
                "coder_type",
                &coder_type,
                &record.out_i16("coder_type"),
            );
            if st.bump_up == 0 {
                check(record, "res", &record.i16s("res"), &record.out_i16s("res"));
                check(record, "syn", &syn, &record.out_i16s("syn"));
                check(record, "exc", &exc, &record.out_i16s("exc"));
                check(record, "exc2", &exc2, &record.out_i16s("exc2"));
                check(record, "bwe_exc", &bwe_exc, &record.out_i16s("bwe_exc"));
                check(
                    record,
                    "pitch_buf",
                    &pitch_buf[..4].to_vec(),
                    &record.out_i16s("pitch_buf"),
                );
                check(
                    record,
                    "voice_factors",
                    &voice_factors.to_vec(),
                    &record.out_i16s("voice_factors"),
                );
            }
            check_state(&mut st, record, &context(case, index));
            tally.add(0, 1);
            tally.add(1, usize::from(st.bump_up == 1));
            tally.add(2, usize::from(st.bump_up == 0));
            tally.add(3, usize::from(st.bump_up == 1 && coder_type == 2));
        }
        tally
    });
    let total = Tally::sum(results);
    eprintln!(
        "encod_ppp (mutate {mutate}): {} records, {} bumped up (rate back to 7.2 kbit/s), {} coded, {} bumped to VOICED",
        total[0], total[1], total[2], total[3]
    );
    assert!(total[1] > 20 && total[2] > 20, "{total:?}");
}

#[test]
fn set_ppp_mode_matches_the_reference_on_the_whole_state() {
    run_set_ppp_mode_matches_the_reference_on_the_whole_state(false);
}

#[test]
fn set_ppp_mode_matches_the_reference_on_mutated_states() {
    run_set_ppp_mode_matches_the_reference_on_the_whole_state(true);
}

#[test]
fn nelp_encoder_matches_the_reference_on_the_whole_state() {
    run_nelp_encoder_matches_the_reference_on_the_whole_state(false);
}

#[test]
fn nelp_encoder_matches_the_reference_on_mutated_states() {
    run_nelp_encoder_matches_the_reference_on_the_whole_state(true);
}

#[test]
fn encod_nelp_matches_the_reference_on_the_whole_state() {
    run_encod_nelp_matches_the_reference_on_the_whole_state(false);
}

#[test]
fn encod_nelp_matches_the_reference_on_mutated_states() {
    run_encod_nelp_matches_the_reference_on_the_whole_state(true);
}

#[test]
fn ppp_quarter_encoder_matches_the_reference_on_the_whole_state() {
    run_ppp_quarter_encoder_matches_the_reference_on_the_whole_state(false);
}

#[test]
fn ppp_voiced_encoder_matches_the_reference_on_the_whole_state() {
    run_ppp_voiced_encoder_matches_the_reference_on_the_whole_state(false);
}

#[test]
fn ppp_voiced_encoder_matches_the_reference_on_mutated_states() {
    run_ppp_voiced_encoder_matches_the_reference_on_the_whole_state(true);
}

#[test]
fn encod_ppp_matches_the_reference_on_the_whole_state() {
    run_encod_ppp_matches_the_reference_on_the_whole_state(false);
}

#[test]
fn encod_ppp_matches_the_reference_on_mutated_states() {
    run_encod_ppp_matches_the_reference_on_the_whole_state(true);
}
