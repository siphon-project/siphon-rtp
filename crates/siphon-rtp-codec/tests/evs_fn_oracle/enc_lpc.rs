//! The encoder's lpc bundle against the reference: `analy_lp_AMR_WB_fx`, `adapt_lag_wind`,
//! `E_LPC_a_lsf_isf_conversion` (with `spec2isf`), `isf_enc_amr_wb_fx` (with `qisf_ns_28b_fx`,
//! `qisf_2s_36b_fx`, `qisf_2s_46b_fx`, `VQ_stage1_fx`, `sub_VQ_fx`), `weight_a_subfr_fx`,
//! `calc_residu_fx`, `find_targets_fx`, `corr_xh_fx`, `updt_tar_fx`, `Est_tilt2` and
//! `gp_clip_test_isf_fx`.
//!
//! Two oracles. `fn_enc_lpc_capture` runs the unchanged reference encoder over AMR-WB IO
//! conformance inputs and prints every call the lpc functions get, with the state-taking ones
//! (`isf_enc_amr_wb_fx`, `calc_residu_fx`) on the whole encoder state, so the Rust is proven on the
//! inputs the encoder produces. `fn_enc_lpc_fns` adds synthetic in-domain corpora for the file-local
//! functions, the branches a real AMR-WB IO run never takes and the corners of the pure functions.

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

use siphon_rtp_codec::evs::com::est_tilt::est_tilt2;
use siphon_rtp_codec::evs::com::lag_wind::adapt_lag_wind;
use siphon_rtp_codec::evs::com::lpc_tools::{e_lpc_a_lsf_isf_conversion, spec2isf};
use siphon_rtp_codec::evs::com::residu::calc_residu;
use siphon_rtp_codec::evs::com::weight_a::weight_a_subfr;
use siphon_rtp_codec::evs::enc::analy_lp::analy_lp_amr_wb;
use siphon_rtp_codec::evs::enc::corr_xh::corr_xh;
use siphon_rtp_codec::evs::enc::find_tar::find_targets;
use siphon_rtp_codec::evs::enc::gp_clip::gp_clip_test_isf;
use siphon_rtp_codec::evs::enc::init_enc::init_encoder;
use siphon_rtp_codec::evs::enc::isf_enc_amr_wb::{isf_enc_amr_wb, sub_vq, vq_stage1};
use siphon_rtp_codec::evs::enc::state::EncoderState;
use siphon_rtp_codec::evs::enc::updt_tar::{updt_tar, updt_tar_in_place};

use crate::common::{corpus_sized, mismatch, oracle_binary, parse_line, Case};
use crate::enc_init::distinct_configurations;
use crate::enc_state_dump;
use crate::evs_enc_cases::{all_cases, required, vectors_dir, EncCase};
use crate::state_case::state_after;

const CASES: usize = 3000;

const CALL_ANALY_LP: i64 = 1;
const CALL_ADAPT_LAG_WIND: i64 = 2;
const CALL_A_LSF_ISF: i64 = 3;
const CALL_ISF_ENC: i64 = 4;
const CALL_WEIGHT_A_SUBFR: i64 = 5;
const CALL_CALC_RESIDU: i64 = 6;
const CALL_FIND_TARGETS: i64 = 7;
const CALL_CORR_XH: i64 = 8;
const CALL_UPDT_TAR: i64 = 9;
const CALL_EST_TILT2: i64 = 10;

/// Frames of each conformance input the capture runs over, and how often the state-taking calls are
/// dumped whole (the rare branches are always dumped).
const FRAMES: usize = 420;
const STATE_STRIDE: usize = 30;
/// The script of the AMR-WB IO cases (some start in an EVS mode and switch to AMR-WB IO).
const AMR_WB_IO_SCRIPT: &str = "Readme_AMRWB_IO_enc.txt";
/// Inputs per distinct command line.
const INPUTS_PER_CONFIGURATION: usize = 3;

fn panic_on(message: Option<String>) {
    if let Some(message) = message {
        panic!("{message}");
    }
}

// ------------------------------------------------------------------ synthetic corpora

#[test]
fn sub_vq_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_lpc_fns", "sub_vq", CASES) else {
        return;
    };
    for case in &cases {
        let (dim, size) = (case.i16("dim"), case.i16("size"));
        let mut x = case.i16s("x");
        let mut distance = 0;
        let index = sub_vq(&mut x, &case.i16s("dico"), dim, size, &mut distance);
        panic_on(mismatch(case, "index", &index, &case.out_i16("index")));
        panic_on(mismatch(case, "x", &x, &case.out_i16s("x_out")));
        panic_on(mismatch(
            case,
            "distance",
            &distance,
            &case.out_i32("distance"),
        ));
    }
}

#[test]
fn vq_stage1_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_lpc_fns", "vq_stage1", CASES) else {
        return;
    };
    for case in &cases {
        let surv = case.i16("surv");
        let mut index = [0x5555i16; 4];
        vq_stage1(
            &case.i16s("x"),
            &case.i16s("dico"),
            case.i16("dim"),
            case.i16("size"),
            &mut index,
            surv,
        );
        let got = index[..surv as usize].to_vec();
        panic_on(mismatch(case, "index", &got, &case.out_i16s("index")));
    }
}

#[test]
fn spec2isf_matches_the_reference_with_and_without_enough_crossings() {
    let Some(cases) = corpus_sized("enc_lpc_fns", "spec2isf", CASES) else {
        return;
    };
    let mut fallbacks = 0;
    for case in &cases {
        let mut real = vec![0i16; 130];
        let mut imag = vec![0i16; 130];
        real[..129].copy_from_slice(&case.i16s("real"));
        imag[..129].copy_from_slice(&case.i16s("imag"));
        let old_lsf = case.i16s("old_lsf");
        let mut lsf = [0x2a2ai16; 16];
        spec2isf(&mut real, &mut imag, 128, &mut lsf, &old_lsf);
        fallbacks += usize::from(lsf[..] == old_lsf[..]);
        panic_on(mismatch(case, "lsf", &lsf.to_vec(), &case.out_i16s("lsf")));
        panic_on(mismatch(
            case,
            "real",
            &real[..129].to_vec(),
            &case.out_i16s("real_out"),
        ));
        panic_on(mismatch(
            case,
            "imag",
            &imag[..129].to_vec(),
            &case.out_i16s("imag_out"),
        ));
    }
    assert!(
        fallbacks > 100 && fallbacks < CASES - 100,
        "{fallbacks} of {CASES} cases took the fallback to the old ISFs"
    );
}

#[test]
fn gp_clip_test_isf_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_lpc_fns", "gp_clip", CASES) else {
        return;
    };
    for case in &cases {
        let mut mem = case.i16s("mem");
        gp_clip_test_isf(
            case.i32("rate"),
            &case.i16s("isf"),
            &mut mem,
            case.i16("opt"),
        );
        panic_on(mismatch(case, "mem", &mem, &case.out_i16s("mem_out")));
    }
}

#[test]
fn adapt_lag_wind_matches_the_reference_for_every_strength() {
    let Some(cases) = corpus_sized("enc_lpc_fns", "adapt_lag_wind", CASES) else {
        return;
    };
    for case in &cases {
        let (mut r_h, mut r_l) = (case.i16s("r_h"), case.i16s("r_l"));
        adapt_lag_wind(
            &mut r_h,
            &mut r_l,
            16,
            case.i16("top"),
            case.i16("tnc"),
            case.i32("sr"),
        );
        panic_on(mismatch(case, "r_h", &r_h, &case.out_i16s("r_h_out")));
        panic_on(mismatch(case, "r_l", &r_l, &case.out_i16s("r_l_out")));
    }
}

#[test]
fn weight_a_subfr_matches_the_reference_on_synthetic_filters() {
    let Some(cases) = corpus_sized("enc_lpc_fns", "weight_a_subfr", CASES) else {
        return;
    };
    for case in &cases {
        let a = case.i16s("a");
        let mut aw = vec![0i16; a.len()];
        weight_a_subfr(case.i16("nb"), &a, &mut aw, case.i16("gamma"), 16);
        panic_on(mismatch(case, "aw", &aw, &case.out_i16s("aw")));
    }
}

#[test]
fn corr_xh_matches_the_reference_on_synthetic_targets() {
    let Some(cases) = corpus_sized("enc_lpc_fns", "corr_xh", CASES) else {
        return;
    };
    for case in &cases {
        let mut dn = [0i16; 64];
        corr_xh(&case.i16s("x"), &mut dn, &case.i16s("h"));
        panic_on(mismatch(case, "dn", &dn.to_vec(), &case.out_i16s("dn")));
    }
}

#[test]
fn updt_tar_matches_the_reference_separately_and_in_place() {
    let Some(cases) = corpus_sized("enc_lpc_fns", "updt_tar", CASES) else {
        return;
    };
    let mut in_place = 0;
    for case in &cases {
        let x = case.i16s("x");
        let y = case.i16s("y");
        let got = if case.i16("alias") != 0 {
            let mut x2 = x.clone();
            updt_tar_in_place(&mut x2, &y, case.i16("gain"), 64);
            in_place += 1;
            x2
        } else {
            let mut x2 = vec![0i16; 64];
            updt_tar(&x, &mut x2, &y, case.i16("gain"), 64);
            x2
        };
        panic_on(mismatch(case, "x2", &got, &case.out_i16s("x2")));
    }
    assert!(
        in_place > 500 && in_place < CASES - 500,
        "{in_place} in place"
    );
}

#[test]
fn est_tilt2_matches_the_reference_on_synthetic_subframes() {
    let Some(cases) = corpus_sized("enc_lpc_fns", "est_tilt2", CASES) else {
        return;
    };
    for case in &cases {
        let mut voice_fac = 0x2a2a;
        let tilt = est_tilt2(
            &case.i16s("exc"),
            case.i16("gain_pit"),
            &case.i16s("code"),
            case.i32("gain_code"),
            &mut voice_fac,
            case.i16("q_exc"),
        );
        panic_on(mismatch(
            case,
            "voice_fac",
            &voice_fac,
            &case.out_i16("voice_fac"),
        ));
        panic_on(mismatch(case, "tilt", &tilt, &case.out_i16("tilt")));
    }
}

/// `find_targets_fx` on one case: the Rust call with the buffers rebuilt around the captured words
/// (history before `speech_at`, `i_subfr` into the residual).
fn check_find_targets(case: &Case) {
    let i_subfr = case.i16("i_subfr");
    let l_subfr = case.i16("l_subfr");
    let at = i_subfr as usize;
    // speech[i_subfr - 16 .. i_subfr) is all the reference reads of it
    let mut speech = vec![0i16; 16 + at + 16];
    speech[16 + at - 16..16 + at].copy_from_slice(&case.i16s("speech"));
    let mut res = vec![0i16; at + l_subfr as usize];
    res[at..].copy_from_slice(&case.i16s("res"));
    let mut mem_w0 = case.i16("mem_w0");
    let has_cn = case.i16("has_cn") != 0;
    let length = l_subfr as usize;
    let (mut xn, mut cn, mut h1) = (vec![0i16; length], vec![0i16; length], vec![0i16; length]);
    find_targets(
        &speech,
        16,
        &case.i16s("mem_syn"),
        i_subfr,
        &mut mem_w0,
        &case.i16s("p_aq"),
        &res,
        l_subfr,
        &case.i16s("ap"),
        case.i16("tilt_fac"),
        &mut xn,
        has_cn.then_some(&mut cn[..]),
        &mut h1,
    );
    panic_on(mismatch(
        case,
        "mem_w0",
        &mem_w0,
        &case.out_i16("mem_w0_out"),
    ));
    panic_on(mismatch(case, "xn", &xn, &case.out_i16s("xn")));
    if has_cn {
        panic_on(mismatch(case, "cn", &cn, &case.out_i16s("cn")));
    }
    panic_on(mismatch(case, "h1", &h1, &case.out_i16s("h1")));
}

#[test]
fn find_targets_matches_the_reference_including_the_impulse_response_rescale() {
    let Some(cases) = corpus_sized("enc_lpc_fns", "find_targets", CASES) else {
        return;
    };
    let mut overflowed = 0;
    let mut with_cn = 0;
    for case in &cases {
        check_find_targets(case);
        overflowed += case.out_i16("overflow") as usize;
        with_cn += case.i16("has_cn") as usize;
    }
    // the reference's `Overflow` flag after the call is set when the first pass of the impulse
    // response saturated (and the second pass ran) or when a later operator did
    assert!(overflowed > 30, "only {overflowed} cases raised Overflow");
    assert!(
        with_cn > 1000 && with_cn < CASES - 1000,
        "{with_cn} with cn"
    );
}

#[test]
fn e_lpc_a_lsf_isf_conversion_matches_the_reference_on_synthetic_filters() {
    let Some(cases) = corpus_sized("enc_lpc_fns", "a_lsf_isf", CASES) else {
        return;
    };
    let mut repeated = 0;
    for case in &cases {
        let mut lsf = [0i16; 16];
        let rep = case.i16("rep") as i8;
        e_lpc_a_lsf_isf_conversion(
            &case.i16s("lpc"),
            &mut lsf,
            &case.i16s("old_lsf"),
            case.i16("order"),
            rep,
        );
        repeated += usize::from(rep != 0);
        panic_on(mismatch(case, "lsf", &lsf.to_vec(), &case.out_i16s("lsf")));
    }
    assert!(
        cases.len() > 1200 && repeated > 300,
        "{} cases, {repeated} with lpcRep",
        cases.len()
    );
}

#[test]
fn calc_residu_matches_the_reference_including_the_dtx_hangover_smoothing() {
    let Some(cases) = corpus_sized("enc_lpc_fns", "calc_residu", CASES) else {
        return;
    };
    let (mut smoothed, mut restarted) = (0, 0);
    for case in &cases {
        let l_frame = case.i16("l_frame");
        let mut res = vec![0i16; l_frame as usize];
        let mut burst_ho_cnt = case.i16("burst_ho_cnt");
        calc_residu(
            &case.i16s("speech"),
            16,
            &mut res,
            &case.i16s("p_aq"),
            l_frame,
            case.i16("opt_dtx_on"),
            &mut burst_ho_cnt,
            case.i16("bwidth"),
            case.i16("cng_mode"),
            case.i16("hover"),
            case.i16("vad_flag_dtx"),
        );
        smoothed += usize::from(case.i16("opt_dtx_on") != 0 && case.i16("hover") != 0);
        restarted += usize::from(
            case.i16("opt_dtx_on") != 0 && case.i16("hover") == 0 && case.i16("vad_flag_dtx") != 0,
        );
        panic_on(mismatch(case, "res", &res, &case.out_i16s("res")));
        panic_on(mismatch(
            case,
            "burst_ho_cnt",
            &burst_ho_cnt,
            &case.out_i16("burst_ho_cnt_out"),
        ));
    }
    assert!(
        smoothed > 500 && restarted > 200,
        "{smoothed} smoothed, {restarted} restarted"
    );
}

// ------------------------------------------------------------------ captured encoder runs

/// The AMR-WB IO cases the capture covers: for each distinct command line a few of its inputs
/// (the first, a middle one and the last).
fn capture_cases(all: &[EncCase]) -> Vec<&EncCase> {
    let mut picked = Vec::new();
    for configuration in distinct_configurations(all)
        .into_iter()
        .filter(|case| case.script == AMR_WB_IO_SCRIPT)
    {
        let key = &configuration.args[..configuration.args.len() - 2];
        let same: Vec<&EncCase> = all
            .iter()
            .filter(|case| {
                case.script == AMR_WB_IO_SCRIPT && case.args[..case.args.len() - 2] == *key
            })
            .collect();
        let mut indices = vec![0, same.len() / 2, same.len() - 1];
        indices.dedup();
        for &index in indices.iter().take(INPUTS_PER_CONFIGURATION) {
            picked.push(same[index]);
        }
    }
    picked
}

/// Run `fn_enc_lpc_capture` over `case` and hand each printed call to `visit`.
fn run_capture(
    binary: &std::path::Path,
    root: &std::path::Path,
    case: &EncCase,
    mut visit: impl FnMut(&Case),
) {
    let mut args = case.args.clone();
    *args.last_mut().expect("output argument") = "/dev/null".to_owned();
    let mut child = Command::new(binary)
        .current_dir(root)
        .args(["run", &FRAMES.to_string(), &STATE_STRIDE.to_string()])
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("run fn_enc_lpc_capture");
    let reader = BufReader::new(child.stdout.take().expect("piped stdout"));
    for line in reader.lines() {
        let line = line.expect("ASCII capture line");
        visit(&parse_line(&line));
    }
    let status = child.wait().expect("wait for fn_enc_lpc_capture");
    assert!(status.success(), "{args:?}: capture exited with {status}");
}

/// A running encoder state as the capture's `in.` dump holds it: built for the case's configuration
/// by `init_encoder` (which proves itself in `enc_init`) and loaded with every field but the ROM
/// table pointers, which `init_encoder` sets from the configuration the case started in. A case
/// that switches mode mid-run (EVS to AMR-WB IO) has other tables selected by then; those fields
/// differ between the loaded state and the dump before the call, are not touched by any function
/// here, and are returned (as field names) to be left out of the comparison after it.
fn loaded_state(case: &EncCase, call: &Case) -> (Box<EncoderState>, Vec<String>) {
    let mut st = Box::new(EncoderState::zeroed());
    case.config.apply(&mut st);
    let _ = init_encoder(&mut st);
    enc_state_dump::load(&mut st, &call.inputs, "in.");
    let table_fields = enc_state_dump::differences(&mut st, &call.inputs, "in.")
        .into_iter()
        .map(|(key, _)| key.trim_start_matches("in.").to_owned())
        .collect();
    (st, table_fields)
}

/// The whole state after the call against the reference's, but for the table fields.
fn check_state(st: &mut EncoderState, call: &Case, table_fields: &[String]) {
    let differences: Vec<String> = enc_state_dump::differences(st, &state_after(call), "st.")
        .into_iter()
        .filter(|(key, _)| {
            !table_fields
                .iter()
                .any(|field| key.trim_start_matches("st.") == field)
        })
        .map(|(_, description)| description)
        .collect();
    assert!(
        differences.is_empty(),
        "{}: {} fields differ:\n  {}",
        short(call),
        differences.len(),
        differences
            .iter()
            .take(40)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n  ")
    );
}

fn short(call: &Case) -> String {
    call.line.chars().take(240).collect()
}

fn same<T: PartialEq + std::fmt::Debug>(call: &Case, name: &str, rust: &T, reference: &T) {
    assert!(
        rust == reference,
        "{name} differs\n  call: {}\n  rust: {rust:?}\n  ref:  {reference:?}",
        short(call)
    );
}

#[derive(Default, Debug)]
struct Counts {
    calls: [usize; 11],
    sid: usize,
    amr_wb_6k6: usize,
    amr_wb_other: usize,
    rate_switching_reset: usize,
    without_cn: usize,
    in_place_updates: usize,
    voiced_tilts: usize,
}

fn check_analy_lp(call: &Case) {
    let speech = call.i16s("speech");
    let mut ener = 0;
    let mut a = vec![0i16; 68];
    let (mut eps_h, mut eps_l) = (vec![0i16; 17], vec![0i16; 17]);
    let (mut isp_new, mut isf_new) = (vec![0i16; 16], vec![0i16; 16]);
    let mut isp_old = call.i16s("isp_old");
    let mut q_r = [0i16; 2];
    analy_lp_amr_wb(
        &speech,
        64,
        &mut ener,
        &mut a,
        &mut eps_h,
        &mut eps_l,
        &mut isp_new,
        &mut isp_old,
        &mut isf_new,
        call.i16("top"),
        call.i16("tnc"),
        call.i16("q_new"),
        &mut q_r,
    );
    same(call, "ener", &ener, &call.out_i32("ener"));
    same(call, "a", &a, &call.out_i16s("a"));
    same(call, "eps_p_h", &eps_h, &call.out_i16s("eps_p_h"));
    same(call, "eps_p_l", &eps_l, &call.out_i16s("eps_p_l"));
    same(call, "isp_new", &isp_new, &call.out_i16s("isp_new"));
    same(call, "isp_old", &isp_old, &call.out_i16s("isp_old_out"));
    same(call, "isf_new", &isf_new, &call.out_i16s("isf_new"));
    same(call, "q_r", &q_r[0], &call.out_i16("q_r"));
}

fn check_stateless_call(call: &Case, counts: &mut Counts) {
    match call.inputs["call"][0] {
        CALL_ANALY_LP => check_analy_lp(call),
        CALL_ADAPT_LAG_WIND => {
            let (mut r_h, mut r_l) = (call.i16s("r_h"), call.i16s("r_l"));
            adapt_lag_wind(
                &mut r_h,
                &mut r_l,
                call.i16("m"),
                call.i16("top"),
                call.i16("tnc"),
                call.i32("sr"),
            );
            same(call, "r_h", &r_h, &call.out_i16s("r_h_out"));
            same(call, "r_l", &r_l, &call.out_i16s("r_l_out"));
        }
        CALL_A_LSF_ISF => {
            let mut lsf = [0i16; 16];
            e_lpc_a_lsf_isf_conversion(
                &call.i16s("lpc"),
                &mut lsf,
                &call.i16s("old_lsf"),
                call.i16("order"),
                call.i16("rep") as i8,
            );
            same(call, "lsf", &lsf.to_vec(), &call.out_i16s("lsf"));
        }
        CALL_WEIGHT_A_SUBFR => {
            let a = call.i16s("a");
            let mut aw = vec![0i16; a.len()];
            weight_a_subfr(
                call.i16("nb_subfr"),
                &a,
                &mut aw,
                call.i16("gamma"),
                call.i16("order"),
            );
            same(call, "aw", &aw, &call.out_i16s("aw"));
        }
        CALL_FIND_TARGETS => {
            check_find_targets(call);
            counts.without_cn += usize::from(call.i16("has_cn") == 0);
        }
        CALL_CORR_XH => {
            let mut dn = vec![0i16; 64];
            corr_xh(&call.i16s("x"), &mut dn, &call.i16s("h"));
            same(call, "dn", &dn, &call.out_i16s("dn"));
        }
        CALL_UPDT_TAR => {
            let (x, y) = (call.i16s("x"), call.i16s("y"));
            let l = call.i16("l");
            let got = if call.i16("alias") != 0 {
                let mut x2 = x.clone();
                updt_tar_in_place(&mut x2, &y, call.i16("gain"), l);
                counts.in_place_updates += 1;
                x2
            } else {
                let mut x2 = vec![0i16; x.len()];
                updt_tar(&x, &mut x2, &y, call.i16("gain"), l);
                x2
            };
            same(call, "x2", &got, &call.out_i16s("x2"));
        }
        CALL_EST_TILT2 => {
            let mut voice_fac = 0;
            let tilt = est_tilt2(
                &call.i16s("exc"),
                call.i16("gain_pit"),
                &call.i16s("code"),
                call.i32("gain_code"),
                &mut voice_fac,
                call.i16("q_exc"),
            );
            same(call, "voice_fac", &voice_fac, &call.out_i16("voice_fac"));
            same(call, "tilt", &tilt, &call.out_i16("tilt"));
            counts.voiced_tilts += usize::from(voice_fac > 8000);
        }
        other => panic!("unknown call {other}"),
    }
}

/// `isf_enc_amr_wb_fx` on the whole state: the output vectors and every field of the state after.
fn check_isf_enc(case: &EncCase, call: &Case, counts: &mut Counts) {
    let (mut st, table_fields) = loaded_state(case, call);
    let sid = st.core_brate == 1750;
    counts.sid += usize::from(sid);
    counts.amr_wb_6k6 += usize::from(st.core_brate == 6600);
    counts.amr_wb_other += usize::from(st.core_brate >= 8850);
    counts.rate_switching_reset += usize::from(st.rate_switching_reset != 0);
    let mut isf = call.i16s("isf");
    let mut isp = call.i16s("isp");
    let mut aq = vec![0i16; 68];
    let mut stab_fac = 0;
    isf_enc_amr_wb(&mut st, &mut isf, &mut isp, &mut aq, &mut stab_fac);
    same(call, "isf", &isf, &call.out_i16s("isf_out"));
    same(call, "isp", &isp, &call.out_i16s("isp_out"));
    if !sid {
        same(call, "aq", &aq, &call.out_i16s("aq"));
        // the caller passes `&st->stab_fac_fx`
        st.stab_fac = stab_fac;
    }
    check_state(&mut st, call, &table_fields);
}

/// `calc_residu_fx` on the whole state.
fn check_calc_residu(case: &EncCase, call: &Case) {
    let (mut st, table_fields) = loaded_state(case, call);
    let l_frame = st.l_frame;
    let mut res = vec![0i16; l_frame as usize];
    calc_residu(
        &call.i16s("speech"),
        16,
        &mut res,
        &call.i16s("p_aq"),
        st.l_frame,
        st.opt_dtx_on,
        &mut st.burst_ho_cnt,
        st.bwidth,
        st.cng_mode,
        call.i16("vad_hover_flag"),
        call.i16("vad_flag_dtx"),
    );
    same(call, "res", &res, &call.out_i16s("res"));
    check_state(&mut st, call, &table_fields);
}

#[test]
fn the_calls_of_a_real_amr_wb_io_encoder_run_match_the_reference() {
    let Some(binary) = oracle_binary("enc_lpc_capture") else {
        return;
    };
    let Some(root) = vectors_dir() else {
        assert!(
            !required(),
            "SIPHON_RTP_REQUIRE_VECTORS=1 but the test sequences are missing"
        );
        return;
    };
    let all = all_cases(&root).expect("the encoder cases parse");
    let mut counts = Counts::default();
    let runs = capture_cases(&all);
    assert!(runs.len() > 40, "{} capture runs", runs.len());
    for case in &runs {
        run_capture(&binary, &root, case, |call| {
            let id = call.inputs["call"][0];
            counts.calls[id as usize] += 1;
            match id {
                CALL_ISF_ENC => check_isf_enc(case, call, &mut counts),
                CALL_CALC_RESIDU => check_calc_residu(case, call),
                _ => check_stateless_call(call, &mut counts),
            }
        });
    }
    eprintln!("{counts:?}");
    for (call, minimum) in [
        (CALL_ANALY_LP, 5000),
        (CALL_ADAPT_LAG_WIND, 5000),
        (CALL_A_LSF_ISF, 5000),
        (CALL_ISF_ENC, 100),
        (CALL_WEIGHT_A_SUBFR, 5000),
        (CALL_CALC_RESIDU, 100),
        (CALL_FIND_TARGETS, 20000),
        (CALL_CORR_XH, 20000),
        (CALL_UPDT_TAR, 40000),
        (CALL_EST_TILT2, 20000),
    ] {
        assert!(
            counts.calls[call as usize] >= minimum,
            "call {call}: {} captured, wanted {minimum}",
            counts.calls[call as usize]
        );
    }
    assert!(
        counts.sid > 10
            && counts.amr_wb_6k6 > 10
            && counts.amr_wb_other > 50
            && counts.rate_switching_reset > 0,
        "isf_enc_amr_wb branches: {counts:?}"
    );
    assert!(
        counts.in_place_updates > 1000 && counts.voiced_tilts > 1000,
        "{counts:?}"
    );
}
