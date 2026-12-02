//! `lib_enc/lsf_enc_fx.c` (`lsf_enc_fx` with `lsfq_CNG_fx`, `qlsf_Mode_Select_fx`, `lsf_end_enc_fx`,
//! `first_VQstages`, `vq_lvq_lsf_enc`, `lsf_mid_enc_fx`, `FFT_Mid_Interpol_16k_fx`), `qlpc_stoch.c`
//! (`Unified_weighting_fx`), `FEC_lsf_estim_enc_fx`, `gp_clip_test_lsf_fx` and the tail of
//! `lsf_enc_fx` (`int_lsp4_fx`, `lsf_stab_fx`) against `fn_enc_lsf_capture`.
//!
//! The oracle runs the unchanged reference encoder over the conformance inputs (every distinct EVS
//! command line) and prints every wanted call of `lsf_enc_fx` on the WHOLE encoder state (`in.`),
//! then the outputs and the fields the call changed (`st.`). SID frames, the first ACELP frames
//! after an HQ frame, calls that force the safety-net quantiser and calls after a rate switch are
//! always printed; every seventeenth quantisation is run with the rate-switching flag raised. On
//! the same inputs it also runs `lsf_end_enc_fx` in its MODE2 form (indices returned in arrays),
//! with copies of the quantiser memories, which no frame of this encoder reaches otherwise.

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

use siphon_rtp_codec::evs::enc::init_enc::init_encoder;
use siphon_rtp_codec::evs::enc::lsf_enc::{
    lsf_enc, lsf_end_enc, LsfQuantizerMemory, Mode2Output, MODE2_PARAMETERS,
};
use siphon_rtp_codec::evs::enc::state::EncoderState;

use crate::common::{oracle_binary, parse_line, Case};
use crate::enc_init::distinct_configurations;
use crate::enc_state_dump;
use crate::evs_enc_cases::{all_cases, required, vectors_dir, EncCase};
use crate::state_case::state_after;

/// Frames of each conformance input the capture runs over, and how often a quantisation is
/// printed (the rare ones are always printed).
const FRAMES: usize = 140;
const STATE_STRIDE: usize = 7;
/// The script of the EVS primary mode cases.
const EVS_SCRIPT: &str = "Readme_EVS_enc.txt";
/// Inputs per distinct command line.
const INPUTS_PER_CONFIGURATION: usize = 2;

const SID_2K40: i32 = 2400;
const VOICED: i16 = 2;
const GENERIC: i16 = 3;
const L_FRAME16K: i16 = 320;

/// The EVS cases the capture covers: for each distinct command line a few of its inputs (the
/// first and the last).
fn capture_cases(all: &[EncCase]) -> Vec<&EncCase> {
    let mut picked = Vec::new();
    for configuration in distinct_configurations(all)
        .into_iter()
        .filter(|case| case.script == EVS_SCRIPT)
    {
        let key = &configuration.args[..configuration.args.len() - 2];
        let same: Vec<&EncCase> = all
            .iter()
            .filter(|case| case.script == EVS_SCRIPT && case.args[..case.args.len() - 2] == *key)
            .collect();
        let mut indices = vec![0, same.len() - 1];
        indices.dedup();
        for &index in indices.iter().take(INPUTS_PER_CONFIGURATION) {
            picked.push(same[index]);
        }
    }
    picked
}

/// Run `fn_enc_lsf_capture` over `case` and hand each printed call to `visit`.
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
        .expect("run fn_enc_lsf_capture");
    let reader = BufReader::new(child.stdout.take().expect("piped stdout"));
    for line in reader.lines() {
        let line = line.expect("ASCII capture line");
        visit(&parse_line(&line));
    }
    let status = child.wait().expect("wait for fn_enc_lsf_capture");
    assert!(status.success(), "{args:?}: capture exited with {status}");
}

/// A running encoder state as the capture's `in.` dump holds it, built for the case's configuration
/// by `init_encoder` and loaded with every field but the ROM table pointers (see `enc_lpc.rs`).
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
    calls: usize,
    sid: usize,
    voiced_16k: usize,
    generic_16k: usize,
    narrow_band: usize,
    l_frame_16k: usize,
    unvoiced: usize,
    forced_safety_net: usize,
    rate_switching_reset: usize,
    after_hq: usize,
    ppp_or_nelp: usize,
    mode2_experiments: usize,
    mode2_safety_net: usize,
    mode2_predictive: usize,
    mode2_voiced_16k: usize,
    mode2_forced: usize,
    with_mid_frame: usize,
}

/// The MODE2 form of `lsf_end_enc_fx` on the state as it was before the call.
fn check_mode2_experiment(st: &mut EncoderState, call: &Case, counts: &mut Counts) {
    counts.mode2_experiments += 1;
    let coder_type = call.i16("m2_coder_type");
    let int_fs = if call.i16("l_frame") == 256 {
        12800
    } else {
        16000
    };
    let q_ener = call.i16("q_new") + 7 - 2;
    let (mut mem_ar, mut mem_ma) = (st.mem_ar, st.mem_ma);
    let (mut streaklimit, mut pstreaklen) = (st.streaklimit, st.pstreaklen);
    let mut qlsf = [0i16; 16];
    let mut lpc_param = [0i16; MODE2_PARAMETERS];
    let mut bits_param_lpc = [0i16; MODE2_PARAMETERS];
    let mut no_indices = 0i16;
    let bin_e = st.bin_e;
    let (bwidth, core_brate, coder_type_raw) = (st.bwidth, st.core_brate, st.coder_type_raw);
    lsf_end_enc(
        st,
        &call.i16s("m2_lsf"),
        &mut qlsf,
        &mut LsfQuantizerMemory {
            mem_ar: &mut mem_ar,
            mem_ma: &mut mem_ma,
            streaklimit: &mut streaklimit,
            pstreaklen: &mut pstreaklen,
        },
        call.i16("m2_bits_in"),
        coder_type,
        bwidth,
        &bin_e,
        q_ener,
        int_fs,
        core_brate,
        call.i16("m2_force"),
        0,
        Some(Mode2Output {
            lpc_param: &mut lpc_param,
            no_indices: &mut no_indices,
            bits_param_lpc: &mut bits_param_lpc,
        }),
        coder_type_raw,
    );
    same(call, "m2_qlsf", &qlsf.to_vec(), &call.out_i16s("m2_qlsf"));
    same(
        call,
        "m2_lpc_param",
        &lpc_param.to_vec(),
        &call.out_i16s("m2_lpc_param"),
    );
    same(
        call,
        "m2_no_indices",
        &no_indices,
        &call.out_i16("m2_no_indices"),
    );
    same(
        call,
        "m2_bits",
        &bits_param_lpc.to_vec(),
        &call.out_i16s("m2_bits"),
    );
    same(
        call,
        "m2_mem_ar",
        &mem_ar.to_vec(),
        &call.out_i16s("m2_mem_ar"),
    );
    same(
        call,
        "m2_mem_ma",
        &mem_ma.to_vec(),
        &call.out_i16s("m2_mem_ma"),
    );
    same(
        call,
        "m2_streaklimit",
        &streaklimit,
        &call.out_i16("m2_streaklimit"),
    );
    same(
        call,
        "m2_pstreaklen",
        &pstreaklen,
        &call.out_i16("m2_pstreaklen"),
    );
    // which quantiser the experiment ran (the first index of the predictive-capable modes is the
    // safety-net flag; BC-TCVQ writes ten indices)
    if no_indices == 10 {
        counts.mode2_voiced_16k += 1;
    } else if lpc_param[0] == 1 {
        counts.mode2_safety_net += 1;
    } else {
        counts.mode2_predictive += 1;
    }
    counts.mode2_forced += usize::from(call.i16("m2_force") != 0);
}

fn check_call(case: &EncCase, call: &Case, counts: &mut Counts) {
    let (mut st, table_fields) = loaded_state(case, call);
    counts.calls += 1;
    let (l_frame, coder_type) = (call.i16("l_frame"), call.i16("coder_type"));
    let has_mid = call.i16("has_mid") != 0;
    counts.sid += usize::from(st.core_brate == SID_2K40);
    // VOICED at 16 kHz reaches the quantiser as GENERIC with the raw coder type VOICED
    counts.voiced_16k +=
        usize::from(coder_type == GENERIC && l_frame == L_FRAME16K && st.coder_type_raw == VOICED);
    counts.generic_16k +=
        usize::from(coder_type == GENERIC && l_frame == L_FRAME16K && st.coder_type_raw != VOICED);
    counts.narrow_band += usize::from(st.bwidth == 0);
    counts.l_frame_16k += usize::from(l_frame == L_FRAME16K);
    counts.unvoiced += usize::from(coder_type == 1);
    counts.forced_safety_net +=
        usize::from(call.i16("nb_acelp_frames") < 3 || st.next_force_safety_net == 1);
    counts.rate_switching_reset += usize::from(st.rate_switching_reset != 0);
    counts.after_hq += usize::from(st.last_core == 3 && st.core == 0);
    counts.ppp_or_nelp += usize::from(st.ppp_mode != 0 || st.nelp_mode != 0);
    counts.with_mid_frame += usize::from(has_mid);

    if call.i16("experiment") != 0 {
        check_mode2_experiment(&mut st, call, counts);
    }

    let mut lsf_new = [0i16; 16];
    let mut lsp_new: [i16; 16] = call.i16s("lsp_new").try_into().expect("16 LSPs");
    let mut lsp_mid: Vec<i16> = if has_mid {
        call.i16s("lsp_mid")
    } else {
        Vec::new()
    };
    let mut aq = if has_mid {
        vec![0i16; (l_frame as usize / 64) * 17]
    } else {
        Vec::new()
    };
    lsf_enc(
        &mut st,
        l_frame,
        coder_type,
        &mut lsf_new,
        &mut lsp_new,
        &mut lsp_mid,
        &mut aq,
        call.i16("nb_acelp_frames"),
        call.i16("q_new"),
    );
    same(
        call,
        "lsf_new",
        &lsf_new.to_vec(),
        &call.out_i16s("lsf_new_out"),
    );
    same(
        call,
        "lsp_new",
        &lsp_new.to_vec(),
        &call.out_i16s("lsp_new_out"),
    );
    if has_mid {
        same(call, "lsp_mid", &lsp_mid, &call.out_i16s("lsp_mid_out"));
    }
    if call.outputs.contains_key("aq") {
        same(call, "aq", &aq, &call.out_i16s("aq"));
    }
    check_state(&mut st, call, &table_fields);
}

#[test]
fn lsf_enc_on_a_real_evs_encoder_run_matches_the_reference() {
    let Some(binary) = oracle_binary("enc_lsf_capture") else {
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
    assert!(runs.len() > 60, "{} capture runs", runs.len());
    // the runs are independent: spread them over the machine's threads
    let results: std::sync::Mutex<Vec<Counts>> = std::sync::Mutex::new(Vec::new());
    let next = std::sync::atomic::AtomicUsize::new(0);
    std::thread::scope(|scope| {
        for _ in 0..std::thread::available_parallelism().map_or(2, |n| n.get().min(6)) {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let Some(case) = runs.get(index) else {
                    break;
                };
                let mut local = Counts::default();
                run_capture(&binary, &root, case, |call| {
                    check_call(case, call, &mut local);
                });
                results.lock().expect("results").push(local);
            });
        }
    });
    for local in results.into_inner().expect("results") {
        counts.calls += local.calls;
        counts.sid += local.sid;
        counts.voiced_16k += local.voiced_16k;
        counts.generic_16k += local.generic_16k;
        counts.narrow_band += local.narrow_band;
        counts.l_frame_16k += local.l_frame_16k;
        counts.unvoiced += local.unvoiced;
        counts.forced_safety_net += local.forced_safety_net;
        counts.rate_switching_reset += local.rate_switching_reset;
        counts.after_hq += local.after_hq;
        counts.ppp_or_nelp += local.ppp_or_nelp;
        counts.mode2_experiments += local.mode2_experiments;
        counts.mode2_safety_net += local.mode2_safety_net;
        counts.mode2_predictive += local.mode2_predictive;
        counts.mode2_voiced_16k += local.mode2_voiced_16k;
        counts.mode2_forced += local.mode2_forced;
        counts.with_mid_frame += local.with_mid_frame;
    }
    eprintln!("{counts:?}");
    assert!(counts.calls > 1000, "{counts:?}");
    assert!(
        counts.sid > 20
            && counts.voiced_16k > 20
            && counts.generic_16k > 20
            && counts.narrow_band > 100
            && counts.unvoiced > 20
            && counts.forced_safety_net > 50
            && counts.rate_switching_reset > 20
            && counts.ppp_or_nelp > 20
            && counts.with_mid_frame > 500,
        "branches not covered: {counts:?}"
    );
    assert!(
        counts.mode2_experiments > 500
            && counts.mode2_safety_net > 50
            && counts.mode2_predictive > 50
            && counts.mode2_voiced_16k > 5
            && counts.mode2_forced > 50,
        "MODE2 branches not covered: {counts:?}"
    );
}
