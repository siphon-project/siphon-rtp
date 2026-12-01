//! The calls the reference encoder makes to the pitch bundle on real input, replayed through the
//! Rust port (`fn_enc_pitch_capture`, `reference/evs/oracle/fn/enc_pitch_capture.c`).
//!
//! The driver runs the unchanged `encoder.c` over the AMR-WB IO conformance vectors of phases W1 to
//! W4a (every fixed rate with and without DTX, and the rate switching schedule) and prints the
//! inputs and outputs of `pitch_ol_fx`, `find_wsp`, `correlation_shift_fx`, the `Scale_*`
//! functions, `Preemph_scaled`, `pit_encode_fx`, `lp_filt_exc_enc_fx` and the gain of pitch
//! clipping. Each line goes through the same `replay_*` as the synthetic corpus of `enc_pitch.rs`.
//! `pitch_fr4_fx`, `norm_corr_fx`, `pit_Q_enc_fx`, `abs_pit_enc_fx`, `delta_pit_enc_fx`,
//! `corr_xy1_fx`, `conv_fx`, `Interpol_4`, `updt_tar_fx`, `weight_a_subfr_fx` and the statics of
//! `pitch_ol.c` are called from inside their own files (or only by those callers), so they are held
//! through `pit_encode_fx`, `lp_filt_exc_enc_fx`, `find_wsp` and `pitch_ol_fx` here and by the
//! synthetic corpus.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

use crate::common::{oracle_binary, parse_line};
use crate::enc_init::distinct_configurations;
use crate::enc_pitch::{
    replay_correlation_shift, replay_find_wsp, replay_gp_clip, replay_gp_clip_test_gain_pit,
    replay_gp_clip_test_isf, replay_lp_filt_exc_enc, replay_pit_encode, replay_pitch_ol,
    replay_preemph_scaled, replay_scale_mem_enc, replay_scale_mem_pre_proc, replay_scale_wsp,
};
use crate::evs_enc_cases::{all_cases, required, vectors_dir, EncCase};

/// Frames per run: 3 seconds of speech.
const FRAMES: usize = 150;

/// The function each `call=` number of the driver stands for (`CALL_*` in the C).
const NAMES: [&str; 13] = [
    "",
    "pitch_ol",
    "find_wsp",
    "correlation_shift",
    "scale_wsp",
    "preemph_scaled",
    "scale_mem_pre_proc",
    "scale_mem_enc",
    "pit_encode",
    "gp_clip",
    "gp_clip_test_isf",
    "gp_clip_test_gain_pit",
    "lp_filt_exc_enc",
];

/// The AMR-WB IO cases of phases W1 to W4a: the first and the last input of every distinct
/// command line (rate or switching schedule, with and without DTX).
fn selected_cases(cases: &[EncCase]) -> Vec<&EncCase> {
    let io_cases: Vec<&EncCase> = cases
        .iter()
        .filter(|case| {
            case.config.opt_amr_wb
                && case.input.contains("amrwb")
                && !case.args.iter().any(|arg| arg.contains("evs"))
        })
        .collect();
    let owned: Vec<EncCase> = io_cases.iter().map(|case| (*case).clone()).collect();
    let first = distinct_configurations(&owned);
    let last_owned: Vec<EncCase> = owned.iter().rev().cloned().collect();
    let last = distinct_configurations(&last_owned);
    let keys: Vec<(String, String)> = first
        .iter()
        .chain(last.iter())
        .map(|case| (case.args.join(" "), case.input.clone()))
        .collect();
    io_cases
        .into_iter()
        .filter(|case| keys.contains(&(case.args.join(" "), case.input.clone())))
        .collect()
}

#[test]
fn the_reference_encoders_pitch_calls_replay_bit_exactly() {
    let Some(binary) = oracle_binary("enc_pitch_capture") else {
        return;
    };
    let Some(root) = vectors_dir() else {
        assert!(
            !required(),
            "SIPHON_RTP_REQUIRE_VECTORS=1 but the test sequences are missing"
        );
        return;
    };
    let cases = all_cases(&root).expect("the 818 encoder cases parse");
    let selected = selected_cases(&cases);
    assert!(
        selected.len() >= 18,
        "{} AMR-WB IO runs selected",
        selected.len()
    );

    let mut seen: BTreeMap<&str, usize> = BTreeMap::new();
    let (mut voiced_frames, mut clipped, mut low_pass) = (0, 0, 0);
    for case in selected {
        let mut args = case.args.clone();
        *args.last_mut().expect("output argument") = "/dev/null".to_owned();
        let mut child = Command::new(&binary)
            .current_dir(&root)
            .args(["run", &FRAMES.to_string()])
            .args(&args)
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("run fn_enc_pitch_capture");
        let lines = BufReader::new(child.stdout.take().expect("piped stdout")).lines();
        for line in lines {
            let line = line.expect("ASCII capture line");
            if !line.starts_with(" call=") {
                continue;
            }
            let call = parse_line(&line);
            let id = call.inputs["call"][0] as usize;
            let name = NAMES[id];
            *seen.entry(name).or_default() += 1;
            match name {
                "pitch_ol" => voiced_frames += i32::from(replay_pitch_ol(&call) > 20000),
                "find_wsp" => replay_find_wsp(&call),
                "correlation_shift" => replay_correlation_shift(&call),
                "scale_wsp" => replay_scale_wsp(&call),
                "preemph_scaled" => replay_preemph_scaled(&call),
                "scale_mem_pre_proc" => replay_scale_mem_pre_proc(&call),
                "scale_mem_enc" => replay_scale_mem_enc(&call),
                "pit_encode" => replay_pit_encode(&call),
                "gp_clip" => clipped += i32::from(replay_gp_clip(&call)),
                "gp_clip_test_isf" => replay_gp_clip_test_isf(&call),
                "gp_clip_test_gain_pit" => replay_gp_clip_test_gain_pit(&call),
                "lp_filt_exc_enc" => low_pass += i32::from(replay_lp_filt_exc_enc(&call, 8).0 == 0),
                other => panic!("unknown call {other}: {line}"),
            }
        }
        let status = child.wait().expect("driver exit status");
        assert!(status.success(), "fn_enc_pitch_capture {args:?}: {status}");
    }
    for name in &NAMES[1..] {
        assert!(
            seen.get(name).copied().unwrap_or(0) > 100,
            "too few {name} calls: {seen:?}"
        );
    }
    assert!(
        voiced_frames > 100 && clipped > 20 && low_pass > 100,
        "voiced {voiced_frames}, clipped {clipped}, low-pass {low_pass}; calls {seen:?}"
    );
    eprintln!("replayed {seen:?}");
}
