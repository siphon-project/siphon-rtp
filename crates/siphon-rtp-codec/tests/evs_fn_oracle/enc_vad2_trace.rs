//! The CLDFB-domain VAD (`vad_proc.c` and the files it calls) against the reference, on what the
//! reference encoder itself feeds it.
//!
//! `fn_enc_vad2_trace` runs the unchanged reference encoder over the first frames of an encoder
//! case and prints, for every call of `vad_proc` and of the functions it calls from other source
//! files, the inputs, the whole `T_CldfbVadState` before the call and the outputs and the state
//! after it (see `reference/evs/oracle/fn/enc_vad2_trace.c`). Each line is replayed through the Rust
//! port on a state loaded with exactly those fields, and every output and every state field is
//! compared. `vad_proc` proves `UpdateState`, `comvad_hangover` and the file-local helpers through
//! their callers. A second run perturbs the inputs and the state of every call within the range
//! each holds, to reach the branches the conformance inputs do not.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::{Command, Stdio};

use siphon_rtp_codec::evs::enc::comvad_decision::comvad_decision;
use siphon_rtp_codec::evs::enc::energy::{background_update, est_energy};
use siphon_rtp_codec::evs::enc::frame_spec_dif_cor_rate::frame_spec_dif_cor_rate;
use siphon_rtp_codec::evs::enc::ltd_stable::ltd_stable;
use siphon_rtp_codec::evs::enc::snr_calc::{
    calc_lf_snr, calc_lt_snr, calc_snr_flux, construct_snr_thresh, snr_calc,
};
use siphon_rtp_codec::evs::enc::spec_center::spec_center;
use siphon_rtp_codec::evs::enc::spec_flatness::spec_flatness;
use siphon_rtp_codec::evs::enc::state::TCldfbVadState;
use siphon_rtp_codec::evs::enc::subband_fft::{subband_fft, CldfbSlots};
use siphon_rtp_codec::evs::enc::update_decision::{bg_music_decision, update_decision};
use siphon_rtp_codec::evs::enc::vad_proc::vad_proc;

use crate::common::{oracle_binary, parse_line, Case};
use crate::evs_enc_cases::{all_cases, required, vectors_dir, EncCase};

/// Frames of each case that are traced.
const FRAMES: u32 = 400;

/// A state field as the oracle names it.
enum Field<'a> {
    I16(&'a mut [i16]),
    I32(&'a mut [i32]),
}

impl Field<'_> {
    fn values(&self) -> Vec<i64> {
        match self {
            Field::I16(x) => x.iter().map(|&v| i64::from(v)).collect(),
            Field::I32(x) => x.iter().map(|&v| i64::from(v)).collect(),
        }
    }

    fn set(&mut self, values: &[i64]) {
        match self {
            Field::I16(x) => {
                assert_eq!(x.len(), values.len());
                for (slot, &v) in x.iter_mut().zip(values) {
                    *slot = v as i16;
                }
            }
            Field::I32(x) => {
                assert_eq!(x.len(), values.len());
                for (slot, &v) in x.iter_mut().zip(values) {
                    *slot = v as i32;
                }
            }
        }
    }
}

/// Every field of `T_CldfbVadState` under its C name.
fn state_fields(st: &mut TCldfbVadState) -> Vec<(&'static str, Field<'_>)> {
    use std::slice::from_mut;
    vec![
        ("bw_index", Field::I16(from_mut(&mut st.bw_index))),
        ("sp_center", Field::I16(&mut st.sp_center[..])),
        ("ltd_stable_rate", Field::I16(&mut st.ltd_stable_rate[..])),
        ("sfm", Field::I16(&mut st.sfm[..])),
        ("f_tonality_rate", Field::I16(&mut st.f_tonality_rate[..])),
        ("pre_spec_low_dif", Field::I16(&mut st.pre_spec_low_dif[..])),
        ("frames_power_32", Field::I32(&mut st.frames_power_32[..])),
        ("frame_sb_energy", Field::I32(&mut st.frame_sb_energy[..])),
        ("t_bg_energy", Field::I32(from_mut(&mut st.t_bg_energy))),
        (
            "t_bg_energy_sum.s16Exp",
            Field::I16(from_mut(&mut st.t_bg_energy_sum.s16_exp)),
        ),
        (
            "t_bg_energy_sum.s32Mantissa",
            Field::I32(from_mut(&mut st.t_bg_energy_sum.s32_mantissa)),
        ),
        (
            "tbg_energy_count",
            Field::I16(from_mut(&mut st.tbg_energy_count)),
        ),
        (
            "bg_update_count",
            Field::I16(from_mut(&mut st.bg_update_count)),
        ),
        (
            "frame_energy_smooth",
            Field::I32(from_mut(&mut st.frame_energy_smooth)),
        ),
        ("smooth_spec_amp", Field::I32(&mut st.smooth_spec_amp[..])),
        ("pre_snr", Field::I32(&mut st.pre_snr[..])),
        ("sb_bg_energy", Field::I32(&mut st.sb_bg_energy[..])),
        (
            "continuous_noise_num",
            Field::I16(from_mut(&mut st.continuous_noise_num)),
        ),
        (
            "continuous_speech_num",
            Field::I16(from_mut(&mut st.continuous_speech_num)),
        ),
        (
            "continuous_speech_num2",
            Field::I16(from_mut(&mut st.continuous_speech_num2)),
        ),
        (
            "fg_energy_est_start",
            Field::I32(from_mut(&mut st.fg_energy_est_start)),
        ),
        ("speech_flag", Field::I16(from_mut(&mut st.speech_flag))),
        (
            "lt_noise_sp_center_diff_counter",
            Field::I32(from_mut(&mut st.lt_noise_sp_center_diff_counter)),
        ),
        ("fg_energy", Field::I32(from_mut(&mut st.fg_energy))),
        ("bg_energy", Field::I32(from_mut(&mut st.bg_energy))),
        (
            "lt_bg_highf_eng",
            Field::I32(from_mut(&mut st.lt_bg_highf_eng)),
        ),
        (
            "lt_noise_sp_center_diff_sum",
            Field::I32(from_mut(&mut st.lt_noise_sp_center_diff_sum)),
        ),
        ("lt_snr_org", Field::I32(from_mut(&mut st.lt_snr_org))),
        ("l_speech_snr", Field::I32(from_mut(&mut st.l_speech_snr))),
        ("l_silence_snr", Field::I32(from_mut(&mut st.l_silence_snr))),
        (
            "l_speech_snr_count",
            Field::I32(from_mut(&mut st.l_speech_snr_count)),
        ),
        (
            "l_silence_snr_count",
            Field::I32(from_mut(&mut st.l_silence_snr_count)),
        ),
        ("lf_snr_smooth", Field::I32(from_mut(&mut st.lf_snr_smooth))),
        ("frameloop", Field::I16(from_mut(&mut st.frameloop))),
        (
            "lt_noise_sp_center0",
            Field::I16(from_mut(&mut st.lt_noise_sp_center0)),
        ),
        (
            "lt_noise_sp_center3",
            Field::I16(from_mut(&mut st.lt_noise_sp_center3)),
        ),
        (
            "music_background_rate",
            Field::I16(from_mut(&mut st.music_background_rate)),
        ),
        (
            "tonality_rate3",
            Field::I16(from_mut(&mut st.tonality_rate3)),
        ),
        (
            "bg_energy_count",
            Field::I16(from_mut(&mut st.bg_energy_count)),
        ),
        (
            "fg_energy_count",
            Field::I16(from_mut(&mut st.fg_energy_count)),
        ),
        (
            "Q_frames_power_32",
            Field::I16(from_mut(&mut st.q_frames_power_32)),
        ),
        (
            "scale_spec_low_dif",
            Field::I16(from_mut(&mut st.scale_spec_low_dif)),
        ),
        (
            "sb_bg_energy_scale",
            Field::I16(from_mut(&mut st.sb_bg_energy_scale)),
        ),
        (
            "frame_sb_energy_scale",
            Field::I16(from_mut(&mut st.frame_sb_energy_scale)),
        ),
        (
            "scale_t_bg_energy",
            Field::I16(from_mut(&mut st.scale_t_bg_energy)),
        ),
        (
            "frame_energy_smooth_scale",
            Field::I16(from_mut(&mut st.frame_energy_smooth_scale)),
        ),
        (
            "bg_energy_scale",
            Field::I16(from_mut(&mut st.bg_energy_scale)),
        ),
        (
            "fg_energy_scale",
            Field::I16(from_mut(&mut st.fg_energy_scale)),
        ),
        (
            "updateNumWithSnr",
            Field::I16(from_mut(&mut st.update_num_with_snr)),
        ),
        ("update_count", Field::I16(from_mut(&mut st.update_count))),
        ("warm_hang_num", Field::I16(from_mut(&mut st.warm_hang_num))),
        (
            "vad_flag_for_bk_update",
            Field::I16(from_mut(&mut st.vad_flag_for_bk_update)),
        ),
    ]
}

/// The state the call line recorded on one side of the arrow.
fn load_state(side: &BTreeMap<String, Vec<i64>>) -> TCldfbVadState {
    let mut st = TCldfbVadState::zeroed();
    for (name, mut field) in state_fields(&mut st) {
        let values = side
            .get(&format!("st.{name}"))
            .unwrap_or_else(|| panic!("no st.{name}"));
        field.set(values);
    }
    st
}

/// The differences between `st` and the state the reference printed.
fn state_differences(st: &mut TCldfbVadState, outputs: &BTreeMap<String, Vec<i64>>) -> Vec<String> {
    let mut differences = Vec::new();
    for (name, field) in state_fields(st) {
        let reference = &outputs[&format!("st.{name}")];
        if field.values() != *reference {
            differences.push(format!(
                "st.{name}: rust {:?}, reference {reference:?}",
                field.values()
            ));
        }
    }
    differences
}

fn compare(differences: &mut Vec<String>, case: &Case, name: &str, rust: &[i64]) {
    let reference = &case.outputs[name];
    if rust != reference.as_slice() {
        differences.push(format!("{name}: rust {rust:?}, reference {reference:?}"));
    }
}

fn slots(case: &Case, real: &str, imag: &str) -> (CldfbSlots, CldfbSlots) {
    let mut real_slots: CldfbSlots = [[0; 60]; 16];
    let mut imag_slots: CldfbSlots = [[0; 60]; 16];
    for slot in 0..16 {
        real_slots[slot][..10].copy_from_slice(&case.i32s(&format!("arg.{real}{slot}")));
        imag_slots[slot][..10].copy_from_slice(&case.i32s(&format!("arg.{imag}{slot}")));
    }
    (real_slots, imag_slots)
}

fn i64s<T: Copy + Into<i64>>(values: &[T]) -> Vec<i64> {
    values.iter().map(|&v| v.into()).collect()
}

/// Replay one traced call: the differences against the reference (empty: identical).
#[allow(clippy::too_many_lines)]
fn replay(name: &str, case: &Case) -> Vec<String> {
    let mut differences = Vec::new();
    match name {
        "est_energy" => {
            let mut frame_sb_energy = [0i32; 12];
            let (mut e2, mut hb, mut e1) = (0, 0, 0);
            let (mut sb_q, mut e2_q, mut hb_q, mut e1_q, mut scale) = (0, 0, 0, 0, 0);
            est_energy(
                &case.i32s("arg.ener_buffer"),
                case.i16("arg.ener_buffer_exp"),
                &mut frame_sb_energy,
                &mut e2,
                &mut hb,
                &mut e1,
                &mut sb_q,
                &mut e2_q,
                &mut hb_q,
                &mut e1_q,
                &mut scale,
                case.i32("arg.bandwidth"),
            );
            compare(
                &mut differences,
                case,
                "arg.frame_sb_energy",
                &i64s(&frame_sb_energy),
            );
            compare(
                &mut differences,
                case,
                "arg.frame_energy2",
                &[i64::from(e2)],
            );
            compare(&mut differences, case, "arg.hb_power", &[i64::from(hb)]);
            compare(&mut differences, case, "arg.frame_energy", &[i64::from(e1)]);
            compare(&mut differences, case, "arg.sb_power_q", &[i64::from(sb_q)]);
            compare(
                &mut differences,
                case,
                "arg.frame_energy2_q",
                &[i64::from(e2_q)],
            );
            compare(&mut differences, case, "arg.hb_power_q", &[i64::from(hb_q)]);
            compare(
                &mut differences,
                case,
                "arg.frame_energy_q",
                &[i64::from(e1_q)],
            );
            compare(
                &mut differences,
                case,
                "arg.frame_sb_energy_scale",
                &[i64::from(scale)],
            );
        }
        "subband_fft" => {
            let (real, imag) = slots(case, "sr", "si");
            let mut spec_amp = [0i32; 120];
            subband_fft(
                &real,
                &imag,
                &mut spec_amp,
                case.i32("arg.offset"),
                case.i16("arg.fft_oq"),
            );
            compare(
                &mut differences,
                case,
                "arg.spec_amp",
                &i64s(&spec_amp[..80]),
            );
        }
        "frame_spec_dif_cor_rate" => {
            let mut st = load_state(&case.inputs);
            let mut spec_amp = [0i32; 120];
            spec_amp[..64].copy_from_slice(&case.i32s("arg.spec_amp"));
            frame_spec_dif_cor_rate(&mut st, &spec_amp, case.i16("arg.sacle"));
            differences.extend(state_differences(&mut st, &case.outputs));
        }
        "spec_center" => {
            let mut sb_power = [0i32; 60];
            sb_power[..24].copy_from_slice(&case.i32s("arg.sb_power"));
            let mut sp_center = case.i16s("arg.sp_center");
            spec_center(
                &sb_power,
                &mut sp_center,
                case.i32("arg.bandwith"),
                case.i16("arg.q_sb_p"),
            );
            compare(&mut differences, case, "arg.sp_center", &i64s(&sp_center));
        }
        "ltd_stable" => {
            let mut st = load_state(&case.inputs);
            ltd_stable(
                &mut st,
                case.i32("arg.frame_energy"),
                case.i16("arg.frameloop"),
                case.i16("arg.q_frames_power"),
            );
            differences.extend(state_differences(&mut st, &case.outputs));
        }
        "spec_flatness" => {
            let mut spec_amp = [0i32; 120];
            spec_amp[..65].copy_from_slice(&case.i32s("arg.spec_amp"));
            let mut smooth = case.i32s("arg.smooth_spec_amp");
            let mut s_sfm = case.i16s("arg.s_sfm");
            spec_flatness(&spec_amp, &mut smooth, &mut s_sfm);
            compare(
                &mut differences,
                case,
                "arg.smooth_spec_amp",
                &i64s(&smooth),
            );
            compare(&mut differences, case, "arg.s_sfm", &i64s(&s_sfm));
        }
        "bg_music_decision" => {
            let mut st = load_state(&case.inputs);
            let flag = bg_music_decision(
                &mut st,
                case.i32("arg.frame_energy"),
                case.i16("arg.frame_energy_q"),
            );
            differences.extend(state_differences(&mut st, &case.outputs));
            compare(
                &mut differences,
                case,
                "arg.music_backgound_f",
                &[i64::from(flag)],
            );
        }
        "snr_calc" => {
            let mut st = load_state(&case.inputs);
            let (mut snr, mut tsnr) = (0, 0);
            snr_calc(
                &st,
                case.i16("arg.sacle_sbpower"),
                &mut snr,
                &mut tsnr,
                case.i32("arg.frame_energy"),
                case.i32("arg.bandwith"),
            );
            differences.extend(state_differences(&mut st, &case.outputs));
            compare(&mut differences, case, "arg.snr", &[i64::from(snr)]);
            compare(&mut differences, case, "arg.tsnr", &[i64::from(tsnr)]);
        }
        "calc_snr_flux" => {
            let mut pre_snr = case.i32s("arg.pre_snr");
            let mut flux = 0;
            calc_snr_flux(case.i32("arg.tsnr"), &mut pre_snr, &mut flux);
            compare(&mut differences, case, "arg.pre_snr", &i64s(&pre_snr));
            compare(&mut differences, case, "arg.snr_flux", &[i64::from(flux)]);
        }
        "calc_lt_snr" => {
            let mut st = load_state(&case.inputs);
            let (mut lt_snr_org, mut lt_snr) = (0, 0);
            calc_lt_snr(
                &mut st,
                &mut lt_snr_org,
                &mut lt_snr,
                case.i32("arg.fg_energy"),
                case.i16("arg.fg_energy_count"),
                case.i32("arg.bg_energy"),
                case.i16("arg.bg_energy_count"),
                case.i16("arg.bw_index"),
                case.i16("arg.lt_noise_sp_center0"),
            );
            differences.extend(state_differences(&mut st, &case.outputs));
            compare(
                &mut differences,
                case,
                "arg.lt_snr_org",
                &[i64::from(lt_snr_org)],
            );
            compare(&mut differences, case, "arg.lt_snr", &[i64::from(lt_snr)]);
        }
        "calc_lf_snr" => {
            let mut lf_snr_smooth = case.i32("arg.lf_snr_smooth");
            let mut lf_snr = 0;
            calc_lf_snr(
                &mut lf_snr_smooth,
                &mut lf_snr,
                case.i32("arg.l_speech_snr"),
                case.i32("arg.l_speech_snr_count"),
                case.i32("arg.l_silence_snr"),
                case.i32("arg.l_silence_snr_count"),
                case.i16("arg.fg_energy_count"),
                case.i16("arg.bg_energy_count"),
                case.i16("arg.bw_index"),
            );
            compare(
                &mut differences,
                case,
                "arg.lf_snr_smooth",
                &[i64::from(lf_snr_smooth)],
            );
            compare(&mut differences, case, "arg.lf_snr", &[i64::from(lf_snr)]);
        }
        "construct_snr_thresh" => {
            let result = construct_snr_thresh(
                &case.i16s("arg.sp_center"),
                case.i32("arg.snr_flux"),
                case.i32("arg.lt_snr"),
                case.i32("arg.l_snr"),
                case.i32("arg.continuous_speech_num"),
                case.i16("arg.continuous_noise_num"),
                case.i32("arg.fg_energy_est_start"),
                case.i16("arg.bw_index"),
            );
            compare(&mut differences, case, "ret", &[i64::from(result)]);
        }
        "comvad_decision" => {
            let mut st = load_state(&case.inputs);
            let mut addition = 0;
            let flag = comvad_decision(
                &mut st,
                case.i32("arg.l_snr"),
                case.i32("arg.lt_snr_org"),
                case.i32("arg.lt_snr"),
                case.i32("arg.snr_flux"),
                case.i32("arg.snr"),
                case.i32("arg.tsnr"),
                case.i32("arg.frame_energy"),
                case.i16("arg.music_backgound_f"),
                case.i16("arg.frame_energy_q"),
                &mut addition,
                case.i16("arg.vada_flag"),
            );
            differences.extend(state_differences(&mut st, &case.outputs));
            compare(
                &mut differences,
                case,
                "arg.cldfb_addition",
                &[i64::from(addition)],
            );
            compare(&mut differences, case, "ret", &[i64::from(flag)]);
        }
        "update_decision" => {
            let mut st = load_state(&case.inputs);
            let flag = update_decision(
                &mut st,
                case.i32("arg.frame_energy"),
                case.i32("arg.hb_power"),
                case.i16("arg.frameloop"),
                case.i16("arg.bw"),
                case.i16("arg.frame_energy_q"),
                case.i16("arg.hb_power_q"),
                case.i32("arg.snr"),
                case.i32("arg.tsnr"),
                case.i16("arg.vad_flag"),
                case.i16("arg.music_backgound_f"),
            );
            differences.extend(state_differences(&mut st, &case.outputs));
            compare(&mut differences, case, "ret", &[i64::from(flag)]);
        }
        "background_update" => {
            let mut st = load_state(&case.inputs);
            background_update(
                &mut st,
                case.i16("arg.scale"),
                case.i32("arg.frame_energy"),
                case.i32("arg.update_flag"),
                case.i16("arg.music_backgound_f"),
                case.i32("arg.snr"),
            );
            differences.extend(state_differences(&mut st, &case.outputs));
        }
        "vad_proc" => {
            let mut st = load_state(&case.inputs);
            let (real, imag) = slots(case, "real", "imag");
            let mut ener_buffer = [0i32; 60];
            ener_buffer.copy_from_slice(&case.i32s("arg.ener_buffer"));
            let mut addition = 0;
            let flag = vad_proc(
                &mut st,
                &real,
                &imag,
                case.i16("arg.ri_buffer_exp"),
                &mut addition,
                &ener_buffer,
                case.i16("arg.ener_buffer_exp"),
                case.i16("arg.num_bands"),
                case.i16("arg.vada_flag"),
            );
            differences.extend(state_differences(&mut st, &case.outputs));
            compare(
                &mut differences,
                case,
                "arg.cldfb_addition",
                &[i64::from(addition)],
            );
            compare(&mut differences, case, "ret", &[i64::from(flag)]);
        }
        other => panic!("unknown traced function {other}"),
    }
    differences
}

/// One case per distinct input signal and configuration the VAD depends on.
fn selected(cases: &[EncCase]) -> Vec<&EncCase> {
    let mut seen = BTreeSet::new();
    cases
        .iter()
        .filter(|case| {
            let c = &case.config;
            seen.insert((
                c.input_fs,
                c.max_bwidth,
                c.opt_dtx_on,
                c.opt_sc_vbr,
                c.opt_amr_wb,
                c.codec_mode,
                case.input.clone(),
            ))
        })
        .collect()
}

fn run_trace(binary: &Path, root: &Path, case: &EncCase, fuzz: Option<u64>, trace: &Path) {
    let mut args = case.args.clone();
    *args.last_mut().expect("output argument") = "/dev/null".to_owned();
    let mut command = Command::new(binary);
    if let Some(seed) = fuzz {
        command.env("VAD2_TRACE_FUZZ", seed.to_string());
    }
    let status = command
        .current_dir(root)
        .args(["run", &trace.display().to_string(), &FRAMES.to_string()])
        .args(&args)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("run fn_enc_vad2_trace");
    assert!(
        status.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&status.stderr)
    );
}

/// Trace every selected case and replay every call: returns the calls per function.
fn replay_cases(
    cases: &[&EncCase],
    binary: &Path,
    root: &Path,
    label: &str,
    fuzz: Option<u64>,
) -> BTreeMap<String, usize> {
    let trace =
        std::env::temp_dir().join(format!("enc_vad2_trace_{label}_{}.txt", std::process::id()));
    let mut counts = BTreeMap::new();
    for case in cases {
        run_trace(binary, root, case, fuzz, &trace);
        let text = std::fs::read_to_string(&trace).expect("trace file");
        for line in text.lines() {
            let (name, call) = line
                .strip_prefix("fn=")
                .and_then(|rest| rest.split_once(' '))
                .expect("fn= prefix");
            let parsed = parse_line(call);
            let differences = replay(name, &parsed);
            if !differences.is_empty() {
                if let Some(dump) = std::env::var_os("SIPHON_RTP_TRACE_FAILURE") {
                    let _ = std::fs::write(dump, line);
                }
            }
            assert!(
                differences.is_empty(),
                "{name} on {:?}: {} differences:\n  {}",
                &case.args[..case.args.len() - 1],
                differences.len(),
                differences
                    .iter()
                    .take(12)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("\n  "),
            );
            *counts.entry(name.to_owned()).or_insert(0) += 1;
        }
    }
    let _ = std::fs::remove_file(&trace);
    eprintln!(
        "{label}: {} cases, calls per function {counts:?}",
        cases.len()
    );
    counts
}

const FUNCTIONS: [&str; 16] = [
    "est_energy",
    "subband_fft",
    "frame_spec_dif_cor_rate",
    "spec_center",
    "ltd_stable",
    "spec_flatness",
    "bg_music_decision",
    "snr_calc",
    "calc_snr_flux",
    "calc_lt_snr",
    "calc_lf_snr",
    "construct_snr_thresh",
    "comvad_decision",
    "update_decision",
    "background_update",
    "vad_proc",
];

fn evs_cases() -> Option<(std::path::PathBuf, std::path::PathBuf, Vec<EncCase>)> {
    let binary = oracle_binary("enc_vad2_trace")?;
    let Some(root) = vectors_dir() else {
        assert!(
            !required(),
            "SIPHON_RTP_REQUIRE_VECTORS=1 but the test sequences are missing"
        );
        return None;
    };
    let all = all_cases(&root).expect("cases");
    Some((binary, root, all))
}

#[test]
fn vad_proc_matches_the_reference_on_the_evs_vectors() {
    let Some((binary, root, all)) = evs_cases() else {
        return;
    };
    let evs: Vec<EncCase> = all
        .into_iter()
        .filter(|case| !case.config.opt_amr_wb)
        .collect();
    let chosen = selected(&evs);
    let counts = replay_cases(&chosen, &binary, &root, "evs", None);
    for function in FUNCTIONS {
        assert!(
            counts.get(function).copied().unwrap_or(0) >= 1000,
            "{function}: {counts:?}"
        );
    }
}

/// The AMR-WB IO core has no CLDFB analysis: `vad_proc` is never called for it.
#[test]
fn amr_wb_io_never_reaches_vad_proc() {
    let Some((binary, root, all)) = evs_cases() else {
        return;
    };
    let amr_wb: Vec<EncCase> = all
        .into_iter()
        .filter(|case| case.config.opt_amr_wb)
        .collect();
    let chosen = selected(&amr_wb);
    let counts = replay_cases(&chosen[..1], &binary, &root, "amr_wb_io", None);
    assert!(counts.is_empty(), "{counts:?}");
}

/// The same replay with the inputs and the state of every call randomly replaced by values from
/// the range the field holds (see the harness): reaches the branches the conformance inputs do
/// not (music background, the SWB and NB hangovers, the divide-by-zero guards, the warm-up).
#[test]
fn vad_proc_matches_the_reference_on_perturbed_states() {
    let Some((binary, root, all)) = evs_cases() else {
        return;
    };
    let chosen = selected(&all);
    let picked: Vec<&EncCase> = chosen.iter().copied().step_by(3).collect();
    let mut calls = BTreeMap::<String, usize>::new();
    for (index, case) in picked.iter().enumerate() {
        for round in 0..2u64 {
            let seed = 7000 + 2 * index as u64 + round;
            for (function, count) in replay_cases(&[case], &binary, &root, "fuzz", Some(seed)) {
                *calls.entry(function).or_insert(0) += count;
            }
        }
    }
    for function in FUNCTIONS {
        assert!(
            calls.get(function).copied().unwrap_or(0) >= 3000,
            "{function}: {calls:?}"
        );
    }
}
