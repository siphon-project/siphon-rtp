//! The encoder's signal classification (the classif bundle) against the reference, on what the
//! reference encoder itself feeds it: `analysisCldfbEncoder_fx`, `resetFdCngEnc`,
//! `perform_noise_estimation_enc`, `calcLoEnvCheckCorrHiLo_Fix`, `RunTransientDetection`,
//! `GetTCXAvgTemporalFlatnessMeasure`, `SetTCXModeInfo`, `detect_transient_fx`, `analy_lp_fx`,
//! `StableHighPitchDetect_fx`, `pitch_ol2_fx`, `find_tilt_fx`, `find_uv_fx`, `signal_clas_fx`,
//! `speech_music_classif_fx`, `wb_pre_proc_fx`, `stat_noise_uv_enc_fx`, `update_average_rate_fx`,
//! `core_coder_mode_switch`, `tecEnc_TBE_fx` and `set_TEC_TFA_code_fx` (the file-local helpers are
//! proven through these callers).
//!
//! `fn_enc_classif_trace` runs the unchanged reference encoder over the first frames of an
//! encoder case and prints, for every recorded call, its inputs and the whole encoder state before
//! it, then its outputs and the whole state after it. Each line is replayed through the Rust port on
//! a state loaded with the "before" dump, and every output and the whole state after the call is
//! compared with the reference's: a field the Rust port changes that the reference does not (or the
//! other way round) is a difference too.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::{Command, Stdio};

use siphon_rtp_codec::evs::com::cldfb::{analysis_cldfb_encoder, CLDFB_ROW};
use siphon_rtp_codec::evs::com::tec_com::{
    calc_lo_env_check_corr_hi_lo, set_tec_tfa_code, tec_enc_tbe,
};
use siphon_rtp_codec::evs::dec::state::CldfbScaleFactor;
use siphon_rtp_codec::evs::enc::analy_lp::analy_lp;
use siphon_rtp_codec::evs::enc::core_enc_switch::core_coder_mode_switch;
use siphon_rtp_codec::evs::enc::detect_transient::detect_transient;
use siphon_rtp_codec::evs::enc::fd_cng_enc::{perform_noise_estimation_enc, reset_fd_cng_enc};
use siphon_rtp_codec::evs::enc::find_tilt::find_tilt;
use siphon_rtp_codec::evs::enc::find_uv::find_uv;
use siphon_rtp_codec::evs::enc::init_enc::init_encoder;
use siphon_rtp_codec::evs::enc::pitch_ol2::{pitch_ol2, stable_high_pitch_detect};
use siphon_rtp_codec::evs::enc::sig_clas::signal_clas;
use siphon_rtp_codec::evs::enc::speech_music_classif::speech_music_classif;
use siphon_rtp_codec::evs::enc::stat_noise_uv_enc::stat_noise_uv_enc;
use siphon_rtp_codec::evs::enc::state::EncoderState;
use siphon_rtp_codec::evs::enc::swb_pre_proc::wb_pre_proc;
use siphon_rtp_codec::evs::enc::transient_detection::{
    get_tcx_avg_temporal_flatness_measure, run_transient_detection, set_tcx_mode_info,
};
use siphon_rtp_codec::evs::enc::vbr_average_rate::update_average_rate;

use crate::common::{oracle_binary, parse_line, Case};
use crate::enc_state_dump;
use crate::evs_enc_cases::{all_cases, required, vectors_dir, EncCase};

/// Frames of each case that are traced.
const FRAMES: u32 = 60;

fn widen16(x: &[i16]) -> Vec<i64> {
    x.iter().map(|&v| i64::from(v)).collect()
}

fn widen32(x: &[i32]) -> Vec<i64> {
    x.iter().map(|&v| i64::from(v)).collect()
}

/// An output named `key` against the Rust value.
fn compare(differences: &mut Vec<String>, case: &Case, key: &str, rust: &[i64]) {
    let reference = case
        .outputs
        .get(key)
        .unwrap_or_else(|| panic!("no {key} in {}", &case.line[..case.line.len().min(200)]));
    if rust != reference.as_slice() {
        let first = rust
            .iter()
            .zip(reference)
            .position(|(a, b)| a != b)
            .unwrap_or(rust.len().min(reference.len()));
        differences.push(format!(
            "{key}: first difference at [{first}] (len rust {} ref {}): rust {:?} ref {:?}",
            rust.len(),
            reference.len(),
            rust.get(first),
            reference.get(first)
        ));
    }
}

fn compare_scalar(differences: &mut Vec<String>, case: &Case, key: &str, rust: i64) {
    compare(differences, case, key, &[rust]);
}

thread_local! {
    /// The fields (without prefix) of the loaded state that stay different from the dump it was
    /// loaded from: the pointers into ROM tables (printed by their first entries) cannot be set
    /// from a dump, so they keep the table of the configuration the state was initialised with.
    static NOT_LOADABLE: std::cell::RefCell<BTreeSet<String>> = const { std::cell::RefCell::new(BTreeSet::new()) };
}

/// The state of the case before the call: configured and initialised as the reference does, then
/// every field overwritten with the dump.
fn state_before(config: &EncCase, case: &Case) -> Box<EncoderState> {
    let mut st = Box::new(EncoderState::zeroed());
    config.config.apply(&mut st);
    let _ = init_encoder(&mut st);
    enc_state_dump::load(&mut st, &case.inputs, "in.");
    let not_loadable = enc_state_dump::differences(&mut st, &case.inputs, "in.")
        .into_iter()
        .filter_map(|(key, _)| key.strip_prefix("in.").map(str::to_owned))
        .collect();
    NOT_LOADABLE.with(|set| *set.borrow_mut() = not_loadable);
    st
}

/// The whole state after the call against the reference's. A field the load could not restore and
/// the reference left as it was is not a difference of the function.
fn compare_state(differences: &mut Vec<String>, st: &mut EncoderState, case: &Case) {
    let skipped = NOT_LOADABLE.with(|set| set.borrow().clone());
    for (key, description) in enc_state_dump::differences(st, &case.outputs, "st.")
        .into_iter()
        .filter(|(key, _)| {
            let name = key.strip_prefix("st.").unwrap_or(key);
            !(skipped.contains(name)
                && case.inputs.get(&format!("in.{name}")) == case.outputs.get(key))
        })
        .take(8)
    {
        let _ = key;
        differences.push(description);
    }
}

/// Replay one traced call; returns the differences.
#[allow(clippy::too_many_lines)]
fn replay(name: &str, config: &EncCase, case: &Case) -> Vec<String> {
    let mut differences = Vec::new();
    match name {
        "analysisCldfbEncoder_fx" => {
            let mut st = state_before(config, case);
            let channels = st.cldfb_ana_fx.as_deref().map_or(0, |b| b.no_channels) as usize;
            let time_in = case.i16s("time_in");
            let scale_in = case.i16s("scale");
            let mut scale = CldfbScaleFactor {
                lb_scale: scale_in[0],
                lb_scale16: scale_in[1],
                ov_lb_scale: scale_in[2],
                hb_scale: scale_in[3],
                ov_hb_scale: scale_in[4],
            };
            let mut real = [[0i32; CLDFB_ROW]; 16];
            let mut imag = [[0i32; CLDFB_ROW]; 16];
            let mut real16 = [[0i16; CLDFB_ROW]; 16];
            let mut imag16 = [[0i16; CLDFB_ROW]; 16];
            let mut ener = [0i32; CLDFB_ROW];
            let mut ener_exp = case.i16("exp");
            analysis_cldfb_encoder(
                &mut st,
                &time_in,
                &mut real,
                &mut imag,
                &mut real16,
                &mut imag16,
                &mut ener,
                &mut ener_exp,
                &mut scale,
            );
            for i in 0..16 {
                compare(
                    &mut differences,
                    case,
                    &format!("real{i}"),
                    &widen32(&real[i][..channels]),
                );
                compare(
                    &mut differences,
                    case,
                    &format!("imag{i}"),
                    &widen32(&imag[i][..channels]),
                );
                compare(
                    &mut differences,
                    case,
                    &format!("real16_{i}"),
                    &widen16(&real16[i][..channels]),
                );
                compare(
                    &mut differences,
                    case,
                    &format!("imag16_{i}"),
                    &widen16(&imag16[i][..channels]),
                );
            }
            compare(&mut differences, case, "ener", &widen32(&ener[..channels]));
            compare_scalar(&mut differences, case, "exp", i64::from(ener_exp));
            compare(
                &mut differences,
                case,
                "scale",
                &widen16(&[
                    scale.lb_scale,
                    scale.lb_scale16,
                    scale.ov_lb_scale,
                    scale.hb_scale,
                    scale.ov_hb_scale,
                ]),
            );
            compare_state(&mut differences, &mut st, case);
        }
        "resetFdCngEnc" => {
            let mut st = state_before(config, case);
            reset_fd_cng_enc(&mut st);
            compare_state(&mut differences, &mut st, case);
        }
        "perform_noise_estimation_enc" => {
            let mut st = state_before(config, case);
            let band_energies = case.i32s("band_energies");
            let ener_buffer = case.i32s("ener_buffer");
            let mut hs = st.h_fd_cng_enc.take().expect("FD-CNG instance");
            perform_noise_estimation_enc(
                &band_energies,
                case.i16("band_exp"),
                &ener_buffer,
                case.i16("ener_exp"),
                &mut hs,
            );
            st.h_fd_cng_enc = Some(hs);
            compare_state(&mut differences, &mut st, case);
        }
        "calcLoEnvCheckCorrHiLo_Fix" => {
            let no_cols = case.i16("no_cols");
            let mut lo_buffer = [0i16; 31];
            lo_buffer.copy_from_slice(&case.i16s("lo_buffer"));
            let mut hi = [0i16; 27];
            hi.copy_from_slice(&case.i16s("hi_temp_env"));
            let mut lo_temp_env = [0i16; 16];
            let mut lo_temp_env_ns = [0i16; 16];
            let mut corr_flag = 0i16;
            calc_lo_env_check_corr_hi_lo(
                no_cols,
                &case.i16s("freq"),
                &mut lo_buffer,
                &mut lo_temp_env,
                &mut lo_temp_env_ns,
                &mut hi,
                &mut corr_flag,
            );
            let n = no_cols as usize;
            compare(&mut differences, case, "lo_buffer", &widen16(&lo_buffer));
            compare(
                &mut differences,
                case,
                "lo_temp_env",
                &widen16(&lo_temp_env[..n]),
            );
            compare(
                &mut differences,
                case,
                "lo_temp_env_ns",
                &widen16(&lo_temp_env_ns[..n]),
            );
            compare(&mut differences, case, "hi_temp_env", &widen16(&hi));
            compare_scalar(&mut differences, case, "corr_flag", i64::from(corr_flag));
        }
        "tecEnc_TBE_fx" => {
            let mut corr_flag = case.i16("corr_flag");
            tec_enc_tbe(
                &mut corr_flag,
                &case.i16s("voicing"),
                case.i16("coder_type"),
            );
            compare_scalar(&mut differences, case, "corr_flag", i64::from(corr_flag));
        }
        "set_TEC_TFA_code_fx" => {
            let (mut tec_flag, mut tfa_flag) = (case.i16("tec_flag"), case.i16("tfa_flag"));
            set_tec_tfa_code(case.i16("corr_flag"), &mut tec_flag, &mut tfa_flag);
            compare_scalar(&mut differences, case, "tec_flag", i64::from(tec_flag));
            compare_scalar(&mut differences, case, "tfa_flag", i64::from(tfa_flag));
        }
        "RunTransientDetection" => {
            let mut st = state_before(config, case);
            run_transient_detection(
                &case.i16s("input"),
                case.i16("n"),
                &mut st.transient_detection,
            );
            compare_state(&mut differences, &mut st, case);
        }
        "GetTCXAvgTemporalFlatnessMeasure" => {
            let st = state_before(config, case);
            let result = get_tcx_avg_temporal_flatness_measure(
                &st.transient_detection,
                case.i16("n_current"),
                case.i16("n_prev"),
            );
            compare_scalar(&mut differences, case, "ret", i64::from(result));
        }
        "SetTCXModeInfo" => {
            let mut st = state_before(config, case);
            set_tcx_mode_info(&mut st);
            compare_state(&mut differences, &mut st, case);
        }
        "detect_transient_fx" => {
            let mut st = state_before(config, case);
            let result = detect_transient(
                &case.i16s("input"),
                case.i16("l"),
                case.i16("coder_type"),
                case.i16("q_new"),
                &mut st,
            );
            compare_scalar(&mut differences, case, "ret", i64::from(result));
            compare_state(&mut differences, &mut st, case);
        }
        "analy_lp_fx" => {
            let l_frame = case.i16("l_frame");
            let subframes = (l_frame / 64) as usize;
            let mut ener = 0;
            let mut a = [0i16; 5 * 17];
            let (mut eps_h, mut eps_l) = ([0i16; 17], [0i16; 17]);
            let (mut lsp_new, mut lsp_mid) = ([0i16; 16], [0i16; 16]);
            let mut lsp_old = [0i16; 16];
            lsp_old.copy_from_slice(&case.i16s("lsp_old"));
            let mut q_r = [0i16; 2];
            q_r.copy_from_slice(&case.i16s("q_r"));
            analy_lp(
                &case.i16s("speech"),
                case.i16("speech_at") as usize,
                l_frame,
                case.i16("l_look"),
                &mut ener,
                &mut a,
                &mut eps_h,
                &mut eps_l,
                &mut lsp_new,
                &mut lsp_mid,
                &mut lsp_old,
                &case.i16s("top"),
                &case.i16s("tnc"),
                case.i32("core_sr"),
                case.i16("q_new"),
                &mut q_r,
            );
            compare(&mut differences, case, "ener", &[i64::from(ener)]);
            compare(&mut differences, case, "a", &widen16(&a[..subframes * 17]));
            compare(&mut differences, case, "eps_p_h", &widen16(&eps_h));
            compare(&mut differences, case, "eps_p_l", &widen16(&eps_l));
            compare(&mut differences, case, "lsp_new", &widen16(&lsp_new));
            compare(&mut differences, case, "lsp_mid", &widen16(&lsp_mid));
            compare(&mut differences, case, "lsp_old", &widen16(&lsp_old));
            compare(&mut differences, case, "q_r", &widen16(&q_r));
        }
        "StableHighPitchDetect_fx" => {
            let mut flag_spitch = 0i16;
            let mut pitch = [0i16; 3];
            pitch.copy_from_slice(&case.i16s("pitch"));
            let mut voicing_sm = case.i16("voicing_sm");
            let mut voicing0_sm = case.i16("voicing0_sm");
            let mut lf = case.i16("lf_energy_ratio_sm");
            let mut predecision = case.i16("predecision_flag");
            let mut diff_sm = case.i32("diff_sm");
            let mut energy_sm = case.i32("energy_sm");
            stable_high_pitch_detect(
                &mut flag_spitch,
                &mut pitch,
                &case.i16s("voicing"),
                &case.i16s("wsp"),
                0,
                case.i16("local_vad"),
                &mut voicing_sm,
                &mut voicing0_sm,
                &mut lf,
                &mut predecision,
                &mut diff_sm,
                &mut energy_sm,
                case.i16("q_new"),
                &case.i16s("espec_db"),
            );
            compare_scalar(
                &mut differences,
                case,
                "flag_spitch",
                i64::from(flag_spitch),
            );
            compare(&mut differences, case, "pitch", &widen16(&pitch));
            compare_scalar(&mut differences, case, "voicing_sm", i64::from(voicing_sm));
            compare_scalar(
                &mut differences,
                case,
                "voicing0_sm",
                i64::from(voicing0_sm),
            );
            compare_scalar(&mut differences, case, "lf_energy_ratio_sm", i64::from(lf));
            compare_scalar(
                &mut differences,
                case,
                "predecision_flag",
                i64::from(predecision),
            );
            compare(&mut differences, case, "diff_sm", &[i64::from(diff_sm)]);
            compare(&mut differences, case, "energy_sm", &[i64::from(energy_sm)]);
        }
        "pitch_ol2_fx" => {
            let (mut pitch_fr, mut voicing_fr) = (0i16, 0i16);
            pitch_ol2(
                case.i16("pit_min"),
                case.i16("pitch_ol"),
                &mut pitch_fr,
                &mut voicing_fr,
                case.i16("pos"),
                &case.i16s("wsp"),
                case.i16("wsp_at") as usize,
                case.i16("delta"),
            );
            compare_scalar(&mut differences, case, "pitch_fr", i64::from(pitch_fr));
            compare_scalar(&mut differences, case, "voicing_fr", i64::from(voicing_fr));
        }
        "find_tilt_fx" => {
            let mut ee = [0i32; 2];
            let mut hp_e = [0i32; 2];
            let mut bckr_tilt_lt = case.i32("bckr_tilt_lt");
            find_tilt(
                &case.i32s("fr_bands"),
                &case.i32s("bckr"),
                &mut ee,
                &case.i16s("pitch"),
                &case.i16s("voicing"),
                &case.i32s("lf_e"),
                case.i16("corr_shift"),
                case.i16("bwidth"),
                case.i16("max_band"),
                &mut hp_e,
                case.i16("codec_mode"),
                case.i16("q_new"),
                &mut bckr_tilt_lt,
                case.i16("opt_vbr_mode"),
            );
            compare(&mut differences, case, "ee", &widen32(&ee));
            compare(&mut differences, case, "hp_e", &widen32(&hp_e));
            compare(
                &mut differences,
                case,
                "bckr_tilt_lt",
                &[i64::from(bckr_tilt_lt)],
            );
        }
        "find_uv_fx" => {
            let mut st = state_before(config, case);
            let mut flag_spitch = case.i16("flag_spitch");
            let result = find_uv(
                &mut st,
                &case.i16s("t_op_fr"),
                &case.i16s("voicing_fr"),
                &case.i16s("voicing"),
                &case.i16s("speech"),
                case.i16("speech_at") as usize,
                case.i16("local_vad"),
                &case.i32s("ee"),
                case.i16("corr_shift"),
                case.i16("rel_e"),
                case.i16("etot"),
                &case.i32s("hp_e"),
                case.i16("q_new"),
                &mut flag_spitch,
                case.i16("voicing_sm"),
                case.i16("shift"),
                case.i16("last_core_orig"),
            );
            compare_scalar(&mut differences, case, "ret", i64::from(result));
            compare_scalar(
                &mut differences,
                case,
                "flag_spitch",
                i64::from(flag_spitch),
            );
            compare_state(&mut differences, &mut st, case);
        }
        "signal_clas_fx" => {
            let mut st = state_before(config, case);
            let mut coder_type = case.i16("coder_type");
            let mut uc_clas = 0i16;
            let result = signal_clas(
                &mut st,
                &mut coder_type,
                &case.i16s("voicing"),
                &case.i16s("speech"),
                0,
                case.i16("local_vad"),
                &case.i16s("pit"),
                &case.i32s("ee"),
                case.i16("rel_e"),
                case.i16("l_look"),
                &mut uc_clas,
            );
            compare_scalar(&mut differences, case, "ret", i64::from(result));
            compare_scalar(&mut differences, case, "coder_type", i64::from(coder_type));
            compare_scalar(&mut differences, case, "uc_clas", i64::from(uc_clas));
            compare_state(&mut differences, &mut st, case);
        }
        "speech_music_classif_fx" => {
            let mut st = state_before(config, case);
            let (mut d0, mut d1, mut d2) = (0i16, 0i16, 0i16);
            let mut coder_type = case.i16("coder_type");
            let mut attack_flag = case.i16("attack_flag");
            let mut high_lpn_flag = 0i16;
            speech_music_classif(
                &mut st,
                &mut d0,
                &mut d1,
                &mut d2,
                &case.i16s("new_inp"),
                &case.i16s("inp"),
                case.i16("vad_flag"),
                case.i16("local_vad"),
                case.i16("local_vad_he_sad"),
                &case.i16s("pitch"),
                &case.i16s("voicing"),
                &case.i16s("lsp_new"),
                case.i16("cor_map_sum"),
                &case.i32s("eps_p"),
                &case.i32s("ps"),
                case.i16("etot"),
                case.i16("old_cor"),
                &mut coder_type,
                &mut attack_flag,
                case.i16("non_sta"),
                case.i16("rel_e"),
                case.i16("q_esp"),
                case.i16("q_inp"),
                &mut high_lpn_flag,
                case.i16("flag_spitch"),
            );
            compare_scalar(&mut differences, case, "d0", i64::from(d0));
            compare_scalar(&mut differences, case, "d1", i64::from(d1));
            compare_scalar(&mut differences, case, "d2", i64::from(d2));
            compare_scalar(&mut differences, case, "coder_type", i64::from(coder_type));
            compare_scalar(
                &mut differences,
                case,
                "attack_flag",
                i64::from(attack_flag),
            );
            compare_scalar(
                &mut differences,
                case,
                "high_lpn_flag",
                i64::from(high_lpn_flag),
            );
            compare_state(&mut differences, &mut st, case);
        }
        "wb_pre_proc_fx" => {
            let mut st = state_before(config, case);
            let mut hb_speech = [0i16; 80];
            hb_speech.copy_from_slice(&case.i16s("hb_in"));
            wb_pre_proc(&mut st, &case.i16s("input"), &mut hb_speech);
            compare(&mut differences, case, "hb_speech", &widen16(&hb_speech));
            compare_state(&mut differences, &mut st, case);
        }
        "stat_noise_uv_enc_fx" => {
            let mut st = state_before(config, case);
            let mut aq = case.i16s("aq");
            let mut exc2 = case.i16s("exc2");
            stat_noise_uv_enc(
                &mut st,
                case.i16("coder_type"),
                &case.i32s("l_eps_p"),
                &case.i16s("isp_new"),
                &case.i16s("isp_mid"),
                &mut aq,
                &mut exc2,
                case.i16("q_new"),
            );
            compare(&mut differences, case, "aq", &widen16(&aq));
            compare(&mut differences, case, "exc2", &widen16(&exc2));
            compare_state(&mut differences, &mut st, case);
        }
        "update_average_rate_fx" => {
            let mut st = state_before(config, case);
            update_average_rate(&mut st);
            compare_state(&mut differences, &mut st, case);
        }
        "core_coder_mode_switch" => {
            let mut st = state_before(config, case);
            core_coder_mode_switch(
                &mut st,
                case.i16("bandwidth"),
                case.i32("bitrate"),
                case.i16("shift"),
            );
            compare_state(&mut differences, &mut st, case);
        }
        other => panic!("unknown traced function {other}"),
    }
    differences
}

/// One case per distinct configuration of what the classification depends on.
fn selected(cases: &[EncCase]) -> Vec<&EncCase> {
    let mut seen = BTreeSet::new();
    cases
        .iter()
        .filter(|case| {
            let c = &case.config;
            seen.insert((
                c.input_fs,
                c.max_bwidth,
                c.total_brate,
                c.opt_dtx_on,
                c.opt_sc_vbr,
                c.opt_amr_wb,
                c.codec_mode,
            ))
        })
        .collect()
}

fn run_trace(binary: &Path, root: &Path, case: &EncCase, frames: u32, trace: &Path) {
    let mut args = case.args.clone();
    *args.last_mut().expect("output argument") = "/dev/null".to_owned();
    let output = Command::new(binary)
        .current_dir(root)
        .args(["run", &trace.display().to_string(), &frames.to_string()])
        .args(&args)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("run fn_enc_classif_trace");
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn parse_trace_line(line: &str) -> (&str, Case) {
    let (head, rest) = line.split_once(' ').unwrap_or((line, ""));
    let name = head.strip_prefix("fn=").expect("fn=NAME");
    (name, parse_line(&format!(" {rest}")))
}

/// Trace every case and replay every call: the calls per function.
fn replay_cases(
    cases: &[&EncCase],
    binary: &Path,
    root: &Path,
    label: &str,
) -> BTreeMap<String, usize> {
    let trace = std::env::temp_dir().join(format!(
        "enc_classif_trace_{label}_{}.txt",
        std::process::id()
    ));
    let mut counts = BTreeMap::new();
    for case in cases {
        run_trace(binary, root, case, FRAMES, &trace);
        let text = std::fs::read_to_string(&trace).expect("trace file");
        for line in text.lines() {
            if let Some(bad) = line.split_whitespace().skip(1).find(|pair| {
                pair.split_once('=').is_none_or(|(_, values)| {
                    values
                        .split(',')
                        .any(|v| !v.is_empty() && v.parse::<i64>().is_err())
                }) && *pair != "->"
            }) {
                panic!(
                    "{:?}: not a field: {}",
                    case.args,
                    &bad[..bad.len().min(120)]
                );
            }
            let (name, call) = parse_trace_line(line);
            let differences = replay(name, case, &call);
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

/// The EVS cases of the phase "a" vectors and a spread of other configurations (every input rate,
/// bandwidth, rate class, DTX and SC-VBR), `stride` selected cases apart.
fn chosen(all: &[EncCase], filter: impl Fn(&EncCase) -> bool, stride: usize) -> Vec<&EncCase> {
    let filtered: Vec<EncCase> = all.iter().filter(|c| filter(c)).cloned().collect();
    let picked: Vec<String> = selected(&filtered)
        .iter()
        .enumerate()
        .filter(|(index, _)| index % stride == 0)
        .map(|(_, c)| c.args.join(" "))
        .collect();
    all.iter()
        .filter(|c| picked.contains(&c.args.join(" ")))
        .collect()
}

fn run(label: &str, filter: impl Fn(&EncCase) -> bool, stride: usize, expected: &[&str]) {
    let Some(binary) = oracle_binary("enc_classif_trace") else {
        return;
    };
    let Some(root) = vectors_dir() else {
        assert!(
            !required(),
            "SIPHON_RTP_REQUIRE_VECTORS=1 but the test sequences are missing"
        );
        return;
    };
    let all = all_cases(&root).expect("cases");
    let picked = chosen(&all, filter, stride);
    let counts = replay_cases(&picked, &binary, &root, label);
    for function in expected {
        assert!(
            counts.get(*function).copied().unwrap_or(0) >= 1,
            "{function}: {counts:?}"
        );
    }
}

#[test]
fn classification_matches_the_reference_on_the_narrow_and_wide_band_vectors() {
    run(
        "nb_wb",
        |c| !c.config.opt_amr_wb && c.config.input_fs <= 16000,
        1,
        &[
            "resetFdCngEnc",
            "analy_lp_fx",
            "pitch_ol2_fx",
            "find_tilt_fx",
            "find_uv_fx",
            "signal_clas_fx",
            "speech_music_classif_fx",
            "StableHighPitchDetect_fx",
        ],
    );
}

#[test]
fn classification_matches_the_reference_on_the_super_wide_band_and_full_band_vectors() {
    run(
        "swb_fb",
        |c| !c.config.opt_amr_wb && c.config.input_fs > 16000,
        2,
        &[
            "analysisCldfbEncoder_fx",
            "perform_noise_estimation_enc",
            "speech_music_classif_fx",
        ],
    );
}
