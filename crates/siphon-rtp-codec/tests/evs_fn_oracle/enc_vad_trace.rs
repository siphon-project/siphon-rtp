//! The encoder's signal analysis against the reference, on what the reference encoder itself feeds
//! it: `analy_sp`, `noise_est_pre`, `wb_vad`, `dtx_hangover_addition`, `noise_est_down`,
//! `long_enr`, `bw_detect`, `vad_param_updt`, `noise_est` and `multi_harm` (`find_enr`, the band
//! SNR helpers, `noise_est_ar1_qx` and the others the file-local helpers are proven through these
//! callers; `enc_vad_helpers` proves them on their own as well).
//!
//! `fn_enc_vad_trace` runs the unchanged reference encoder over the first frames of an encoder
//! case and prints, for every call of one of those functions, its inputs, every state field its
//! source names and, after the call, the outputs and those fields. Each line is replayed through
//! the Rust port on a fresh state loaded with exactly those fields, and every output field is
//! compared. The cases are one per distinct (rate-independent) configuration of the AMR-WB IO
//! vectors (phases W1 to W4a) plus the EVS configurations that reach the other branches (NB input,
//! SWB and FB input with the CLDFB energies).

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::{Command, Stdio};

use siphon_rtp_codec::evs::enc::analy_sp::analy_sp;
use siphon_rtp_codec::evs::enc::bw_detect::bw_detect;
use siphon_rtp_codec::evs::enc::long_enr::long_enr;
use siphon_rtp_codec::evs::enc::multi_harm::multi_harm;
use siphon_rtp_codec::evs::enc::nois_est::{noise_est, noise_est_down, noise_est_pre};
use siphon_rtp_codec::evs::enc::state::{CldfbFilterBank, EncoderState};
use siphon_rtp_codec::evs::enc::vad::{dtx_hangover_addition, wb_vad};
use siphon_rtp_codec::evs::enc::vad_param_updt::vad_param_updt;

use crate::common::{oracle_binary, parse_line, Case};
use crate::evs_enc_cases::{all_cases, required, vectors_dir, EncCase};

/// Frames of each case that are traced.
const FRAMES: u32 = 120;

/// A state field as the oracle names it: the C name, with its values.
enum Field<'a> {
    I8(&'a mut [i8]),
    I16(&'a mut [i16]),
    I32(&'a mut [i32]),
}

impl Field<'_> {
    fn values(&self) -> Vec<i64> {
        match self {
            Field::I8(x) => x.iter().map(|&v| i64::from(v)).collect(),
            Field::I16(x) => x.iter().map(|&v| i64::from(v)).collect(),
            Field::I32(x) => x.iter().map(|&v| i64::from(v)).collect(),
        }
    }

    fn set(&mut self, values: &[i64]) {
        match self {
            Field::I8(x) => {
                assert_eq!(x.len(), values.len());
                for (slot, &v) in x.iter_mut().zip(values) {
                    *slot = v as i8;
                }
            }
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

/// The Rust field of a reference field name (`Encoder_State_fx` member), for the fields the
/// traced functions touch.
#[allow(clippy::too_many_lines)]
fn field<'a>(st: &'a mut EncoderState, name: &str) -> Option<Field<'a>> {
    use std::slice::from_mut;
    macro_rules! s8 {
        ($f:ident) => {
            Field::I8(from_mut(&mut st.$f))
        };
    }
    macro_rules! s16 {
        ($f:ident) => {
            Field::I16(from_mut(&mut st.$f))
        };
    }
    macro_rules! s32 {
        ($f:ident) => {
            Field::I32(from_mut(&mut st.$f))
        };
    }
    macro_rules! a16 {
        ($f:ident) => {
            Field::I16(&mut st.$f[..])
        };
    }
    macro_rules! a32 {
        ($f:ident) => {
            Field::I32(&mut st.$f[..])
        };
    }
    Some(match name {
        "input_bwidth_fx" => s16!(input_bwidth),
        "last_input_bwidth_fx" => s16!(last_input_bwidth),
        "bwidth_fx" => s16!(bwidth),
        "max_bwidth_fx" => s16!(max_bwidth),
        "min_band_fx" => s16!(min_band),
        "max_band_fx" => s16!(max_band),
        "lp_speech_fx" => s16!(lp_speech),
        "lp_noise_fx" => s16!(lp_noise),
        "sign_dyn_lp_fx" => s16!(sign_dyn_lp),
        "Etot_v_h2_fx" => s16!(etot_v_h2),
        "Etot_l_lp_fx" => s16!(etot_l_lp),
        "Etot_lp_fx" => s16!(etot_lp),
        "Etot_sq_st_est_fx" => s16!(etot_sq_st_est),
        "Etot_st_est_fx" => s16!(etot_st_est),
        "nb_active_frames_he1_fx" => s16!(nb_active_frames_he1),
        "hangover_cnt_he1_fx" => s16!(hangover_cnt_he1),
        "soft_hangover_fx" => s16!(soft_hangover),
        "voiced_burst_fx" => s16!(voiced_burst),
        "bcg_flux_fx" => s16!(bcg_flux),
        "bcg_flux_init_fx" => s16!(bcg_flux_init),
        "first_noise_updt_fx" => s16!(first_noise_updt),
        "nb_active_frames_fx" => s16!(nb_active_frames),
        "hangover_cnt_fx" => s16!(hangover_cnt),
        "hangover_cnt_dtx_fx" => s16!(hangover_cnt_dtx),
        "hangover_cnt_music_fx" => s16!(hangover_cnt_music),
        "hangover_terminate_flag_fx" => s16!(hangover_terminate_flag),
        "last_coder_type_fx" => s16!(last_coder_type),
        "last_7k2_coder_type_fx" => s16!(last_7k2_coder_type),
        "Opt_SC_VBR_fx" => s16!(opt_sc_vbr),
        "Opt_DTX_ON_fx" => s16!(opt_dtx_on),
        "Opt_AMR_WB_fx" => s16!(opt_amr_wb),
        "vadsnr_fx" => s16!(vadsnr),
        "vadnoise_fx" => s16!(vadnoise),
        "prim_act_quick_fx" => s16!(prim_act_quick),
        "prim_act_slow_fx" => s16!(prim_act_slow),
        "prim_act_fx" => s16!(prim_act),
        "prim_act_quick_he_fx" => s16!(prim_act_quick_he),
        "prim_act_slow_he_fx" => s16!(prim_act_slow_he),
        "prim_act_he_fx" => s16!(prim_act_he),
        "vad_flag_cnt_50_fx" => s16!(vad_flag_cnt_50),
        "vad_prim_cnt_16_fx" => s16!(vad_prim_cnt_16),
        "core_fx" => s16!(core),
        "ini_frame_fx" => s16!(ini_frame),
        "totalNoise_fx" => s16!(total_noise),
        "codec_mode" => s16!(codec_mode),
        "rf_mode" => s16!(rf_mode),
        "lt_mean_NB_fx" => s16!(lt_mean_nb),
        "lt_mean_WB_fx" => s16!(lt_mean_wb),
        "lt_mean_SWB_fx" => s16!(lt_mean_swb),
        "count_WB_fx" => s16!(count_wb),
        "count_SWB_fx" => s16!(count_swb),
        "count_FB_fx" => s16!(count_fb),
        "consec_inactive_fx" => s16!(consec_inactive),
        "spectral_tilt_reset_fx" => s16!(spectral_tilt_reset),
        "running_avg_fx" => s16!(running_avg),
        "ra_deltasum_fx" => s16!(ra_deltasum),
        "trigger_SID_fx" => s16!(trigger_sid),
        "cng_cnt_fx" => s16!(cng_cnt),
        "cnt_SID_fx" => s16!(cnt_sid),
        "voicing_old_fx" => s16!(voicing_old),
        "act_pred_fx" => s16!(act_pred),
        "aEn_fx" => s16!(a_en),
        "cor_strong_limit_fx" => s16!(cor_strong_limit),
        "ener_RAT_fx" => s16!(ener_rat),
        "epsP_0_2_ad_lp_fx" => s16!(eps_p_0_2_ad_lp),
        "epsP_0_2_lp_fx" => s16!(eps_p_0_2_lp),
        "epsP_2_16_dlp_lp2_fx" => s16!(eps_p_2_16_dlp_lp2),
        "epsP_2_16_lp_fx" => s16!(eps_p_2_16_lp),
        "epsP_2_16_lp2_fx" => s16!(eps_p_2_16_lp2),
        "harm_cor_cnt_fx" => s16!(harm_cor_cnt),
        "last_sw_dyn_fx" => s16!(last_sw_dyn),
        "low_tn_track_cnt_fx" => s16!(low_tn_track_cnt),
        "lt_aEn_zero_fx" => s16!(lt_a_en_zero),
        "lt_Ellp_dist_fx" => s16!(lt_ellp_dist),
        "lt_haco_ev_fx" => s16!(lt_haco_ev),
        "lt_tn_dist_fx" => s16!(lt_tn_dist),
        "lt_tn_track_fx" => s16!(lt_tn_track),
        "mean_avr_dyn_fx" => s16!(mean_avr_dyn),
        "multi_harm_limit_fx" => s16!(multi_harm_limit),
        "noise_char_fx" => s16!(noise_char),
        "pitO_fx" => s16!(pit_o),
        "bg_cnt_fx" => s16!(bg_cnt),
        "flag_noisy_speech_snr" => s8!(flag_noisy_speech_snr),
        "input_Fs_fx" => s32!(input_fs),
        "total_brate_fx" => s32!(total_brate),
        "core_brate_fx" => s32!(core_brate),
        "L_snr_sum_vad_fx" => s32!(l_snr_sum_vad),
        "L_vad_flag_reg_H_fx" => s32!(l_vad_flag_reg_h),
        "L_vad_flag_reg_L_fx" => s32!(l_vad_flag_reg_l),
        "L_vad_prim_reg_fx" => s32!(l_vad_prim_reg),
        "bckr_fx" => a32!(bckr),
        "enrO_fx" => a32!(enr_o),
        "ave_enr_fx" => a32!(ave_enr),
        "ave_enr2_fx" => a32!(ave_enr2),
        "fr_bands1_fx" => a32!(fr_bands1),
        "fr_bands2_fx" => a32!(fr_bands2),
        "cor_map_fx" => a16!(cor_map),
        "old_S_fx" => a16!(old_s),
        "past_log_enr_fx" => a16!(past_log_enr),
        "lgBin_E_fx" => a16!(lg_bin_e),
        _ => return None,
    })
}

/// A fresh state loaded with every `st.<name>` field of `side`.
fn state_with(side: &BTreeMap<String, Vec<i64>>) -> Box<EncoderState> {
    let mut st = Box::new(EncoderState::zeroed());
    for (key, values) in side {
        if let Some(name) = key.strip_prefix("st.") {
            let mut field = field(&mut st, name)
                .unwrap_or_else(|| panic!("state field {name} is not mapped in this test"));
            field.set(values);
        }
    }
    st
}

/// Every `st.<name>` field of the expected side against the state, as a list of differences.
fn state_differences(st: &mut EncoderState, expected: &BTreeMap<String, Vec<i64>>) -> Vec<String> {
    let mut differences = Vec::new();
    for (key, values) in expected {
        if let Some(name) = key.strip_prefix("st.") {
            let field = field(st, name).unwrap_or_else(|| panic!("state field {name} not mapped"));
            let rust = field.values();
            if &rust != values {
                let first = rust
                    .iter()
                    .zip(values)
                    .position(|(a, b)| a != b)
                    .unwrap_or(0);
                differences.push(format!(
                    "{key}: first difference at [{first}]: rust {:?} ref {:?}",
                    rust.get(first),
                    values.get(first)
                ));
            }
        }
    }
    differences
}

/// An output named `key` (an `arg.` entry of the expected side) against the Rust value.
fn compare(differences: &mut Vec<String>, case: &Case, key: &str, rust: &[i64]) {
    let reference = case
        .outputs
        .get(key)
        .unwrap_or_else(|| panic!("no {key} in {}", case.line));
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

fn widen16(x: &[i16]) -> Vec<i64> {
    x.iter().map(|&v| i64::from(v)).collect()
}

fn widen32(x: &[i32]) -> Vec<i64> {
    x.iter().map(|&v| i64::from(v)).collect()
}

/// The trace line as `(function, case)`.
fn parse_trace_line(line: &str) -> (&str, Case) {
    let (head, rest) = line.split_once(' ').expect("fn=NAME and fields");
    let name = head.strip_prefix("fn=").expect("fn=NAME");
    (name, parse_line(&format!(" {rest}")))
}

/// Replay one traced call; returns the differences.
#[allow(clippy::too_many_lines)]
fn replay(name: &str, case: &Case) -> Vec<String> {
    let mut differences = Vec::new();
    match name {
        "analy_sp" => {
            let speech = case.i16s("arg.speech");
            let mut fr_bands = [0i32; 40];
            let mut lf_e = [0i32; 148];
            let mut etot = 0i16;
            let mut scale_fac = [0i16; 2];
            let mut bin_e = [0i32; 256];
            let mut bin_e_old = [0i32; 128];
            let mut ps = [0i32; 128];
            let mut especdb = [0i16; 128];
            let mut band_energies = [0i32; 40];
            let mut fft_buff = [0i16; 512];
            let has_ps = case.i16("arg.has_ps") != 0;
            analy_sp(
                &speech,
                32,
                case.i16("arg.q_new"),
                &mut fr_bands,
                &mut lf_e,
                &mut etot,
                case.i16("arg.min_band"),
                case.i16("arg.max_band"),
                case.i32("arg.e_min_scaled"),
                &mut scale_fac,
                &mut bin_e,
                &mut bin_e_old,
                has_ps.then_some(&mut ps[..]),
                &mut especdb,
                &mut band_energies,
                &mut fft_buff,
            );
            compare(&mut differences, case, "arg.fr_bands", &widen32(&fr_bands));
            compare(&mut differences, case, "arg.lf_e", &widen32(&lf_e));
            compare(&mut differences, case, "arg.etot", &[i64::from(etot)]);
            compare(
                &mut differences,
                case,
                "arg.scale_fac",
                &widen16(&scale_fac),
            );
            compare(&mut differences, case, "arg.bin_e", &widen32(&bin_e));
            compare(
                &mut differences,
                case,
                "arg.bin_e_old",
                &widen32(&bin_e_old),
            );
            if has_ps {
                compare(&mut differences, case, "arg.ps", &widen32(&ps));
            }
            compare(&mut differences, case, "arg.especdb", &widen16(&especdb));
            compare(
                &mut differences,
                case,
                "arg.band_energies",
                &widen32(&band_energies),
            );
            compare(&mut differences, case, "arg.fft_buff", &widen16(&fft_buff));
        }
        "noise_est_pre" => {
            let (mut etot_l, mut etot_h, mut etot_l_lp, mut etot_last) = (
                case.i16("arg.etot_l"),
                case.i16("arg.etot_h"),
                case.i16("arg.etot_l_lp"),
                case.i16("arg.etot_last"),
            );
            let (mut etot_v_h2, mut sign_dyn_lp, mut etot_lp) = (
                case.i16("arg.etot_v_h2"),
                case.i16("arg.sign_dyn_lp"),
                case.i16("arg.etot_lp"),
            );
            noise_est_pre(
                case.i16("arg.etot"),
                case.i16("arg.ini_frame"),
                &mut etot_l,
                &mut etot_h,
                &mut etot_l_lp,
                &mut etot_last,
                &mut etot_v_h2,
                &mut sign_dyn_lp,
                case.i16("arg.harm_cor_cnt"),
                &mut etot_lp,
            );
            for (key, value) in [
                ("arg.etot_l", etot_l),
                ("arg.etot_h", etot_h),
                ("arg.etot_l_lp", etot_l_lp),
                ("arg.etot_last", etot_last),
                ("arg.etot_v_h2", etot_v_h2),
                ("arg.sign_dyn_lp", sign_dyn_lp),
                ("arg.etot_lp", etot_lp),
            ] {
                compare(&mut differences, case, key, &[i64::from(value)]);
            }
        }
        "wb_vad" => {
            let mut st = state_with(&case.inputs);
            let fr_bands = case.i32s("arg.fr_bands");
            let (mut local_vad, mut noisy, mut clean, mut nb_ho, mut snr_sum_he, mut he_sad) =
                (0i16, 0i16, 0i16, 0i16, 0i16, 0i16);
            let flag = wb_vad(
                &mut st,
                &fr_bands,
                &mut local_vad,
                &mut noisy,
                &mut clean,
                &mut nb_ho,
                &mut snr_sum_he,
                &mut he_sad,
                case.i16("arg.q_new"),
            );
            differences.extend(state_differences(&mut st, &case.outputs));
            for (key, value) in [
                ("arg.local_vad", local_vad),
                ("arg.noisy_speech_ho", noisy),
                ("arg.clean_speech_ho", clean),
                ("arg.nb_speech_ho", nb_ho),
                ("arg.snr_sum_he", snr_sum_he),
                ("arg.local_vad_he_sad", he_sad),
                ("ret", flag),
            ] {
                compare(&mut differences, case, key, &[i64::from(value)]);
            }
        }
        "dtx_hangover_addition" => {
            let mut st = state_with(&case.inputs);
            let mut hover = case.i16("arg.vad_hover_flag");
            let flag = dtx_hangover_addition(
                &mut st,
                case.i16("arg.local_vad"),
                case.i16("arg.vad_flag"),
                case.i16("arg.lp_snr"),
                case.i16("arg.cldfb_subtraction"),
                &mut hover,
            );
            differences.extend(state_differences(&mut st, &case.outputs));
            compare(
                &mut differences,
                case,
                "arg.vad_hover_flag",
                &[i64::from(hover)],
            );
            compare(&mut differences, case, "ret", &[i64::from(flag)]);
        }
        "noise_est_down" => {
            let fr_bands = case.i32s("arg.fr_bands");
            let mut bckr = case.i32s("arg.bckr");
            let mut tmp_n = [0i32; 20];
            let mut enr = [0i32; 20];
            let mut total_noise = 0i16;
            let mut etot_v_h2 = case.i16("arg.etot_v_h2");
            noise_est_down(
                &fr_bands,
                &mut bckr,
                &mut tmp_n,
                &mut enr,
                case.i16("arg.min_band"),
                case.i16("arg.max_band"),
                &mut total_noise,
                case.i16("arg.etot"),
                case.i16("arg.etot_last"),
                &mut etot_v_h2,
                case.i16("arg.q_new"),
                case.i32("arg.e_min"),
            );
            compare(&mut differences, case, "arg.bckr", &widen32(&bckr));
            compare(&mut differences, case, "arg.tmp_n", &widen32(&tmp_n));
            compare(&mut differences, case, "arg.enr", &widen32(&enr));
            compare(
                &mut differences,
                case,
                "arg.total_noise",
                &[i64::from(total_noise)],
            );
            compare(
                &mut differences,
                case,
                "arg.etot_last",
                &[i64::from(case.i16("arg.etot_last"))],
            );
            compare(
                &mut differences,
                case,
                "arg.etot_v_h2",
                &[i64::from(etot_v_h2)],
            );
        }
        "long_enr" => {
            let mut st = state_with(&case.inputs);
            long_enr(
                &mut st,
                case.i16("arg.etot"),
                case.i16("arg.local_vad_he_sad"),
                case.i16("arg.high_lpn_flag"),
            );
            differences.extend(state_differences(&mut st, &case.outputs));
        }
        "bw_detect" => {
            let mut st = state_with(&case.inputs);
            if case.i16("arg.has_cldfb") != 0 {
                let mut bank = Box::new(CldfbFilterBank::zeroed());
                bank.scale = case.i16("arg.cldfb_scale");
                st.cldfb_ana_fx = Some(bank);
            }
            if let Some(signal) = case.inputs.get("arg.signal_in") {
                for (slot, &value) in st.input_buff.iter_mut().zip(signal) {
                    *slot = value as i16;
                }
            }
            let energies;
            let exponents;
            let buffer = if case.i16("arg.has_ener") != 0 {
                energies = case.i32s("arg.ener");
                exponents = case.i16s("arg.ener_exp");
                Some((&energies[..], &exponents[..]))
            } else {
                None
            };
            let at = st.input;
            bw_detect(&mut st, at, case.i16("arg.local_vad"), buffer);
            differences.extend(state_differences(&mut st, &case.outputs));
        }
        "vad_param_updt" => {
            let mut st = state_with(&case.inputs);
            vad_param_updt(
                &mut st,
                &case.i16s("arg.pitch"),
                &case.i16s("arg.voicing"),
                case.i16("arg.old_pitch1"),
                case.i16("arg.corr_shift"),
                &case.i16s("arg.az"),
            );
            differences.extend(state_differences(&mut st, &case.outputs));
        }
        "multi_harm" => {
            let bin_e = case.i16s("arg.bin_e");
            let mut old_s = case.i16s("arg.old_s");
            let mut cor_map_lt = case.i16s("arg.cor_map_lt");
            let mut limit = case.i16("arg.multi_harm_limit");
            let mut strong = case.i16("arg.cor_strong_limit");
            let mut mean_avr_dyn = case.i16("arg.mean_avr_dyn");
            let mut last_sw_dyn = case.i16("arg.last_sw_dyn");
            let (mut cor_map_sum, mut sp_floor) = (0i16, 0i16);
            let harm = multi_harm(
                &bin_e,
                &mut old_s,
                &mut cor_map_lt,
                &mut limit,
                case.i32("arg.total_brate"),
                case.i16("arg.bwidth"),
                &mut strong,
                &mut mean_avr_dyn,
                &mut last_sw_dyn,
                &mut cor_map_sum,
                &mut sp_floor,
            );
            compare(&mut differences, case, "arg.old_s", &widen16(&old_s));
            compare(
                &mut differences,
                case,
                "arg.cor_map_lt",
                &widen16(&cor_map_lt),
            );
            for (key, value) in [
                ("arg.multi_harm_limit", limit),
                ("arg.cor_strong_limit", strong),
                ("arg.mean_avr_dyn", mean_avr_dyn),
                ("arg.last_sw_dyn", last_sw_dyn),
                ("arg.cor_map_sum", cor_map_sum),
                ("arg.sp_floor", sp_floor),
                ("ret", harm),
            ] {
                compare(&mut differences, case, key, &[i64::from(value)]);
            }
        }
        "noise_est" => {
            let mut st = state_with(&case.inputs);
            let (
                mut cor_map_sum,
                mut sp_div,
                mut q_sp_div,
                mut non_sta_x,
                mut loc_harm,
                mut sp_floor,
            ) = (0i16, 0i16, 0i16, 0i16, 0i16, 0i16);
            noise_est(
                &mut st,
                &case.i32s("arg.tmp_n"),
                &case.i16s("arg.pit"),
                &case.i16s("arg.cor"),
                &case.i16s("arg.eps_p_h"),
                &case.i16s("arg.eps_p_l"),
                case.i16("arg.etot"),
                case.i16("arg.rel_e"),
                case.i16("arg.corr_shift"),
                &case.i32s("arg.enr"),
                &case.i32s("arg.fr_bands"),
                &mut cor_map_sum,
                &mut sp_div,
                &mut q_sp_div,
                &mut non_sta_x,
                &mut loc_harm,
                &case.i32s("arg.lf_e"),
                case.i16("arg.q_new"),
                case.i32("arg.le_min_scaled"),
                &mut sp_floor,
            );
            differences.extend(state_differences(&mut st, &case.outputs));
            for (key, value) in [
                ("arg.cor_map_sum", cor_map_sum),
                ("arg.sp_div", sp_div),
                ("arg.q_sp_div", q_sp_div),
                ("arg.non_sta_x", non_sta_x),
                ("arg.loc_harm", loc_harm),
                ("arg.sp_floor", sp_floor),
            ] {
                compare(&mut differences, case, key, &[i64::from(value)]);
            }
        }
        other => panic!("unknown traced function {other}"),
    }
    differences
}

/// One case per distinct signal-analysis configuration: what the analysis depends on is the input
/// rate, the bandwidth limit and the DTX / SC-VBR / AMR-WB IO / codec mode switches, not the rate.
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

fn run_trace(
    binary: &Path,
    root: &Path,
    case: &EncCase,
    frames: u32,
    fuzz: Option<u64>,
    trace: &Path,
) {
    let mut args = case.args.clone();
    *args.last_mut().expect("output argument") = "/dev/null".to_owned();
    let mut command = Command::new(binary);
    if let Some(seed) = fuzz {
        command.env("VAD_TRACE_FUZZ", seed.to_string());
    }
    let status = command
        .current_dir(root)
        .args(["run", &trace.display().to_string(), &frames.to_string()])
        .args(&args)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .output()
        .expect("run fn_enc_vad_trace");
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
        std::env::temp_dir().join(format!("enc_vad_trace_{label}_{}.txt", std::process::id()));
    let mut counts = BTreeMap::new();
    for case in cases {
        run_trace(binary, root, case, FRAMES, fuzz, &trace);
        let text = std::fs::read_to_string(&trace).expect("trace file");
        for line in text.lines() {
            let (name, call) = parse_trace_line(line);
            let differences = replay(name, &call);
            if !differences.is_empty() {
                if let Some(dump) = std::env::var_os("SIPHON_RTP_TRACE_FAILURE") {
                    let _ = std::fs::write(dump, line);
                }
            }
            assert!(
                differences.is_empty(),
                "{name} on {:?}: {} differences:\n  {}\n  line: {}",
                &case.args[..case.args.len() - 1],
                differences.len(),
                differences
                    .iter()
                    .take(12)
                    .cloned()
                    .collect::<Vec<_>>()
                    .join("\n  "),
                &line[..line.len().min(400)]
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

#[test]
fn signal_analysis_matches_the_reference_on_the_amr_wb_io_vectors() {
    let Some(binary) = oracle_binary("enc_vad_trace") else {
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
    let amr_wb: Vec<EncCase> = all
        .iter()
        .filter(|c| c.config.opt_amr_wb)
        .cloned()
        .collect();
    let chosen = selected(&amr_wb);
    let counts = replay_cases(&chosen, &binary, &root, "amr_wb_io", None);
    for function in [
        "analy_sp",
        "noise_est_pre",
        "wb_vad",
        "dtx_hangover_addition",
        "noise_est_down",
        "long_enr",
        "bw_detect",
        "vad_param_updt",
        "noise_est",
        "multi_harm",
    ] {
        assert!(
            counts.get(function).copied().unwrap_or(0) >= 1000,
            "{function}: {counts:?}"
        );
    }
}

#[test]
fn signal_analysis_matches_the_reference_on_the_evs_vectors() {
    let Some(binary) = oracle_binary("enc_vad_trace") else {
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
    let evs: Vec<EncCase> = all
        .iter()
        .filter(|c| !c.config.opt_amr_wb)
        .cloned()
        .collect();
    let chosen = selected(&evs);
    let counts = replay_cases(&chosen, &binary, &root, "evs", None);
    assert!(
        counts.get("bw_detect").copied().unwrap_or(0) >= 1000,
        "{counts:?}"
    );
}

/// The same replay with the inputs of every call randomly replaced by values from the range the
/// field holds (see the harness): reaches the branches the conformance inputs do not (music
/// hangover, zero background noise, the NB threshold lowering, the FB detector, ...).
#[test]
fn signal_analysis_matches_the_reference_on_perturbed_states() {
    let Some(binary) = oracle_binary("enc_vad_trace") else {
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
    let chosen = selected(&all);
    // every third selected case, under two seeds
    let picked: Vec<&EncCase> = chosen.iter().copied().step_by(3).collect();
    let mut calls = 0;
    for (index, case) in picked.iter().enumerate() {
        for round in 0..2u64 {
            let seed = 1000 + 2 * index as u64 + round;
            let counts = replay_cases(&[case], &binary, &root, "fuzz", Some(seed));
            assert!(
                counts.get("noise_est").copied().unwrap_or(0) >= 1,
                "{:?}: {counts:?}",
                case.args
            );
            calls += counts.get("noise_est").copied().unwrap_or(0);
        }
    }
    assert!(calls >= 6000, "{calls} perturbed calls of noise_est");
}
