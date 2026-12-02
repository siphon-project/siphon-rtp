//! The ACELP coder of the MODE2 encoder against the reference encoder running on the conformance
//! inputs (`fn_enc_acelp_mode2_capture`, link-time wraps around the reference's own calls, so every
//! input and every state is what the encoder really produces at 9.6, 16.4 and 24.4 kbit/s):
//!
//! * `coder_acelp` on the whole encoder state before (`in.`) and after (`st.`) the call, and on
//!   every buffer it writes;
//! * `bass_pf_enc`, the estimate of the bass post-filter gain;
//! * the functions `coder_acelp` calls, each on its own inputs and outputs: `E_ACELP_adaptive_codebook`
//!   (with `E_ACELP_xy1_corr` and `E_ACELP_codebook_target_update`), `E_ACELP_innovative_codebook`
//!   (with `E_ACELP_4t`, `E_ACELP_xh_corr`, the pulse search and the indexing), `E_ACELP_xy2_corr`,
//!   `encode_acelp_gains` (`gain_enc`, `gain_enc_uv`), `gauss_L2`, `Mode2_gp_clip`,
//!   `Mode2_pit_encode` (`Mode2_abs_pit_enc`, `Mode2_delta_pit_enc`, `limit_T0_voiced`,
//!   `limit_T0_voiced2`) and `E_GAIN_closed_loop_search` (`E_GAIN_norm_corr` and the interpolations).
//!
//! The paths the encoder's conformance runs do not reach are proven in `enc_acelp_mode2_corpus.rs`.

use siphon_rtp_codec::evs::enc::bass_psfilter_enc::bass_pf_enc;
use siphon_rtp_codec::evs::enc::cod_ace::coder_acelp;
use siphon_rtp_codec::evs::enc::cod_uv::gauss_l2;
use siphon_rtp_codec::evs::enc::enc_acelp::{
    e_acelp_adaptive_codebook, e_acelp_innovative_codebook, e_acelp_xy2_corr, AcelpCbkCorr,
};
use siphon_rtp_codec::evs::enc::enc_gain::e_gain_closed_loop_search;
use siphon_rtp_codec::evs::enc::gp_clip::mode2_gp_clip;
use siphon_rtp_codec::evs::enc::pit_enc::{mode2_pit_encode, Mode2Pitch, Mode2PitchRange};
use siphon_rtp_codec::evs::enc::q_gain2p::encode_acelp_gains;
use siphon_rtp_codec::evs::enc::state::MemBpf;
use siphon_rtp_codec::evs::rom::PULSECONFTABLE;
use siphon_rtp_codec::itu::stl2009::StlFlags;

use crate::common::{oracle_binary, Case};
use crate::enc_acelp_modes::{capture, check, check_state, context, par_map, state_before, Tally};
use crate::evs_enc_cases::{all_cases, required, vectors_dir, EncCase};

/// `L_EXC_MEM`: the history in front of the excitation the reference's pointer points into.
pub(crate) const EXC_HIST: usize = 320;
/// `PIT16k_MAX * 2`: the history in front of the TBE excitation.
const BWE_HIST: usize = 578;
/// The parameter value the capture fills the array with before the call.
pub(crate) const SENTINEL: i16 = -31337;

pub(crate) struct Setup {
    pub(crate) binary: std::path::PathBuf,
    pub(crate) root: std::path::PathBuf,
    pub(crate) cases: Vec<EncCase>,
}

pub(crate) fn setup() -> Option<Setup> {
    let binary = oracle_binary("enc_acelp_mode2_capture")?;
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

/// The cases of one fixed MODE2 rate and bandwidth without options, whose ACELP frames are coded
/// by `coder_acelp` (9.6, 16.4 and 24.4 kbit/s; the rates from 48 kbit/s are TCX only). With
/// `one_input` only the first input of each rate and bandwidth.
pub(crate) fn mode2_cases(cases: &[EncCase], one_input: bool) -> Vec<&EncCase> {
    let mut seen = std::collections::BTreeSet::new();
    cases
        .iter()
        .filter(|case| {
            let config = &case.config;
            !config.opt_amr_wb
                && !config.opt_rf_on
                && !config.opt_dtx_on
                && !config.opt_sc_vbr
                && config.rate_schedule.is_none()
                && config.bandwidth_schedule.is_none()
                && config.rf_file.is_none()
                && [9600, 16400, 24400].contains(&config.total_brate)
        })
        .filter(|case| {
            let key = if one_input {
                format!("{} {}", case.config.total_brate, case.config.input_fs)
            } else {
                case.args[..case.args.len() - 1].join(" ")
            };
            seen.insert(key)
        })
        .collect()
}

pub(crate) fn corr_from(values: &[i16]) -> AcelpCbkCorr {
    AcelpCbkCorr {
        xx: values[0],
        y1y1: values[1],
        y2y2: values[2],
        xy1: values[3],
        xy2: values[4],
        y1y2: values[5],
        xx_e: values[6],
        y1y1_e: values[7],
        y2y2_e: values[8],
        xy1_e: values[9],
        xy2_e: values[10],
        y1y2_e: values[11],
    }
}

pub(crate) fn corr_to(corr: &AcelpCbkCorr) -> Vec<i16> {
    vec![
        corr.xx,
        corr.y1y1,
        corr.y2y2,
        corr.xy1,
        corr.xy2,
        corr.y1y2,
        corr.xx_e,
        corr.y1y1_e,
        corr.y2y2_e,
        corr.xy1_e,
        corr.xy2_e,
        corr.y1y2_e,
    ]
}

pub(crate) fn check_buffer<T: PartialEq + std::fmt::Debug + Copy>(
    context: &str,
    name: &str,
    rust: &[T],
    reference: &[T],
) {
    assert_eq!(rust.len(), reference.len(), "{context}: {name} length");
    if let Some(index) = rust.iter().zip(reference).position(|(a, b)| a != b) {
        panic!(
            "{context}: {name} differs at [{index}]: rust {:?} ref {:?}",
            &rust[index..(index + 8).min(rust.len())],
            &reference[index..(index + 8).min(reference.len())]
        );
    }
}

/// `prm` as the reference wrote it through its pointer: the first `prm_count` words, of which
/// the ones the function really writes (the others keep what the array held, which is stale
/// stack in the reference's capture and the sentinel here: `coder_acelp` is compared on the whole
/// array).
pub(crate) fn check_prm(
    context: &str,
    record: &Case,
    prm: &[i16],
    count: usize,
    expected_written: usize,
) {
    assert_eq!(
        count,
        usize::try_from(record.out_i16("prm_count")).expect("count"),
        "{context}: prm_count"
    );
    let reference = record.out_i16s("prm");
    assert_eq!(reference.len(), count, "{context}: prm words");
    let mut written = 0;
    for (index, (&value, &expected)) in prm[..count].iter().zip(&reference).enumerate() {
        if value != SENTINEL {
            assert_eq!(value, expected, "{context}: prm[{index}]");
            written += 1;
        }
    }
    assert_eq!(written, expected_written, "{context}: words written");
}

fn print_tally(name: &str, labels: &[&str], tally: &[usize]) {
    let line: Vec<String> = labels
        .iter()
        .zip(tally)
        .map(|(label, count)| format!("{label} {count}"))
        .collect();
    eprintln!("{name}: {}", line.join(", "));
}

#[test]
fn coder_acelp_matches_the_reference_on_the_whole_state() {
    const CALLS: usize = 0;
    const UNVOICED: usize = 1;
    const MODEL_1: usize = 2;
    const MODEL_2: usize = 3;
    const MODEL_3: usize = 4;
    const MODEL_4: usize = 5;
    const WITH_TBE: usize = 6;
    const COVARIANCE: usize = 7;
    const GAUSSIAN_GAINS: usize = 8;
    const NO_PITCH_CODEBOOK: usize = 9;
    const AFTER_TCX: usize = 10;
    const L_FRAME_16K: usize = 11;

    let Some(setup) = setup() else {
        return;
    };
    let cases = mode2_cases(&setup.cases, true);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(&setup.binary, &setup.root, "coder_acelp", 9, 14, case)
            .iter()
            .enumerate()
        {
            let context = context(case, index);
            for flag in [
                "cfg_is_state",
                "mem_is_lpdmem",
                "plc_is_state",
                "speech_is_state",
                "synth_is_state",
            ] {
                assert_eq!(record.i16(flag), 1, "{context}: {flag}");
            }
            let mut st = state_before(case, record);
            let coder_type = record.i16("coder_type");
            let a = record.i16s("a");
            let aq = record.i16s("aq");
            let voicing = record.i16s("voicing");
            let t_op = record.i16s("t_op");
            let mut prm = vec![SENTINEL; record.out_i16s("prm").len()];
            let mut pitch_buf = record.i16s("pitch_buf");
            let mut voice_factors = record.i16s("voice_factors");
            let mut bwe_exc = record.i16s("bwe_exc");
            let (ltp_bits, cdk_modes, gains_mode_7, last_core) = (
                st.acelp_cfg.ltp_bits,
                st.acelp_cfg.ltp_mode,
                st.acelp_cfg.gains_mode.contains(&7),
                st.last_core,
            );
            let result = coder_acelp(
                &mut st,
                coder_type,
                &a,
                &aq,
                &voicing,
                &t_op,
                &mut prm,
                record.i16("stab_fac"),
                record.i16("target_bits"),
                record.i16("q_new"),
                record.i16("shift"),
                &mut pitch_buf,
                &mut voice_factors,
                &mut bwe_exc,
                BWE_HIST,
            );
            assert_eq!(result, record.out_i16("result"), "{context}: result");
            check_buffer(&context, "prm", &prm, &record.out_i16s("prm"));
            check_buffer(
                &context,
                "pitch_buf",
                &pitch_buf,
                &record.out_i16s("pitch_buf"),
            );
            check_buffer(
                &context,
                "voice_factors",
                &voice_factors,
                &record.out_i16s("voice_factors"),
            );
            check_buffer(&context, "bwe_exc", &bwe_exc, &record.out_i16s("bwe_exc"));
            check_state(&mut st, record, &context);

            tally.add(CALLS, 1);
            tally.add(UNVOICED, usize::from(ltp_bits == 0));
            tally.add(MODEL_1, usize::from(cdk_modes == 1));
            tally.add(MODEL_2, usize::from(cdk_modes == 2));
            tally.add(MODEL_3, usize::from(cdk_modes == 3));
            tally.add(MODEL_4, usize::from(cdk_modes == 4));
            tally.add(WITH_TBE, usize::from(st.igf != 0));
            tally.add(COVARIANCE, usize::from(st.acelp_autocorr == 0));
            tally.add(GAUSSIAN_GAINS, usize::from(gains_mode_7));
            tally.add(NO_PITCH_CODEBOOK, usize::from(ltp_bits == 0));
            tally.add(AFTER_TCX, usize::from(last_core > 0));
            tally.add(L_FRAME_16K, usize::from(st.l_frame == 320));
        }
        tally
    });
    let tally = Tally::sum(results);
    print_tally(
        "coder_acelp",
        &[
            "calls",
            "unvoiced",
            "model 1",
            "model 2",
            "model 3",
            "model 4",
            "tbe",
            "covariance",
            "gaussian gains",
            "no pitch codebook",
            "after tcx",
            "16 kHz core",
        ],
        &tally,
    );
    assert!(tally[CALLS] >= 100, "{tally:?}");
    for slot in [
        UNVOICED,
        MODEL_1,
        MODEL_2,
        MODEL_3,
        MODEL_4,
        WITH_TBE,
        COVARIANCE,
        L_FRAME_16K,
    ] {
        assert!(tally[slot] > 0, "slot {slot} not covered: {tally:?}");
    }
}

#[test]
fn bass_pf_enc_matches_the_reference() {
    const CALLS: usize = 0;
    const MODE_2: usize = 1;
    const NONZERO_GAIN: usize = 2;
    const SHORT_PERIOD: usize = 3;
    const L_FRAME_16K: usize = 4;
    let Some(setup) = setup() else {
        return;
    };
    let cases = mode2_cases(&setup.cases, false);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(&setup.binary, &setup.root, "bass_pf_enc", 3, 60, case)
            .iter()
            .enumerate()
        {
            let context = context(case, index);
            let mut mem = MemBpf::zeroed();
            mem.noise_buf
                .copy_from_slice(&record.i16s("in_noise_buf")[..30]);
            mem.error_buf
                .copy_from_slice(&record.i16s("in_error_buf")[..15]);
            mem.lp_error = record.i32("in_lp_error");
            mem.lp_error_ener = record.i32("in_lp_error_ener");
            mem.noise_shift_old = record.i16("in_noise_shift_old");
            let (orig, syn) = (record.i16s("orig"), record.i16s("syn"));
            let l_frame = record.i16("l_frame");
            let mut gain_factor_param = 0i16;
            let result = bass_pf_enc(
                &orig,
                0,
                &syn,
                320,
                &record.i16s("t_sf"),
                &record.i16s("gaint_sf"),
                l_frame,
                record.i16("l_subfr"),
                &mut gain_factor_param,
                record.i16("mode"),
                &mut mem,
            );
            assert_eq!(result, record.out_i16("result"), "{context}: result");
            check(
                record,
                "gain_factor_param",
                &gain_factor_param,
                &record.out_i16("gain_factor_param"),
            );
            check_buffer(
                &context,
                "noise_buf",
                &mem.noise_buf,
                &record.out_i16s("out_noise_buf"),
            );
            check_buffer(
                &context,
                "error_buf",
                &mem.error_buf,
                &record.out_i16s("out_error_buf"),
            );
            assert_eq!(
                mem.lp_error,
                record.out_i32("out_lp_error"),
                "{context}: lp_error"
            );
            assert_eq!(
                mem.lp_error_ener,
                record.out_i32("out_lp_error_ener"),
                "{context}: lp_error_ener"
            );
            assert_eq!(
                mem.noise_shift_old,
                record.out_i16("out_noise_shift_old"),
                "{context}: noise_shift_old"
            );
            tally.add(CALLS, 1);
            tally.add(MODE_2, usize::from(record.i16("mode") == 2));
            tally.add(NONZERO_GAIN, usize::from(gain_factor_param != 2));
            tally.add(
                SHORT_PERIOD,
                usize::from(
                    record
                        .i16s("t_sf")
                        .iter()
                        .zip(record.i16s("gaint_sf"))
                        .any(|(&t, g)| g > 0 && i32::from(t) + 64 > i32::from(l_frame)),
                ),
            );
            tally.add(L_FRAME_16K, usize::from(l_frame == 320));
        }
        tally
    });
    let tally = Tally::sum(results);
    print_tally(
        "bass_pf_enc",
        &[
            "calls",
            "mode 2",
            "gain factor not 2",
            "period near the frame end",
            "16 kHz core",
        ],
        &tally,
    );
    for slot in [CALLS, MODE_2, NONZERO_GAIN, L_FRAME_16K] {
        assert!(tally[slot] > 0, "slot {slot} not covered: {tally:?}");
    }
}

#[test]
fn adaptive_codebook_matches_the_reference() {
    const CALLS: usize = 0;
    const NORMAL: usize = 1;
    const FULL_BAND: usize = 2;
    const LOW_PASS: usize = 3;
    const SELECTED_LOW_PASS: usize = 4;
    const CLIPPED: usize = 5;
    const RESOLUTION_6: usize = 6;
    let Some(setup) = setup() else {
        return;
    };
    let cases = mode2_cases(&setup.cases, false);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(&setup.binary, &setup.root, "adaptive", 7, 80, case)
            .iter()
            .enumerate()
        {
            let context = context(case, index);
            let mut exc = record.i16s("exc");
            let mut y1 = record.i16s("y1");
            let mut g_corr = corr_from(&record.i16s("g_corr"));
            let mut prm = vec![SENTINEL; 8];
            let mut prm_at = 0usize;
            let mut pitch_gain = record.i16("pitch_gain");
            let mut lp_select = 0i16;
            let mode = record.i16("mode");
            e_acelp_adaptive_codebook(
                &mut exc,
                EXC_HIST,
                record.i16("t0"),
                record.i16("t0_frac"),
                record.i16("t0_res"),
                record.i16("t0_res_max"),
                mode,
                record.i16("i_subfr"),
                record.i16("l_subfr"),
                record.i16("l_frame"),
                &record.i16s("h1"),
                record.i16("clip_gain"),
                &record.i16s("xn"),
                &mut y1,
                &mut g_corr,
                &mut prm,
                &mut prm_at,
                &mut pitch_gain,
                record.i16("exp_xn"),
                record.i16("rf_mode"),
                record.i16("rf_coder_type"),
                &mut lp_select,
            );
            check_buffer(&context, "exc", &exc, &record.out_i16s("exc"));
            check_buffer(&context, "y1", &y1, &record.out_i16s("y1"));
            check_buffer(
                &context,
                "g_corr",
                &corr_to(&g_corr),
                &record.out_i16s("g_corr"),
            );
            check_prm(&context, record, &prm, prm_at, usize::from(mode == 2));
            check(
                record,
                "pitch_gain",
                &pitch_gain,
                &record.out_i16("pitch_gain"),
            );
            check(
                record,
                "lp_select",
                &lp_select,
                &record.out_i16("lp_select"),
            );
            tally.add(CALLS, 1);
            tally.add(NORMAL, usize::from(mode == 2));
            tally.add(FULL_BAND, usize::from(mode == 1));
            tally.add(LOW_PASS, usize::from(mode == 0));
            tally.add(SELECTED_LOW_PASS, usize::from(lp_select == 0 && mode == 2));
            tally.add(CLIPPED, usize::from(pitch_gain == 15565));
            tally.add(RESOLUTION_6, usize::from(record.i16("t0_res_max") == 6));
        }
        tally
    });
    let tally = Tally::sum(results);
    print_tally(
        "E_ACELP_adaptive_codebook",
        &[
            "calls",
            "normal",
            "full band",
            "low pass",
            "low pass selected",
            "gain clipped",
            "resolution 6",
        ],
        &tally,
    );
    assert!(tally[CALLS] > 500, "{tally:?}");
    assert!(
        tally[NORMAL] > 0 && tally[SELECTED_LOW_PASS] > 0,
        "{tally:?}"
    );
}

#[test]
fn innovative_codebook_matches_the_reference() {
    const CALLS: usize = 0;
    const COVARIANCE: usize = 1;
    const AUTOCORRELATION: usize = 2;
    const FORMANT_TILT: usize = 3;
    const FORMANT_SHARPENING: usize = 4;
    const PRE_EMPHASIS: usize = 5;
    const PITCH_SHARPENING: usize = 6;
    const PHASE_SCRAMBLING: usize = 7;
    const SWITCHED_FRAME: usize = 8;
    let Some(setup) = setup() else {
        return;
    };
    let cases = mode2_cases(&setup.cases, false);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(&setup.binary, &setup.root, "innovative", 11, 80, case)
            .iter()
            .enumerate()
        {
            let context = context(case, index);
            let mut y2 = vec![0i16; 64];
            let mut code = vec![0i16; 64];
            let mut prm = vec![SENTINEL; 16];
            // the pulse index takes ceil(bits / 16) words of the 8 the call advances over
            let innovative_words = usize::try_from(
                (PULSECONFTABLE[usize::try_from(record.i16("mode")).expect("mode")].bits + 15) / 16,
            )
            .expect("words");
            let mut prm_at = 0usize;
            let mut flags = StlFlags {
                carry: record.i16("carry") != 0,
                ..StlFlags::default()
            };
            e_acelp_innovative_codebook(
                &record.i16s("exc"),
                record.i16("t0"),
                record.i16("t0_frac"),
                record.i16("t0_res"),
                record.i16("gain_pit"),
                record.i16("tilt_code"),
                record.i16("mode"),
                record.i16("formant_enh"),
                record.i16("formant_tilt"),
                record.i16("formant_enh_num"),
                record.i16("formant_enh_den"),
                record.i16("pitch_sharpening"),
                record.i16("pre_emphasis"),
                record.i16("phase_scrambling"),
                record.i16("i_subfr"),
                &record.i16s("aq"),
                &record.i16s("h1"),
                &record.i16s("xn"),
                &record.i16s("cn"),
                &record.i16s("y1"),
                &mut y2,
                i8::try_from(record.i16("acelpautoc")).expect("flag"),
                &mut prm,
                &mut prm_at,
                &mut code,
                record.i16("shift"),
                record.i16("l_frame"),
                record.i16("last_l_frame"),
                record.i32("total_brate"),
                &mut flags,
            );
            check_buffer(&context, "y2", &y2, &record.out_i16s("y2"));
            check_buffer(&context, "code", &code, &record.out_i16s("code"));
            check_prm(&context, record, &prm, prm_at, innovative_words);
            check(
                record,
                "carry",
                &i16::from(flags.carry),
                &record.out_i16("carry"),
            );
            tally.add(CALLS, 1);
            tally.add(COVARIANCE, usize::from(record.i16("acelpautoc") == 0));
            tally.add(AUTOCORRELATION, usize::from(record.i16("acelpautoc") != 0));
            tally.add(FORMANT_TILT, usize::from(record.i16("formant_tilt") != 0));
            tally.add(
                FORMANT_SHARPENING,
                usize::from(record.i16("formant_enh") != 0),
            );
            tally.add(PRE_EMPHASIS, usize::from(record.i16("pre_emphasis") != 0));
            tally.add(
                PITCH_SHARPENING,
                usize::from(record.i16("pitch_sharpening") != 0),
            );
            tally.add(
                PHASE_SCRAMBLING,
                usize::from(record.i16("phase_scrambling") != 0),
            );
            tally.add(
                SWITCHED_FRAME,
                usize::from(record.i16("l_frame") != record.i16("last_l_frame")),
            );
        }
        tally
    });
    let tally = Tally::sum(results);
    print_tally(
        "E_ACELP_innovative_codebook",
        &[
            "calls",
            "covariance",
            "autocorrelation",
            "formant tilt",
            "formant sharpening",
            "pre-emphasis",
            "pitch sharpening",
            "phase scrambling",
            "after a frame length change",
        ],
        &tally,
    );
    assert!(tally[CALLS] > 500, "{tally:?}");
    assert!(
        tally[COVARIANCE] > 0 && tally[AUTOCORRELATION] > 0,
        "{tally:?}"
    );
}

#[test]
fn xy2_corr_and_the_gain_quantisers_match_the_reference() {
    const XY2_CALLS: usize = 0;
    const GAIN_CALLS: usize = 1;
    const MEMORY_LESS: usize = 2;
    const UNVOICED_GAINS: usize = 3;
    const GACELP: usize = 4;
    const CLIPPED: usize = 5;
    const SIZE_5B: usize = 6;
    const SIZE_6B: usize = 7;
    const SIZE_7B: usize = 8;
    let Some(setup) = setup() else {
        return;
    };
    let cases = mode2_cases(&setup.cases, false);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(&setup.binary, &setup.root, "xy2", 5, 60, case)
            .iter()
            .enumerate()
        {
            let context = context(case, index);
            let mut g_corr = corr_from(&record.i16s("g_corr"));
            e_acelp_xy2_corr(
                &record.i16s("xn"),
                &record.i16s("y1"),
                &record.i16s("y2"),
                &mut g_corr,
                record.i16("l_subfr"),
                record.i16("exp_xn"),
            );
            check_buffer(
                &context,
                "g_corr",
                &corr_to(&g_corr),
                &record.out_i16s("g_corr"),
            );
            tally.add(XY2_CALLS, 1);
        }
        for (index, record) in capture(&setup.binary, &setup.root, "gains", 5, 80, case)
            .iter()
            .enumerate()
        {
            let context = context(case, index);
            let mut gain_pit = record.i16("gain_pit");
            let (mut gain_code, mut past_gcode, mut gain_inov) = (0i32, 0i32, 0i16);
            let mut gain_code2 = record.i32("gain_code2");
            let mut prm = vec![SENTINEL; 4];
            let mut prm_at = 0usize;
            let gains_mode = record.i16("gains_mode");
            encode_acelp_gains(
                &record.i16s("code"),
                gains_mode,
                record.i16("mean_ener_code"),
                record.i16("clip_gain"),
                &corr_from(&record.i16s("g_corr")),
                &mut gain_pit,
                &mut gain_code,
                &mut prm,
                &mut prm_at,
                &mut past_gcode,
                &mut gain_inov,
                record.i16("l_subfr"),
                &record.i16s("code2"),
                &mut gain_code2,
                i8::try_from(record.i16("noisy_speech_flag")).expect("flag"),
            );
            check(record, "gain_pit", &gain_pit, &record.out_i16("gain_pit"));
            check(
                record,
                "gain_code",
                &gain_code,
                &record.out_i32("gain_code"),
            );
            check_prm(&context, record, &prm, prm_at, 1);
            check(
                record,
                "past_gcode",
                &past_gcode,
                &record.out_i32("past_gcode"),
            );
            check(
                record,
                "gain_inov",
                &gain_inov,
                &record.out_i16("gain_inov"),
            );
            check(
                record,
                "gain_code2",
                &gain_code2,
                &record.out_i32("gain_code2"),
            );
            tally.add(GAIN_CALLS, 1);
            tally.add(MEMORY_LESS, usize::from((1..=3).contains(&gains_mode)));
            tally.add(UNVOICED_GAINS, usize::from(gains_mode == 6));
            tally.add(GACELP, usize::from(gains_mode == 7));
            tally.add(CLIPPED, usize::from(record.i16("clip_gain") == 1));
            tally.add(SIZE_5B, usize::from(gains_mode == 1));
            tally.add(SIZE_6B, usize::from(gains_mode == 2));
            tally.add(SIZE_7B, usize::from(gains_mode == 3));
        }
        tally
    });
    let tally = Tally::sum(results);
    print_tally(
        "xy2 and gains",
        &[
            "xy2",
            "gains",
            "memory-less",
            "unvoiced",
            "gacelp",
            "clip",
            "5b",
            "6b",
            "7b",
        ],
        &tally,
    );
    for slot in [
        XY2_CALLS,
        GAIN_CALLS,
        MEMORY_LESS,
        UNVOICED_GAINS,
        SIZE_5B,
        SIZE_6B,
        SIZE_7B,
    ] {
        assert!(tally[slot] > 0, "slot {slot} not covered: {tally:?}");
    }
}

#[test]
fn gauss_l2_and_the_pitch_clipping_match_the_reference() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = mode2_cases(&setup.cases, false);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(&setup.binary, &setup.root, "gauss", 3, 40, case)
            .iter()
            .enumerate()
        {
            let context = context(case, index);
            let (mut code, mut y11) = (vec![0i16; 64], vec![0i16; 64]);
            let mut gain = 123_456;
            let mut g_corr = corr_from(&record.i16s("g_corr"));
            let mut seed = record.i16("seed");
            let mut flags = StlFlags {
                carry: record.i16("carry") != 0,
                ..StlFlags::default()
            };
            gauss_l2(
                &record.i16s("h"),
                &mut code,
                &record.i16s("y2"),
                &mut y11,
                &mut gain,
                &mut g_corr,
                record.i16("gain_pit"),
                record.i16("tilt_code"),
                &record.i16s("aq"),
                record.i16("formant_enh_num"),
                &mut seed,
                record.i16("shift"),
                &mut flags,
            );
            check_buffer(&context, "code", &code, &record.out_i16s("code"));
            check_buffer(&context, "y11", &y11, &record.out_i16s("y11"));
            check(record, "gain", &gain, &record.out_i32("gain"));
            check_buffer(
                &context,
                "g_corr",
                &corr_to(&g_corr),
                &record.out_i16s("g_corr"),
            );
            check(record, "seed", &seed, &record.out_i16("seed"));
            check(
                record,
                "carry",
                &i16::from(flags.carry),
                &record.out_i16("carry"),
            );
            tally.add(0, 1);
        }
        for (index, record) in capture(&setup.binary, &setup.root, "gp_clip", 5, 120, case)
            .iter()
            .enumerate()
        {
            let context = context(case, index);
            let mut mem = record.i16s("mem");
            let clip = mode2_gp_clip(
                &record.i16s("voicing"),
                record.i16("i_subfr"),
                record.i16("coder_type"),
                &record.i16s("xn"),
                &mut mem,
                record.i16("l_subfr"),
                record.i16("q_xn"),
            );
            check(record, "clip", &clip, &record.out_i16("result"));
            check_buffer(&context, "mem", &mem, &record.out_i16s("mem"));
            tally.add(1, 1);
            tally.add(2, usize::from(clip == 1));
            tally.add(3, usize::from(clip == 0));
        }
        tally
    });
    let tally = Tally::sum(results);
    print_tally(
        "gauss_L2 and Mode2_gp_clip",
        &["gauss", "gp_clip", "clipped", "not clipped"],
        &tally,
    );
    for slot in 0..2 {
        assert!(tally[slot] > 0, "slot {slot} not covered: {tally:?}");
    }
}

#[test]
fn pit_encode_and_the_closed_loop_search_match_the_reference() {
    const PIT_CALLS: usize = 0;
    const LOOP_CALLS: usize = 1;
    const MODEL_0: usize = 2;
    const MODEL_1: usize = 3;
    const MODEL_2: usize = 4;
    const MODEL_3: usize = 5;
    const MODEL_4: usize = 6;
    const FIRST_SUBFRAME: usize = 7;
    const FRACTIONAL: usize = 8;
    const RESOLUTION_6: usize = 9;
    let Some(setup) = setup() else {
        return;
    };
    let cases = mode2_cases(&setup.cases, false);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(&setup.binary, &setup.root, "pit_encode", 3, 200, case)
            .iter()
            .enumerate()
        {
            let context = context(case, index);
            let mut pitch = Mode2Pitch {
                t0_min: record.i16("t0_min"),
                t0_min_frac: record.i16("t0_min_frac"),
                t0_max: record.i16("t0_max"),
                t0_max_frac: record.i16("t0_max_frac"),
                t0: record.i16("t0"),
                t0_frac: record.i16("t0_frac"),
                t0_res: record.i16("t0_res"),
            };
            let range = Mode2PitchRange {
                pit_min: record.i16("pit_min"),
                pit_fr1: record.i16("pit_fr1"),
                pit_fr1b: record.i16("pit_fr1b"),
                pit_fr2: record.i16("pit_fr2"),
                pit_max: record.i16("pit_max"),
                pit_res_max: record.i16("pit_res_max"),
            };
            let mut prm = vec![SENTINEL; 4];
            let mut prm_at = 0usize;
            let coder_type = record.i16("coder_type");
            mode2_pit_encode(
                coder_type,
                record.i16("i_subfr"),
                &mut prm,
                &mut prm_at,
                &record.i16s("exc"),
                EXC_HIST,
                &record.i16s("t_op"),
                &mut pitch,
                &record.i16s("h1"),
                &record.i16s("xn"),
                &range,
            );
            for (name, value) in [
                ("t0_min", pitch.t0_min),
                ("t0_min_frac", pitch.t0_min_frac),
                ("t0_max", pitch.t0_max),
                ("t0_max_frac", pitch.t0_max_frac),
                ("t0", pitch.t0),
                ("t0_frac", pitch.t0_frac),
                ("t0_res", pitch.t0_res),
            ] {
                check(record, name, &value, &record.out_i16(name));
            }
            check_prm(&context, record, &prm, prm_at, 1);
            tally.add(PIT_CALLS, 1);
            tally.add(
                MODEL_0 + usize::try_from(coder_type).expect("coder type").min(4),
                1,
            );
            tally.add(FIRST_SUBFRAME, usize::from(record.i16("i_subfr") == 0));
            tally.add(FRACTIONAL, usize::from(pitch.t0_frac != 0));
            tally.add(RESOLUTION_6, usize::from(range.pit_res_max == 6));
        }
        for (index, record) in capture(&setup.binary, &setup.root, "closed_loop", 3, 200, case)
            .iter()
            .enumerate()
        {
            let context = context(case, index);
            let (mut frac, mut res) = (0i16, 0i16);
            let t0 = e_gain_closed_loop_search(
                &record.i16s("exc"),
                EXC_HIST,
                &record.i16s("xn"),
                &record.i16s("h"),
                record.i16("t0_min"),
                record.i16("t0_min_frac"),
                record.i16("t0_max"),
                record.i16("t0_max_frac"),
                record.i16("t0_min_max_res"),
                &mut frac,
                &mut res,
                record.i16("pit_res_max"),
                record.i16("i_subfr"),
                record.i16("pit_min"),
                record.i16("pit_fr2"),
                record.i16("pit_fr1"),
                record.i16("l_subfr"),
            );
            assert_eq!(t0, record.out_i16("result"), "{context}: lag");
            assert_eq!(frac, record.out_i16("pit_frac"), "{context}: fraction");
            assert_eq!(res, record.out_i16("pit_res"), "{context}: resolution");
            tally.add(LOOP_CALLS, 1);
        }
        tally
    });
    let tally = Tally::sum(results);
    print_tally(
        "Mode2_pit_encode and E_GAIN_closed_loop_search",
        &[
            "pit_encode",
            "closed loop",
            "model 0",
            "model 1",
            "model 2",
            "model 3",
            "model 4",
            "first subframe",
            "fractional",
            "resolution 6",
        ],
        &tally,
    );
    for slot in [
        PIT_CALLS,
        LOOP_CALLS,
        MODEL_1,
        MODEL_2,
        MODEL_3,
        MODEL_4,
        FIRST_SUBFRAME,
        FRACTIONAL,
    ] {
        assert!(tally[slot] > 0, "slot {slot} not covered: {tally:?}");
    }
}
