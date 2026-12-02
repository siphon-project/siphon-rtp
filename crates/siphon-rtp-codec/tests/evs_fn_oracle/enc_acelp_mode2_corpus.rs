//! The helpers of the MODE2 ACELP coder against `fn_enc_acelp_mode2`
//! (`reference/evs/oracle/fn/enc_acelp_mode2.c`), on the paths the real-run captures of
//! `enc_acelp_mode2.rs` do not reach: the clipping decisions, the channel-aware variants of the
//! adaptive codebook and of the pitch coder, noisy-speech gains, the pulse configuration switch at
//! a frame length change, and the functions the captures reach only through their callers.

use siphon_rtp_codec::evs::com::basop_util::basop_util_lin2db;
use siphon_rtp_codec::evs::com::tools::e_util_f_convolve;
use siphon_rtp_codec::evs::enc::enc_acelp::{
    e_acelp_adaptive_codebook, e_acelp_codebook_target_update, e_acelp_innovative_codebook,
    e_acelp_xh_corr, e_acelp_xy1_corr, AcelpCbkCorr,
};
use siphon_rtp_codec::evs::enc::gp_clip::mode2_gp_clip;
use siphon_rtp_codec::evs::enc::pit_enc::{
    limit_t0_voiced2, mode2_pit_encode, Mode2Pitch, Mode2PitchRange,
};
use siphon_rtp_codec::evs::enc::q_gain2p::encode_acelp_gains;
use siphon_rtp_codec::itu::stl2009::StlFlags;

use crate::common::{corpus_sized, mismatch, Case};
use crate::enc_acelp_mode2::{
    check_buffer, check_prm, corr_from, corr_to, EXC_HIST, SENTINEL,
};

const MODULE: &str = "enc_acelp_mode2";
const CASES: usize = 20_000;

fn check<T: PartialEq + std::fmt::Debug>(case: &Case, name: &str, rust: &T, reference: &T) {
    if let Some(message) = mismatch(case, name, rust, reference) {
        panic!("{message}");
    }
}

#[test]
fn f_convolve_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "f_convolve", CASES) else {
        return;
    };
    for case in &cases {
        let mut y = vec![0i16; 64];
        e_util_f_convolve(&case.i16s("x"), &case.i16s("h"), &mut y, 64);
        check(case, "y", &y, &case.out_i16s("y"));
    }
}

#[test]
fn lin2db_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "lin2db", CASES) else {
        return;
    };
    for case in &cases {
        let db = basop_util_lin2db(case.i32("x"), case.i16("x_e"), case.i16("energy"));
        check(case, "db", &db, &case.out_i16("db"));
    }
}

#[test]
fn target_update_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "target_update", CASES) else {
        return;
    };
    let (mut below_one, mut above_one) = (0, 0);
    for case in &cases {
        let mut x2 = vec![0i16; 64];
        let gain = case.i16("gain");
        e_acelp_codebook_target_update(&case.i16s("x"), &mut x2, &case.i16s("y"), gain, 64);
        check(case, "x2", &x2, &case.out_i16s("x2"));
        below_one += usize::from(gain < 1 << 14);
        above_one += usize::from(gain >= 1 << 14);
    }
    assert!(below_one > 1000 && above_one > 1000);
}

#[test]
fn xh_corr_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "xh_corr", CASES) else {
        return;
    };
    for case in &cases {
        let mut y = vec![0i16; 64];
        e_acelp_xh_corr(&case.i16s("x"), &mut y, &case.i16s("h"), 64);
        check(case, "y", &y, &case.out_i16s("y"));
    }
}

#[test]
fn xy1_corr_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "xy1", CASES) else {
        return;
    };
    let (mut limited, mut negative, mut unlimited) = (0, 0, 0);
    for case in &cases {
        let mut g_corr = AcelpCbkCorr::default();
        let gain = e_acelp_xy1_corr(
            &case.i16s("xn"),
            &case.i16s("y1"),
            &mut g_corr,
            case.i16("norm_flag"),
            64,
            case.i16("exp_xn"),
        );
        check(case, "gain", &gain, &case.out_i16("gain"));
        check(case, "g_corr", &corr_to(&g_corr), &case.out_i16s("g_corr"));
        negative += usize::from(g_corr.xy1 < 0);
        limited += usize::from(case.i16("norm_flag") == 1 && gain > 0);
        unlimited += usize::from(case.i16("norm_flag") == 0 && gain == 19661);
    }
    assert!(
        limited > 500 && negative > 500 && unlimited > 0,
        "{limited} {negative} {unlimited}"
    );
}

#[test]
fn adaptive_codebook_matches_the_reference_on_every_mode() {
    let Some(cases) = corpus_sized(MODULE, "adaptive", CASES) else {
        return;
    };
    let mut tally = [0usize; 8];
    for case in &cases {
        let mut exc = case.i16s("exc");
        let mut y1 = case.i16s("y1");
        let mut g_corr = corr_from(&case.i16s("g_corr"));
        let mut prm = vec![SENTINEL; 8];
        let mut prm_at = 0usize;
        let mut pitch_gain = case.i16("pitch_gain");
        let mut lp_select = -1i16;
        let mode = case.i16("mode");
        e_acelp_adaptive_codebook(
            &mut exc,
            EXC_HIST,
            case.i16("t0"),
            case.i16("t0_frac"),
            case.i16("t0_res"),
            case.i16("t0_res_max"),
            mode,
            case.i16("i_subfr"),
            64,
            case.i16("l_frame"),
            &case.i16s("h1"),
            case.i16("clip_gain"),
            &case.i16s("xn"),
            &mut y1,
            &mut g_corr,
            &mut prm,
            &mut prm_at,
            &mut pitch_gain,
            case.i16("exp_xn"),
            case.i16("rf_mode"),
            case.i16("rf_coder_type"),
            &mut lp_select,
        );
        let context = case.line.chars().take(60).collect::<String>();
        check_buffer(&context, "exc", &exc, &case.out_i16s("exc"));
        check(case, "y1", &y1, &case.out_i16s("y1"));
        check(case, "g_corr", &corr_to(&g_corr), &case.out_i16s("g_corr"));
        check_prm(&context, case, &prm, prm_at, usize::from(mode == 2));
        check(case, "pitch_gain", &pitch_gain, &case.out_i16("pitch_gain"));
        check(case, "lp_select", &lp_select, &case.out_i16("lp_select"));
        tally[usize::try_from(mode).expect("mode")] += 1;
        tally[3] += usize::from(case.i16("clip_gain") == 1 && pitch_gain == 15565);
        tally[4] += usize::from(case.i16("rf_mode") == 1);
        tally[5] += usize::from(case.i16("rf_mode") == 1 && case.i16("rf_coder_type") == 100);
        tally[6] += usize::from(case.i16("t0_res_max") == 6 && case.i16("rf_mode") == 0);
        tally[7] += usize::from(lp_select == 0 && mode == 2);
    }
    eprintln!("adaptive codebook corpus: {tally:?}");
    for (slot, count) in tally.iter().enumerate() {
        assert!(*count > 50, "slot {slot} covered {count} times");
    }
}

#[test]
fn innovative_codebook_matches_the_reference_on_every_pulse_configuration() {
    let Some(cases) = corpus_sized(MODULE, "innovative", 6000) else {
        return;
    };
    let (mut covariance, mut autocorrelation, mut reduced_search, mut formant_tilt) = (0, 0, 0, 0);
    for case in &cases {
        let mut y2 = vec![0i16; 64];
        let mut code = vec![0i16; 64];
        let mut prm = vec![SENTINEL; 16];
        let mut prm_at = 0usize;
        let mut flags = StlFlags {
            carry: case.i16("carry") != 0,
            ..StlFlags::default()
        };
        let mode = case.i16("mode");
        e_acelp_innovative_codebook(
            &case.i16s("exc"),
            case.i16("t0"),
            case.i16("t0_frac"),
            case.i16("t0_res"),
            case.i16("gain_pit"),
            case.i16("tilt_code"),
            mode,
            case.i16("formant_enh"),
            case.i16("formant_tilt"),
            case.i16("formant_enh_num"),
            case.i16("formant_enh_den"),
            case.i16("pitch_sharpening"),
            case.i16("pre_emphasis"),
            case.i16("phase_scrambling"),
            case.i16("i_subfr"),
            &case.i16s("aq"),
            &case.i16s("h1"),
            &case.i16s("xn"),
            &case.i16s("cn"),
            &case.i16s("y1"),
            &mut y2,
            i8::try_from(case.i16("acelpautoc")).expect("flag"),
            &mut prm,
            &mut prm_at,
            &mut code,
            case.i16("shift"),
            case.i16("l_frame"),
            case.i16("last_l_frame"),
            case.i32("total_brate"),
            &mut flags,
        );
        let context = case.line.chars().take(60).collect::<String>();
        check(case, "y2", &y2, &case.out_i16s("y2"));
        check(case, "code", &code, &case.out_i16s("code"));
        let words = (siphon_rtp_codec::evs::rom::PULSECONFTABLE
            [usize::try_from(mode).expect("mode")]
        .bits
            + 15)
            / 16;
        check_prm(
            &context,
            case,
            &prm,
            prm_at,
            usize::try_from(words).expect("words"),
        );
        check(
            case,
            "carry",
            &i16::from(flags.carry),
            &case.out_i16("carry"),
        );
        covariance += usize::from(case.i16("acelpautoc") == 0);
        autocorrelation += usize::from(case.i16("acelpautoc") != 0);
        reduced_search += usize::from(
            case.i32("total_brate") == 24400
                && case.i16("l_frame") != case.i16("last_l_frame")
                && case.i16("i_subfr") < 320,
        );
        formant_tilt += usize::from(case.i16("formant_tilt") != 0 && case.i16("formant_enh") != 0);
    }
    assert!(
        covariance > 500 && autocorrelation > 500 && reduced_search > 50 && formant_tilt > 50,
        "{covariance} {autocorrelation} {reduced_search} {formant_tilt}"
    );
}

#[test]
fn gain_quantisers_match_the_reference_with_clipping_and_noisy_speech() {
    let Some(cases) = corpus_sized(MODULE, "gains", CASES) else {
        return;
    };
    let mut tally = [0usize; 6];
    for case in &cases {
        let mut gain_pit = case.i16("gain_pit");
        let (mut gain_code, mut past_gcode, mut gain_inov) = (0i32, 0i32, 0i16);
        let mut gain_code2 = case.i32("gain_code2");
        let mut prm = vec![SENTINEL; 2];
        let mut prm_at = 0usize;
        let gains_mode = case.i16("gains_mode");
        encode_acelp_gains(
            &case.i16s("code"),
            gains_mode,
            case.i16("mean_ener_code"),
            case.i16("clip_gain"),
            &corr_from(&case.i16s("g_corr")),
            &mut gain_pit,
            &mut gain_code,
            &mut prm,
            &mut prm_at,
            &mut past_gcode,
            &mut gain_inov,
            64,
            &case.i16s("code2"),
            &mut gain_code2,
            i8::try_from(case.i16("noisy_speech_flag")).expect("flag"),
        );
        let context = case.line.chars().take(60).collect::<String>();
        check(case, "gain_pit", &gain_pit, &case.out_i16("gain_pit"));
        check(case, "gain_code", &gain_code, &case.out_i32("gain_code"));
        check_prm(&context, case, &prm, prm_at, 1);
        check(case, "past_gcode", &past_gcode, &case.out_i32("past_gcode"));
        check(case, "gain_inov", &gain_inov, &case.out_i16("gain_inov"));
        check(case, "gain_code2", &gain_code2, &case.out_i32("gain_code2"));
        tally[0] += usize::from((1..=3).contains(&gains_mode) && case.i16("clip_gain") == 1);
        tally[1] += usize::from((1..=3).contains(&gains_mode) && case.i16("clip_gain") == 0);
        tally[2] += usize::from(gains_mode == 6);
        tally[3] += usize::from(gains_mode == 7 && case.i16("noisy_speech_flag") == 1);
        tally[4] += usize::from(gains_mode == 7 && case.i16("noisy_speech_flag") == 0);
        tally[5] += usize::from(gains_mode == 3);
    }
    eprintln!("gains corpus: {tally:?}");
    for (slot, count) in tally.iter().enumerate() {
        assert!(*count > 100, "slot {slot} covered {count} times");
    }
}

#[test]
fn gp_clip_matches_the_reference_when_it_clips() {
    let Some(cases) = corpus_sized(MODULE, "gp_clip", CASES) else {
        return;
    };
    let (mut clipped, mut open) = (0, 0);
    for case in &cases {
        let mut mem = case.i16s("mem");
        let clip = mode2_gp_clip(
            &case.i16s("voicing"),
            case.i16("i_subfr"),
            case.i16("coder_type"),
            &case.i16s("xn"),
            &mut mem,
            64,
            case.i16("q_xn"),
        );
        check(case, "clip", &clip, &case.out_i16("result"));
        check(case, "mem", &mem, &case.out_i16s("mem"));
        clipped += usize::from(clip == 1);
        open += usize::from(clip == 0);
    }
    assert!(clipped > 1000 && open > 1000, "{clipped} {open}");
}

#[test]
fn pit_encode_matches_the_reference_for_every_coding_model() {
    let Some(cases) = corpus_sized(MODULE, "pit_encode", CASES) else {
        return;
    };
    let mut models = [0usize; 10];
    for case in &cases {
        let mut pitch = Mode2Pitch {
            t0_min: case.i16("t0_min"),
            t0_min_frac: case.i16("t0_min_frac"),
            t0_max: case.i16("t0_max"),
            t0_max_frac: case.i16("t0_max_frac"),
            t0: case.i16("t0"),
            t0_frac: case.i16("t0_frac"),
            t0_res: case.i16("t0_res"),
        };
        let range = Mode2PitchRange {
            pit_min: case.i16("pit_min"),
            pit_fr1: case.i16("pit_fr1"),
            pit_fr1b: case.i16("pit_fr1b"),
            pit_fr2: case.i16("pit_fr2"),
            pit_max: case.i16("pit_max"),
            pit_res_max: case.i16("pit_res_max"),
        };
        let mut prm = vec![SENTINEL; 2];
        let mut prm_at = 0usize;
        let coder_type = case.i16("coder_type");
        mode2_pit_encode(
            coder_type,
            case.i16("i_subfr"),
            &mut prm,
            &mut prm_at,
            &case.i16s("exc"),
            EXC_HIST,
            &case.i16s("t_op"),
            &mut pitch,
            &case.i16s("h1"),
            &case.i16s("xn"),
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
            check(case, name, &value, &case.out_i16(name));
        }
        let context = case.line.chars().take(60).collect::<String>();
        check_prm(
            &context,
            case,
            &prm,
            prm_at,
            usize::from(coder_type != 0),
        );
        models[usize::try_from(coder_type).expect("coder type")] += 1;
    }
    eprintln!("pit_encode corpus: {models:?}");
    for coder_type in [0, 1, 2, 3, 4, 8, 9] {
        assert!(models[coder_type] > 500, "model {coder_type}: {models:?}");
    }
}

#[test]
fn limit_t0_voiced2_matches_the_reference() {
    let Some(cases) = corpus_sized(MODULE, "limit_t0_voiced2", CASES) else {
        return;
    };
    let mut clamped = 0;
    for case in &cases {
        let limits = limit_t0_voiced2(
            case.i16("res"),
            &case.i16s("t_op"),
            case.i16("pit_min"),
            case.i16("pit_max"),
            case.i16("i_subfr"),
        );
        check(case, "t0_min", &limits.0, &case.out_i16("t0_min"));
        check(case, "t0_min_frac", &limits.1, &case.out_i16("t0_min_frac"));
        check(case, "t0_max", &limits.2, &case.out_i16("t0_max"));
        check(case, "t0_max_frac", &limits.3, &case.out_i16("t0_max_frac"));
        clamped += usize::from(limits.2 == case.i16("pit_max"));
    }
    assert!(clamped > 100, "{clamped}");
}
