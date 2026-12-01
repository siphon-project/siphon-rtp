//! The encoder's pitch bundle against `fn_enc_pitch` (`reference/evs/oracle/fn/enc_pitch.c`):
//! `pitch_ol.c`, `find_wsp_fx.c`, `cor_shif_fx.c`, `scale_enc_fx.c`, `lp_exc_e_fx.c`,
//! `gp_clip_fx.c` and `pit_enc_fx.c`, on the inputs the encoder feeds them (voiced and noisy
//! signals at the working scaling, the memories in their ranges, every mode of every call site).
//!
//! Each `replay_*` runs one oracle line through the Rust function and compares every output; the
//! calls of real encoder runs are replayed through the same functions in `enc_pitch_capture.rs`.

use siphon_rtp_codec::evs::cnst::IND_PITCH;
use siphon_rtp_codec::evs::com::bitstream::reset_indices_enc;
use siphon_rtp_codec::evs::enc::cor_shif::correlation_shift;
use siphon_rtp_codec::evs::enc::find_wsp::find_wsp;
use siphon_rtp_codec::evs::enc::gp_clip::{gp_clip, gp_clip_test_gain_pit, gp_clip_test_isf};
use siphon_rtp_codec::evs::enc::lp_exc_e::{corr_xy1_flagged, lp_filt_exc_enc};
use siphon_rtp_codec::evs::enc::pit_enc::{
    abs_pit_enc, delta_pit_enc, norm_corr, pit16k_q_enc, pit_encode, pit_q_enc, pitch_fr4,
};
use siphon_rtp_codec::evs::enc::pitch_ol::{
    dot_product12_ol, dot_product12_ol_back, find_mult, lp_decim2_copy, pitch_coherence,
    pitch_neighbour, pitch_ol,
};
use siphon_rtp_codec::evs::enc::scale_enc::{
    preemph_scaled, scale_mem_enc, scale_mem_pre_proc, scale_wsp,
};
use siphon_rtp_codec::evs::enc::state::EncoderState;

use crate::common::{corpus_sized, mismatch, Case};

const CASES: usize = 3000;
/// `L_WSP_MEM`: the weighted speech memory in front of `wsp`.
const WSP_MEMORY: usize = 248;
/// The history of the excitation buffer the closed-loop oracles print before the current frame.
const EXC_HISTORY: usize = 320;

/// Compare every named output; panic on the first that differs.
fn check(case: &Case, outputs: &[(&str, Vec<i64>)]) {
    for (name, rust) in outputs {
        let reference: Vec<i64> = case.outputs[*name].clone();
        if let Some(message) = mismatch(case, name, rust, &reference) {
            panic!("{message}");
        }
    }
}

fn wide(values: &[i16]) -> Vec<i64> {
    values.iter().map(|&v| i64::from(v)).collect()
}

fn wide32(values: &[i32]) -> Vec<i64> {
    values.iter().map(|&v| i64::from(v)).collect()
}

fn one(value: i16) -> Vec<i64> {
    vec![i64::from(value)]
}

fn one32(value: i32) -> Vec<i64> {
    vec![i64::from(value)]
}

fn grid(values: Vec<i16>) -> [[i16; 8]; 3] {
    let mut out = [[0; 8]; 3];
    for (i, row) in out.iter_mut().enumerate() {
        row.copy_from_slice(&values[i * 8..i * 8 + 8]);
    }
    out
}

fn flat(values: &[[i16; 8]; 3]) -> Vec<i64> {
    values.iter().flatten().map(|&v| i64::from(v)).collect()
}

/// A `#[test]` that replays `$count` cases of the oracle's `$function` through `$replay`.
macro_rules! corpus_test {
    ($name:ident, $function:literal, $count:expr, $replay:ident) => {
        #[test]
        fn $name() {
            let Some(cases) = corpus_sized("enc_pitch", $function, $count) else {
                return;
            };
            for case in &cases {
                $replay(case);
            }
        }
    };
}

#[test]
fn the_pitch_indice_slot_is_the_references_enum_value() {
    let Some(cases) = corpus_sized("enc_pitch", "constants", 1) else {
        return;
    };
    check(&cases[0], &[("ind_pitch", one(IND_PITCH))]);
}

// ---------------------------------------------------------------- pitch_ol.c

pub fn replay_find_mult(case: &Case) {
    let (mut fac, mut corr) = (case.i16("fac"), case.i16("corr"));
    find_mult(
        &mut fac,
        case.i16("pitch0"),
        case.i16("pitch1"),
        case.i16("pit_max0"),
        &mut corr,
        case.i16("old_pitch"),
        case.i16("old_corr"),
        case.i16("delta"),
        case.i16("step"),
    );
    check(case, &[("fac", one(fac)), ("corr", one(corr))]);
}
corpus_test!(
    find_mult_matches_the_reference,
    "find_mult",
    CASES,
    replay_find_mult
);

pub fn replay_pitch_neighbour(case: &Case) {
    let mut corr = grid(case.i16s("corr"));
    pitch_neighbour(
        case.i16("sect0"),
        &case.i16s("pitch_tmp"),
        &grid(case.i16s("pitch")),
        &case.i16s("corr_tmp"),
        &mut corr,
        &case.i16s("thres1"),
        &case.i16s("ind_tmp"),
    );
    check(case, &[("corr", flat(&corr))]);
}
corpus_test!(
    pitch_neighbour_matches_the_reference,
    "pitch_neighbour",
    CASES,
    replay_pitch_neighbour
);

pub fn replay_pitch_coherence(case: &Case) {
    let result = pitch_coherence(
        case.i16("pitch0"),
        case.i16("pitch1"),
        case.i16("fac_max"),
        case.i16("diff_max"),
    );
    check(case, &[("result", one(result))]);
}
corpus_test!(
    pitch_coherence_matches_the_reference,
    "pitch_coherence",
    CASES,
    replay_pitch_coherence
);

pub fn replay_lp_decim2_copy(case: &Case) {
    let l = case.i16("l");
    let mut y = vec![0i16; 130];
    let mut mem = case.i16s("mem");
    lp_decim2_copy(&case.i16s("x"), &mut y, l, &mut mem);
    y.truncate(((l + 1) / 2) as usize);
    check(case, &[("y", wide(&y)), ("mem", wide(&mem))]);
}
corpus_test!(
    lp_decim2_copy_matches_the_reference,
    "lp_decim2_copy",
    CASES,
    replay_lp_decim2_copy
);

pub fn replay_dot_product12_ol(case: &Case) {
    let (mut sum1, mut exp, mut exp2) = (0, 0, 0);
    let result = dot_product12_ol(
        &mut sum1,
        &case.i16s("x"),
        &case.i16s("y"),
        case.i16("lg"),
        case.i16("lg2"),
        &mut exp,
        &mut exp2,
    );
    check(
        case,
        &[
            ("result", one32(result)),
            ("sum1", one(sum1)),
            ("exp", one(exp)),
            ("exp2", one(exp2)),
        ],
    );
}
corpus_test!(
    dot_product12_ol_matches_the_reference,
    "dot_product12_ol",
    CASES,
    replay_dot_product12_ol
);

pub fn replay_dot_product12_ol_back(case: &Case) {
    let (mut sum1, mut exp, mut exp2) = (0, 0, 0);
    let (x, y) = (case.i16s("x"), case.i16s("y"));
    let result = dot_product12_ol_back(
        &mut sum1,
        &x,
        x.len() - 1,
        &y,
        y.len() - 1,
        case.i16("lg"),
        case.i16("lg2"),
        &mut exp,
        &mut exp2,
    );
    check(
        case,
        &[
            ("result", one32(result)),
            ("sum1", one(sum1)),
            ("exp", one(exp)),
            ("exp2", one(exp2)),
        ],
    );
}
corpus_test!(
    dot_product12_ol_back_matches_the_reference,
    "dot_product12_ol_back",
    CASES,
    replay_dot_product12_ol_back
);

/// One `pitch_ol_fx` call; the open-loop voicing of the first half-frame.
pub fn replay_pitch_ol(case: &Case) -> i16 {
    let (mut pitch, mut voicing) = ([0i16; 3], [0i16; 3]);
    let (mut old_pitch, mut old_corr) = (case.i16("old_pitch"), case.i16("old_corr"));
    let (mut old_thres, mut delta_pit) = (case.i16("old_thres"), case.i16("delta_pit"));
    let mut st_old_wsp2 = case.i16s("st_old_wsp2");
    let mut mem_decim2 = case.i16s("mem_decim2");
    pitch_ol(
        &mut pitch,
        &mut voicing,
        &mut old_pitch,
        &mut old_corr,
        case.i16("corr_shift"),
        &mut old_thres,
        &mut delta_pit,
        &mut st_old_wsp2,
        &case.i16s("wsp"),
        &mut mem_decim2,
        case.i16("relE"),
        case.i16("last_class"),
        case.i16("bwidth"),
        case.i16("sc_vbr"),
    );
    check(
        case,
        &[
            ("pitch", wide(&pitch)),
            ("voicing", wide(&voicing)),
            ("old_pitch", one(old_pitch)),
            ("old_corr", one(old_corr)),
            ("old_thres", one(old_thres)),
            ("delta_pit", one(delta_pit)),
            ("st_old_wsp2", wide(&st_old_wsp2)),
            ("mem_decim2", wide(&mem_decim2)),
        ],
    );
    voicing[0]
}

#[test]
fn pitch_ol_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_pitch", "pitch_ol", CASES) else {
        return;
    };
    let (mut voiced, mut unvoiced) = (0, 0);
    for case in &cases {
        if replay_pitch_ol(case) > 20000 {
            voiced += 1;
        } else {
            unvoiced += 1;
        }
    }
    assert!(
        voiced > 100 && unvoiced > 100,
        "voiced {voiced} unvoiced {unvoiced}"
    );
}

// ------------------------------------------- find_wsp_fx.c, cor_shif_fx.c

pub fn replay_find_wsp(case: &Case) {
    let (l_frame, lookahead, nb_subfr) = (
        case.i16("l_frame"),
        case.i16("lookahead"),
        case.i16("nb_subfr"),
    );
    let mut wsp = vec![0i16; (l_frame + lookahead) as usize];
    let mut aw = vec![0i16; nb_subfr as usize * 17];
    let mut mem_wsp = case.i16("mem_wsp");
    let speech = case.i16s("speech");
    // the oracle prints the 16 samples of history before the frame
    find_wsp(
        &case.i16s("az"),
        &speech,
        16,
        &mut wsp,
        &mut mem_wsp,
        case.i16("preemph_fac"),
        l_frame,
        lookahead,
        64,
        &mut aw,
        case.i16("gamma"),
        nb_subfr,
    );
    check(
        case,
        &[
            ("wsp", wide(&wsp)),
            ("mem_wsp", one(mem_wsp)),
            ("aw", wide(&aw)),
        ],
    );
}
corpus_test!(
    find_wsp_matches_the_reference,
    "find_wsp",
    CASES,
    replay_find_wsp
);

pub fn replay_correlation_shift(case: &Case) {
    let result = correlation_shift(case.i16("noise"));
    check(case, &[("result", one(result))]);
}
corpus_test!(
    correlation_shift_matches_the_reference,
    "correlation_shift",
    70000,
    replay_correlation_shift
);

// ------------------------------------------------------------ scale_enc_fx.c

pub fn replay_scale_wsp(case: &Case) {
    let len = case.i16("len");
    let mut buffer = vec![0i16; WSP_MEMORY];
    buffer.extend(case.i16s("wsp"));
    let (mut old_wsp_max, mut shift) = (case.i16("old_wsp_max"), 0);
    let (mut q_exp, mut old_wsp_shift) = (case.i16("q_exp"), case.i16("old_wsp_shift"));
    let mut old_wsp = case.i16s("old_wsp");
    let mut mem_decim2 = case.i16s("mem_decim2");
    let mut old_wsp12k8 = case.i16s("old_wsp12k8");
    scale_wsp(
        &mut buffer,
        WSP_MEMORY,
        &mut old_wsp_max,
        &mut shift,
        &mut q_exp,
        &mut old_wsp_shift,
        &mut old_wsp,
        &mut mem_decim2,
        &mut old_wsp12k8,
        len,
    );
    check(
        case,
        &[
            ("wsp", wide(&buffer)),
            ("old_wsp_max", one(old_wsp_max)),
            ("shift", one(shift)),
            ("q_exp", one(q_exp)),
            ("old_wsp_shift", one(old_wsp_shift)),
            ("old_wsp", wide(&old_wsp)),
            ("mem_decim2", wide(&mem_decim2)),
            ("old_wsp12k8", wide(&old_wsp12k8)),
        ],
    );
}
corpus_test!(
    scale_wsp_matches_the_reference,
    "scale_wsp",
    CASES,
    replay_scale_wsp
);

pub fn replay_preemph_scaled(case: &Case) {
    let mut speech = case.i16s("speech");
    let (mut q_new, mut mem_preemph) = (case.i16("q_new"), case.i16("mem_preemph"));
    let mut q_max = case.i16s("q_max");
    preemph_scaled(
        &mut speech,
        &mut q_new,
        &mut mem_preemph,
        &mut q_max,
        case.i16("factor"),
        case.i16("bits"),
        case.i16("bit1"),
        5,
        case.i16("lframe"),
        case.i16("last_coder_type"),
        case.i16("search"),
    );
    check(
        case,
        &[
            ("speech", wide(&speech)),
            ("q_new", one(q_new)),
            ("mem_preemph", one(mem_preemph)),
            ("q_max", wide(&q_max)),
        ],
    );
}
corpus_test!(
    preemph_scaled_matches_the_reference,
    "preemph_scaled",
    CASES,
    replay_preemph_scaled
);

pub fn replay_scale_mem_pre_proc(case: &Case) {
    let mut old_speech = case.i16s("old_speech");
    let mut mem_wsp = case.i16("mem_wsp");
    let mut q_new = case.i16("q_new");
    let mut vectors: Vec<Vec<i32>> = [
        "enr_o", "bckr", "ave_enr", "ave_enr2", "bands1", "bands2", "bin_e",
    ]
    .iter()
    .map(|name| case.i32s(name))
    .collect();
    let [enr_o, bckr, ave_enr, ave_enr2, bands1, bands2, bin_e] = &mut vectors[..] else {
        unreachable!("seven vectors")
    };
    let e_min = scale_mem_pre_proc(
        case.i16("ini_frame"),
        case.i16("q_exp"),
        &mut q_new,
        (case.i16("use_old_speech") != 0).then_some(&mut old_speech[..]),
        &mut mem_wsp,
        enr_o,
        bckr,
        ave_enr,
        ave_enr2,
        bands1,
        bands2,
        bin_e,
    );
    check(
        case,
        &[
            ("e_min", one32(e_min)),
            ("q_new", one(q_new)),
            ("old_speech", wide(&old_speech)),
            ("mem_wsp", one(mem_wsp)),
            ("enr_o", wide32(&vectors[0])),
            ("bckr", wide32(&vectors[1])),
            ("ave_enr", wide32(&vectors[2])),
            ("ave_enr2", wide32(&vectors[3])),
            ("bands1", wide32(&vectors[4])),
            ("bands2", wide32(&vectors[5])),
            ("bin_e", wide32(&vectors[6])),
        ],
    );
}
corpus_test!(
    scale_mem_pre_proc_matches_the_reference,
    "scale_mem_pre_proc",
    CASES,
    replay_scale_mem_pre_proc
);

pub fn replay_scale_mem_enc(case: &Case) {
    let mut old_speech16k = case.i16s("old_speech16k");
    let mut old_exc = case.i16s("old_exc");
    let mut old_bwe_exc = case.i16s("old_bwe_exc");
    let mut mem_w0 = case.i16("mem_w0");
    let (mut mem_syn, mut mem_syn2) = (case.i16s("mem_syn"), case.i16s("mem_syn2"));
    let mut mem_deemp = case.i16("mem_deemp");
    let mut last_exc_dct_in = case.i16s("last_exc_dct_in");
    let mut old_input_lp = case.i16s("old_input_lp");
    scale_mem_enc(
        case.i16("q_exp"),
        &mut old_speech16k,
        &mut old_exc,
        &mut old_bwe_exc,
        &mut mem_w0,
        &mut mem_syn,
        &mut mem_syn2,
        &mut mem_deemp,
        &mut last_exc_dct_in,
        &mut old_input_lp,
    );
    check(
        case,
        &[
            ("old_speech16k", wide(&old_speech16k)),
            ("old_exc", wide(&old_exc)),
            ("old_bwe_exc", wide(&old_bwe_exc)),
            ("mem_w0", one(mem_w0)),
            ("mem_syn", wide(&mem_syn)),
            ("mem_syn2", wide(&mem_syn2)),
            ("mem_deemp", one(mem_deemp)),
            ("last_exc_dct_in", wide(&last_exc_dct_in)),
            ("old_input_lp", wide(&old_input_lp)),
        ],
    );
}
corpus_test!(
    scale_mem_enc_matches_the_reference,
    "scale_mem_enc",
    CASES,
    replay_scale_mem_enc
);

// --------------------------------------------------------------- gp_clip_fx.c

/// One `gp_clip_fx` call; its result.
pub fn replay_gp_clip(case: &Case) -> i16 {
    let mut mem = case.i16s("mem");
    let result = gp_clip(
        case.i32("core_brate"),
        &case.i16s("voicing"),
        case.i16("i_subfr"),
        case.i16("coder_type"),
        &case.i16s("xn"),
        &mut mem,
        case.i16("q_new"),
    );
    check(case, &[("result", one(result)), ("mem", wide(&mem))]);
    result
}

#[test]
fn gp_clip_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_pitch", "gp_clip", CASES) else {
        return;
    };
    let clipped: i32 = cases
        .iter()
        .map(|case| i32::from(replay_gp_clip(case)))
        .sum();
    assert!(clipped > 50 && clipped < CASES as i32 - 50, "{clipped}");
}

pub fn replay_gp_clip_test_isf(case: &Case) {
    let mut mem = case.i16s("mem");
    gp_clip_test_isf(
        case.i32("core_brate"),
        &case.i16s("isf"),
        &mut mem,
        case.i16("opt"),
    );
    check(case, &[("mem", wide(&mem))]);
}
corpus_test!(
    gp_clip_test_isf_matches_the_reference,
    "gp_clip_test_isf",
    CASES,
    replay_gp_clip_test_isf
);

pub fn replay_gp_clip_test_gain_pit(case: &Case) {
    let mut mem = case.i16s("mem");
    gp_clip_test_gain_pit(case.i32("core_brate"), case.i16("gain_pit"), &mut mem);
    check(case, &[("mem", wide(&mem))]);
}
corpus_test!(
    gp_clip_test_gain_pit_matches_the_reference,
    "gp_clip_test_gain_pit",
    CASES,
    replay_gp_clip_test_gain_pit
);

// ------------------------------------------------------------- lp_exc_e_fx.c

/// One `corr_xy1_fx` call; whether it left the STL `Overflow` flag set.
pub fn replay_corr_xy1(case: &Case) -> bool {
    let mut g_corr = [0i16; 4];
    let (gain, overflow) = corr_xy1_flagged(
        &case.i16s("xn"),
        &case.i16s("y1"),
        &mut g_corr,
        case.i16("l_subfr"),
        case.i16("norm_flag") != 0,
    );
    check(
        case,
        &[
            ("gain", one(gain)),
            ("g_corr", wide(&g_corr)),
            ("overflow", one(i16::from(overflow))),
        ],
    );
    overflow
}

#[test]
fn corr_xy1_matches_the_reference_including_the_overflow_flag() {
    let Some(cases) = corpus_sized("enc_pitch", "corr_xy1", CASES * 3) else {
        return;
    };
    let flagged = cases.iter().filter(|case| replay_corr_xy1(case)).count();
    let clear = cases.len() - flagged;
    assert!(
        flagged > 100 && clear > 100,
        "{flagged} flagged, {clear} clear"
    );
}

/// One `lp_filt_exc_enc_fx` call (`exc` printed with `pad` samples before the subframe's frame);
/// the selected filter and the subframe length.
pub fn replay_lp_filt_exc_enc(case: &Case, pad: usize) -> (i16, i16) {
    let l_subfr = case.i16("l_subfr");
    let mut exc = case.i16s("exc");
    let (mut y1, mut xn2) = (vec![0i16; 320], vec![0i16; 320]);
    let mut g_corr = [0i16; 4];
    let (mut gain_pit, mut lp_flag) = (case.i16("gain_pit"), case.i16("lp_flag"));
    let select = lp_filt_exc_enc(
        case.i16("codec_mode"),
        case.i32("core_brate"),
        case.i16("opt_amr_wb"),
        case.i16("coder_type"),
        case.i16("i_subfr"),
        &mut exc,
        pad,
        &case.i16s("h1"),
        &case.i16s("xn"),
        &mut y1,
        &mut xn2,
        l_subfr,
        case.i16("l_frame"),
        &mut g_corr,
        case.i16("clip_gain"),
        &mut gain_pit,
        &mut lp_flag,
    );
    y1.truncate(l_subfr as usize);
    xn2.truncate(l_subfr as usize);
    check(
        case,
        &[
            ("select", one(select)),
            ("exc", wide(&exc)),
            ("y1", wide(&y1)),
            ("xn2", wide(&xn2)),
            ("g_corr", wide(&g_corr)),
            ("gain_pit", one(gain_pit)),
            ("lp_flag", one(lp_flag)),
        ],
    );
    (select, l_subfr)
}

#[test]
fn lp_filt_exc_enc_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_pitch", "lp_filt_exc_enc", CASES * 3) else {
        return;
    };
    let (mut low_pass, mut full_band, mut long_subframes) = (0, 0, 0);
    for case in &cases {
        let (select, l_subfr) = replay_lp_filt_exc_enc(case, 8);
        if select == 0 {
            low_pass += 1;
        } else {
            full_band += 1;
        }
        long_subframes += i32::from(l_subfr > 64);
    }
    assert!(low_pass > 100 && full_band > 100 && long_subframes > 100);
}

// ------------------------------------------------------------- pit_enc_fx.c

pub fn replay_abs_pit_enc(case: &Case) {
    let result = abs_pit_enc(
        case.i16("fr_steps"),
        case.i16("limit_flag"),
        case.i16("t0"),
        case.i16("t0_frac"),
    );
    check(case, &[("result", one(result))]);
}
corpus_test!(
    abs_pit_enc_matches_the_reference,
    "abs_pit_enc",
    CASES,
    replay_abs_pit_enc
);

pub fn replay_delta_pit_enc(case: &Case) {
    let result = delta_pit_enc(
        case.i16("fr_steps"),
        case.i16("t0"),
        case.i16("t0_frac"),
        case.i16("t0_min"),
    );
    check(case, &[("result", one(result))]);
}
corpus_test!(
    delta_pit_enc_matches_the_reference,
    "delta_pit_enc",
    CASES,
    replay_delta_pit_enc
);

pub fn replay_norm_corr(case: &Case) {
    let (t_min, t_max) = (case.i16("t_min"), case.i16("t_max"));
    let mut ncorr = vec![0i16; (t_max - t_min + 1) as usize];
    norm_corr(
        &case.i16s("exc"),
        EXC_HISTORY,
        &case.i16s("xn"),
        &case.i16s("h"),
        t_min,
        t_max,
        &mut ncorr,
        case.i16("l_subfr"),
    );
    check(case, &[("ncorr", wide(&ncorr))]);
}
corpus_test!(
    norm_corr_matches_the_reference,
    "norm_corr",
    CASES,
    replay_norm_corr
);

/// One `pitch_fr4_fx` call; the chosen fraction.
pub fn replay_pitch_fr4(case: &Case) -> i16 {
    let mut pit_frac = 7;
    let t0 = pitch_fr4(
        &case.i16s("exc"),
        EXC_HISTORY,
        &case.i16s("xn"),
        &case.i16s("h"),
        case.i16("t0_min"),
        case.i16("t0_max"),
        &mut pit_frac,
        case.i16("i_subfr"),
        case.i16("limit_flag"),
        case.i16("t0_fr2"),
        case.i16("t0_fr1"),
        case.i16("l_frame"),
        case.i16("l_subfr"),
    );
    check(case, &[("t0", one(t0)), ("pit_frac", one(pit_frac))]);
    pit_frac
}

#[test]
fn pitch_fr4_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_pitch", "pitch_fr4", CASES) else {
        return;
    };
    let fractional = cases
        .iter()
        .filter(|case| replay_pitch_fr4(case) != 0)
        .count();
    assert!(fractional > 100, "{fractional} fractional lags");
}

/// The state's list of indices with the case's slots, widths and counters.
fn state_with_list(case: &Case) -> Box<EncoderState> {
    let mut st = Box::new(EncoderState::zeroed());
    reset_indices_enc(&mut st);
    let (slots, values, widths) = (case.i16s("slot"), case.i32s("value"), case.i16s("width"));
    for ((slot, value), width) in slots.iter().zip(&values).zip(&widths) {
        st.ind_list[*slot as usize].value = *value as u16;
        st.ind_list[*slot as usize].nb_bits = *width;
    }
    st.next_ind = case.i16("next_ind");
    st.last_ind = case.i16("last_ind");
    st.nb_bits_tot = case.i16("nb_bits_tot");
    st
}

/// The list of the state as the oracle prints it.
fn list_outputs(st: &EncoderState) -> Vec<(&'static str, Vec<i64>)> {
    let used: Vec<usize> = (0..st.ind_list.len())
        .filter(|&slot| st.ind_list[slot].nb_bits != -1)
        .collect();
    vec![
        ("slot", used.iter().map(|&s| s as i64).collect()),
        (
            "value",
            used.iter()
                .map(|&s| i64::from(st.ind_list[s].value))
                .collect(),
        ),
        (
            "width",
            used.iter()
                .map(|&s| i64::from(st.ind_list[s].nb_bits))
                .collect(),
        ),
        ("next_ind", one(st.next_ind)),
        ("last_ind", one(st.last_ind)),
        ("nb_bits_tot", one(st.nb_bits_tot)),
    ]
}

pub fn replay_pit_q_enc(case: &Case) {
    let mut st = state_with_list(case);
    let (mut t0_min, mut t0_max) = (case.i16("t0_min"), case.i16("t0_max"));
    pit_q_enc(
        &mut st,
        case.i16("opt_amr_wb"),
        case.i16("n_bits"),
        case.i16("delta"),
        case.i16("pit_flag"),
        case.i16("limit_flag"),
        case.i16("t0"),
        case.i16("t0_frac"),
        &mut t0_min,
        &mut t0_max,
    );
    let mut outputs = list_outputs(&st);
    outputs.push(("t0_min", one(t0_min)));
    outputs.push(("t0_max", one(t0_max)));
    check(case, &outputs);
}
corpus_test!(
    pit_q_enc_matches_the_reference,
    "pit_q_enc",
    CASES,
    replay_pit_q_enc
);

pub fn replay_pit16k_q_enc(case: &Case) {
    let mut st = state_with_list(case);
    let (mut t0_min, mut t0_max) = (case.i16("t0_min"), case.i16("t0_max"));
    pit16k_q_enc(
        &mut st,
        case.i16("n_bits"),
        case.i16("limit_flag"),
        case.i16("t0"),
        case.i16("t0_frac"),
        &mut t0_min,
        &mut t0_max,
    );
    let mut outputs = list_outputs(&st);
    outputs.push(("t0_min", one(t0_min)));
    outputs.push(("t0_max", one(t0_max)));
    check(case, &outputs);
}
corpus_test!(
    pit16k_q_enc_matches_the_reference,
    "pit16k_q_enc",
    CASES,
    replay_pit16k_q_enc
);

pub fn replay_pit_encode(case: &Case) {
    let mut st = state_with_list(case);
    let mut limit_flag = case.i16("limit_flag");
    let (mut t0_min, mut t0_max) = (case.i16("t0_min"), case.i16("t0_max"));
    let (mut t0, mut t0_frac) = (case.i16("t0"), case.i16("t0_frac"));
    let pitch = pit_encode(
        &mut st,
        case.i32("core_brate"),
        case.i16("opt_amr_wb"),
        case.i16("l_frame"),
        case.i16("coder_type"),
        &mut limit_flag,
        case.i16("i_subfr"),
        &case.i16s("exc"),
        EXC_HISTORY,
        case.i16("l_subfr"),
        &case.i16s("t_op"),
        &mut t0_min,
        &mut t0_max,
        &mut t0,
        &mut t0_frac,
        &case.i16s("h1"),
        &case.i16s("xn"),
    );
    let mut outputs = list_outputs(&st);
    outputs.push(("pitch", one(pitch)));
    outputs.push(("limit_flag", one(limit_flag)));
    outputs.push(("t0_min", one(t0_min)));
    outputs.push(("t0_max", one(t0_max)));
    outputs.push(("t0", one(t0)));
    outputs.push(("t0_frac", one(t0_frac)));
    check(case, &outputs);
}

#[test]
fn pit_encode_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_pitch", "pit_encode", CASES * 2) else {
        return;
    };
    let mut amr_wb = 0;
    for case in &cases {
        replay_pit_encode(case);
        amr_wb += i32::from(case.i16("opt_amr_wb") != 0);
    }
    let evs = cases.len() as i32 - amr_wb;
    assert!(amr_wb > 500 && evs > 500, "{amr_wb} AMR-WB IO, {evs} EVS");
}
