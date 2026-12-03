//! The SC-VBR encoder's prototype analysis and quantiser against `fn_enc_scvbr_wi`: `DTFS_sub_fx`,
//! `DTFS_freq_corr_fx`, `DTFS_alignment_extract_td_fx`, `DTFS_alignment_fine_new_fx`,
//! `DTFS_getEngy_P2A_fx`, `DTFS_getEngy_band_fx`, `DTFS_getEngy_band_wb_fx`,
//! `DTFS_peaktoaverage_fx`, `ppp_extract_pitch_period_fx`, `getSpEngyFromResAmp_fx`,
//! `quant_target_fx`, `LPCPowSpect_fx`, `erb_diff_fx`, `erb_diff_search_fx`, `DTFS_quant_cw_fx`,
//! `DTFS_poleFilter_fx`, `quantize_uvg_fx`, `normalize_arr` and `synthesis_filter_fx`.
//!
//! The prototypes are built the way the encoder builds them (the reference's `DTFS_to_fs_fx` of a
//! pitch cycle, then the polar domain with the cut-offs normalised by 12800 for the quantiser).
//! The functions that take the encoder state are proven on the real encoder's calls by
//! `enc_scvbr.rs`.

use siphon_rtp_codec::evs::cnst::{M, MAXLAG_WI, PIT_MAX};
use siphon_rtp_codec::evs::com::tools::erb_diff_search;
use siphon_rtp_codec::evs::com::wi::{
    dtfs_alignment_extract_td, dtfs_alignment_fine_new, dtfs_freq_corr, dtfs_get_engy_band,
    dtfs_get_engy_band_wb, dtfs_get_engy_p2a, dtfs_new, dtfs_peaktoaverage, dtfs_pole_filter,
    dtfs_quant_cw, dtfs_sub, erb_diff, get_sin_cos_tab, get_sp_engy_from_res_amp, lpc_pow_spect,
    ppp_extract_pitch_period, quant_target, DtfsStructure,
};
use siphon_rtp_codec::evs::enc::nelp_enc::{normalize_arr, quantize_uvg};
use siphon_rtp_codec::evs::enc::voiced_enc::synthesis_filter;
use siphon_rtp_codec::evs::rom::{AMPCB1_NB_FX, AMPCB2_NB_FX, AMPCB2_WB_FX};

use crate::common::{corpus, mismatch, Case};

const TAB: usize = PIT_MAX as usize * 4 + 1;
const LAG_MAX: usize = MAXLAG_WI as usize;

fn check<T: PartialEq + std::fmt::Debug>(case: &Case, name: &str, rust: &T, reference: &T) {
    if let Some(message) = mismatch(case, name, rust, reference) {
        panic!("{message}");
    }
}

fn each(function: &str, mut body: impl FnMut(&Case)) -> usize {
    let Some(cases) = corpus("enc_scvbr_wi", function) else {
        return 0;
    };
    for case in &cases {
        body(case);
    }
    cases.len()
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

/// The sin / cos tables of `S_fx` / `C_fx` for the lag `l`.
fn tables(l: i16) -> (Box<[i16; TAB]>, Box<[i16; TAB]>) {
    let (mut s, mut c) = (Box::new([0_i16; TAB]), Box::new([0_i16; TAB]));
    get_sin_cos_tab(l, &mut s[..], &mut c[..]);
    (s, c)
}

#[test]
fn dtfs_sub_matches_the_reference() {
    let count = each("dtfs_sub", |case| {
        let (x1, x2) = (input_dtfs(case, "x1"), input_dtfs(case, "x2"));
        let r = dtfs_sub(&x1, &x2);
        // the reference leaves the harmonics above `X1.lag / 2` and Fs of its result uninitialised
        let n = (x1.lag / 2 + 1) as usize;
        check(case, "a", &r.a[..n].to_vec(), &case.out_i16s("r_a"));
        check(case, "b", &r.b[..n].to_vec(), &case.out_i16s("r_b"));
        let s = case.out_i16s("r_s");
        check(
            case,
            "s",
            &vec![
                r.lag,
                r.nh,
                r.nh_4khz,
                r.upper_cut_off_freq_of_interest,
                r.upper_cut_off_freq,
                r.q,
            ],
            &s,
        );
    });
    assert!(count == 0 || count == 2000);
}

#[test]
fn dtfs_freq_corr_matches_the_reference() {
    let (mut shorter, mut negative) = (0, 0);
    let count = each("dtfs_freq_corr", |case| {
        let (x1, x2) = (input_dtfs(case, "x1"), input_dtfs(case, "x2"));
        let mut q_out = -99;
        let r = dtfs_freq_corr(x1, &x2, case.i16("lband"), case.i16("hband"), &mut q_out);
        check(case, "r", &r, &case.out_i32("r"));
        check(case, "qout", &q_out, &case.out_i16("qout"));
        shorter += usize::from(x1.lag < x2.lag);
        negative += usize::from(r < 0);
    });
    assert!(
        count == 0 || (shorter > 100 && negative > 100),
        "{shorter} {negative}"
    );
}

#[test]
fn dtfs_alignment_extract_td_matches_the_reference() {
    let mut shifted = 0;
    let count = each("dtfs_alignment_extract_td", |case| {
        let idx = dtfs_alignment_extract_td(&case.i16s("x1"), &case.i16s("x2"), case.i16("lag"));
        check(case, "idx", &idx, &case.out_i16("idx"));
        shifted += usize::from(idx != 0);
    });
    assert!(count == 0 || shifted > 100, "{shifted}");
}

#[test]
fn dtfs_alignment_fine_new_matches_the_reference() {
    let mut shifts = std::collections::BTreeSet::new();
    let count = each("dtfs_alignment_fine_new", |case| {
        let (x1, x2) = (input_dtfs(case, "x1"), input_dtfs(case, "x2"));
        let (s, c) = tables(x2.lag);
        let shift = dtfs_alignment_fine_new(x1, &x2, &s[..], &c[..]);
        check(case, "shift", &shift, &case.out_i16("shift"));
        shifts.insert(shift);
    });
    assert!(count == 0 || shifts.len() > 20, "{shifts:?}");
}

#[test]
fn the_band_energies_match_the_reference() {
    let mut even = 0;
    let count = each("dtfs_get_engy", |case| {
        let x = input_dtfs(case, "x");
        let (lband, hband) = (case.i16("lband"), case.i16("hband"));
        check(case, "p2a", &dtfs_get_engy_p2a(&x), &case.out_i32("p2a"));
        check(
            case,
            "band",
            &dtfs_get_engy_band(&x, lband, hband),
            &case.out_i32("band"),
        );
        check(
            case,
            "wb",
            &dtfs_get_engy_band_wb(&x, lband, hband),
            &case.out_i32("wb"),
        );
        even += usize::from(x.lag % 2 == 0);
    });
    assert!(count == 0 || even > 500, "{even}");
}

#[test]
fn dtfs_peaktoaverage_matches_the_reference() {
    let mut silent = 0;
    each("dtfs_peaktoaverage", |case| {
        let x = input_dtfs(case, "x");
        let (mut pos, mut neg, mut q_pos, mut q_neg) = (0x5a5a_5a5a, 0x5a5a_5a5a, -77, -88);
        dtfs_peaktoaverage(&x, &mut pos, &mut q_pos, &mut neg, &mut q_neg);
        check(case, "pos", &pos, &case.out_i32("pos"));
        check(case, "qpos", &q_pos, &case.out_i16("qpos"));
        check(case, "neg", &neg, &case.out_i32("neg"));
        check(case, "qneg", &q_neg, &case.out_i16("qneg"));
        silent += usize::from(pos == 0);
    });
    assert!(silent < 1000);
}

#[test]
fn ppp_extract_pitch_period_matches_the_reference() {
    let (mut near_edge, mut out_of_bound, mut extracted) = (0, 0, 0);
    let count = each("ppp_extract_pitch_period", |case| {
        let mut out = [0x1234_i16; 256];
        let mut oob = -1;
        let l = case.i16("l");
        let spike =
            ppp_extract_pitch_period(&case.i16s("in"), &mut out, l, &mut oob, case.i16("qres"));
        check(case, "spike", &spike, &case.out_i16("spike"));
        check(case, "oob", &oob, &case.out_i16("oob"));
        if oob == 0 {
            check(
                case,
                "out",
                &out[..l as usize].to_vec(),
                &case.out_i16s("out"),
            );
            extracted += 1;
        }
        near_edge += usize::from(spike != 0);
        out_of_bound += usize::from(oob != 0);
    });
    assert!(
        count == 0 || (near_edge > 100 && out_of_bound > 50 && extracted > 500),
        "{near_edge} {out_of_bound} {extracted}"
    );
}

#[test]
fn get_sp_engy_from_res_amp_matches_the_reference() {
    each("get_sp_engy", |case| {
        let x = input_dtfs(case, "x");
        let (s, c) = tables(x.lag);
        let en = get_sp_engy_from_res_amp(
            &x,
            case.i16("lband"),
            case.i16("hband"),
            &case.i16s("lpc"),
            &s[..],
            &c[..],
        );
        check(case, "en", &en, &case.out_i32("en"));
    });
}

#[test]
fn quant_target_matches_the_reference() {
    each("quant_target", |case| {
        let mut x = input_dtfs(case, "x");
        let (s, c) = tables(x.lag);
        let (mut w, mut target) = ([0_i16; 2], [0_i16; 2]);
        quant_target(
            &mut x,
            &case.i16s("lpc"),
            &mut w,
            &mut target,
            &s[..],
            &c[..],
        );
        check(case, "w", &w.to_vec(), &case.out_i16s("w"));
        check(case, "target", &target.to_vec(), &case.out_i16s("target"));
        check_dtfs(case, "x", &x);
    });
}

#[test]
fn lpc_pow_spect_matches_the_reference() {
    each("lpc_pow_spect", |case| {
        let num_erb = case.i16("num_erb");
        let mut out = [-333_i16; 24];
        lpc_pow_spect(
            &case.i16s("mfreq"),
            num_erb,
            &case.i16s("lpc"),
            M + 1,
            &mut out,
        );
        check(
            case,
            "out",
            &out[..num_erb as usize].to_vec(),
            &case.out_i16s("out"),
        );
    });
}

#[test]
fn erb_diff_matches_the_reference() {
    let mut indices = std::collections::BTreeSet::new();
    let count = each("erb_diff", |case| {
        let mut index = [-5_i16; 2];
        erb_diff(
            &case.i16s("prev"),
            case.i16("pl"),
            &case.i16s("curr"),
            case.i16("l"),
            &case.i16s("lpc"),
            &mut index,
            case.i16("num_erb"),
        );
        check(case, "index", &index.to_vec(), &case.out_i16s("index"));
        indices.insert(index[0]);
    });
    assert!(count == 0 || indices.len() > 10, "{indices:?}");
}

#[test]
fn erb_diff_search_matches_the_reference() {
    let mut indices = std::collections::BTreeSet::new();
    let count = each("erb_diff_search", |case| {
        let which = case.i16("which");
        let (codebook, dimension, offset): (&[i16], i16, i16) = match which {
            0 => (&AMPCB1_NB_FX, 10, 1),
            1 => (&AMPCB2_NB_FX, 9, 11),
            _ => (&AMPCB2_WB_FX, 11, 11),
        };
        let index = erb_diff_search(
            &case.i16s("prev"),
            &case.i16s("curr"),
            &case.i16s("dif"),
            &case.i16s("pow"),
            codebook,
            64,
            dimension,
            offset,
        );
        check(case, "index", &index, &case.out_i16("index"));
        indices.insert(index);
    });
    assert!(count == 0 || indices.len() > 30, "{}", indices.len());
}

#[test]
fn dtfs_quant_cw_matches_the_reference() {
    let (mut bumped, mut accepted, mut wide) = (0, 0, 0);
    let count = each("quant_cw", |case| {
        let mut x = input_dtfs(case, "x");
        let (s, c) = tables(x.lag);
        let mut lasterb = case.i16s("lasterb");
        let (mut last_l, mut last_h) = (case.i16("last_l"), case.i16("last_h"));
        let (mut power, mut amp) = (-9_i16, [-9_i16; 2]);
        let flag = dtfs_quant_cw(
            &mut x,
            case.i16("pl"),
            &case.i16s("lpc"),
            &mut power,
            &mut amp,
            &mut last_l,
            &mut last_h,
            &mut lasterb,
            &s[..],
            &c[..],
        );
        check(case, "flag", &flag, &case.out_i16("flag"));
        check(case, "power", &power, &case.out_i16("power"));
        check(case, "amp", &amp.to_vec(), &case.out_i16s("amp"));
        check(case, "last_l", &last_l, &case.out_i16("last_l"));
        check(case, "last_h", &last_h, &case.out_i16("last_h"));
        check_dtfs(case, "x", &x);
        bumped += usize::from(flag == 0);
        accepted += usize::from(flag == 1);
        wide += usize::from(x.upper_cut_off_freq_of_interest != 0);
    });
    assert!(
        count == 0 || (bumped > 50 && accepted > 50 && wide > 0),
        "{bumped} {accepted}"
    );
}

#[test]
fn dtfs_pole_filter_matches_the_reference() {
    each("pole_filter", |case| {
        let mut x = input_dtfs(case, "x");
        let (s, c) = tables(x.lag);
        dtfs_pole_filter(&mut x, &case.i16s("lpc"), M + 1, &s[..], &c[..]);
        check_dtfs(case, "x", &x);
    });
}

#[test]
fn quantize_uvg_matches_the_reference() {
    let mut indices = std::collections::BTreeSet::new();
    let count = each("quantize_uvg", |case| {
        let (mut ig1, mut ig2, mut quant) = (-1_i16, [-1_i16; 2], [-1_i16; 10]);
        quantize_uvg(
            &case.i16s("g"),
            &mut ig1,
            &mut ig2,
            &mut quant,
            case.i16("bwidth"),
        );
        check(case, "ig1", &ig1, &case.out_i16("ig1"));
        check(case, "ig2", &ig2.to_vec(), &case.out_i16s("ig2"));
        check(case, "quant", &quant.to_vec(), &case.out_i16s("quant"));
        indices.insert(ig1);
    });
    assert!(count == 0 || indices.len() > 15, "{}", indices.len());
}

#[test]
fn normalize_arr_matches_the_reference() {
    each("normalize_arr", |case| {
        let mut arr = case.i16s("arr");
        let qf = normalize_arr(&mut arr, 10, case.i16("hdr"));
        check(case, "arr", &arr, &case.out_i16s("arr"));
        check(case, "qf", &qf, &case.out_i16("qf"));
    });
}

#[test]
fn synthesis_filter_matches_the_reference() {
    each("synthesis_filter", |case| {
        let n = case.i16("n");
        let x = case.i16s("x");
        let mut buf = case.i16s("buf");
        let mut y = vec![0_i16; n as usize];
        synthesis_filter(&case.i16s("b"), &x, &mut y, &mut buf, case.i16("p"), n);
        check(case, "y", &y, &case.out_i16s("y"));
        check(case, "buf", &buf, &case.out_i16s("buf"));
    });
}
