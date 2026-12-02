//! The HQ low rate encoder against `fn_enc_hq_lr`: `hq_lr_enc_fx.c` (the band energy coding, the
//! tonality flags, the fine gain and the frame as a whole), `hq_env_enc_fx.c`
//! (`encode_envelope_indices_fx`) and `diffcod_fx.c` (`diffcod_lrmdct_fx`).

use siphon_rtp_codec::evs::com::bitstream::reset_indices_enc;
use siphon_rtp_codec::evs::enc::diffcod::diffcod_lrmdct;
use siphon_rtp_codec::evs::enc::hq_env_enc::encode_envelope_indices;
use siphon_rtp_codec::evs::enc::hq_lr_enc::{
    band_energy_quant, hq_lr_enc, large_symbol_enc, mdct_spectrum_fine_gain_enc,
    p2a_threshold_quant, small_symbol_enc, small_symbol_enc_tran,
};
use siphon_rtp_codec::evs::enc::state::EncoderState;

use crate::common::{corpus_sized, mismatch, Case};

const CASES: usize = 3000;

fn fresh() -> Box<EncoderState> {
    let mut st = Box::new(EncoderState::zeroed());
    reset_indices_enc(&mut st);
    st
}

fn out(case: &Case, name: &str) -> Vec<i64> {
    case.outputs[name].clone()
}

fn wide<T: Copy + Into<i64>>(values: &[T]) -> Vec<i64> {
    values.iter().map(|&v| v.into()).collect()
}

fn check(case: &Case, checks: &[(&str, Vec<i64>, Vec<i64>)]) {
    for (name, got, want) in checks {
        if let Some(message) = mismatch(case, name, got, want) {
            panic!("{message}");
        }
    }
}

/// The pushed indices and counters against the oracle's.
fn check_indices(case: &Case, st: &EncoderState) {
    let used: Vec<_> = st.ind_list.iter().filter(|i| i.nb_bits != -1).collect();
    check(
        case,
        &[
            (
                "ind_value",
                used.iter().map(|i| i64::from(i.value)).collect(),
                out(case, "ind_value"),
            ),
            (
                "ind_bits",
                used.iter().map(|i| i64::from(i.nb_bits)).collect(),
                out(case, "ind_bits"),
            ),
            (
                "counters",
                vec![
                    i64::from(st.next_ind),
                    i64::from(st.last_ind),
                    i64::from(st.nb_bits_tot),
                ],
                vec![
                    out(case, "next_ind")[0],
                    out(case, "last_ind")[0],
                    out(case, "nb_bits_tot")[0],
                ],
            ),
        ],
    );
}

#[test]
fn differential_coding_of_the_energies_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hq_lr", "diffcod", CASES) else {
        return;
    };
    for case in &cases {
        let mut y = case.i16s("y");
        let mut difidx = vec![0i16; 32];
        diffcod_lrmdct(
            case.i16("n"),
            case.i16("be_ref"),
            &mut y,
            &mut difidx,
            case.i16("transient"),
        );
        check(
            case,
            &[
                ("y", wide(&y), out(case, "out_y")),
                ("difidx", wide(&difidx[..y.len()]), out(case, "difidx")),
            ],
        );
    }
}

#[test]
fn envelope_index_coding_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hq_lr", "envelope", CASES) else {
        return;
    };
    for case in &cases {
        let mut st = fresh();
        let n = case.i16("n");
        let mut difidx = vec![0i16; 44];
        let input = case.i16s("difidx");
        difidx[..input.len()].copy_from_slice(&input);
        let (flag_hq2, transient) = (case.i16("flag_hq2"), case.i16("transient"));
        let numnrmibits = case.i16("numnrmibits");
        let mut lcmode = 0i16;
        let bits = encode_envelope_indices(
            &mut st,
            n,
            numnrmibits,
            &mut difidx,
            &mut lcmode,
            0,
            flag_hq2,
            transient,
        );
        let estimated = difidx[..n as usize].to_vec();
        let packed_bits = encode_envelope_indices(
            &mut st,
            n,
            numnrmibits,
            &mut difidx,
            &mut lcmode,
            1,
            flag_hq2,
            transient,
        );
        check(
            case,
            &[
                ("bits", vec![i64::from(bits)], out(case, "bits")),
                ("lcmode", vec![i64::from(lcmode)], out(case, "lcmode")),
                ("estimated", wide(&estimated), out(case, "estimated")),
                (
                    "packed_bits",
                    vec![i64::from(packed_bits)],
                    out(case, "packed_bits"),
                ),
            ],
        );
        check_indices(case, &st);
    }
}

fn symbol_test(function: &str, run: fn(&mut EncoderState, &Case, &mut i16, i16) -> i16) {
    let Some(cases) = corpus_sized("enc_hq_lr", function, CASES) else {
        return;
    };
    for case in &cases {
        let mut st = fresh();
        let mut mode = 0i16;
        let bits = run(&mut st, case, &mut mode, 0);
        let packed = if bits < 0 || function == "small_tran" && bits < 0 {
            -1
        } else {
            run(&mut st, case, &mut mode, 1)
        };
        check(
            case,
            &[
                ("bits", vec![i64::from(bits)], out(case, "bits")),
                ("mode", vec![i64::from(mode)], out(case, "mode")),
                ("packed", vec![i64::from(packed)], out(case, "packed")),
            ],
        );
        check_indices(case, &st);
    }
}

#[test]
fn small_symbol_coding_matches_the_reference() {
    symbol_test("small", |st, case, mode, pack| {
        small_symbol_enc(
            st,
            &case.i16s("q"),
            case.i16("n"),
            mode,
            pack,
            case.i16("transient"),
        )
    });
}

#[test]
fn transient_small_symbol_coding_matches_the_reference() {
    symbol_test("small_tran", |st, case, mode, pack| {
        small_symbol_enc_tran(st, &case.i16s("q"), case.i16("n"), mode, pack, 1)
    });
}

#[test]
fn large_symbol_coding_matches_the_reference() {
    symbol_test("large", |st, case, mode, pack| {
        large_symbol_enc(st, &case.i16s("q"), case.i16("n"), mode, pack)
    });
}

#[test]
fn band_energy_quantisation_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hq_lr", "energy", CASES) else {
        return;
    };
    for case in &cases {
        let mut st = fresh();
        let mut energy = [0i32; 32];
        let mut x = vec![0i32; 960];
        let input = case.i32s("x");
        x[..input.len()].copy_from_slice(&input);
        let bands = case.i16("bands");
        let bits = band_energy_quant(
            &mut st,
            &x,
            &case.i16s("band_start"),
            &case.i16s("band_end"),
            &mut energy,
            bands,
            case.i32("l_qint"),
            case.i16("eref"),
            case.i16("transient"),
        );
        check(
            case,
            &[
                ("bits", vec![i64::from(bits)], out(case, "bits")),
                (
                    "energy",
                    wide(&energy[..bands as usize]),
                    out(case, "energy"),
                ),
            ],
        );
        check_indices(case, &st);
    }
}

#[test]
fn tonality_flags_match_the_reference() {
    let Some(cases) = corpus_sized("enc_hq_lr", "p2a", CASES) else {
        return;
    };
    for case in &cases {
        let mut st = fresh();
        let mut x = vec![0i32; 960];
        let input = case.i32s("x");
        x[..input.len()].copy_from_slice(&input);
        let bands = case.i16("bands");
        let mut flags = [0i16; 32];
        let written = p2a_threshold_quant(
            &mut st,
            &x,
            &case.i16s("band_start"),
            &case.i16s("band_end"),
            &case.i16s("band_width"),
            bands,
            case.i16("p2a_bands"),
            case.i16("th"),
            &mut flags,
        );
        check(
            case,
            &[
                ("ret", vec![i64::from(written)], out(case, "ret")),
                ("flags", wide(&flags[..bands as usize]), out(case, "flags")),
            ],
        );
        check_indices(case, &st);

        // The ratio itself: the smallest threshold that clears the flag of each of the last bands.
        let p2a_bands = case.i16("p2a_bands");
        let mut values = Vec::new();
        for k in (bands - p2a_bands)..bands {
            let (mut low, mut high) = (-32768i32, 32767i32);
            while low < high {
                let mid = (low + high) >> 1;
                let mut probe = fresh();
                let mut probe_flags = [0i16; 32];
                p2a_threshold_quant(
                    &mut probe,
                    &x,
                    &case.i16s("band_start"),
                    &case.i16s("band_end"),
                    &case.i16s("band_width"),
                    bands,
                    p2a_bands,
                    mid as i16,
                    &mut probe_flags,
                );
                if probe_flags[k as usize] == 0 {
                    high = mid;
                } else {
                    low = mid + 1;
                }
            }
            values.push(i64::from(low));
        }
        check(case, &[("p2a values", values, out(case, "p2a_values"))]);
    }
}

#[test]
fn fine_gain_of_the_spectrum_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hq_lr", "gain", CASES) else {
        return;
    };
    for case in &cases {
        let mut st = fresh();
        let mut ybuf = vec![0i32; 960];
        let mut y2 = vec![0i32; 960];
        let (y_in, y2_in) = (case.i32s("ybuf"), case.i32s("y2"));
        ybuf[..y_in.len()].copy_from_slice(&y_in);
        y2[..y2_in.len()].copy_from_slice(&y2_in);
        mdct_spectrum_fine_gain_enc(
            &mut st,
            &ybuf,
            &mut y2,
            &case.i16s("band_start"),
            &case.i16s("band_end"),
            &case.i16s("k_sort"),
            case.i16("bands"),
            case.i32("l_qint"),
            case.i16("ngq"),
            case.i16("gqlevs"),
            case.i16("gqbits"),
        );
        check(
            case,
            &[("y2", wide(&y2[..y2_in.len()]), out(case, "out_y2"))],
        );
        check_indices(case, &st);
    }
}

#[test]
fn the_low_rate_frame_encoder_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hq_lr", "lr", CASES) else {
        return;
    };
    for case in &cases {
        let mut st = fresh();
        let frame = case.i16("frame");
        st.core_brate = case.i32("rate");
        st.total_brate = case.i32("rate");
        st.bwidth = case.i16("bwidth");
        st.last_bitalloc_max_band
            .copy_from_slice(&case.i16s("last_bitalloc"));
        st.last_ni_gain.copy_from_slice(&case.i32s("last_ni_gain"));
        st.last_env.copy_from_slice(&case.i16s("last_env"));
        st.last_max_pos_pulse = case.i16("last_max_pos_pulse");
        st.prev_hqswb_clas = case.i16("prev_hqswb_clas");
        let mut x = vec![0i32; 960];
        let input = case.i32s("x");
        x[..input.len()].copy_from_slice(&input);
        let mut num_bits = case.i16("num_bits");
        hq_lr_enc(&mut st, &mut x, frame, &mut num_bits, case.i16("transient"))
            .expect("a frame the low rate core codes");
        check(
            case,
            &[
                (
                    "num_bits",
                    vec![i64::from(num_bits)],
                    out(case, "out_num_bits"),
                ),
                ("x", wide(&x[..frame as usize]), out(case, "out_x")),
                (
                    "last_bitalloc",
                    wide(&st.last_bitalloc_max_band),
                    out(case, "out_last_bitalloc"),
                ),
                (
                    "last_ni_gain",
                    wide(&st.last_ni_gain),
                    out(case, "out_last_ni_gain"),
                ),
                ("last_env", wide(&st.last_env), out(case, "out_last_env")),
                (
                    "memories",
                    vec![
                        i64::from(st.last_max_pos_pulse),
                        i64::from(st.prev_hqswb_clas),
                        i64::from(st.prev_frm_hfe2),
                        i64::from(st.prev_stab_hfe2),
                        i64::from(st.mode_count),
                        i64::from(st.mode_count1),
                        i64::from(st.hvq_hangover),
                    ],
                    vec![
                        out(case, "out_last_max_pos_pulse")[0],
                        out(case, "out_prev_hqswb_clas")[0],
                        out(case, "out_prev_frm_hfe2")[0],
                        out(case, "out_prev_stab_hfe2")[0],
                        out(case, "out_mode_count")[0],
                        out(case, "out_mode_count1")[0],
                        out(case, "out_hvq_hangover")[0],
                    ],
                ),
                (
                    "peak positions",
                    wide(&st.prev_swb_peak_pos),
                    out(case, "out_prev_peak"),
                ),
            ],
        );
        check_indices(case, &st);
    }
}
