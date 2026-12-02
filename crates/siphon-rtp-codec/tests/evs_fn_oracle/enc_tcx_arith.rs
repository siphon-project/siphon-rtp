//! The TCX arithmetic coder of the encoder against `fn_enc_tcx_arith`: `ari_enc.c`,
//! `ari_hm_enc.c` and `ACcontextMapping_enc.c`. Every case compares the bits written, the coder
//! state, the pushed indices and (for the mapped coder) the harmonic model's index buffer.

use siphon_rtp_codec::evs::com::ari_hm::{configure_context_hm, ContextHmConfig};
use siphon_rtp_codec::evs::com::bitstream::reset_indices_enc;
use siphon_rtp_codec::evs::enc::ac_context_mapping_enc::{
    ac_context_mapping_encode2_estimate_no_mem_s17_lc, ac_context_mapping_encode2_no_mem_s17_lc,
};
use siphon_rtp_codec::evs::enc::ari_enc::{
    ari_done_cbr_encoding_14bits, ari_done_encoding_14bits, ari_encode_14bits_ext,
    ari_encode_14bits_range, ari_encode_14bits_sign, ari_encode_overflow,
    ari_start_encoding_14bits,
};
use siphon_rtp_codec::evs::enc::ari_hm_enc::{
    encode_index, search_periodicity_index, tcx_hm_analyse,
};
use siphon_rtp_codec::evs::enc::state::{EncoderState, TastatEnc};
use siphon_rtp_codec::evs::rom::ARI_PK_S17_LC_EXT;

use crate::common::{corpus_sized, mismatch, Case};

const CASES: usize = 4000;

fn same<T: PartialEq + std::fmt::Debug>(case: &Case, name: &str, rust: &T, reference: &T) {
    if let Some(message) = mismatch(case, name, rust, reference) {
        panic!("{message}");
    }
}

fn fresh() -> Box<EncoderState> {
    let mut st = Box::new(EncoderState::zeroed());
    reset_indices_enc(&mut st);
    st
}

/// The pushed indices (value and width of each used slot, in order) and the counters.
fn check_indices(case: &Case, st: &EncoderState) {
    let used: Vec<_> = st.ind_list.iter().filter(|i| i.nb_bits != -1).collect();
    let values: Vec<i64> = used.iter().map(|i| i64::from(i.value)).collect();
    let widths: Vec<i64> = used.iter().map(|i| i64::from(i.nb_bits)).collect();
    same(case, "ind_value", &values, &case.outputs["ind_value"]);
    same(case, "ind_bits", &widths, &case.outputs["ind_bits"]);
    same(
        case,
        "counters",
        &vec![
            i64::from(st.next_ind),
            i64::from(st.last_ind),
            i64::from(st.nb_bits_tot),
        ],
        &vec![
            case.outputs["next_ind"][0],
            case.outputs["last_ind"][0],
            case.outputs["nb_bits_tot"][0],
        ],
    );
}

#[test]
fn the_arithmetic_encoder_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_tcx_arith", "ari", CASES) else {
        return;
    };
    for case in &cases {
        let (kind, a, b) = (&case.inputs["kind"], &case.inputs["a"], &case.inputs["b"]);
        let bits = case.i16("bits");
        let mut ptr = vec![0i16; 4096];
        let mut s = TastatEnc::zeroed();
        let mut bp: i16 = 0;
        ari_start_encoding_14bits(&mut s);
        for i in 0..kind.len() {
            // the coder stops at its budget
            if bp + s.vobf + 40 >= bits {
                break;
            }
            bp = match kind[i] {
                0 => ari_encode_14bits_ext(
                    &mut ptr,
                    bp,
                    &mut s,
                    b[i] as i32,
                    &ARI_PK_S17_LC_EXT[a[i] as usize],
                ),
                1 => ari_encode_14bits_sign(&mut ptr, bp, bits, &mut s, a[i] as i16),
                _ => ari_encode_14bits_range(&mut ptr, bp, bits, &mut s, a[i] as i16, b[i] as i16),
            };
        }
        same(
            case,
            "overflow",
            &i16::from(ari_encode_overflow(&s)),
            &(case.outputs.get("overflow").map_or(0, |v| v[0]) as i16),
        );
        match case.i16("done") {
            0 => bp = ari_done_encoding_14bits(&mut ptr, bp, &s),
            1 => {
                let budget = if bits > bp + 20 { bits } else { bp + 20 };
                bp = ari_done_cbr_encoding_14bits(&mut ptr, bp, budget, &mut s);
            }
            _ => {}
        }
        same(case, "bp", &bp, &case.out_i16("bp"));
        same(
            case,
            "ptr",
            &ptr[..bp as usize].to_vec(),
            &case.out_i16s("ptr"),
        );
        same(
            case,
            "state",
            &vec![i64::from(s.low), i64::from(s.high), i64::from(s.vobf)],
            &vec![
                case.out_i32("low").into(),
                case.out_i32("high").into(),
                case.out_i16("vobf").into(),
            ],
        );
    }
}

#[test]
fn the_periodicity_index_search_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_tcx_arith", "search", CASES) else {
        return;
    };
    let mut tally = [0usize; 3];
    for case in &cases {
        let mode = case.i16("mode");
        let unfiltered = case
            .inputs
            .get("unfiltered")
            .map(|_| case.i32s("unfiltered"));
        let mut rel = -1;
        let index = search_periodicity_index(
            &case.i32s("mdct"),
            unfiltered.as_deref(),
            case.i16("n"),
            case.i16("target"),
            case.i16("lag"),
            case.i16("gain"),
            &mut rel,
        );
        same(case, "index", &index, &case.out_i16("index"));
        same(case, "rel", &rel, &case.out_i16("rel"));
        tally[mode as usize] += 1;
    }
    assert!(tally.iter().all(|&n| n > 100), "{tally:?}");
}

#[test]
fn encode_index_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_tcx_arith", "encode_index", CASES) else {
        return;
    };
    for case in &cases {
        let mut st = fresh();
        let bits = encode_index(case.i16("bandwidth"), case.i16("index"), &mut st);
        same(case, "bits", &bits, &case.out_i16("bits"));
        check_indices(case, &st);
    }
}

#[test]
fn tcx_hm_analyse_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_tcx_arith", "hm_analyse", CASES) else {
        return;
    };
    let mut on = 0;
    for case in &cases {
        let mut env = case.i32s("env");
        let mut prm_hm = [7i16; 3];
        let mut bits = -1;
        tcx_hm_analyse(
            &case.i32s("abs_spectrum"),
            case.i16("n"),
            &mut env,
            case.i16("target"),
            case.i16("coder_type"),
            &mut prm_hm,
            case.i16("lag"),
            case.i16("gain"),
            &mut bits,
        );
        same(case, "bits", &bits, &case.out_i16("bits"));
        same(case, "prm_hm", &prm_hm.to_vec(), &case.out_i16s("prm_hm"));
        same(case, "env_out", &env, &case.out_i32s("env_out"));
        on += usize::from(prm_hm[0] == 1);
    }
    assert!(on > 10, "the harmonic model was on in {on} cases");
}

#[test]
fn the_context_mapped_arithmetic_coder_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_tcx_arith", "ac", CASES) else {
        return;
    };
    let (mut stopped, mut mapped_cases) = (0, 0);
    for case in &cases {
        let n = case.i16("n");
        let mapped = case.i16("mapped") != 0;
        let target = case.i16("target");
        let mut x = case.i16s("x");
        let mut index_buffer = vec![0i16; 1200 + 2];
        let mut hm_cfg = ContextHmConfig::new(&mut index_buffer);
        if mapped {
            configure_context_hm(n, target, case.i16("period"), -1, &mut hm_cfg);
        }

        let (mut lastnz, mut n_encoded, mut stop) = (-1i16, -1i16, case.i16("stop_in"));
        let est_bits = ac_context_mapping_encode2_estimate_no_mem_s17_lc(
            &x,
            n,
            Some(&mut lastnz),
            &mut n_encoded,
            target,
            &mut stop,
            mapped.then_some(&mut hm_cfg),
        );
        same(case, "est_bits", &est_bits, &case.out_i16("est_bits"));
        same(case, "lastnz", &lastnz, &case.out_i16("lastnz"));
        same(case, "n_encoded", &n_encoded, &case.out_i16("n_encoded"));
        same(case, "stop", &stop, &case.out_i16("stop"));
        if mapped {
            same(
                case,
                "hm_state",
                &vec![
                    i64::from(hm_cfg.num_peak_indices),
                    i64::from(hm_cfg.num_hole_indices),
                ],
                &vec![case.outputs["hm_peaks"][0], case.outputs["hm_holes"][0]],
            );
            same(
                case,
                "hm_index",
                &hm_cfg.index_buffer[..=n as usize].to_vec(),
                &case.out_i16s("hm_index"),
            );
            mapped_cases += 1;
        }
        stopped += usize::from(stop != 0);

        if stop != 0 {
            for value in &mut x[n_encoded as usize..n as usize] {
                *value = 0;
            }
        }
        let mut st = fresh();
        let coded = ac_context_mapping_encode2_no_mem_s17_lc(
            &mut st,
            &mut x,
            n,
            lastnz,
            target,
            case.i16("res_bits"),
            mapped.then_some(&mut hm_cfg),
        );
        same(case, "coded", &coded, &case.out_i16("coded"));
        same(case, "x_after", &x, &case.out_i16s("x_after"));
        check_indices(case, &st);
        if mapped {
            same(
                case,
                "hm_peaks_after",
                &hm_cfg.num_peak_indices,
                &case.out_i16("hm_peaks_after"),
            );
            same(
                case,
                "hm_index_after",
                &hm_cfg.index_buffer[..=n as usize].to_vec(),
                &case.out_i16s("hm_index_after"),
            );
        }
    }
    assert!(
        stopped > 100 && mapped_cases > 500,
        "{stopped} {mapped_cases}"
    );
}
