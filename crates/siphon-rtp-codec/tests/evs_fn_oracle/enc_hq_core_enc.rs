//! `hq_core_enc_fx` for the low rate HQ core against `fn_enc_hq_core` (`core`). Registered in
//! `main.rs` together with `enc::hq_core_enc`, which needs the encoder's `detect_transient`.

use siphon_rtp_codec::evs::com::bitstream::reset_indices_enc;
use siphon_rtp_codec::evs::enc::hq_core_enc::hq_core_enc;
use siphon_rtp_codec::evs::enc::state::EncoderState;

use crate::common::{corpus_sized, mismatch, Case};

const CASES: usize = 3000;

fn out(case: &Case, name: &str) -> Vec<i64> {
    case.outputs[name].clone()
}

fn wide<T: Copy + Into<i64>>(values: &[T]) -> Vec<i64> {
    values.iter().map(|&v| v.into()).collect()
}

#[test]
fn the_low_rate_hq_core_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hq_core", "core", CASES) else {
        return;
    };
    for case in &cases {
        let mut st = Box::new(EncoderState::zeroed());
        reset_indices_enc(&mut st);
        let input_frame = case.i16("input_frame");
        st.core_brate = case.i32("rate");
        st.total_brate = case.i32("rate");
        st.bwidth = case.i16("bwidth");
        st.last_core = case.i16("last_core");
        st.last_l_frame = case.i16("last_l_frame");
        st.old_input_signal = 0;
        let history = case.i16s("history");
        st.input_buff[..history.len()].copy_from_slice(&history);
        st.tcx_cfg.tcx_curr_overlap_mode = case.i16("curr_overlap");
        st.nb_bits_tot = case.i16("nb_bits_tot");
        st.last_bitalloc_max_band
            .copy_from_slice(&case.i16s("last_bitalloc"));
        st.last_ni_gain.copy_from_slice(&case.i32s("last_ni_gain"));
        st.last_env.copy_from_slice(&case.i16s("last_env"));
        let audio = case.i16s("audio");
        hq_core_enc(&mut st, &audio, input_frame, 1, 0).expect("the low rate core");
        let used: Vec<_> = st.ind_list.iter().filter(|i| i.nb_bits != -1).collect();
        for (name, got, want) in [
            (
                "tcx modes",
                vec![
                    i64::from(st.nb_acelp_frames),
                    i64::from(st.tcx_cfg.tcx_last_overlap_mode),
                    i64::from(st.tcx_cfg.tcx_curr_overlap_mode),
                ],
                vec![
                    out(case, "out_nb_acelp")[0],
                    out(case, "out_last_overlap")[0],
                    out(case, "out_curr_overlap")[0],
                ],
            ),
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
        ] {
            if let Some(message) = mismatch(case, name, &got, &want) {
                panic!("{message}");
            }
        }
    }
}
