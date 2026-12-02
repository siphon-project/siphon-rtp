//! `core_switching_hq_prepare_enc_fx` against `fn_enc_hq_core`.

use siphon_rtp_codec::evs::enc::core_switching_enc::core_switching_hq_prepare_enc;
use siphon_rtp_codec::evs::enc::state::EncoderState;

use crate::common::{corpus_sized, mismatch};

const CASES: usize = 3000;

#[test]
fn the_hq_core_switching_preparation_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_hq_core", "prepare", CASES) else {
        return;
    };
    for case in &cases {
        let mut st = Box::new(EncoderState::zeroed());
        let input_frame = case.i16("input_frame");
        let frame = input_frame as usize;
        st.last_l_frame = case.i16("last_l_frame");
        st.core_brate = case.i32("rate");
        st.bwidth = case.i16("bwidth");
        st.old_out.fill(7);
        let audio = case.i16s("audio");
        let mut wtda = case.i32s("wtda");
        let mut num_bits = case.i16("num_bits");
        core_switching_hq_prepare_enc(
            &mut st,
            &mut num_bits,
            input_frame,
            &mut wtda,
            &audio,
            frame,
        );
        for (name, got, want) in [
            (
                "num_bits",
                vec![i64::from(num_bits)],
                vec![i64::from(case.out_i16("out_num_bits"))],
            ),
            (
                "wtda_audio",
                wtda.iter().map(|&v| i64::from(v)).collect(),
                case.out_i32s("out_wtda")
                    .iter()
                    .map(|&v| i64::from(v))
                    .collect(),
            ),
            (
                "old_out",
                st.old_out.iter().map(|&v| i64::from(v)).collect(),
                case.out_i16s("out_old_out")
                    .iter()
                    .map(|&v| i64::from(v))
                    .collect(),
            ),
        ] {
            if let Some(message) = mismatch(case, name, &got, &want) {
                panic!("{message}");
            }
        }
    }
}
