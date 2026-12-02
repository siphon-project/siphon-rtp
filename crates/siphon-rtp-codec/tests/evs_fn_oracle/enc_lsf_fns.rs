//! `Unified_weighting_fx`, `FEC_lsf_estim_enc_fx` and `gp_clip_test_lsf_fx` against
//! `fn_enc_lsf_fns`, on synthetic in-domain corpora: every sampling rate and weight table, every
//! coder type and signal class of the concealment estimate, and the clipping memory over its range.
//! The captured encoder runs of `enc_lsf_enc.rs` prove them on what the encoder produces.

use siphon_rtp_codec::evs::enc::fec_enc::fec_lsf_estim_enc;
use siphon_rtp_codec::evs::enc::gp_clip::gp_clip_test_lsf;
use siphon_rtp_codec::evs::enc::qlpc_stoch::unified_weighting;
use siphon_rtp_codec::evs::enc::state::EncoderState;

use crate::common::{corpus_sized, mismatch};

const CASES: usize = 4000;

fn panic_on(message: Option<String>) {
    if let Some(message) = message {
        panic!("{message}");
    }
}

#[test]
fn unified_weighting_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_lsf_fns", "unified_weighting", CASES) else {
        return;
    };
    let mut rates = [0usize; 3];
    for case in &cases {
        let mut w = [0x5555i16; 16];
        let (narrow_band, sr_core) = (case.i16("narrow_band"), case.i32("sr_core"));
        rates[usize::from(narrow_band == 0) + usize::from(sr_core == 16000)] += 1;
        unified_weighting(
            &case.i32s("bins"),
            case.i16("q_ener"),
            &case.i16s("lsf"),
            &mut w,
            narrow_band,
            case.i16("unvoiced"),
            sr_core,
            16,
        );
        panic_on(mismatch(case, "w", &w.to_vec(), &case.out_i16s("w")));
    }
    assert!(rates.iter().all(|&count| count > 500), "{rates:?}");
}

#[test]
fn fec_lsf_estim_enc_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_lsf_fns", "fec_lsf_estim", CASES) else {
        return;
    };
    for case in &cases {
        let mut st = Box::new(EncoderState::zeroed());
        st.last_coder_type = case.i16("last_coder_type");
        st.clas = case.i16("clas");
        st.stab_fac = case.i16("stab_fac");
        st.lsf_old.copy_from_slice(&case.i16s("lsf_old"));
        st.lsf_adaptive_mean
            .copy_from_slice(&case.i16s("lsf_adaptive_mean"));
        let mut lsf = [0x5555i16; 16];
        fec_lsf_estim_enc(&st, case.i16("l_frame"), &mut lsf);
        panic_on(mismatch(case, "lsf", &lsf.to_vec(), &case.out_i16s("lsf")));
    }
}

#[test]
fn gp_clip_test_lsf_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_lsf_fns", "gp_clip_test_lsf", CASES) else {
        return;
    };
    for case in &cases {
        let mut mem = case.i16s("mem");
        gp_clip_test_lsf(&case.i16s("lsf"), &mut mem, case.i16("m"));
        panic_on(mismatch(case, "mem", &mem, &case.out_i16s("mem_out")));
    }
}
