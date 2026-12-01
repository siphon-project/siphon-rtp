//! `qlsf_ARSN_tcvq_Enc_16k_fx` (the BC-TCVQ LSF quantiser of lib_enc/lsf_enc_fx.c, with its static
//! trellis search, `optimalPath_fx`, `quantEnc_fx`, `buildCode_fx` and `SVQ_2d_fx`) against
//! `fn_enc_lsf_bctcvq`.

use siphon_rtp_codec::evs::enc::lsf_enc::bctcvq::qlsf_arsn_tcvq_enc_16k;

use crate::common::{corpus_sized, mismatch};

const CASES: usize = 6000;

#[test]
fn qlsf_arsn_tcvq_enc_16k_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_lsf_bctcvq", "qlsf_arsn", CASES) else {
        return;
    };
    for case in &cases {
        let x = case.i16s("x");
        let n_bits = case.i16("n_bits");
        let mut y = [0i16; 16];
        let mut indice = [0i16; 12];
        let error = qlsf_arsn_tcvq_enc_16k(
            &x,
            &mut y,
            &mut indice,
            &case.i16s("w"),
            n_bits,
            case.i16("safety_net"),
        );
        let used = if n_bits > 30 { 12 } else { 10 };
        for (name, got, want) in [
            ("y", y.to_vec(), case.out_i16s("y")),
            ("indice", indice[..used].to_vec(), case.out_i16s("indice")),
        ] {
            if let Some(message) = mismatch(case, name, &got, &want) {
                panic!("{message}");
            }
        }
        if let Some(message) = mismatch(case, "error", &error, &case.out_i32("error")) {
            panic!("{message}");
        }
    }
}
