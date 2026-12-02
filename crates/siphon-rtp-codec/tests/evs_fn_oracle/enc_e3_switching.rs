//! `pitchDoubling_det` (pitch_ol.c) against `fn_enc_e3_switching`
//! (`reference/evs/oracle/fn/enc_e3_switching.c`), on the inputs a narrow-band frame feeds it
//! through `core_acelp_tcx20_switching`: periodic weighted speech with noise, the open-loop pitch
//! at a multiple of the period and the fractional pitch and voicing of the four subframes.

use siphon_rtp_codec::evs::enc::pitch_ol::pitch_doubling_det;

use crate::common::{corpus_sized, mismatch};

const CASES: usize = 4000;
/// The weighted speech memory in front of the frame in the harness.
const HISTORY: usize = 512;

#[test]
fn pitch_doubling_det_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_e3_switching", "pitchDoubling_det", CASES) else {
        return;
    };
    let mut improved = 0;
    for case in &cases {
        let wsp = case.i16s("wsp");
        let mut pitch_ol = case.i16s("pitch_ol");
        let mut t_op_fr = case.i16s("t_op_fr");
        let mut voicing_fr = case.i16s("voicing_fr");
        let before = (pitch_ol.clone(), t_op_fr.clone());
        pitch_doubling_det(&wsp, HISTORY, &mut pitch_ol, &mut t_op_fr, &mut voicing_fr);
        for (name, rust, reference) in [
            ("pitch_ol", &pitch_ol, case.out_i16s("out_pitch_ol")),
            ("t_op_fr", &t_op_fr, case.out_i16s("out_t_op_fr")),
            ("voicing_fr", &voicing_fr, case.out_i16s("out_voicing_fr")),
        ] {
            if let Some(message) = mismatch(case, name, rust, &reference) {
                panic!("{message}");
            }
        }
        improved += usize::from(before.0 != pitch_ol || before.1 != t_op_fr);
    }
    // a corpus that never replaces a pitch would not test the replacement
    assert!(
        improved > 200,
        "{improved} frames found a better divided pitch"
    );
}
