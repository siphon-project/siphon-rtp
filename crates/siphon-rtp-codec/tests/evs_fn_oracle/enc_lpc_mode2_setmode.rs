//! `SetModeIndex` (setmodeindex.c) against `fn_enc_lpc_mode2_setmode`: the oracle wraps
//! `core_coder_mode_switch` at link time to record whether, and with what, it was called; the
//! Rust decision is compared with that. A second test runs `set_mode_index` on an initialised
//! encoder and checks that the switch really reconfigured the core.

use siphon_rtp_codec::evs::cnst::{MODE1, MODE2};
use siphon_rtp_codec::evs::enc::init_enc::init_encoder;
use siphon_rtp_codec::evs::enc::setmodeindex::{mode_switch_needed, set_mode_index};
use siphon_rtp_codec::evs::enc::state::EncoderState;

use crate::common::{corpus_sized, mismatch};
use crate::enc_state_dump;
use crate::evs_enc_cases::{all_cases, required, vectors_dir};

const CASES: usize = 4000;

#[test]
fn the_decision_to_switch_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_lpc_mode2_setmode", "set_mode_index", CASES) else {
        return;
    };
    let (mut switched, mut kept) = (0usize, 0usize);
    for case in &cases {
        let mut st = Box::new(EncoderState::zeroed());
        st.last_total_brate = case.i32("last_total_brate");
        st.last_bwidth = case.i16("last_bwidth");
        st.last_codec_mode = case.i16("last_codec_mode");
        st.rf_mode = case.i16("rf_mode");
        st.rf_mode_last = case.i16("rf_mode_last");
        let needed = mode_switch_needed(&st, case.i32("total_brate"), case.i16("bwidth"));
        if needed {
            switched += 1;
        } else {
            kept += 1;
        }
        if let Some(message) = mismatch(case, "called", &i16::from(needed), &case.out_i16("called"))
        {
            panic!("{message}");
        }
        // The switch is made for the state's own bandwidth and the requested rate (the oracle's
        // recorded call arguments).
        if needed {
            assert_eq!(
                case.out_i16("call_bandwidth"),
                case.i16("state_bwidth"),
                "{}",
                case.line
            );
            assert_eq!(
                case.out_i32("call_bitrate"),
                case.i32("total_brate"),
                "{}",
                case.line
            );
            assert_eq!(
                case.out_i16("call_shift"),
                case.i16("shift"),
                "{}",
                case.line
            );
        }
    }
    assert!(switched > 500 && kept > 500, "{switched} {kept}");
}

#[test]
fn set_mode_index_reconfigures_the_core_only_when_the_mode_changes() {
    let Some(root) = vectors_dir() else {
        assert!(
            !required(),
            "SIPHON_RTP_REQUIRE_VECTORS=1 but the test sequences are missing"
        );
        return;
    };
    let cases = all_cases(&root).expect("cases");
    let Some(case) = cases
        .iter()
        .find(|case| case.script == "Readme_EVS_enc.txt")
    else {
        return;
    };
    let mut st = Box::new(EncoderState::zeroed());
    case.config.apply(&mut st);
    let _ = init_encoder(&mut st);
    st.last_codec_mode = MODE2;
    st.rf_mode_last = st.rf_mode;
    st.last_total_brate = st.total_brate;
    st.last_bwidth = st.bwidth;

    // Nothing changed: the state is left exactly as it was.
    let before = enc_state_dump::dump(&mut st);
    let (rate, bwidth) = (st.total_brate, st.bwidth);
    set_mode_index(&mut st, rate, bwidth, 0);
    assert_eq!(enc_state_dump::dump(&mut st), before);

    // A new rate: core_coder_mode_switch ran and the state follows it.
    let new_rate = if rate == 24400 { 32000 } else { 24400 };
    set_mode_index(&mut st, new_rate, bwidth, 0);
    assert_eq!(st.total_brate, new_rate);

    // Coming from MODE1 forces the switch even for the same rate.
    st.last_total_brate = new_rate;
    st.last_bwidth = st.bwidth;
    st.last_codec_mode = MODE1;
    let before = enc_state_dump::dump(&mut st);
    set_mode_index(&mut st, new_rate, bwidth, 0);
    assert_ne!(enc_state_dump::dump(&mut st), before);
}
