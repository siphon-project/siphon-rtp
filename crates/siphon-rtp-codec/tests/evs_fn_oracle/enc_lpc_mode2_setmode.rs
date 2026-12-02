//! `SetModeIndex` (setmodeindex.c) against `fn_enc_lpc_mode2_setmode`: the oracle wraps
//! `core_coder_mode_switch` at link time to record whether, and with what, it was called; the
//! Rust decision is compared with that. A second test runs `set_mode_index` on an initialised
//! encoder and checks that the switch really reconfigured the core.

use siphon_rtp_codec::evs::cnst::{MODE1, MODE2};
use siphon_rtp_codec::evs::enc::core_enc_switch::core_coder_mode_switch;
use siphon_rtp_codec::evs::enc::init_enc::init_encoder;
use siphon_rtp_codec::evs::enc::setmodeindex::{mode_switch_arguments, set_mode_index};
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
        st.bwidth = case.i16("state_bwidth");
        let arguments = mode_switch_arguments(
            &st,
            case.i32("total_brate"),
            case.i16("bwidth"),
            case.i16("shift"),
        );
        let needed = arguments.is_some();
        if needed {
            switched += 1;
        } else {
            kept += 1;
        }
        if let Some(message) = mismatch(case, "called", &i16::from(needed), &case.out_i16("called"))
        {
            panic!("{message}");
        }
        // The switch is made with the state's own bandwidth, the requested rate and the shift (the
        // oracle's recorded call arguments).
        if let Some(arguments) = arguments {
            let recorded = (
                case.out_i16("call_bandwidth"),
                case.out_i32("call_bitrate"),
                case.out_i16("call_shift"),
            );
            assert_eq!(arguments, recorded, "{}", case.line);
            assert_eq!(recorded.0, case.i16("state_bwidth"), "{}", case.line);
        }
    }
    assert!(switched > 500 && kept > 500, "{switched} {kept}");
}

/// An initialised encoder of the first EVS case, as the previous frame left it in MODE2.
fn running_encoder() -> Option<Box<EncoderState>> {
    let Some(root) = vectors_dir() else {
        assert!(
            !required(),
            "SIPHON_RTP_REQUIRE_VECTORS=1 but the test sequences are missing"
        );
        return None;
    };
    let cases = all_cases(&root).expect("cases");
    let case = cases
        .iter()
        .find(|case| case.script == "Readme_EVS_enc.txt")?;
    let mut st = Box::new(EncoderState::zeroed());
    case.config.apply(&mut st);
    let _ = init_encoder(&mut st);
    st.last_codec_mode = MODE2;
    st.rf_mode_last = st.rf_mode;
    st.last_total_brate = st.total_brate;
    st.last_bwidth = st.bwidth;
    Some(st)
}

#[test]
fn the_switch_is_made_for_the_states_bandwidth_and_the_given_rate_and_shift() {
    let (Some(mut by_set_mode_index), Some(mut direct)) = (running_encoder(), running_encoder())
    else {
        return;
    };
    for (new_rate, other_bwidth, shift) in [(24400, 3, 5), (32000, 0, -2)] {
        // MODE1 forces the full re-initialisation, where the shift matters.
        for st in [&mut by_set_mode_index, &mut direct] {
            st.last_codec_mode = MODE1;
            // the weighted speech the switch rescales
            let last = st.wspeech_enc - 1;
            st.buf_wspeech_enc[last] = 12345;
        }
        set_mode_index(&mut by_set_mode_index, new_rate, other_bwidth, shift);
        let bandwidth = direct.bwidth;
        core_coder_mode_switch(&mut direct, bandwidth, new_rate, shift);
        assert_eq!(
            enc_state_dump::dump(&mut by_set_mode_index),
            enc_state_dump::dump(&mut direct),
            "rate {new_rate} bandwidth argument {other_bwidth} shift {shift}"
        );
    }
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
