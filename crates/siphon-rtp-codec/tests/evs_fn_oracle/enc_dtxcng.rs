//! The EVS DTX and comfort noise encoder functions against the reference encoder running on the
//! conformance inputs: `dtx_hangover_control_fx`, `swb_CNG_enc_fx`, `AdjustFirstSID`,
//! `FdCng_encodeSID` (with its `msvq_encoder`), `generate_comfort_noise_enc`,
//! `core_encode_update_cng` and `cng_params_postupd_fx`.
//!
//! `fn_enc_dtxcng_capture` runs the reference's own `encoder.c` over a case and records calls of one
//! function (link-time wraps), so every input is what the encoder really produces: the arguments
//! the call had and the whole encoder state before (`in.`) and after (`st.`), compared field for
//! field (`enc_state_dump.rs`), the FD-CNG instance included.

use siphon_rtp_codec::evs::com::cng_exc::cng_params_postupd;
use siphon_rtp_codec::evs::com::fd_cng_com::apply_scale;
use siphon_rtp_codec::evs::enc::cng_enc::swb_cng_enc;
use siphon_rtp_codec::evs::enc::core_enc_updt::core_encode_update_cng;
use siphon_rtp_codec::evs::enc::dtx::dtx_hangover_control;
use siphon_rtp_codec::evs::enc::fd_cng_enc::{
    adjust_first_sid, fd_cng_encode_sid, generate_comfort_noise_enc,
};

use siphon_rtp_codec::evs::com::rom_basop_util::basop_get_tables;
use siphon_rtp_codec::evs::com::tcx_mdct_window::mdct_window_sine;
use siphon_rtp_codec::evs::enc::state::EncoderState;
use siphon_rtp_codec::itu::basic_ops::shr;

use crate::common::Case;
use crate::enc_hfdtx::{
    capture, check_state, context, distinct, par_map, setup_for, state_before as state_loaded,
    Setup, Tally,
};
use crate::evs_enc_cases::EncCase;

/// The state as the reference had it, with the overlap windows of the FD-CNG the dump cannot carry
/// (they are pointers to ROM tables): `configureFdCngEnc` selects them from the FFT length, and a
/// run that changed bandwidth or rate has moved on from the ones `init_encoder` picked. The same
/// goes for the TCX windows below.
fn state_before(case: &EncCase, record: &Case) -> Box<EncoderState> {
    let mut st = state_loaded(case, record);
    if let Some(com) = st
        .h_fd_cng_enc
        .as_deref_mut()
        .and_then(|enc| enc.h_fd_cng_com.as_deref_mut())
    {
        com.olap_win_ana = basop_get_tables(shr(com.fftlen, 1)).twiddle;
        com.olap_win_syn = basop_get_tables(shr(com.fftlen, 2)).twiddle;
    }
    // the TCX windows `init_TCX_config` selects from the window lengths, likewise pointers
    let cfg = &mut st.tcx_cfg;
    mdct_window_sine(&mut cfg.tcx_mdct_window, cfg.tcx_mdct_window_length);
    mdct_window_sine(
        &mut cfg.tcx_mdct_window_half,
        cfg.tcx_mdct_window_half_length,
    );
    mdct_window_sine(
        &mut cfg.tcx_mdct_window_minimum,
        cfg.tcx_mdct_window_min_length,
    );
    mdct_window_sine(
        &mut cfg.tcx_mdct_window_trans,
        cfg.tcx_mdct_window_trans_length,
    );
    st
}

fn setup() -> Option<Setup> {
    setup_for("enc_dtxcng_capture")
}

/// Every case of the EVS (not AMR-WB IO) encoders with DTX on, one per input: the FD-CNG only comes
/// up on the noisy inputs, which a case per configuration (the first input of each) would miss.
fn fd_cng_cases(setup: &Setup) -> Vec<&EncCase> {
    setup
        .cases
        .iter()
        .filter(|case| case.config.opt_dtx_on && !case.config.opt_amr_wb)
        .collect()
}

/// One case per distinct configuration of the EVS (not AMR-WB IO) encoders with DTX on.
fn dtx_cases(setup: &Setup) -> Vec<&EncCase> {
    distinct(&setup.cases, |case| {
        case.config.opt_dtx_on && !case.config.opt_amr_wb
    })
}

#[test]
fn dtx_hangover_control_matches_the_reference_on_the_whole_state() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = dtx_cases(&setup);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(&setup.binary, &setup.root, "hangover", 3, 40, case)
            .iter()
            .enumerate()
        {
            let mut st = state_before(case, record);
            let before = st.hangover_terminate_flag;
            dtx_hangover_control(&mut st, &record.i16s("lsp_new"));
            check_state(&mut st, record, &context(case, index));
            tally.add(0, 1);
            tally.add(1, usize::from(st.hangover_terminate_flag == 1));
            tally.add(2, usize::from(st.hangover_terminate_flag != before));
            tally.add(3, usize::from(st.burst_ho_cnt >= 5));
            tally.add(4, usize::from(st.l_frame == 320));
        }
        tally
    });
    let total = Tally::sum(results);
    eprintln!(
        "dtx_hangover_control: {} records, {} terminating, {} changing the flag, {} with a long hangover, {} at 16 kHz",
        total[0], total[1], total[2], total[3], total[4]
    );
    assert!(total[0] > 100, "{total:?}");
    assert!(total[1] > 0, "no record terminates the hangover: {total:?}");
    assert!(total[0] > total[1], "every record terminates: {total:?}");
}

/// The number of hangover frames `dtx_hangover_control_fx` averages (`m`), computed from the state
/// with plain arithmetic: the previous frame and the older ones with an energy between 0.7 and 1.03
/// times its own.
fn averaged_hangover_frames(st: &EncoderState) -> usize {
    let burst = usize::try_from(st.burst_ho_cnt).unwrap_or(0);
    let size = usize::try_from(st.ho_circ_size).unwrap_or(1).max(1);
    let start = (i64::from(st.ho_circ_ptr) - (burst as i64 - 1)).rem_euclid(size as i64) as usize;
    let energy = |i: usize| f64::from(st.ho_ener_circ[(start + i) % size]);
    let last = energy(burst - 2);
    1 + (1..burst.saturating_sub(2))
        .filter(|&i| energy(burst - 2 - i) / 1.03 < last && energy(burst - 2 - i) > 0.7 * last)
        .count()
}

/// `dtx_hangover_control_fx` on real encoder states with the hangover history and the CNG state
/// drawn around the frame's own (`hangover_synth`): on the conformance inputs the decision depends
/// on the averaging constants and thresholds in too few calls to pin them.
#[test]
fn dtx_hangover_control_matches_the_reference_on_states_with_randomised_history() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = dtx_cases(&setup);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(&setup.binary, &setup.root, "hangover_synth", 3, 120, case)
            .iter()
            .enumerate()
        {
            let mut st = state_before(case, record);
            let averaged = averaged_hangover_frames(&st);
            dtx_hangover_control(&mut st, &record.i16s("lsp_new"));
            check_state(&mut st, record, &context(case, index));
            tally.add(0, 1);
            tally.add(1, usize::from(st.hangover_terminate_flag == 1));
            tally.add(2, usize::from(st.opt_sc_vbr == 1));
            tally.add(3, usize::from(averaged <= 2));
            tally.add(4, usize::from(averaged >= 4));
            tally.add(5, usize::from(averaged == 3));
            tally.add(
                6,
                usize::from(averaged >= 3 && st.hangover_terminate_flag == 1),
            );
        }
        tally
    });
    let total = Tally::sum(results);
    eprintln!(
        "dtx_hangover_control (randomised history): {} records, {} terminating, {} SC-VBR, averaging up to 2 frames: {}, 3: {}, 4 or more: {}, terminating with 3 or more: {}",
        total[0], total[1], total[2], total[3], total[5], total[4], total[6]
    );
    assert!(total[0] > 1000, "{total:?}");
    assert!(
        total[1] > total[0] / 20 && total[1] < total[0] * 7 / 10 && total[2] > 100,
        "{total:?}"
    );
    assert!(
        total[3] > 100 && total[4] > 100 && total[5] > 100 && total[6] > 100,
        "{total:?}"
    );
}

#[test]
fn swb_cng_enc_matches_the_reference_on_the_whole_state() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = distinct(&setup.cases, |case| {
        case.config.opt_dtx_on && !case.config.opt_amr_wb && case.config.input_fs >= 32000
    });
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(&setup.binary, &setup.root, "swb_cng", 25, 80, case)
            .iter()
            .enumerate()
        {
            let mut st = state_before(case, record);
            swb_cng_enc(
                &mut st,
                &record.i16s("shb_speech"),
                &record.i16s("syn_12k8_16k"),
            );
            check_state(&mut st, record, &context(case, index));
            tally.add(0, 1);
            tally.add(1, usize::from(st.core_brate == 2400));
            tally.add(2, usize::from(st.core_brate == 0));
            tally.add(3, usize::from(st.core_brate > 2400));
            tally.add(4, usize::from(st.bwidth < 2));
        }
        tally
    });
    let total = Tally::sum(results);
    eprintln!(
        "swb_cng_enc: {} records, {} SID, {} no-data, {} active, {} below SWB",
        total[0], total[1], total[2], total[3], total[4]
    );
    assert!(total[0] > 100, "{total:?}");
    assert!(total[1] > 20 && total[2] > 20 && total[3] > 0, "{total:?}");
}

#[test]
fn adjust_first_sid_matches_the_reference_on_the_whole_state() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = dtx_cases(&setup);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(&setup.binary, &setup.root, "adjust_first_sid", 40, 60, case)
            .iter()
            .enumerate()
        {
            assert_eq!(
                record.i16("arguments_are_state"),
                1,
                "the arguments are not the state's own"
            );
            let mut st = state_before(case, record);
            adjust_first_sid(&mut st);
            check_state(&mut st, record, &context(case, index));
            tally.add(0, 1);
            tally.add(1, usize::from(record.i16("first_hangover_frame") == 1));
            tally.add(2, usize::from(st.core_brate == 2400 || st.core_brate == 0));
        }
        tally
    });
    let total = Tally::sum(results);
    eprintln!(
        "adjust_first_sid: {} records, {} first hangover frames, {} CNG frames",
        total[0], total[1], total[2]
    );
    assert!(total[0] > 100, "{total:?}");
    assert!(total[1] > 20 && total[2] > 20, "{total:?}");
}

#[test]
fn fd_cng_encode_sid_matches_the_reference_on_the_whole_state() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = fd_cng_cases(&setup);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(&setup.binary, &setup.root, "encode_sid", 3, 10, case)
            .iter()
            .enumerate()
        {
            assert_eq!(record.i16("stenc_is_state"), 1);
            let mut st = state_before(case, record);
            fd_cng_encode_sid(&mut st, record.i16("preemph_fac"));
            check_state(&mut st, record, &context(case, index));
            tally.add(0, 1);
            tally.add(1, usize::from(st.codec_mode == 2));
            tally.add(2, usize::try_from(st.bwidth).unwrap_or(0));
            tally.add(3, usize::from(st.l_frame == 320));
        }
        tally
    });
    let total = Tally::sum(results);
    eprintln!(
        "fd_cng_encode_sid: {} records, {} MODE2, bandwidth sum {}, {} at 16 kHz",
        total[0], total[1], total[2], total[3]
    );
    assert!(total[0] > 100, "{total:?}");
    assert!(total[1] > 10 && total[0] > total[1], "{total:?}");
}

#[test]
fn generate_comfort_noise_enc_matches_the_reference_on_the_whole_state() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = fd_cng_cases(&setup);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(&setup.binary, &setup.root, "comfort_noise", 20, 12, case)
            .iter()
            .enumerate()
        {
            let mut st = state_before(case, record);
            generate_comfort_noise_enc(&mut st, record.i16("q_new"), record.i16("gen_exc"));
            check_state(&mut st, record, &context(case, index));
            let after_active = record.i16("after_active") == 1;
            tally.add(0, 1);
            tally.add(1, usize::from(after_active));
            tally.add(2, usize::from(after_active && st.codec_mode == 2));
            tally.add(
                3,
                usize::from(after_active && st.codec_mode == 2 && st.last_core > 0),
            );
            tally.add(
                4,
                usize::from(after_active && st.codec_mode == 2 && st.last_core == 0),
            );
            tally.add(5, usize::from(st.l_frame == 320));
        }
        tally
    });
    let total = Tally::sum(results);
    eprintln!(
        "generate_comfort_noise_enc: {} records, {} after an active frame, {} in MODE2 ({} after TCX, {} after ACELP), {} at 16 kHz",
        total[0], total[1], total[2], total[3], total[4], total[5]
    );
    assert!(total[0] > 100, "{total:?}");
    assert!(total[1] > 20 && total[3] > 0 && total[4] > 0, "{total:?}");
}

/// The overlap-add with an active TCX frame on window states the conformance inputs do not reach:
/// the first comfort noise frame after a TCX frame of MODE2 with `last_aldo` and the left overlap
/// mode of the last frame drawn from every value a TCX frame can leave (`comfort_noise_synth`).
#[test]
fn generate_comfort_noise_enc_matches_the_reference_after_tcx_frames_of_every_window_state() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = fd_cng_cases(&setup);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(
            &setup.binary,
            &setup.root,
            "comfort_noise_synth",
            1,
            4,
            case,
        )
        .iter()
        .enumerate()
        {
            let mut st = state_before(case, record);
            generate_comfort_noise_enc(&mut st, record.i16("q_new"), record.i16("gen_exc"));
            check_state(&mut st, record, &context(case, index));
            let after_active = record.i16("after_active") == 1;
            tally.add(0, 1);
            tally.add(1, usize::from(after_active));
            tally.add(2, usize::from(after_active && st.codec_mode == 2));
            tally.add(
                3,
                usize::from(after_active && st.codec_mode == 2 && st.last_core > 0),
            );
            tally.add(
                4,
                usize::from(after_active && st.codec_mode == 2 && st.last_core == 0),
            );
            tally.add(5, usize::from(st.l_frame == 320));
        }
        tally
    });
    let total = Tally::sum(results);
    eprintln!(
        "generate_comfort_noise_enc (window states): {} records, {} after an active frame, {} in MODE2 ({} after TCX, {} after ACELP), {} at 16 kHz",
        total[0], total[1], total[2], total[3], total[4], total[5]
    );
    assert!(total[0] > 10, "{total:?}");
    assert!(total[3] > 10, "{total:?}");
}

#[test]
fn core_encode_update_cng_matches_the_reference_on_the_whole_state() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = fd_cng_cases(&setup);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(&setup.binary, &setup.root, "update_cng", 20, 12, case)
            .iter()
            .enumerate()
        {
            assert_eq!(record.i16("time_domain_is_state"), 1);
            assert_eq!(record.i16("a_is_state"), 1);
            let mut st = state_before(case, record);
            let (time_domain, a) = {
                let com = st
                    .h_fd_cng_enc
                    .as_deref()
                    .and_then(|enc| enc.h_fd_cng_com.as_deref())
                    .expect("the FD-CNG instance");
                (com.time_domain_buffer, com.a_cng)
            };
            core_encode_update_cng(
                &mut st,
                &time_domain,
                &a,
                &record.i16s("aw"),
                record.i16("q_new"),
                record.i16("shift"),
            );
            check_state(&mut st, record, &context(case, index));
            tally.add(0, 1);
            tally.add(1, usize::from(st.core_brate == 2400));
            tally.add(2, usize::from(st.l_frame == 320));
            tally.add(3, usize::from(st.bwidth == 1));
            tally.add(4, usize::from(st.bwidth > 1));
        }
        tally
    });
    let total = Tally::sum(results);
    eprintln!(
        "core_encode_update_cng: {} records, {} SID, {} at 16 kHz, {} WB, {} wider",
        total[0], total[1], total[2], total[3], total[4]
    );
    assert!(total[0] > 100, "{total:?}");
    assert!(
        total[1] > 20 && total[2] > 5 && total[3] > 0 && total[4] > 0,
        "{total:?}"
    );
}

#[test]
fn cng_params_postupd_matches_the_reference_on_the_whole_state() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = dtx_cases(&setup);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(&setup.binary, &setup.root, "postupd", 6, 60, case)
            .iter()
            .enumerate()
        {
            assert_eq!(record.i16("arguments_are_state"), 1);
            let mut st = state_before(case, record);
            let postponed = st.cng_buf_cnt;
            let ho_circ_ptr = st.ho_circ_ptr;
            cng_params_postupd(
                ho_circ_ptr,
                &mut st.cng_buf_cnt,
                &st.cng_exc2_buf,
                &st.cng_qexc_buf,
                &st.cng_brate_buf,
                &mut st.ho_env_circ,
            );
            check_state(&mut st, record, &context(case, index));
            tally.add(0, 1);
            tally.add(1, usize::from(postponed > 1));
            tally.add(2, usize::from(postponed == 8));
        }
        tally
    });
    let total = Tally::sum(results);
    eprintln!(
        "cng_params_postupd: {} records, {} with several postponed excitations, {} with a full ring",
        total[0], total[1], total[2]
    );
    assert!(total[0] > 100, "{total:?}");
    assert!(total[1] > 20, "{total:?}");
}

/// `apply_scale` against the first and last rows of `scaleTable` per bandwidth (the table is ROM, so
/// the lookup and the Q23 addition are what is under test): known values read off the reference
/// table, the sum saturating like `L_add`.
#[test]
fn apply_scale_adds_the_scale_of_the_row_holding_the_bit_rate() {
    // bwmode 0 (NB): 0..8000 -704, 8000..9600 -640, 9600..13200 -512 (rom_com_fx.c scaleTable)
    let mut scale = 1000;
    apply_scale(&mut scale, 0, 7999);
    assert_eq!(scale, 1000 + (-704 << 16));
    let mut scale = 1000;
    apply_scale(&mut scale, 0, 8000);
    assert_eq!(scale, 1000 + (-640 << 16));
    let mut scale = 0;
    apply_scale(&mut scale, 0, 13199);
    assert_eq!(scale, -512 << 16);
    // a bit rate no row holds leaves the value alone (the reference reads past the table)
    let mut scale = 5;
    apply_scale(&mut scale, 0, 70000);
    assert_eq!(scale, 5);
    // saturation like L_add
    let mut scale = i32::MIN + 1;
    apply_scale(&mut scale, 0, 100);
    assert_eq!(scale, i32::MIN);
}
