//! The encoder lockstep driver (`fn_enc_lockstep`, see `lockstep.rs`) proven on what exists in E0:
//! the state after `init_encoder_fx`, the frame driver's per-frame configuration, and the state on
//! entry to `pre_proc_fx` for frame 0 (the frame's input copied and high-pass filtered). It is used
//! from E1 on, stepping the ported stages along the dumps.

use siphon_rtp_codec::evs::cnst::{DELAY_FIR_RESAMPL_NS, MODE1};
use siphon_rtp_codec::evs::com::hp50::hp20;
use siphon_rtp_codec::evs::enc::init_enc::init_encoder;
use siphon_rtp_codec::evs::enc::state::EncoderState;
use siphon_rtp_codec::evs::macros::ns2sa_fx2;

use crate::enc_init::distinct_configurations;
use crate::evs_enc_cases::{all_cases, frames, required, vectors_dir, EncCase, FrameDriver};
use crate::lockstep::{self, first_divergence, first_divergence_in, ENTER_PRE_PROC, INIT};

/// The C names of the configuration fields `encoder.c`'s frame loop sets.
const DRIVER_FIELDS: [&str; 9] = [
    "total_brate_fx",
    "Opt_AMR_WB_fx",
    "Opt_SC_VBR_fx",
    "codec_mode",
    "max_bwidth_fx",
    "Opt_RF_ON",
    "rf_fec_offset",
    "rf_fec_indicator",
    "Opt_DTX_ON_fx",
];

fn root_and_cases() -> Option<(std::path::PathBuf, Vec<EncCase>)> {
    let Some(root) = vectors_dir() else {
        assert!(
            !required(),
            "SIPHON_RTP_REQUIRE_VECTORS=1 but the test sequences are missing"
        );
        return None;
    };
    let cases = all_cases(&root).expect("the 818 encoder cases parse");
    Some((root, cases))
}

fn initialised(case: &EncCase) -> Box<EncoderState> {
    let mut st = Box::new(EncoderState::zeroed());
    case.config.apply(&mut st);
    let _ = init_encoder(&mut st);
    st
}

/// `evs_enc_fx`'s start, up to the call of `pre_proc_fx`: reset the per-frame fields, keep the
/// previous input in `old_input_signal`, copy the frame in (zero padded) and high-pass filter it.
fn begin_frame(st: &mut EncoderState, data: &[i16]) {
    let input_frame = st.input_frame;
    st.core = -1;
    st.extl = -1;
    st.core_brate = -1;
    st.input_bwidth = st.last_input_bwidth;
    st.bwidth = st.last_bwidth;
    st.bits_frame_core = 0;
    st.lp_cng_mode2 = 0;
    st.mdct_sw_enable = 0;
    st.mdct_sw = 0;
    st.rate_switching_reset = 0;

    // get delay to synchronize ACELP and MDCT frame
    let delay = ns2sa_fx2(st.input_fs, DELAY_FIR_RESAMPL_NS) as usize;
    let length = input_frame as usize + delay;
    st.input_buff.copy_within(
        st.input - delay..st.input - delay + length,
        st.old_input_signal,
    );

    let frame_length = input_frame as usize;
    st.input_buff[st.input..st.input + data.len()].copy_from_slice(data);
    st.input_buff[st.input + data.len()..st.input + frame_length].fill(0);
    let (input, mem) = (st.input, &mut st.mem_hp20_in);
    hp20(
        &mut st.input_buff[input..],
        1,
        input_frame,
        mem,
        st.input_fs,
    );
}

#[test]
fn the_state_after_init_encoder_is_in_lockstep_for_every_configuration() {
    let Some((root, cases)) = root_and_cases() else {
        return;
    };
    let mut checked = 0;
    for case in distinct_configurations(&cases) {
        let Some(run) = lockstep::run(case, &root, "0", 0) else {
            return;
        };
        let dumps: Vec<_> = run.collect();
        assert_eq!(
            dumps.len(),
            1,
            "{:?}: one dump of the initialised state",
            case.args
        );
        assert_eq!((dumps[0].stage, dumps[0].frame), (INIT, -1));
        let mut st = initialised(case);
        if let Some(divergence) = first_divergence(&mut st, &dumps[0]) {
            panic!("{:?}: {divergence}", case.args);
        }
        checked += 1;
    }
    assert!(checked > 100, "{checked} configurations");
}

#[test]
fn the_frame_drivers_configuration_follows_the_reference_over_many_frames() {
    let Some((root, cases)) = root_and_cases() else {
        return;
    };
    let mut checked_frames = 0;
    let mut schedule_cases = 0;
    for case in distinct_configurations(&cases) {
        let scheduled = case.config.rate_schedule.is_some()
            || case.config.bandwidth_schedule.is_some()
            || case.config.rf_file.is_some()
            || case.config.opt_rf_on;
        // the schedules are where the frame driver does something; a fixed case only needs a few frames
        let frame_count = if scheduled { 150 } else { 3 };
        let Some(run) = lockstep::run(case, &root, &ENTER_PRE_PROC.to_string(), frame_count) else {
            return;
        };
        let mut st = Box::new(EncoderState::zeroed());
        case.config.apply(&mut st);
        let inputs = case.inputs(&root).expect("case inputs");
        let mut driver = FrameDriver::new(&case.config, inputs, frame_count, &st);
        let _ = init_encoder(&mut st);
        for dump in run {
            // AMR-WB IO frames do not go through pre_proc_fx, so frames can be missing from the dumps
            while i64::try_from(driver.frames_prepared()).unwrap() <= dump.frame {
                driver.prepare(&case.config, &mut st);
            }
            if let Some(divergence) = first_divergence_in(&mut st, &dump, &DRIVER_FIELDS) {
                panic!("{:?}: {divergence}", case.args);
            }
            checked_frames += 1;
        }
        schedule_cases += usize::from(scheduled);
    }
    assert!(
        checked_frames > 1000 && schedule_cases > 20,
        "{checked_frames} frames, {schedule_cases} scheduled cases"
    );
}

#[test]
fn frame_zero_enters_pre_proc_in_lockstep() {
    let Some((root, cases)) = root_and_cases() else {
        return;
    };
    let mut checked = 0;
    for case in distinct_configurations(&cases) {
        if case.config.opt_amr_wb {
            // AMR-WB IO frames do not go through pre_proc_fx
            continue;
        }
        let Some(run) = lockstep::run(case, &root, &ENTER_PRE_PROC.to_string(), 1) else {
            return;
        };
        let dumps: Vec<_> = run.collect();
        assert_eq!(dumps.len(), 1, "{:?}", case.args);
        assert_eq!((dumps[0].stage, dumps[0].frame), (ENTER_PRE_PROC, 0));

        let mut st = Box::new(EncoderState::zeroed());
        case.config.apply(&mut st);
        let inputs = case.inputs(&root).expect("case inputs");
        let first_frame = frames(
            &inputs.pcm,
            case.config.input_fs,
            case.config.input_frame,
            case.config.no_delay_cmp,
        )[0]
        .to_vec();
        let mut driver = FrameDriver::new(&case.config, inputs, 1, &st);
        let _ = init_encoder(&mut st);
        driver.prepare(&case.config, &mut st);
        begin_frame(&mut st, &first_frame);
        if let Some(divergence) = first_divergence(&mut st, &dumps[0]) {
            panic!("{:?}: {divergence}", case.args);
        }
        checked += 1;
    }
    assert!(checked > 60, "{checked} configurations entered pre_proc_fx");
    assert_eq!(MODE1, 1);
}

/// Every stage of the driver fires, in order and once per frame, for each way a frame is coded:
/// the ACELP core and the HQ core (MODE1), the LPD core (MODE2) and AMR-WB IO (which has no
/// `pre_proc_fx`). At the end of the frame the list of indices holds the frame's bits.
#[test]
fn every_stage_is_dumped_in_order_for_every_core() {
    use crate::lockstep::{CORE, END, PRE_PROC};
    let Some((root, cases)) = root_and_cases() else {
        return;
    };
    for (rate, amr_wb, stages) in [
        (13200, false, vec![ENTER_PRE_PROC, PRE_PROC, CORE, END]),
        (64000, false, vec![ENTER_PRE_PROC, PRE_PROC, CORE, END]),
        (24400, false, vec![ENTER_PRE_PROC, PRE_PROC, CORE, END]),
        (12650, true, vec![CORE, END]),
    ] {
        let case = cases
            .iter()
            .find(|case| {
                case.config.total_brate == rate
                    && case.config.input_fs == 16000
                    && case.config.rate_schedule.is_none()
                    && !case.config.opt_dtx_on
                    && !case.config.opt_rf_on
            })
            .expect("a case at this rate");
        assert_eq!(case.config.opt_amr_wb, amr_wb);
        let Some(run) = lockstep::run(case, &root, "all", 2) else {
            return;
        };
        let dumps: Vec<_> = run.collect();
        let seen: Vec<(i64, i64)> = dumps.iter().map(|d| (d.frame, d.stage)).collect();
        let mut expected = vec![(-1, INIT)];
        for frame in 0..2 {
            expected.extend(stages.iter().map(|&stage| (frame, stage)));
        }
        assert_eq!(seen, expected, "rate {rate}");
        for dump in dumps.iter().filter(|d| d.stage == END) {
            assert_eq!(
                dump.fields["st.nb_bits_tot_fx"],
                vec![i64::from(rate / 50)],
                "rate {rate}: the frame's bits are in the list at the end of the frame"
            );
        }
    }
}
