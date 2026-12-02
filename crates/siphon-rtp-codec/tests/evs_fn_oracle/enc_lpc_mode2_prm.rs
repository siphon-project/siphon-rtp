//! `enc_prm` (enc_prm.c) against `fn_enc_lpc_mode2_prm`, on the frames it writes: ACELP frames
//! (plain and channel-aware signalling, with and without the mid-frame LPC) and TCX20 frames
//! (MODE1 signalling, MODE2 switching, plain, channel-aware and TCX-only headers; the LPC-shaped
//! arithmetic coder). A whole-state dump before and after proves that nothing but the written
//! indices and the few header fields moved. The frames that need a function nobody has ported
//! (TCX10, TNS, the algebraic LPC quantiser) are refused by name, which the tests at the end pin.
//! The arithmetic-coded spectrum, IGF and harmonic-model frames are proven by the lockstep and the
//! conformance sequences (`enc_evs_lockstep.rs`).

use siphon_rtp_codec::evs::com::ari_hm::ContextHmConfig;
use siphon_rtp_codec::evs::com::bitstream::reset_indices_enc;
use siphon_rtp_codec::evs::enc::enc_prm::enc_prm;
use siphon_rtp_codec::evs::enc::igf_enc::igf_enc_set_mode;
use siphon_rtp_codec::evs::enc::state::EncoderState;
use siphon_rtp_codec::CodecError;

use crate::common::{corpus_sized, mismatch, Case};
use crate::enc_state_dump;

const CASES: usize = 4000;
const LIST_SLOTS: usize = 160;
const ACELP_CORE: i16 = 0;
const TCX_20_CORE: i16 = 1;
const TCX_10_CORE: i16 = 2;

const CHANGED: [&str; 8] = [
    "st.ind_list_fx",
    "st.next_ind_fx",
    "st.last_ind_fx",
    "st.nb_bits_tot_fx",
    "st.bits_frame_core",
    "st.sharpFlag",
    "st.glr_idx",
    "st.glr_reset",
];

fn panic_on(message: Option<String>) {
    if let Some(message) = message {
        panic!("{message}");
    }
}

fn fresh() -> Box<EncoderState> {
    let mut st = Box::new(EncoderState::zeroed());
    reset_indices_enc(&mut st);
    st
}

/// A state holding the fields the case prints before the call.
fn state_of(case: &Case) -> Box<EncoderState> {
    let mut st = fresh();
    st.nb_subfr = case.i16("nb_subfr");
    st.core = case.i16("core");
    st.last_core = case.i16("last_core");
    st.mdct_sw = case.i16("mdct_sw");
    st.mdct_sw_enable = case.i16("mdct_sw_enable");
    st.tcxonly = case.i16("tcxonly") as i8;
    st.clas = case.i16("clas");
    st.rf_mode = case.i16("rf_mode");
    st.total_brate = case.i32("total_brate");
    st.core_brate = case.i32("core_brate");
    st.bwidth = case.i16("bwidth");
    st.sharp_flag = case.i16("sharp");
    st.tcx_cfg.coder_type = case.i16("tcx_coder_type");
    st.tcx_cfg.lfac_next = case.i16("lfac_next");
    st.tcx_cfg.tcx_curr_overlap_mode = case.i16("overlap_mode");
    st.tcx_cfg.ctx_hm = case.i16("ctx_hm") as i8;
    st.glr = case.i16("glr") as i8;
    st.glr_idx[0] = case.i16("glr_idx");
    st.glr_reset = case.i16("glr_reset") as i8;
    st.last_coder_type_raw = case.i16("last_coder_type_raw");
    st.enable_tcx_lpc = case.i16("enable_tcx_lpc") as i8;
    st.lpc_quantization = case.i16("lpc_quantization");
    st.sr_core = case.i32("sr_core");
    st.acelp_cfg.mid_lpc = case.i16("mid_lpc") as i8;
    st.acelp_cfg.bpf_mode = case.i16("bpf_mode");
    st.acelp_cfg.nrg_mode = case.i16("nrg_mode");
    st.acelp_cfg.ltp_mode = case.i16("ltp_mode");
    st.acelp_cfg.ltf_mode = case.i16("ltf_mode");
    st.acelp_cfg
        .gains_mode
        .copy_from_slice(&case.i16s("gains_mode"));
    st.acelp_cfg
        .fixed_cdk_index
        .copy_from_slice(&case.i16s("cdk_index"));
    st.bpf_gain_param = case.i16("bpf_gain_param");
    st.enable_plc_waveadjust = case.i16("plc_waveadjust");
    st.tonal_side_info = case.i16("tonal_side_info");
    st.tcxltp = case.i16("tcxltp") as i8;
    st.tcx_lpc_shaped_ari = case.i16("shaped_ari");
    st.rf_target_bits_write = case.i16("rf_target_bits_write");
    st.bits_frame_core = case.i16("bits_frame_core");
    st.frame_size_index = case.i16("frame_size_index");
    st
}

#[test]
fn enc_prm_matches_the_reference() {
    compare_enc_prm("enc_prm");
}

/// The frames with the algebraic LPC quantiser (`encode_lpc_avq`), whose LPC indices come from
/// `qlpc_avq`.
#[test]
fn enc_prm_with_the_algebraic_lpc_quantiser_matches_the_reference() {
    compare_enc_prm("enc_prm_avq");
}

fn compare_enc_prm(function: &str) {
    let Some(cases) = corpus_sized("enc_lpc_mode2_prm", function, CASES) else {
        return;
    };
    let (mut acelp, mut tcx, mut rf, mut mode1, mut tcxonly, mut with_ltp) = (0, 0, 0, 0, 0, 0);
    for case in &cases {
        let mut st = state_of(case);
        match st.core {
            ACELP_CORE => acelp += 1,
            _ => tcx += 1,
        }
        rf += usize::from(st.rf_mode != 0);
        mode1 += usize::from(st.mdct_sw == 1);
        tcxonly += usize::from(st.tcxonly != 0);
        with_ltp += usize::from(st.tcxltp != 0 && st.core != ACELP_CORE);
        let before = enc_state_dump::dump(&mut st);

        let l_frame = if st.sr_core == 16000 { 320 } else { 256 };
        let mut index_buffer = [0i16; 1201];
        let mut hm_cfg = ContextHmConfig::new(&mut index_buffer);
        enc_prm(
            case.i16("coder_type"),
            &mut case.i16s("param"),
            &case.i16s("param_lpc"),
            &mut st,
            l_frame,
            &mut hm_cfg,
            &case.i16s("bits_param_lpc"),
            case.i16("no_param_lpc"),
        )
        .unwrap_or_else(|error| panic!("{error}: {}", case.line));

        let values: Vec<i64> = st.ind_list[..LIST_SLOTS]
            .iter()
            .map(|i| i64::from(i.value))
            .collect();
        let widths: Vec<i16> = st.ind_list[..LIST_SLOTS]
            .iter()
            .map(|i| i.nb_bits)
            .collect();
        panic_on(mismatch(
            case,
            "list values",
            &values,
            &case.outputs["value"],
        ));
        panic_on(mismatch(
            case,
            "list widths",
            &widths,
            &case.out_i16s("nb_bits"),
        ));
        panic_on(mismatch(
            case,
            "counters",
            &[st.next_ind, st.last_ind, st.nb_bits_tot],
            &[
                case.out_i16("next_ind"),
                case.out_i16("last_ind"),
                case.out_i16("nb_bits_tot"),
            ],
        ));
        panic_on(mismatch(
            case,
            "bits_frame_core",
            &st.bits_frame_core,
            &case.out_i16("out_bits_frame_core"),
        ));
        panic_on(mismatch(
            case,
            "sharp_flag",
            &st.sharp_flag,
            &case.out_i16("out_sharp"),
        ));
        panic_on(mismatch(
            case,
            "glr_idx",
            &st.glr_idx[0],
            &case.out_i16("out_glr_idx"),
        ));
        panic_on(mismatch(
            case,
            "glr_reset",
            &i16::from(st.glr_reset),
            &case.out_i16("out_glr_reset"),
        ));

        let after = enc_state_dump::dump(&mut st);
        for ((key, was), (_, now)) in before.iter().zip(&after) {
            assert!(
                was == now || CHANGED.iter().any(|field| key.starts_with(field)),
                "{key} changed: {}",
                case.line
            );
        }
    }
    if function == "enc_prm_avq" {
        // every frame is a TCX20 frame with the algebraic LPC quantiser
        assert!(
            acelp == 0 && tcx == CASES && rf > 100 && mode1 > 100 && with_ltp > 500,
            "{acelp} {tcx} {rf} {mode1} {tcxonly} {with_ltp}"
        );
        return;
    }
    assert!(
        acelp > 1000 && tcx > 1500 && rf > 300 && mode1 > 400 && tcxonly > 400 && with_ltp > 300,
        "{acelp} {tcx} {rf} {mode1} {tcxonly} {with_ltp}"
    );
}

fn refused(st: &mut EncoderState, param: &[i16]) -> Result<(), CodecError> {
    let mut index_buffer = [0i16; 1201];
    let mut hm_cfg = ContextHmConfig::new(&mut index_buffer);
    let mut param = param.to_vec();
    enc_prm(3, &mut param, &[0; 12], st, 256, &mut hm_cfg, &[1; 12], 3)
}

fn tcx20_state() -> Box<EncoderState> {
    let mut st = fresh();
    st.core = TCX_20_CORE;
    st.last_core = TCX_20_CORE;
    st.lpc_quantization = 1;
    st.tcx_lpc_shaped_ari = 1;
    st.bits_frame_core = 300;
    st.nb_subfr = 4;
    st
}

fn assert_refused_by(result: Result<(), CodecError>, function: &str, st: &EncoderState) {
    match result {
        Err(CodecError::Unsupported(name)) => assert!(name.contains(function), "{name}"),
        other => panic!("expected {function} to be refused, got {other:?}"),
    }
    // before anything was written
    assert_eq!(st.next_ind, 0);
    assert_eq!(st.nb_bits_tot, 0);
}

#[test]
fn frames_that_need_unported_functions_are_refused_by_name_before_any_write() {
    let param = [0i16; 1400];

    let mut st = tcx20_state();
    st.core = TCX_10_CORE;
    let result = refused(&mut st, &param);
    assert_refused_by(result, "TCX_10_CORE", &st);

    let mut st = tcx20_state();
    st.tcx_cfg.f_is_tns_allowed = 1;
    let result = refused(&mut st, &param);
    assert_refused_by(result, "WriteTnsData", &st);
}

#[test]
fn the_frames_that_once_needed_other_files_are_written() {
    let param = [0i16; 1400];

    // the arithmetic coded spectrum (ACcontextMapping), the IGF bitstream and the guided PLC side
    // information are all written now
    // (an all-zero quantized spectrum of 16 lines, the last non-zero line announced as 8)
    let mut st = tcx20_state();
    st.tcx_lpc_shaped_ari = 0;
    st.tcx_cfg.resq = 0;
    st.tcx_cfg.tcx_coded_lines = 16;
    let mut spectrum = [0i16; 1400];
    spectrum[7] = 8;
    assert!(refused(&mut st, &spectrum).is_ok());
    assert!(st.nb_bits_tot > 0);

    let mut st = tcx20_state();
    st.igf = 1;
    st.total_brate = 13200;
    st.bwidth = 2; // SWB
    let _ = igf_enc_set_mode(&mut st.h_igf_enc, 13200, 2, 0);
    assert!(refused(&mut st, &param).is_ok());
    assert!(st.nb_bits_tot > 0);

    let mut st = tcx20_state();
    st.plc_ext.enable_gplc = 1;
    let mut plain = tcx20_state();
    assert!(refused(&mut st, &param).is_ok());
    assert!(refused(&mut plain, &param).is_ok());
    // the side information flag is one more index in the header (the spectrum fills what is left)
    let widths = |state: &EncoderState| -> Vec<i16> {
        state.ind_list[..LIST_SLOTS]
            .iter()
            .map(|i| i.nb_bits)
            .collect()
    };
    assert_ne!(widths(&st), widths(&plain));

    // the harmonic-model flag of a frame after a TCX frame announces a periodicity index
    let mut flagged = [0i16; 1400];
    flagged[5] = 1;
    let mut st = tcx20_state();
    st.tcx_cfg.coder_type = 2;
    let mut unflagged = tcx20_state();
    unflagged.tcx_cfg.coder_type = 2;
    assert!(refused(&mut st, &flagged).is_ok());
    assert!(refused(&mut unflagged, &param).is_ok());
    assert!(st.next_ind > unflagged.next_ind);
}

#[test]
fn a_frame_that_overruns_its_bit_budget_is_an_error() {
    // (a TCX20 frame writes exactly the budget: its spectrum takes what the header leaves)
    let mut st = tcx20_state();
    st.core = ACELP_CORE;
    st.bits_frame_core = 4; // the header alone is longer
    let result = refused(&mut st, &[0; 1400]);
    assert!(
        matches!(result, Err(CodecError::Malformed(_))),
        "{result:?}"
    );
}
