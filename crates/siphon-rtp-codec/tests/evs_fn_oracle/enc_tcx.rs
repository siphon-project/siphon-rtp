//! The TCX encoder core against the reference encoder running on the nine phase-"b" conformance
//! inputs (13.2 kbit/s, NB, WB and SWB; `fn_enc_tcx_capture`, link-time wraps around the
//! reference's own calls, so every input and every state is what the encoder really produces):
//! `coder_tcx` (with `HBAutocorrelation`'s siblings `ShapeSpectrum`, `QuantizeSpectrum` and the
//! functions of `tcx_utils_enc.c` they call), `coder_tcx_post`, `tcx_ltp_encode`,
//! `MDCT_selector` and the guided PLC functions of the encoder.
//!
//! Each record holds the whole encoder state before (`in.`) and after (`st.`) the call, field for
//! field (`enc_state_dump.rs`), every buffer the call reads or writes and the hidden STL flags.
//! An SWB frame runs the IGF encoder's `ProcessIGF` in the middle of `coder_tcx`, so its end state
//! proves the IGF wiring too.

use std::collections::BTreeSet;
use std::path::PathBuf;

use siphon_rtp_codec::evs::cnst::N_MAX;
use siphon_rtp_codec::evs::com::ari_hm::ContextHmConfig;
use siphon_rtp_codec::evs::com::igf_base::{igf_common_funcs_igf_get_cf_tables, IgfCfTables};
use siphon_rtp_codec::evs::enc::cod_tcx::{
    coder_tcx, coder_tcx_back, coder_tcx_front, coder_tcx_post,
};
use siphon_rtp_codec::evs::enc::guided_plc_enc::{
    enc_prm_side_info, enc_side_spec_pow_diffuse_detector, encoder_side_loss_simulation,
    gplc_tcx_enc_setup, update_spec_pow_diffuse_idx,
};
use siphon_rtp_codec::evs::enc::mdct_selector::mdct_selector;
use siphon_rtp_codec::evs::enc::plc_enc_ext::g_plc_enc_info;
use siphon_rtp_codec::evs::enc::state::{EncoderState, PlcEncEvs};
use siphon_rtp_codec::evs::enc::tcx_ltp_enc::tcx_ltp_encode;
use siphon_rtp_codec::evs::enc::tcx_utils_enc::process_igf;

use crate::common::{oracle_binary, Case};
use crate::enc_acelp_modes::{
    capture, check, check_state, context, is_configuration_table, par_map, state_before, Tally,
};
use crate::enc_state_dump;
use crate::evs_enc_cases::{all_cases, required, vectors_dir, EncCase};

pub(crate) struct Setup {
    binary: PathBuf,
    root: PathBuf,
    cases: Vec<EncCase>,
}

pub(crate) fn setup() -> Option<Setup> {
    let binary = oracle_binary("enc_tcx_capture")?;
    let Some(root) = vectors_dir() else {
        assert!(
            !required(),
            "SIPHON_RTP_REQUIRE_VECTORS=1 but the test sequences are missing"
        );
        return None;
    };
    let cases = all_cases(&root).expect("the 818 encoder cases parse");
    Some(Setup {
        binary,
        root,
        cases,
    })
}

/// The plain (no options, no schedules) vectors of one rate at 8, 16 and 32 kHz: every input
/// (`all_inputs`, the nine phase-"b" vectors at 13.2 kbit/s) or the first of each bandwidth.
fn vectors_at(cases: &[EncCase], rate: i32, all_inputs: bool) -> Vec<&EncCase> {
    let mut seen = BTreeSet::new();
    cases
        .iter()
        .filter(|case| {
            let config = &case.config;
            !config.opt_amr_wb
                && !config.opt_rf_on
                && !config.opt_dtx_on
                && !config.opt_sc_vbr
                && config.rate_schedule.is_none()
                && config.bandwidth_schedule.is_none()
                && config.rf_file.is_none()
                && config.total_brate == rate
                && [8000, 16000, 32000].contains(&config.input_fs)
        })
        .filter(|case| {
            if all_inputs {
                seen.insert(case.args[..case.args.len() - 1].join(" "))
            } else {
                seen.insert(case.config.input_fs.to_string())
            }
        })
        .collect()
}

/// Run `replay` on every `stride`-th call (at most `max`) of `function` for each vector.
fn run(
    function: &str,
    stride: u32,
    max: u32,
    replay: impl Fn(&EncCase, &Case, usize, &mut Tally) + Sync,
) -> (Vec<usize>, usize) {
    run_at(13200, true, function, stride, max, replay)
}

/// [`run`] on the vectors of `rate` (see [`vectors_at`]).
fn run_at(
    rate: i32,
    all_inputs: bool,
    function: &str,
    stride: u32,
    max: u32,
    replay: impl Fn(&EncCase, &Case, usize, &mut Tally) + Sync,
) -> (Vec<usize>, usize) {
    let Some(setup) = setup() else {
        return (Vec::new(), 0);
    };
    let vectors = vectors_at(&setup.cases, rate, all_inputs);
    assert!(
        rate != 13200 || vectors.len() == 9,
        "the nine phase-b vectors, got {}",
        vectors.len()
    );
    let tallies = par_map(&vectors, |case| {
        let mut tally = Tally::default();
        let mut records = 0;
        for (index, record) in capture(&setup.binary, &setup.root, function, stride, max, case)
            .iter()
            .enumerate()
        {
            replay(case, record, index, &mut tally);
            records += 1;
        }
        (tally, records)
    });
    let records = tallies.iter().map(|(_, records)| records).sum();
    (
        Tally::sum(tallies.into_iter().map(|(tally, _)| tally).collect()),
        records,
    )
}

/// The STL flags the reference had at the call (the state dump does not hold them).
pub(crate) fn load_flags(st: &mut EncoderState, record: &Case, prefix: &str) {
    st.stl.carry = record.inputs[&format!("{prefix}carry")][0] != 0;
    st.stl.overflow = record.inputs[&format!("{prefix}overflow")][0] != 0;
}

/// The `Carry` the call left (`Overflow` is set by every saturating operator and read only where the
/// reference clears it first, which the ports mirror; the flag itself is not tracked).
pub(crate) fn check_flags(st: &EncoderState, record: &Case, context: &str) {
    assert_eq!(
        st.stl.carry,
        record.outputs["carry"][0] != 0,
        "{context}: the STL carry after the call"
    );
}

/// `record` with the state dumped under `from` (an output prefix) renamed to `st.`, so that
/// [`check_state`] can compare against it.
pub(crate) fn state_as(record: &Case, from: &str) -> Case {
    let mut mapped = record.clone();
    mapped.outputs = record
        .outputs
        .iter()
        .filter_map(|(key, values)| {
            key.strip_prefix(from)
                .map(|rest| (format!("st.{rest}"), values.clone()))
        })
        .collect();
    mapped
}

/// The SCF coder's ROM tables of the IGF encoder, which the state dump cannot carry (`IGFEncSetMode`
/// selects them from the bit rate, bandwidth and RF mode).
pub(crate) fn install_igf_tables(st: &mut EncoderState) {
    let mut tables = IgfCfTables::empty();
    igf_common_funcs_igf_get_cf_tables(st.total_brate, st.bwidth, st.rf_mode, &mut tables);
    let coder = &mut st.h_igf_enc.igf_data.h_igfscf_arith_enc;
    coder.cf_se00 = tables.cf_se00;
    coder.cf_se01 = tables.cf_se01;
    coder.cf_off_se01 = tables.cf_off_se01;
    coder.cf_se02 = tables.cf_se02;
    coder.cf_off_se02 = tables.cf_off_se02;
    coder.cf_se10 = tables.cf_se10;
    coder.cf_off_se10 = tables.cf_off_se10;
    coder.cf_se11 = tables.cf_se11;
    coder.cf_off_se11 = tables.cf_off_se11;
}

/// [`check_state`] with the IGF encoder's state compared too (everything but its ROM tables).
pub(crate) fn check_whole_state(st: &mut EncoderState, record: &Case, context: &str) {
    let differences: Vec<String> = enc_state_dump::differences(st, &record.outputs, "st.")
        .into_iter()
        .filter(|(key, _)| {
            let igf_state = key.starts_with("st.hIGFEnc.") && !key.contains(".cf_");
            !is_configuration_table(key) || igf_state
        })
        .map(|(_, description)| description)
        .collect();
    assert!(
        differences.is_empty(),
        "{context}: {} fields differ:\n  {}",
        differences.len(),
        differences
            .iter()
            .take(40)
            .cloned()
            .collect::<Vec<_>>()
            .join("\n  ")
    );
}

/// `coder_tcx` on every `stride`-th TCX frame (`coder_tcx`) or on every frame that is not an
/// ordinary TCX frame after a TCX frame (`coder_tcx_rare`: after ACELP, the short overlaps).
fn replay_coder_tcx(function: &str, stride: u32, max: u32) -> (Vec<usize>, usize) {
    replay_coder_tcx_at(13200, true, function, stride, max)
}

/// [`replay_coder_tcx`] on the vectors of `rate` (see [`vectors_at`]).
fn replay_coder_tcx_at(
    rate: i32,
    all_inputs: bool,
    function: &str,
    stride: u32,
    max: u32,
) -> (Vec<usize>, usize) {
    run_at(
        rate,
        all_inputs,
        function,
        stride,
        max,
        |case, record, index, tally| {
            let context = context(case, index);
            let mut st = state_before(case, record);
            install_igf_tables(&mut st);
            load_flags(&mut st, record, "");
            let l_frame_glob = record.i16("l_frame_glob");
            let l_frame_tcx_glob = record.i16("l_frame_tcx_glob");
            let a = record.i16s("a");
            let mut prm = record.i16s("prm");
            let mut spectrum = vec![0i32; N_MAX as usize];
            let mut spectrum_e = 0i16;
            let mut index_buffer = vec![0i16; N_MAX as usize + 2];
            let mut hm_cfg = ContextHmConfig::new(&mut index_buffer);
            let igf = record.outputs["igf_calls"][0] != 0;
            let shaped = st.tcx_lpc_shaped_ari != 0;
            let aqind = record.i16s("aqind");

            if igf || shaped {
                // front half, up to ProcessIGF
                let mut power_spec = vec![0i32; N_MAX as usize];
                let mut power_spec_e = 0i16;
                coder_tcx_front(
                    &mut st,
                    l_frame_glob,
                    l_frame_tcx_glob,
                    record.i16("l_spec"),
                    &mut spectrum,
                    &mut spectrum_e,
                    &mut power_spec,
                    &mut power_spec_e,
                );
                if igf {
                    check(
                        record,
                        "igf_spec_e_in",
                        &spectrum_e,
                        &(record.outputs["igf_spec_e_in"][0] as i16),
                    );
                    check(
                        record,
                        "igf_spec_in",
                        &spectrum.iter().map(|&v| i64::from(v)).collect::<Vec<_>>(),
                        &record.outputs["igf_spec_in"],
                    );
                    check(
                        record,
                        "igf_power_e_in",
                        &power_spec_e,
                        &(record.outputs["igf_power_e_in"][0] as i16),
                    );
                    check(
                        record,
                        "igf_power_in",
                        // only written up to the frame length (the rest of the reference's stack array
                        // is stale)
                        &power_spec[..l_frame_tcx_glob as usize]
                            .iter()
                            .map(|&v| i64::from(v))
                            .collect::<Vec<_>>(),
                        &record.outputs["igf_power_in"][..l_frame_tcx_glob as usize].to_vec(),
                    );
                    check_whole_state(
                        &mut st,
                        &state_as(record, "igf_in."),
                        &format!("{context} (before ProcessIGF)"),
                    );
                    assert_eq!(
                        st.stl.carry,
                        record.outputs["igf_in_carry"][0] != 0,
                        "{context}: the STL carry going into ProcessIGF"
                    );

                    // ProcessIGF, run by the port on the state going into it
                    let fuse_tns = i16::from(st.f_use_tns[0]);
                    let transition = i16::from(st.last_core == 0);
                    process_igf(
                        &mut st,
                        &mut spectrum,
                        spectrum_e,
                        &mut power_spec,
                        power_spec_e,
                        1,
                        fuse_tns,
                        transition,
                        0,
                    );
                    check(
                        record,
                        "igf_spec_out",
                        &spectrum.iter().map(|&v| i64::from(v)).collect::<Vec<_>>(),
                        &record.outputs["igf_spec_out"],
                    );
                    check_whole_state(
                        &mut st,
                        &state_as(record, "igf_out."),
                        &format!("{context} (after ProcessIGF)"),
                    );
                    assert_eq!(
                        st.stl.carry,
                        record.outputs["igf_out_carry"][0] != 0,
                        "{context}: the STL carry coming out of ProcessIGF"
                    );
                }

                coder_tcx_back(
                    &mut st,
                    record.i16("n"),
                    &a,
                    Some(&aqind),
                    l_frame_glob,
                    l_frame_tcx_glob,
                    record.i16("l_spec"),
                    record.i16("nb_bits"),
                    record.i16("tcxonly") as i8,
                    &mut spectrum,
                    &mut spectrum_e,
                    &mut prm,
                    &mut hm_cfg,
                )
                .expect("the back half");
                tally.add(usize::from(shaped) + 1, 1);
            } else {
                coder_tcx(
                    &mut st,
                    record.i16("n"),
                    &a,
                    None,
                    l_frame_glob,
                    l_frame_tcx_glob,
                    record.i16("l_spec"),
                    record.i16("nb_bits"),
                    record.i16("tcxonly") as i8,
                    &mut spectrum,
                    &mut spectrum_e,
                    &mut prm,
                    &mut hm_cfg,
                )
                .expect("coder_tcx");
                tally.add(usize::from(igf), 1);
            }

            check(
                record,
                "spectrum_e",
                &spectrum_e,
                &(record.outputs["spectrum_e"][0] as i16),
            );
            check(
                record,
                "spectrum",
                &spectrum.iter().map(|&v| i64::from(v)).collect::<Vec<_>>(),
                &record.outputs["spectrum"],
            );
            check(
                record,
                "prm",
                &prm.iter().map(|&v| i64::from(v)).collect::<Vec<_>>(),
                &record.outputs["prm"],
            );
            let used = (hm_cfg.num_peak_indices + hm_cfg.num_hole_indices + 1) as usize;
            check(
                record,
                "hm_state",
                &vec![
                    i64::from(hm_cfg.num_peak_indices),
                    i64::from(hm_cfg.num_hole_indices),
                ],
                &vec![record.outputs["hm_peaks"][0], record.outputs["hm_holes"][0]],
            );
            // an unconfigured model leaves the reference's stack buffer as it was
            if used > 1 {
                check(
                    record,
                    "hm_index",
                    &hm_cfg.index_buffer[..used]
                        .iter()
                        .map(|&v| i64::from(v))
                        .collect::<Vec<_>>(),
                    &record.outputs["hm_index"],
                );
            }
            check_flags(&st, record, &context);
            check_whole_state(&mut st, record, &context);
        },
    )
}

#[test]
fn coder_tcx_matches_the_reference_on_the_phase_b_vectors() {
    let (tally, _) = replay_coder_tcx("coder_tcx", 5, 40);
    if !tally.is_empty() {
        assert!(
            tally[0] > 20 && tally[1] > 20,
            "coder_tcx coverage {tally:?}"
        );
    }
}

#[test]
fn coder_tcx_matches_the_reference_after_acelp_and_with_short_overlaps() {
    let (tally, _) = replay_coder_tcx("coder_tcx_rare", 1, 40);
    if !tally.is_empty() {
        assert!(tally[0] > 5 && tally[1] > 5, "coder_tcx coverage {tally:?}");
    }
}

/// The MODE2 rates below the TCX-only ones: 9.6 kbit/s with the LPC-shaped arithmetic coder (and,
/// at 9.6 and 16.4, the IGF of an SWB frame), 16.4 and 24.4 kbit/s with the old one, and TNS on
/// every frame the encoder allows it for.
#[test]
fn coder_tcx_matches_the_reference_at_the_other_mode2_rates() {
    for rate in [9600, 16400, 24400] {
        let (tally, _) = replay_coder_tcx_at(rate, true, "coder_tcx", 5, 40);
        let (rare, _) = replay_coder_tcx_at(rate, false, "coder_tcx_rare", 1, 40);
        if !tally.is_empty() {
            assert!(tally.iter().sum::<usize>() > 100, "{rate}: {tally:?}");
            assert!(rare.iter().sum::<usize>() > 10, "{rate}: {rare:?}");
            if rate == 9600 {
                // the frames with the LPC-shaped arithmetic coder take the split path
                assert!(
                    tally.get(2).copied().unwrap_or(0) > 20,
                    "9.6 kbit/s shaped frames {tally:?}"
                );
            }
        }
    }
}

#[test]
fn coder_tcx_post_matches_the_reference_on_the_phase_b_vectors() {
    let (tally, _) = run("coder_tcx_post", 9, 60, |case, record, index, tally| {
        let context = context(case, index);
        let mut st = state_before(case, record);
        load_flags(&mut st, record, "");
        coder_tcx_post(
            &mut st,
            &record.i16s("a"),
            &record.i16s("ai"),
            record.i16("q_new"),
            record.i16("shift"),
        );
        check_flags(&st, record, &context);
        check_state(&mut st, record, &context);
        tally.add(0, 1);
    });
    assert!(tally.is_empty() || tally[0] > 100, "{tally:?}");
}

#[test]
fn tcx_ltp_encode_matches_the_reference_on_the_phase_b_vectors() {
    let (tally, _) = run("tcx_ltp_encode", 9, 60, |case, record, index, tally| {
        let context = context(case, index);
        let mut st = state_before(case, record);
        load_flags(&mut st, record, "");
        let a = (record.i16("has_a") != 0).then(|| record.i16s("a"));
        tcx_ltp_encode(
            &mut st,
            record.i16("tcxltp_on") as i8,
            record.i16("tcx_only") as i8,
            record.i16("tcx_mode"),
            record.i16("l_frame"),
            record.i16("l_subfr"),
            record.i32("speech_at") as usize,
            record.i32("speech_ltp_at") as usize,
            record.i32("wsp_at") as usize,
            record.i16("top"),
            record.i16("last_core"),
            record.i16("pitmin"),
            record.i16("pitfr1"),
            record.i16("pitfr2"),
            record.i16("pitmax"),
            record.i16("pitres"),
            record.i16("side_info_only") as i8,
            a.as_deref(),
            record.i16("lpcorder"),
        );
        check_flags(&st, record, &context);
        check_state(&mut st, record, &context);
        tally.add(usize::from(st.tcxltp_param[0] != 0), 1);
    });
    if !tally.is_empty() {
        assert!(
            tally.iter().all(|&n| n > 10),
            "LTP on and off both covered: {tally:?}"
        );
    }
}

#[test]
fn mdct_selector_matches_the_reference_on_the_phase_b_vectors() {
    let (tally, _) = run("mdct_selector", 3, 120, |case, record, index, tally| {
        let context = context(case, index);
        let mut st = state_before(case, record);
        let ener_buffer: Vec<i32> = record.i32s("ener_buffer");
        mdct_selector(
            &mut st,
            record.i16("sp_floor"),
            record.i16("etot"),
            record.i16("cor_map_sum"),
            &record.i16s("voicing"),
            &ener_buffer,
            record.i16("ener_buffer_exp"),
            record.i16("vadflag"),
        );
        check_state(&mut st, record, &context);
        tally.add(st.core.max(0) as usize, 1);
    });
    if !tally.is_empty() {
        assert!(
            tally.iter().filter(|&&n| n > 0).count() >= 2,
            "both cores selected: {tally:?}"
        );
    }
}

#[test]
fn the_guided_plc_encoder_functions_match_the_reference_on_the_phase_b_vectors() {
    let (_, setup_calls) = run("gplc_setup", 9, 40, |case, record, index, _| {
        let context = context(case, index);
        let mut st = state_before(case, record);
        gplc_tcx_enc_setup(&mut st, record.i16("q_new"));
        check_state(&mut st, record, &context);
    });
    let (_, loss_calls) = run("gplc_loss", 9, 40, |case, record, index, _| {
        let context = context(case, index);
        let mut st = state_before(case, record);
        encoder_side_loss_simulation(
            &mut st,
            &record.i16s("lsf_q"),
            record.i16("stab_fac"),
            record.i16("calc_only_isf") as i8,
            record.i16("l_frame"),
        );
        check_state(&mut st, record, &context);
    });
    let (_, acelp_loss_calls) = run_at(
        24400,
        false,
        "gplc_loss",
        3,
        40,
        |case, record, index, _| {
            let context = context(case, index);
            let mut st = state_before(case, record);
            encoder_side_loss_simulation(
                &mut st,
                &record.i16s("lsf_q"),
                record.i16("stab_fac"),
                record.i16("calc_only_isf") as i8,
                record.i16("l_frame"),
            );
            check_state(&mut st, record, &context);
        },
    );
    let (_, idx_calls) = run_at(24400, false, "gplc_idx", 9, 40, |case, record, index, _| {
        let context = context(case, index);
        let mut st = state_before(case, record);
        update_spec_pow_diffuse_idx(&mut st);
        check_state(&mut st, record, &context);
    });
    let (_, side_calls) = run_at(
        24400,
        false,
        "gplc_side",
        9,
        40,
        |case, record, index, _| {
            let context = context(case, index);
            let mut st = state_before(case, record);
            enc_prm_side_info(&mut st);
            check_state(&mut st, record, &context);
        },
    );
    let (_, diffuse_calls) = run_at(24400, false, "gplc_diffuse", 9, 60, |_, record, _, _| {
        let mut prev = record.i16("prev");
        let result = enc_side_spec_pow_diffuse_detector(
            &record.i16s("lsf_ref"),
            &record.i16s("lsf_con"),
            record.i32("sr_core"),
            &mut prev,
            record.i16("sw") as i8,
            record.i16("coder_type"),
        );
        check(record, "result", &result, &record.out_i16("result"));
        check(record, "prev", &prev, &record.out_i16("prev"));
    });
    let (_, info_calls) = run_at(24400, false, "gplc_info", 9, 60, |_, record, _, _| {
        let mut plc = PlcEncEvs::zeroed();
        g_plc_enc_info(
            &mut plc,
            record.i32("bitrate"),
            record.i16("bandwidth"),
            record.i16("old_clas"),
            record.i16("coder_type"),
        );
        check(
            record,
            "enable",
            &plc.enable_gplc,
            &record.out_i16("enable"),
        );
        check(record, "n_bits", &plc.n_bits, &record.out_i16("n_bits"));
        check(
            record,
            "calc_onlylsf",
            &i16::from(plc.calc_onlylsf),
            &record.out_i16("calc_onlylsf"),
        );
    });
    println!(
        "records: setup {setup_calls}, loss {loss_calls}, loss at 24.4 {acelp_loss_calls}, idx {idx_calls}, side {side_calls}, diffuse {diffuse_calls}, info {info_calls}"
    );
    // The TCX frames of phase "b" call the first two; the ACELP frames of 24.4 kbit/s the rest.
    if setup_calls != 0 {
        assert!(
            setup_calls > 20 && loss_calls > 20,
            "{setup_calls} {loss_calls}"
        );
        assert!(
            acelp_loss_calls > 5
                && idx_calls > 5
                && side_calls > 5
                && diffuse_calls > 5
                && info_calls > 5,
            "the 24.4 kbit/s functions were not reached"
        );
    }
}
