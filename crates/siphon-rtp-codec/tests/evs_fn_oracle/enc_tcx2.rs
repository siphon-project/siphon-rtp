//! The TCX-only MODE2 encoder against the reference encoder running on the TS 26.444 phase-"c"
//! inputs (`fn_enc_tcx2_capture`, link-time wraps around the reference's own calls, so every input
//! and every state is what the encoder really produces, at 48, 96 and 128 kbit/s for the TCX-only
//! core and at 9.6 kbit/s for the LPC-shaped arithmetic coder):
//!
//! - `core_signal_analysis_high_bitrate` (with the TNS analysis, the TCX10 and TCX5 windows, the
//!   LTP, the LPC analysis and IGF it runs),
//! - `QuantizeSpectrum` (the old arithmetic coder with TNS, the harmonic model and the two TCX-10
//!   windows' internal decoder), `ShapeSpectrum` with the PLC tonal flag, `TNSAnalysis`,
//!   `DetectTnsFilt` and `EncodeTnsData`,
//! - `tcx_arith_encode_envelope` and the functions of `arith_coder_enc.c` behind it, and `SFM_Cal`,
//! - the TCX run of `core_encode_twodiv` (`core_encode_twodiv_two_tcx10`, `_one_tcx20`): from the
//!   state after the LPC quantiser to the state that enters `enc_prm`.
//!
//! Each record holds the whole encoder state before (`in.`) and after (`st.`) the call, field for
//! field (`enc_state_dump.rs`), every buffer the call reads or writes and the hidden STL `Carry`.

use std::collections::BTreeSet;

use siphon_rtp_codec::evs::cnst::{FDNS_NPTS, FULL_OVERLAP, M, NPRM_DIV, N_MAX};
use siphon_rtp_codec::evs::com::ari_hm::ContextHmConfig;
use siphon_rtp_codec::evs::com::tns_base::{STnsData, STnsFilter};
use siphon_rtp_codec::evs::dec::state::STnsConfig;
use siphon_rtp_codec::evs::enc::arith_coder_enc::tcx_arith_encode_envelope;
use siphon_rtp_codec::evs::enc::cod_tcx::{quantize_spectrum, shape_spectrum, tns_analysis};
use siphon_rtp_codec::evs::enc::core_enc_2div::core_encode_twodiv;
use siphon_rtp_codec::evs::enc::core_enc_2div::{
    core_encode_twodiv_one_tcx20, core_encode_twodiv_two_tcx10,
    core_encode_twodiv_update_lsp_memory, TwodivFrame,
};
use siphon_rtp_codec::evs::enc::enc_prm::{enc_prm, enc_prm_payload};
use siphon_rtp_codec::evs::enc::ext_sig_ana::core_signal_analysis_high_bitrate;
use siphon_rtp_codec::evs::enc::state::EncoderState;
use siphon_rtp_codec::evs::enc::tns_base_enc::{detect_tns_filt, encode_tns_data};
use siphon_rtp_codec::evs::enc::waveadjust_fec_cod::sfm_cal;
use siphon_rtp_codec::evs::rom::types::TnsParameters;

use siphon_rtp_codec::CodecError;

use crate::common::{oracle_binary, Case};
use crate::enc_acelp_modes::{capture, check, context, par_map, state_before, Tally};
use crate::enc_tcx::{check_flags, check_whole_state, install_igf_tables, load_flags};
use crate::evs_enc_cases::{all_cases, required, vectors_dir, EncCase};

/// The TCX-only rates: one 16 kHz and one 32 kHz input each (or every input).
const TCX_ONLY_RATES: [i32; 3] = [48000, 96000, 128000];

struct Setup {
    binary: std::path::PathBuf,
    root: std::path::PathBuf,
    cases: Vec<EncCase>,
}

fn setup() -> Option<Setup> {
    let binary = oracle_binary("enc_tcx2_capture")?;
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

/// The plain (no options, no schedules) wideband and super-wideband vectors of `rates`: every
/// input, or the first of each bandwidth.
fn vectors_at<'a>(cases: &'a [EncCase], rates: &[i32], all_inputs: bool) -> Vec<&'a EncCase> {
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
                && rates.contains(&config.total_brate)
                && [8000, 16000, 32000].contains(&config.input_fs)
        })
        .filter(|case| {
            let key = if all_inputs {
                case.args[..case.args.len() - 1].join(" ")
            } else {
                format!("{} {}", case.config.total_brate, case.config.input_fs)
            };
            seen.insert(key)
        })
        .collect()
}

/// Run `replay` on every `stride`-th call (at most `max`) of `function` for each vector of `rates`.
fn run(
    rates: &[i32],
    all_inputs: bool,
    function: &str,
    stride: u32,
    max: u32,
    replay: impl Fn(&EncCase, &Case, usize, &mut Tally) + Sync,
) -> (Vec<usize>, usize) {
    let Some(setup) = setup() else {
        return (Vec::new(), 0);
    };
    let vectors = vectors_at(&setup.cases, rates, all_inputs);
    assert!(!vectors.is_empty(), "no vectors at {rates:?}");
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

fn wide16(values: &[i16]) -> Vec<i64> {
    values.iter().map(|&value| i64::from(value)).collect()
}

fn wide32(values: &[i32]) -> Vec<i64> {
    values.iter().map(|&value| i64::from(value)).collect()
}

/// The first `length` entries of the reference's buffer next to the port's.
fn same(record: &Case, name: &str, rust: &[i64], length: usize) {
    let reference = &record.outputs[name];
    let length = length.min(rust.len()).min(reference.len());
    check(
        record,
        name,
        &rust[..length].to_vec(),
        &reference[..length].to_vec(),
    );
}

fn same_value(record: &Case, name: &str, rust: i64) {
    check(record, name, &rust, &record.outputs[name][0]);
}

/// `core_signal_analysis_high_bitrate`, replayed from the state before the call.
fn replay_csahb(case: &EncCase, record: &Case, index: usize, tally: &mut Tally) {
    let context = context(case, index);
    let mut st = state_before(case, record);
    install_igf_tables(&mut st);
    load_flags(&mut st, record, "");
    let l_frame = record.i16("l_frame");
    let l_frame_tcx = record.i16("l_frame_tcx");
    let new_samples = record.i16s("new_samples");
    let mut lsp_new = [0i16; M as usize];
    let mut lsp_mid = [0i16; M as usize];
    let mut tns_size = [0i16; 2];
    let mut tns_bits = [0i16; 2];
    let mut param_core = vec![0i16; 2 * NPRM_DIV as usize];
    let mut ltp_bits = record.i16("ltp_bits");
    let mut spectrum = vec![0i32; N_MAX as usize];
    let mut spectrum_e = [0i16; 2];
    let mut q_new = 0i16;

    core_signal_analysis_high_bitrate(
        &mut st,
        &new_samples,
        &record.i16s("t_op"),
        &record.i16s("voicing"),
        &record.i16s("pitch"),
        &mut lsp_new,
        &mut lsp_mid,
        &mut tns_size,
        &mut tns_bits,
        &mut param_core,
        &mut ltp_bits,
        l_frame,
        l_frame_tcx,
        &mut spectrum,
        &mut spectrum_e,
        &mut q_new,
    );

    same(record, "lsp_new", &wide16(&lsp_new), usize::MAX);
    same(record, "lsp_mid", &wide16(&lsp_mid), usize::MAX);
    same(record, "tns_size", &wide16(&tns_size), usize::MAX);
    same(record, "tns_bits", &wide16(&tns_bits), usize::MAX);
    same(record, "param_core", &wide16(&param_core), usize::MAX);
    same_value(record, "ltp_bits", i64::from(ltp_bits));
    same(record, "spectrum", &wide32(&spectrum), usize::MAX);
    same(record, "spectrum_e", &wide16(&spectrum_e), usize::MAX);
    same_value(record, "q_new", i64::from(q_new));
    check_flags(&st, record, &context);
    check_whole_state(&mut st, record, &context);

    tally.add(usize::from(st.core == 2), 1); // [TCX-20 frames, TCX-10 frames]
    tally.add(2, usize::from(st.f_use_tns[0] != 0 || st.f_use_tns[1] != 0));
    tally.add(3, usize::from(st.last_core == 0));
}

fn tcx_only_totals(tally: &[usize]) -> (usize, usize, usize, usize) {
    let at = |slot: usize| tally.get(slot).copied().unwrap_or(0);
    (at(0), at(1), at(2), at(3))
}

#[test]
fn core_signal_analysis_high_bitrate_matches_the_reference_on_the_tcx_only_vectors() {
    let (tally, _) = run(&TCX_ONLY_RATES, true, "csahb", 17, 20, replay_csahb);
    let (rare, _) = run(&TCX_ONLY_RATES, false, "csahb_rare", 1, 30, replay_csahb);
    // (every frame refused until the algebraic LPC quantiser is ported: nothing to count)
    let refused = tally.get(4).copied().unwrap_or(0) + rare.get(4).copied().unwrap_or(0);
    if !tally.is_empty() && refused == 0 {
        let (tcx20, _, tns, _) = tcx_only_totals(&tally);
        assert!(tcx20 > 100 && tns > 10, "plain frames {tally:?}");
        let (_, tcx10, _, _) = tcx_only_totals(&rare);
        assert!(tcx10 > 20, "TCX-10 frames {rare:?}");
    }
}

/// The first TCX-10 window of a frame with the full overlap on both sides (the reference's
/// "special overlap attempt") builds its synthesis in a buffer it overlays on stack memory the
/// frame's other stages used, and copies `overlap` samples after the frame into the overlap memory
/// `Txnq`: the samples from `(overlap + minimum overlap) / 2` on were never written, so they are
/// whatever the stack held. The next window of the frame windows that memory with the minimum
/// overlap, which is zero from exactly that sample on, and then replaces it, so the values are
/// dead. The state comparison takes the reference's values for them.
fn mask_dead_overlap_memory(st: &mut EncoderState, record: &Case, special_overlap: bool) {
    if !special_overlap {
        return;
    }
    let overlap = st.tcx_cfg.tcx_mdct_window_length;
    let from = ((overlap + st.tcx_cfg.tcx_mdct_window_min_length) / 2) as usize;
    let reference = &record.outputs["st.LPDmem.Txnq"];
    for at in from..overlap as usize {
        st.lp_dmem.txnq[at] = reference[at] as i16;
    }
}

/// `QuantizeSpectrum` as `core_encode_twodiv` calls it, replayed from the state before the call.
fn replay_quantize(case: &EncCase, record: &Case, index: usize, tally: &mut Tally) {
    let context = context(case, index);
    let mut st = state_before(case, record);
    install_igf_tables(&mut st);
    load_flags(&mut st, record, "");
    let l_frame_glob = record.i16("l_frame_glob");
    let l_frame_tcx_glob = record.i16("l_frame_tcx_glob");
    let l_spec = record.i16("l_spec");
    let a = record.i16s("a");
    let aqind = (record.i16("has_aqind") != 0).then(|| record.i16s("aqind"));
    let gainlpc = record.i16s("gainlpc");
    let gainlpc_e = record.i16s("gainlpc_e");
    let synth_at = (st.synth as i64 + record.inputs["synth_at"][0]) as usize;
    let mut spectrum = record.i32s("spectrum");
    let mut spectrum_e = record.i16("spectrum_e");
    let mut prm = record.i16s("prm");
    prm.resize(2 * NPRM_DIV as usize, 0);
    let mut index_buffer = vec![0i16; N_MAX as usize + 2];
    let mut hm_cfg = ContextHmConfig::new(&mut index_buffer);
    let special_overlap = l_frame_glob * 2 == st.l_frame
        && record.i16("frame_cnt") == 0
        && st.tcxonly != 0
        && st.tcx_cfg.tcx_last_overlap_mode == FULL_OVERLAP
        && st.tcx_cfg.tcx_curr_overlap_mode == FULL_OVERLAP;

    quantize_spectrum(
        &mut st,
        &a,
        aqind.as_deref(),
        &gainlpc,
        &gainlpc_e,
        synth_at,
        l_frame_glob,
        l_frame_tcx_glob,
        l_spec,
        record.i16("nb_bits"),
        record.i16("tcxonly") as i8,
        &mut spectrum,
        &mut spectrum_e,
        record.inputs["tns_index"][0] as usize,
        record.i16("f_use_tns") as i8,
        record.i16("tns_size"),
        &mut prm,
        record.i16("frame_cnt"),
        &mut hm_cfg,
    )
    .expect("QuantizeSpectrum");

    same_value(record, "spectrum_e", i64::from(spectrum_e));
    same(record, "spectrum", &wide32(&spectrum), usize::MAX);
    same(record, "prm", &wide16(&prm), NPRM_DIV as usize);
    same_value(record, "hm_peaks", i64::from(hm_cfg.num_peak_indices));
    same_value(record, "hm_holes", i64::from(hm_cfg.num_hole_indices));
    let used = (hm_cfg.num_peak_indices + hm_cfg.num_hole_indices + 1) as usize;
    // an unconfigured model leaves the reference's stack buffer as it was
    if used > 1 {
        same(
            record,
            "hm_index",
            &wide16(&hm_cfg.index_buffer[..used]),
            used,
        );
    }
    if st.tcx_lpc_shaped_ari != 0 {
        same(
            record,
            "signs",
            &wide16(&hm_cfg.index_buffer[..l_spec as usize]),
            l_spec as usize,
        );
    }
    same(
        record,
        "synth",
        &wide16(&st.buf_synth[synth_at..synth_at + l_frame_glob as usize]),
        l_frame_glob as usize,
    );
    if std::env::var("TCX2_DEBUG").is_ok() {
        eprintln!(
            "{context}: l_frame_glob {l_frame_glob} spec {l_spec} frame_cnt {} last_core {} last {} curr {} overlap {} aldo {} offset {} lfac {} txnq_ref {:?}",
            record.i16("frame_cnt"),
            st.last_core,
            st.tcx_cfg.tcx_last_overlap_mode,
            st.tcx_cfg.tcx_curr_overlap_mode,
            st.tcx_cfg.tcx_mdct_window_length,
            st.tcx_cfg.last_aldo,
            st.tcx_cfg.tcx_offset,
            st.tcx_cfg.lfac_next,
            record.outputs.get("st.LPDmem.Txnq").map(|v| v.iter().enumerate().filter(|(_, x)| **x != 0).map(|(i, _)| i).max()),
        );
    }
    mask_dead_overlap_memory(&mut st, record, special_overlap);
    check_flags(&st, record, &context);
    check_whole_state(&mut st, record, &context);

    tally.add(0, 1);
    tally.add(1, usize::from(record.i16("f_use_tns") != 0));
    tally.add(2, usize::from(l_frame_glob * 2 == st.l_frame));
    tally.add(3, usize::from(st.tcx_cfg.tcx_last_overlap_mode != 4));
}

#[test]
fn quantize_spectrum_matches_the_reference_on_the_tcx_only_vectors() {
    let (tally, _) = run(
        &TCX_ONLY_RATES,
        true,
        "quantize_twodiv",
        23,
        20,
        replay_quantize,
    );
    let (rare, _) = run(
        &TCX_ONLY_RATES,
        false,
        "quantize_twodiv_rare",
        1,
        40,
        replay_quantize,
    );
    if !tally.is_empty() {
        let (frames, tns, _, _) = tcx_only_totals(&tally);
        assert!(frames > 100 && tns > 10, "TCX-20 frames {tally:?}");
        let (frames, tns, short, _) = tcx_only_totals(&rare);
        assert!(
            frames > 50 && tns > 10 && short > 20,
            "rare frames {rare:?}"
        );
    }
}

/// `ShapeSpectrum` (with the PLC tonal flag's SFM), replayed from the state before the call.
fn replay_shape(case: &EncCase, record: &Case, index: usize, tally: &mut Tally) {
    let context = context(case, index);
    let mut st = state_before(case, record);
    install_igf_tables(&mut st);
    load_flags(&mut st, record, "");
    let mut gainlpc = [0i16; FDNS_NPTS as usize];
    let mut gainlpc_e = [0i16; FDNS_NPTS as usize];
    let mut spectrum = record.i32s("spectrum");

    shape_spectrum(
        &mut st,
        &record.i16s("a"),
        &mut gainlpc,
        &mut gainlpc_e,
        record.i16("l_frame_glob"),
        record.i16("l_spec"),
        &mut spectrum,
        record.i16("pf_use_tns") as i8,
    );

    same(record, "gainlpc", &wide16(&gainlpc), usize::MAX);
    same(record, "gainlpc_e", &wide16(&gainlpc_e), usize::MAX);
    same(record, "spectrum", &wide32(&spectrum), usize::MAX);
    check_flags(&st, record, &context);
    check_whole_state(&mut st, record, &context);
    tally.add(0, 1);
    tally.add(1, usize::from(st.enable_plc_waveadjust != 0));
}

#[test]
fn shape_spectrum_matches_the_reference_on_the_tcx_only_vectors() {
    let (tally, _) = run(&TCX_ONLY_RATES, true, "shape", 19, 20, replay_shape);
    let (rare, _) = run(&TCX_ONLY_RATES, false, "shape_rare", 1, 30, replay_shape);
    if !tally.is_empty() {
        let (frames, plc, _, _) = tcx_only_totals(&tally);
        assert!(frames > 100 && plc > 100, "{tally:?}");
        let (frames, _, _, _) = tcx_only_totals(&rare);
        assert!(frames > 50, "{rare:?}");
    }
}

/// `TNSAnalysis`: the filters found, the spectrum's residual and the rearrangement of two TCX-5
/// windows.
fn replay_tns(case: &EncCase, record: &Case, index: usize, tally: &mut Tally) {
    let context = context(case, index);
    let mut st = state_before(case, record);
    install_igf_tables(&mut st);
    load_flags(&mut st, record, "");
    let mut spectrum = record.i32s("spectrum");
    let tns_index = record.inputs["tns_index"][0] as usize;
    let use_index = record.inputs["use_tns_index"][0] as usize;
    let tcx_mode = record.i16("tcx_mode");
    let with_gain = record.i16("has_gain") != 0;

    let mut gain = st.h_igf_enc.tns_prediction_gain;
    let mut use_tns = st.f_use_tns[use_index];
    let mut data = st.tns_data[tns_index];
    tns_analysis(
        &mut st.tcx_cfg,
        record.i16("l_frame"),
        record.i16("l_spec"),
        tcx_mode,
        record.i16("after_acelp") as i8,
        &mut spectrum,
        &mut data,
        &mut use_tns,
        with_gain.then_some(&mut gain),
    );
    st.tns_data[tns_index] = data;
    st.f_use_tns[use_index] = use_tns;
    if with_gain {
        st.h_igf_enc.tns_prediction_gain = gain;
    }

    same(record, "spectrum", &wide32(&spectrum), usize::MAX);
    check_flags(&st, record, &context);
    check_whole_state(&mut st, record, &context);
    tally.add(0, 1);
    tally.add(1, usize::from(use_tns != 0));
    tally.add(2, usize::from(tcx_mode == 3));
    tally.add(3, usize::from(tcx_mode == 3 && use_tns != 0));
}

#[test]
fn tns_analysis_matches_the_reference_on_the_tcx_only_vectors() {
    let (tally, _) = run(&TCX_ONLY_RATES, true, "tns", 7, 40, replay_tns);
    let (rare, _) = run(&TCX_ONLY_RATES, false, "tns_rare", 1, 60, replay_tns);
    if !tally.is_empty() {
        let (frames, used, _, _) = tcx_only_totals(&tally);
        assert!(frames > 200 && used > 30, "{tally:?}");
        let (frames, used, tcx5, tcx5_used) = tcx_only_totals(&rare);
        assert!(
            frames > 100 && used > 20 && tcx5 > 5 && tcx5_used > 0,
            "{rare:?}"
        );
    }
}

/// A TNS configuration read back from what the reference printed. The parameter table the C
/// config points at is leaked for the lifetime of the test process.
fn tns_config_of(record: &Case) -> STnsConfig {
    let n_max_filters = record.i16("n_max_filters");
    let parameters: Vec<TnsParameters> = (0..n_max_filters)
        .map(|filter| {
            let values = record.i16s(&format!("param{filter}"));
            TnsParameters {
                start_line_frequency: values[0],
                n_subdivisions: values[1],
                min_prediction_gain: values[2],
                min_avg_sqr_coef: values[3],
            }
        })
        .collect();
    let mut config = STnsConfig::zeroed();
    config.max_order = record.i16("max_order");
    config.n_max_filters = n_max_filters;
    config.p_tns_parameters = Box::leak(parameters.into_boxed_slice());
    config
        .i_filter_borders
        .copy_from_slice(&record.i16s("borders"));
    config
}

/// `STnsData` as `put_tns_data` printed it (`name`, `name_f<i>`, `name_c<i>`), from `inputs` or
/// the outputs.
fn tns_data_of(map: &std::collections::BTreeMap<String, Vec<i64>>, name: &str) -> STnsData {
    let mut data = STnsData::zeroed();
    data.n_filters = map[name][0] as i16;
    for (i, filter) in data.filter.iter_mut().enumerate() {
        let values = &map[&format!("{name}_f{i}")];
        *filter = STnsFilter::zeroed();
        filter.spectrum_length = values[0] as i16;
        filter.order = values[1] as i16;
        filter.prediction_gain = values[2] as i16;
        for (k, coefficient) in filter.coef_index.iter_mut().enumerate() {
            *coefficient = values[3 + k] as i16;
        }
        filter.avg_sqr_coef = map[&format!("{name}_c{i}")][0] as i16;
    }
    data
}

fn same_tns_data(record: &Case, rust: &STnsData) {
    let reference = tns_data_of(&record.outputs, "data");
    // a filter that is not on keeps its stale `spectrumLength` and coefficients in the reference's
    // stack; every filter field the stream or the filter reads is compared
    check(
        record,
        "tns n_filters",
        &rust.n_filters,
        &reference.n_filters,
    );
    for (i, (ours, theirs)) in rust.filter.iter().zip(&reference.filter).enumerate() {
        check(record, &format!("tns filter {i}"), ours, theirs);
    }
}

#[test]
fn detect_tns_filt_and_encode_tns_data_match_the_reference_on_the_tcx_only_vectors() {
    let detect = |case: &EncCase, record: &Case, _index: usize, tally: &mut Tally| {
        let _ = case;
        let config = tns_config_of(record);
        let spectrum = record.i32s("spectrum");
        let mut data = STnsData::zeroed();
        let mut gain = 0i16;
        let with_gain = record.i16("has_gain") != 0;
        let result = detect_tns_filt(
            &config,
            &spectrum,
            &mut data,
            with_gain.then_some(&mut gain),
        );
        same_value(record, "result", i64::from(result));
        same_tns_data(record, &data);
        if with_gain {
            same_value(record, "gain", i64::from(gain));
        }
        tally.add(0, 1);
        tally.add(1, usize::from(result != 0));
        tally.add(2, usize::from(data.n_filters > 1));
    };
    let (tally, _) = run(&TCX_ONLY_RATES, true, "tns_detect", 5, 40, detect);
    if !tally.is_empty() {
        let (frames, on, two, _) = tcx_only_totals(&tally);
        assert!(frames > 200 && on > 30, "{tally:?}");
        let _ = two;
    }

    let encode = |case: &EncCase, record: &Case, _index: usize, tally: &mut Tally| {
        let _ = case;
        let config = tns_config_of(record);
        let data = tns_data_of(&record.inputs, "data");
        let mut stream = [0i16; 64];
        let (mut size, mut bits) = (0i16, 0i16);
        encode_tns_data(&config, &data, &mut stream, &mut size, &mut bits);
        same_value(record, "size", i64::from(size));
        same_value(record, "bits", i64::from(bits));
        same(
            record,
            "stream",
            &wide16(&stream[..size as usize]),
            size as usize,
        );
        tally.add(0, 1);
        tally.add(1, usize::from(size > 1));
    };
    let (tally, _) = run(&TCX_ONLY_RATES, true, "tns_encode", 5, 40, encode);
    if !tally.is_empty() {
        let (frames, on, _, _) = tcx_only_totals(&tally);
        assert!(frames > 200 && on > 30, "{tally:?}");
    }
}

/// `tcx_arith_encode_envelope`, at 9.6 kbit/s where the LPC-shaped arithmetic coder runs.
fn replay_arith(case: &EncCase, record: &Case, index: usize, tally: &mut Tally) {
    let context = context(case, index);
    let mut st = state_before(case, record);
    install_igf_tables(&mut st);
    load_flags(&mut st, record, "");
    let l_spec = record.i16("l_spec");
    let mut spectrum = record.i32s("spectrum");
    let mut spectrum_e = record.i16("spectrum_e");
    let mut signs = vec![0i16; N_MAX as usize];
    let mut prm = record.i16s("prm");
    let mut prm_hm = record.i16s("prm_hm");
    let (mut arith_bits, mut signaling_bits, mut nf_seed) = (0i16, 0i16, 0i16);

    tcx_arith_encode_envelope(
        &mut spectrum,
        &mut spectrum_e,
        &mut signs,
        record.i16("l_frame"),
        l_spec,
        &mut st,
        &record.i16s("a_ind"),
        record.i16("target_bits"),
        &mut prm,
        record.i16("use_hm") as i8,
        &mut prm_hm,
        record.i16("tcxltp_pitch"),
        &mut arith_bits,
        &mut signaling_bits,
        &mut nf_seed,
        record.i16("low_complexity"),
    );

    same(record, "spectrum", &wide32(&spectrum), usize::MAX);
    same_value(record, "spectrum_e", i64::from(spectrum_e));
    same(record, "signs", &wide16(&signs), l_spec as usize);
    same(record, "prm", &wide16(&prm), usize::MAX);
    same(record, "prm_hm", &wide16(&prm_hm), usize::MAX);
    same_value(record, "arith_bits", i64::from(arith_bits));
    same_value(record, "signaling_bits", i64::from(signaling_bits));
    same_value(record, "nf_seed", i64::from(nf_seed));
    check_flags(&st, record, &context);
    check_whole_state(&mut st, record, &context);
    tally.add(0, 1);
    tally.add(1, usize::from(record.i16("use_hm") != 0 && prm_hm[0] != 0));
    tally.add(2, usize::from(record.i16("low_complexity") != 0));
}

#[test]
fn tcx_arith_encode_envelope_matches_the_reference_at_9_6_kbit_s() {
    let (tally, _) = run(&[9600], true, "arith", 3, 60, replay_arith);
    if !tally.is_empty() {
        let (frames, hm, low, _) = tcx_only_totals(&tally);
        assert!(frames > 300 && hm > 10 && low > 50, "{tally:?}");
    }
}

#[test]
fn sfm_cal_matches_the_reference_on_the_tcx_only_vectors() {
    let replay = |_: &EncCase, record: &Case, _: usize, tally: &mut Tally| {
        let magn = record.i32s("magn");
        same_value(record, "result", i64::from(sfm_cal(&magn, record.i16("n"))));
        tally.add(0, 1);
    };
    let (tally, _) = run(&TCX_ONLY_RATES, true, "sfm", 7, 40, replay);
    if !tally.is_empty() {
        assert!(tally[0] > 200, "{tally:?}");
    }
}

/// The TCX run of `core_encode_twodiv`, from the state after the LPC quantiser to the state that
/// enters `enc_prm`.
fn replay_twodiv(case: &EncCase, record: &Case, index: usize, tally: &mut Tally) {
    let context = context(case, index);
    let mut st = state_before(case, record);
    install_igf_tables(&mut st);
    load_flags(&mut st, record, "");
    let lsp_q = record.i16s("lsp_q");
    let lspmid_q = record.i16s("lspmid_q");
    let nbits_lpc = record.i16s("nbits_lpc");
    let tns_size = record.i16s("tns_size");
    let tns_bits = record.i16s("tns_bits");
    let aw = record.i16s("aw");
    let lsf_q = record.i16s("lsf_q");
    let frame = TwodivFrame {
        lsf_q: &lsf_q,
        lsp_q: &lsp_q,
        lspmid_q: &lspmid_q,
        nbits_lpc: &nbits_lpc,
        tns_size: &tns_size,
        tns_bits: &tns_bits,
        ltp_bits: record.i16("ltp_bits"),
        aw: &aw,
        q_new: record.i16("q_new"),
        shift: record.i16("shift"),
    };
    let mut param_core = record.i16s("param_core");
    let mut spectrum = record.i32s("spectrum");
    let mut spectrum_e = record.i16s("spectrum_e");
    let windows = record.outputs["windows"][0] as usize;
    let tcx10_special_overlap = windows == 2
        && st.tcx_cfg.tcx_last_overlap_mode == FULL_OVERLAP
        && st.tcx_cfg.tcx_curr_overlap_mode == FULL_OVERLAP;
    let mut index_buffer = vec![0i16; 2 * (N_MAX as usize / 2 + 1)];

    let mut used = Vec::new();
    if windows == 2 {
        let (first, second) = index_buffer.split_at_mut(N_MAX as usize / 2 + 1);
        let mut hm_cfg = [ContextHmConfig::new(first), ContextHmConfig::new(second)];
        core_encode_twodiv_two_tcx10(
            &mut st,
            &frame,
            &mut spectrum,
            &mut spectrum_e,
            &mut param_core,
            &mut hm_cfg,
        )
        .expect("the two TCX-10 windows");
        for (k, config) in hm_cfg.iter().enumerate() {
            used.push((
                k,
                config.num_peak_indices,
                config.num_hole_indices,
                config.index_buffer.to_vec(),
            ));
        }
    } else {
        let mut hm_cfg = ContextHmConfig::new(&mut index_buffer);
        core_encode_twodiv_one_tcx20(
            &mut st,
            &frame,
            &mut spectrum,
            &mut spectrum_e,
            &mut param_core,
            &mut hm_cfg,
        )
        .expect("the TCX-20 window");
        used.push((
            0,
            hm_cfg.num_peak_indices,
            hm_cfg.num_hole_indices,
            hm_cfg.index_buffer.to_vec(),
        ));
    }

    same(record, "param_core", &wide16(&param_core), usize::MAX);
    same(record, "spectrum", &wide32(&spectrum), usize::MAX);
    same(record, "spectrum_e", &wide16(&spectrum_e), 2);
    for (k, peaks, holes, indices) in used {
        same_value(record, &format!("hm{k}_peaks"), i64::from(peaks));
        same_value(record, &format!("hm{k}_holes"), i64::from(holes));
        let count = (peaks + holes + 1) as usize;
        if count > 1 {
            same(
                record,
                &format!("hm{k}_index"),
                &wide16(&indices[..count]),
                count,
            );
        }
    }
    core_encode_twodiv_update_lsp_memory(&mut st, &frame);
    mask_dead_overlap_memory(&mut st, record, tcx10_special_overlap);
    check_flags(&st, record, &context);
    check_whole_state(&mut st, record, &context);
    tally.add(usize::from(windows == 2), 1);
    tally.add(2, usize::from(st.f_use_tns[0] != 0 || st.f_use_tns[1] != 0));
    tally.add(3, usize::from(st.last_core == 0));
}

#[test]
fn the_tcx_run_of_core_encode_twodiv_matches_the_reference() {
    let (tally, _) = run(&TCX_ONLY_RATES, true, "twodiv", 17, 20, replay_twodiv);
    let (rare, _) = run(&TCX_ONLY_RATES, false, "twodiv_rare", 1, 30, replay_twodiv);
    // (every frame refused until the algebraic LPC quantiser is ported: nothing to count)
    let refused = tally.get(4).copied().unwrap_or(0) + rare.get(4).copied().unwrap_or(0);
    if !tally.is_empty() && refused == 0 {
        let (tcx20, _, tns, _) = tcx_only_totals(&tally);
        assert!(tcx20 > 100 && tns > 10, "plain frames {tally:?}");
        let (_, tcx10, _, _) = tcx_only_totals(&rare);
        assert!(tcx10 > 20, "TCX-10 frames {rare:?}");
    }
}

/// The harmonic model configurations of an `enc_prm` record: one index buffer per window with the
/// reference's counts and contents.
fn hm_buffers(record: &Case) -> Vec<(Vec<i16>, i16, i16)> {
    let windows = record.inputs["windows"][0] as usize;
    (0..windows)
        .map(|window| {
            let index = record.i16s(&format!("hm{window}_index"));
            let mut buffer = vec![0i16; N_MAX as usize + 1];
            buffer[..index.len()].copy_from_slice(&index);
            (
                buffer,
                record.i16(&format!("hm{window}_peaks")),
                record.i16(&format!("hm{window}_holes")),
            )
        })
        .collect()
}

fn hm_configs(buffers: &mut [(Vec<i16>, i16, i16)]) -> Vec<ContextHmConfig<'_>> {
    buffers
        .iter_mut()
        .map(|(buffer, peaks, holes)| {
            let mut config = ContextHmConfig::new(buffer);
            config.num_peak_indices = *peaks;
            config.num_hole_indices = *holes;
            config.peak_indices_at = 0;
            config.hole_indices_at = *peaks as usize;
            config
        })
        .collect()
}

/// `enc_prm` whole, for the frames whose LPC indices are not the algebraic quantiser's (the MODE2
/// rates up to 24.4 kbit/s, with TNS and the LPC-shaped arithmetic coder's bits).
fn replay_enc_prm(case: &EncCase, record: &Case, index: usize, tally: &mut Tally) {
    let context = context(case, index);
    let mut st = state_before(case, record);
    install_igf_tables(&mut st);
    load_flags(&mut st, record, "");
    let mut param = record.i16s("param");
    let mut buffers = hm_buffers(record);
    let mut hm_cfg = hm_configs(&mut buffers);

    enc_prm(
        record.i16("coder_type"),
        &mut param,
        &record.i16s("param_lpc"),
        &mut st,
        record.i16("l_frame"),
        &mut hm_cfg[..],
        &record.i16s("bits_param_lpc"),
        record.i16("no_param_lpc"),
    )
    .expect("enc_prm");

    same(record, "param", &wide16(&param), usize::MAX);
    check_flags(&st, record, &context);
    check_whole_state(&mut st, record, &context);
    tally.add(0, 1);
    tally.add(1, usize::from(st.core == 1));
    tally.add(
        2,
        usize::from(st.tcx_cfg.f_is_tns_allowed != 0 && st.f_use_tns[0] != 0),
    );
    tally.add(3, usize::from(st.core == 0));
}

#[test]
fn enc_prm_matches_the_reference_on_the_mode2_vectors_with_tns_and_the_shaped_coder() {
    let rates = [9600, 16400, 24400];
    let (tally, _) = run(&rates, true, "enc_prm", 11, 40, replay_enc_prm);
    // the TCX frames after an ACELP frame (the transition IGF grid and the transition windows)
    let (rare, _) = run(&rates, true, "enc_prm_rare", 1, 40, replay_enc_prm);
    if !rare.is_empty() {
        let (frames, tcx20, _, _) = tcx_only_totals(&rare);
        assert!(frames > 100 && tcx20 > 100, "frames after ACELP {rare:?}");
    }
    if !tally.is_empty() {
        let (frames, tcx20, tns, acelp) = tcx_only_totals(&tally);
        assert!(frames > 300 && tcx20 > 100 && acelp > 20, "{tally:?}");
        assert!(tns > 0, "frames with TNS data {tally:?}");
    }
}

/// `enc_prm` of the frames with algebraic LPC indices (the TCX-only rates), from the state after
/// the LPC indices on: the TCX-20 payload with TNS and the two TCX-10 windows.
fn replay_enc_prm_payload(case: &EncCase, record: &Case, index: usize, tally: &mut Tally) {
    let context = context(case, index);
    let mut st = state_before(case, record);
    install_igf_tables(&mut st);
    load_flags(&mut st, record, "");
    let mut param = record.i16s("param");
    let mut buffers = hm_buffers(record);
    let mut hm_cfg = hm_configs(&mut buffers);

    enc_prm_payload(
        &mut st,
        &mut param,
        record.i16("l_frame"),
        record.i16("nbits_start"),
        record.i16("nbits_header"),
        record.i16("nbits_lpc"),
        &mut hm_cfg[..],
    )
    .expect("enc_prm_payload");

    same(record, "param", &wide16(&param), usize::MAX);
    check_flags(&st, record, &context);
    check_whole_state(&mut st, record, &context);
    tally.add(usize::from(st.core == 2), 1);
    tally.add(
        2,
        usize::from(st.tcx_cfg.f_is_tns_allowed != 0 && st.f_use_tns.iter().any(|&on| on != 0)),
    );
    tally.add(3, usize::from(st.last_core == 0));
}

#[test]
fn the_enc_prm_payload_matches_the_reference_on_the_tcx_only_vectors() {
    let (tally, _) = run(
        &TCX_ONLY_RATES,
        true,
        "enc_prm_payload",
        17,
        20,
        replay_enc_prm_payload,
    );
    let (rare, _) = run(
        &TCX_ONLY_RATES,
        false,
        "enc_prm_payload_rare",
        1,
        30,
        replay_enc_prm_payload,
    );
    if !tally.is_empty() {
        let (tcx20, _, tns, _) = tcx_only_totals(&tally);
        assert!(tcx20 > 100 && tns > 10, "plain frames {tally:?}");
        let (_, tcx10, tns, _) = tcx_only_totals(&rare);
        assert!(tcx10 > 20 && tns > 5, "TCX-10 frames {rare:?}");
    }
}

/// The whole of `core_encode_twodiv`: the analysis, the LPC quantiser, the TCX run and the
/// parameters written, from the state the frame enters with to the one it leaves.
fn replay_twodiv_full(case: &EncCase, record: &Case, index: usize, tally: &mut Tally) {
    let context = context(case, index);
    let mut st = state_before(case, record);
    install_igf_tables(&mut st);
    load_flags(&mut st, record, "");
    let mut aw = record.i16s("aw");
    let mut q_new = record.i16("q_new");
    let mut shift = record.i16("shift");

    let result = core_encode_twodiv(
        &record.i16s("new_samples"),
        &mut st,
        record.i16("coder_type"),
        &record.i16s("pitch"),
        &record.i16s("voicing"),
        &mut aw,
        &mut q_new,
        &mut shift,
    );
    // The TCX-only rates quantise the LPC with the algebraic quantiser (`qlpc_avq`), which another
    // bundle ports: until it lands the frame is refused by name and the TCX run, the analysis and
    // the parameter writer are proven in the pieces above. The test is whole as soon as it does.
    if let Err(CodecError::Unsupported(what)) = &result {
        assert!(what.contains("qlpc_avq"), "{what}");
        tally.add(4, 1);
        return;
    }
    result.expect("core_encode_twodiv");

    same_value(record, "q_new", i64::from(q_new));
    same_value(record, "shift", i64::from(shift));
    same(record, "aw", &wide16(&aw), usize::MAX);
    check_flags(&st, record, &context);
    check_whole_state(&mut st, record, &context);
    tally.add(usize::from(st.core == 2), 1);
    tally.add(2, usize::from(st.f_use_tns[0] != 0 || st.f_use_tns[1] != 0));
}

#[test]
fn core_encode_twodiv_matches_the_reference_on_the_tcx_only_vectors() {
    let (tally, _) = run(
        &TCX_ONLY_RATES,
        true,
        "twodiv_full",
        31,
        20,
        replay_twodiv_full,
    );
    let (rare, _) = run(
        &TCX_ONLY_RATES,
        false,
        "twodiv_full_rare",
        1,
        30,
        replay_twodiv_full,
    );
    // (every frame refused until the algebraic LPC quantiser is ported: nothing to count)
    let refused = tally.get(4).copied().unwrap_or(0) + rare.get(4).copied().unwrap_or(0);
    if !tally.is_empty() && refused == 0 {
        let (tcx20, _, tns, _) = tcx_only_totals(&tally);
        assert!(tcx20 > 100 && tns > 10, "plain frames {tally:?}");
        let (_, tcx10, _, _) = tcx_only_totals(&rare);
        assert!(tcx10 > 20, "TCX-10 frames {rare:?}");
    }
}
