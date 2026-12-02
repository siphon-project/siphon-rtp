//! The encoder's TNS and arithmetic-coder functions against `fn_enc_tcx2_corpus`, on inputs
//! beyond the frames the conformance inputs produce: `powfp_odd2` over bases and exponents,
//! `DetectTnsFilt` on spectra with bursts and quiet stretches for every filter layout the
//! encoder configures, `EncodeTnsData` and `WriteTnsData` of random filters, and the scale
//! search, the highest line and the range coding of `arith_coder_enc.c` on envelopes the
//! encoder builds.

use siphon_rtp_codec::evs::cnst::N_MAX;
use siphon_rtp_codec::evs::com::arith_coder::powfp_odd2;
use siphon_rtp_codec::evs::com::bitstream::reset_indices_enc;
use siphon_rtp_codec::evs::com::tns_base::{STnsData, STnsFilter};
use siphon_rtp_codec::evs::dec::state::STnsConfig;
use siphon_rtp_codec::evs::enc::arith_coder_enc::{
    tcx_arith_encode, tcx_arith_estimate_scale, tcx_arith_find_k_max, tcx_arith_find_max_scale,
    tcx_arith_rateloop,
};
use siphon_rtp_codec::evs::enc::state::EncoderState;
use siphon_rtp_codec::evs::enc::tns_base_enc::{detect_tns_filt, encode_tns_data, write_tns_data};
use siphon_rtp_codec::evs::rom::types::TnsParameters;

use crate::common::{corpus_sized, mismatch, Case};

const CASES: usize = 3000;

fn same<T: PartialEq + std::fmt::Debug>(case: &Case, name: &str, rust: &T, reference: &T) {
    if let Some(message) = mismatch(case, name, rust, reference) {
        panic!("{message}");
    }
}

fn wide16(values: &[i16]) -> Vec<i64> {
    values.iter().map(|&value| i64::from(value)).collect()
}

#[test]
fn powfp_odd2_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_tcx2_corpus", "powfp", CASES) else {
        return;
    };
    let mut nonzero = 0;
    for case in &cases {
        let (out1, out2) = powfp_odd2(case.i16("base"), case.i16("exp"));
        same(case, "out1", &i64::from(out1), &case.outputs["out1"][0]);
        same(case, "out2", &i64::from(out2), &case.outputs["out2"][0]);
        nonzero += usize::from(out2 != 0);
    }
    assert!(nonzero > 1000, "{nonzero} cases with a non-zero power");
}

#[test]
fn sfm_cal_matches_the_reference_for_silent_loud_and_saturating_spectra() {
    let Some(cases) = corpus_sized("enc_tcx2_corpus", "sfm", CASES) else {
        return;
    };
    let mut saturated = 0;
    for case in &cases {
        let magn = case.i32s("magn");
        let n = case.i16("n");
        let sum = magn
            .iter()
            .map(|&value| i64::from(value).abs())
            .sum::<i64>();
        saturated += usize::from(sum >= i64::from(i32::MAX));
        same(
            case,
            "result",
            &i64::from(siphon_rtp_codec::evs::enc::waveadjust_fec_cod::sfm_cal(
                &magn, n,
            )),
            &case.outputs["result"][0],
        );
    }
    assert!(
        saturated > 300,
        "{saturated} cases whose sum of magnitudes saturates"
    );
}

/// A configuration read back from what the reference printed (its parameter table leaked for the
/// life of the test process, the reference's being static).
fn tns_config_of(case: &Case) -> STnsConfig {
    let n_max_filters = case.i16("n_max_filters");
    let parameters: Vec<TnsParameters> = (0..n_max_filters)
        .map(|filter| {
            let values = case.i16s(&format!("param{filter}"));
            TnsParameters {
                start_line_frequency: values[0],
                n_subdivisions: values[1],
                min_prediction_gain: values[2],
                min_avg_sqr_coef: values[3],
            }
        })
        .collect();
    let mut config = STnsConfig::zeroed();
    config.max_order = case.i16("max_order");
    config.n_max_filters = n_max_filters;
    config.p_tns_parameters = Box::leak(parameters.into_boxed_slice());
    config
        .i_filter_borders
        .copy_from_slice(&case.i16s("borders"));
    config
}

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

#[test]
fn detect_tns_filt_matches_the_reference_on_synthetic_spectra() {
    let Some(cases) = corpus_sized("enc_tcx2_corpus", "tns_detect", CASES) else {
        return;
    };
    let mut on = [0usize; 3];
    for case in &cases {
        let config = tns_config_of(case);
        let spectrum = case.i32s("spectrum");
        let mut data = STnsData::zeroed();
        let mut gain = 0i16;
        let with_gain = case.i16("has_gain") != 0;
        let result = detect_tns_filt(
            &config,
            &spectrum,
            &mut data,
            with_gain.then_some(&mut gain),
        );
        same(
            case,
            "result",
            &i64::from(result),
            &case.outputs["result"][0],
        );
        let reference = tns_data_of(&case.outputs, "data");
        same(case, "n_filters", &data.n_filters, &reference.n_filters);
        for (ours, theirs) in data.filter.iter().zip(&reference.filter) {
            same(case, "filter", ours, theirs);
        }
        if with_gain {
            same(case, "gain", &i64::from(gain), &case.outputs["gain"][0]);
        }
        on[data.n_filters.clamp(0, 2) as usize] += 1;
    }
    assert!(on[0] > 200 && on[1] > 200 && on[2] > 100, "{on:?}");
}

#[test]
fn tns_analysis_matches_the_reference_for_every_window_layout() {
    let Some(cases) = corpus_sized("enc_tcx2_corpus", "tns_analysis", CASES) else {
        return;
    };
    let mut tally = [0usize; 4];
    for case in &cases {
        let config = tns_config_of(case);
        let mode = case.i16("mode");
        let mut tcx_cfg = siphon_rtp_codec::evs::dec::state::TcxConfig::zeroed();
        tcx_cfg.f_is_tns_allowed = 1;
        let after_acelp = case.i16("after_acelp") as usize;
        tcx_cfg.tns_config[usize::from(mode == 1)][after_acelp] = config;
        let mut spectrum = case.i32s("spectrum");
        let mut data = STnsData::zeroed();
        let mut use_tns = 0i8;
        let mut gain = 0i16;
        let with_gain = case.i16("has_gain") != 0;
        siphon_rtp_codec::evs::enc::cod_tcx::tns_analysis(
            &mut tcx_cfg,
            case.i16("l_frame"),
            0,
            mode,
            after_acelp as i8,
            &mut spectrum,
            &mut data,
            &mut use_tns,
            with_gain.then_some(&mut gain),
        );
        same(
            case,
            "spectrum",
            &spectrum.iter().map(|&v| i64::from(v)).collect::<Vec<_>>(),
            &case.outputs["spectrum"],
        );
        same(case, "use", &i64::from(use_tns), &case.outputs["use"][0]);
        let reference = tns_data_of(&case.outputs, "data");
        same(case, "n_filters", &data.n_filters, &reference.n_filters);
        for (ours, theirs) in data.filter.iter().zip(&reference.filter) {
            same(case, "filter", ours, theirs);
        }
        if with_gain {
            same(case, "gain", &i64::from(gain), &case.outputs["gain"][0]);
        }
        if mode == 3 {
            // which side of the rearrangement's length test the TCX-5 case took
            let borders = case.i16s("borders")[0];
            let below = (borders >> 1) < (case.i16("l_frame") >> 2);
            tally[usize::from(below) * 2 + usize::from(use_tns != 0)] += 1;
        }
    }
    // both sides of the length test, and with the filter on after it
    assert!(
        tally[0] + tally[1] > 20 && tally[2] + tally[3] > 20 && tally[1] > 20 && tally[3] > 20,
        "{tally:?}"
    );
}

#[test]
fn encode_and_write_tns_data_match_the_reference_for_random_filters() {
    let Some(cases) = corpus_sized("enc_tcx2_corpus", "tns_write", CASES) else {
        return;
    };
    let mut two = 0;
    for case in &cases {
        let config = tns_config_of(case);
        let data = tns_data_of(&case.inputs, "data");
        let mut stream = [0i16; 64];
        let (mut size, mut bits) = (0i16, 0i16);
        encode_tns_data(&config, &data, &mut stream, &mut size, &mut bits);
        same(case, "size", &i64::from(size), &case.outputs["size"][0]);
        same(case, "bits", &i64::from(bits), &case.outputs["bits"][0]);
        same(
            case,
            "stream",
            &wide16(&stream[..size as usize]),
            &case.outputs["stream"],
        );

        let mut st = Box::new(EncoderState::zeroed());
        reset_indices_enc(&mut st);
        let (mut size2, mut bits2) = (0i16, 0i16);
        write_tns_data(&config, &stream, &mut size2, &mut st, &mut bits2);
        same(case, "size2", &i64::from(size2), &case.outputs["size2"][0]);
        same(case, "bits2", &i64::from(bits2), &case.outputs["bits2"][0]);
        let used: Vec<_> = st.ind_list.iter().filter(|i| i.nb_bits != -1).collect();
        same(
            case,
            "ind_value",
            &used.iter().map(|i| i64::from(i.value)).collect::<Vec<_>>(),
            &case.outputs["ind_value"],
        );
        same(
            case,
            "ind_bits",
            &used
                .iter()
                .map(|i| i64::from(i.nb_bits))
                .collect::<Vec<_>>(),
            &case.outputs["ind_bits"],
        );
        same(
            case,
            "nb_bits_tot",
            &i64::from(st.nb_bits_tot),
            &case.outputs["nb_bits_tot"][0],
        );
        two += usize::from(data.n_filters > 1);
    }
    assert!(two > 200, "{two} cases with two filters");
}

#[test]
fn the_arithmetic_coder_scale_search_and_coding_match_the_reference() {
    let Some(cases) = corpus_sized("enc_tcx2_corpus", "arith", 1500) else {
        return;
    };
    let (mut full, mut lowered) = (0, 0);
    for case in &cases {
        let n = case.i16("n");
        let spectrum = case.i32s("spectrum");
        let spectrum_e = case.i16("spectrum_e");
        let envelope = case.i16s("envelope");
        let envelope_e = case.i16("envelope_e");
        let exponents = case.i16s("exponents");
        let target_bits = case.i16("target_bits");
        let deadzone = case.i16("deadzone");
        let flags: Vec<i8> = case.i16s("flags").iter().map(|&flag| flag as i8).collect();

        let mut estimate_e = 0;
        let estimate = tcx_arith_estimate_scale(
            &spectrum,
            spectrum_e,
            n,
            &envelope,
            envelope_e,
            &mut estimate_e,
        );
        same(
            case,
            "estimate",
            &i64::from(estimate),
            &case.outputs["estimate"][0],
        );
        same(
            case,
            "estimate_e",
            &i64::from(estimate_e),
            &case.outputs["estimate_e"][0],
        );

        let mut maximum_e = 0;
        let maximum = tcx_arith_find_max_scale(
            &spectrum,
            spectrum_e,
            n,
            &envelope,
            envelope_e,
            &exponents,
            deadzone,
            &mut maximum_e,
        );
        same(
            case,
            "maximum",
            &i64::from(maximum),
            &case.outputs["maximum"][0],
        );
        same(
            case,
            "maximum_e",
            &i64::from(maximum_e),
            &case.outputs["maximum_e"][0],
        );

        let mut fac = case.i16("fac");
        let mut best_e = 0;
        let best = tcx_arith_rateloop(
            &spectrum,
            spectrum_e,
            n,
            &envelope,
            envelope_e,
            &exponents,
            target_bits,
            deadzone,
            &flags,
            &mut fac,
            &mut best_e,
        );
        same(case, "best", &i64::from(best), &case.outputs["best"][0]);
        same(
            case,
            "best_e",
            &i64::from(best_e),
            &case.outputs["best_e"][0],
        );
        same(
            case,
            "fac_out",
            &i64::from(fac),
            &case.outputs["fac_out"][0],
        );

        let k_max = tcx_arith_find_k_max(&spectrum, spectrum_e, n, best, best_e, deadzone, &flags);
        same(case, "k_max", &i64::from(k_max), &case.outputs["k_max"][0]);

        // the quantisation `tcx_arith_encode_envelope` does between the two, from the same scale
        let mut q = vec![0i16; N_MAX as usize + 64];
        let rounding = i32::from(deadzone) * 2;
        let shift = spectrum_e - 15 + best_e;
        for k in 0..=k_max.max(-1) {
            if k < 0 {
                break;
            }
            let scaled = siphon_rtp_codec::evs::basop::mpy_32_16_1(spectrum[k as usize], best);
            let line = siphon_rtp_codec::itu::basic_ops::l_add(
                siphon_rtp_codec::itu::basic_ops::l_shl(scaled, shift),
                rounding,
            );
            q[k as usize] = siphon_rtp_codec::itu::basic_ops::extract_h(line);
        }
        let before = q.clone();
        let enc_bits = case.outputs["enc_bits"][0] as i16;
        let mut prm = vec![0i16; 2000];
        let bits = tcx_arith_encode(
            &mut q,
            &case.i16s("signs"),
            k_max,
            n,
            &exponents,
            enc_bits,
            &mut prm,
        );
        same(case, "q", &wide16(&q[..n as usize]), &case.outputs["q"]);
        same(case, "bits", &i64::from(bits), &case.outputs["bits"][0]);
        same(
            case,
            "prm",
            &wide16(&prm[..enc_bits as usize + 16]),
            &case.outputs["prm"],
        );
        full += usize::from(k_max >= 0);
        lowered += usize::from(q != before);
    }
    assert!(full > 500, "{full} cases with coded lines");
    assert!(
        lowered > 20,
        "{lowered} cases whose budget lowered or dropped lines"
    );
}
