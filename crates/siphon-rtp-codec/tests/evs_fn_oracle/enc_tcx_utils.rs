//! The self-contained functions of `lib_enc/tcx_utils_enc.c` against `fn_enc_tcx_utils`:
//! the noise measure, the low-pass detection, the NB attenuation, the low-frequency emphasis,
//! the scalar quantizer (`SQ_gain`, `tcx_scalar_quantization` and its rate loop), the gain
//! quantizer, the noise factor and the residual quantization. Inputs follow what
//! `QuantizeSpectrum` feeds them, so every chain stays consistent.

use siphon_rtp_codec::evs::com::ari_hm::{configure_context_hm, ContextHmConfig};
use siphon_rtp_codec::evs::com::tcx_utils::init_tcx_config;
use siphon_rtp_codec::evs::dec::state::TcxConfig;
use siphon_rtp_codec::evs::enc::cod_tcx::{hb_autocorrelation, shape_spectrum};
use siphon_rtp_codec::evs::enc::mdct_classifier::mdct_classifier;
use siphon_rtp_codec::evs::enc::state::EncoderState;
use siphon_rtp_codec::evs::enc::tcx_utils_enc::{
    attenuate_nb_spectrum, compute_spectrum_noise_measure, detect_lowpass_fac,
    psych_adapt_low_freq_emph, quantize_gain, sq_gain, tcx_ari_res_q_spec, tcx_noise_factor,
    tcx_res_q_gain, tcx_res_q_spec, tcx_scalar_quantization, tcx_scalar_quantization_rateloop,
};

use crate::common::{corpus_sized, mismatch, Case};

const CASES: usize = 4000;

fn same<T: PartialEq + std::fmt::Debug>(case: &Case, name: &str, rust: &T, reference: &T) {
    if let Some(message) = mismatch(case, name, rust, reference) {
        panic!("{message}");
    }
}

fn i8s(case: &Case, name: &str) -> Vec<i8> {
    case.inputs[name].iter().map(|&v| v as i8).collect()
}

fn out_i8s(case: &Case, name: &str) -> Vec<i8> {
    case.outputs[name].iter().map(|&v| v as i8).collect()
}

fn each(function: &str, mut body: impl FnMut(&Case)) {
    let Some(cases) = corpus_sized("enc_tcx_utils", function, CASES) else {
        return;
    };
    for case in &cases {
        body(case);
    }
}

#[test]
fn the_noise_measure_matches_the_reference() {
    each("noise_measure", |case| {
        let l_frame = case.i16("l_frame");
        let mut flags = i8s(case, "flags");
        let power = case.i32s("power");
        compute_spectrum_noise_measure(
            (case.i16("use_power") != 0).then_some(power.as_slice()),
            l_frame,
            case.i16("start"),
            case.i16("reset") as i8,
            &mut flags,
            case.i16("lowpass"),
        );
        same(case, "flags", &flags, &out_i8s(case, "flags"));
    });
}

#[test]
fn the_low_pass_detection_matches_the_reference() {
    each("lowpass", |case| {
        let mut lp = case.i16("lp");
        detect_lowpass_fac(
            &case.i32s("power"),
            case.i16("e"),
            case.i16("l_frame"),
            case.i16("rect") as i8,
            &mut lp,
            case.i16("lowpass"),
        );
        same(case, "lp", &lp, &case.out_i16("lp"));
    });
}

#[test]
fn the_narrow_band_attenuation_matches_the_reference() {
    each("attenuate_nb", |case| {
        let mut x = case.i32s("x");
        attenuate_nb_spectrum(case.i16("l_frame"), &mut x);
        same(case, "x", &x, &case.out_i32s("x"));
    });
}

#[test]
fn the_psychoacoustic_low_frequency_emphasis_matches_the_reference() {
    each("psych", |case| {
        let mut x = case.i32s("x");
        psych_adapt_low_freq_emph(&mut x, &case.i16s("gains"), &case.i16s("gains_e"));
        same(case, "x", &x, &case.out_i32s("x"));
    });
}

#[test]
fn sq_gain_matches_the_reference() {
    each("sq_gain", |case| {
        let mut gain_e = 0;
        let gain = sq_gain(
            &case.i32s("x"),
            case.i16("x_e"),
            case.i16("nbits"),
            case.i16("l_frame"),
            &mut gain_e,
        );
        same(case, "gain", &gain, &case.out_i16("gain"));
        same(case, "gain_e", &gain_e, &case.out_i16("gain_e"));
    });
}

#[test]
fn the_scalar_quantizer_matches_the_reference() {
    each("scalar_quant", |case| {
        let l_frame = case.i16("l_frame");
        let mut x = case.i32s("x");
        let mut xq = vec![0x5555i16; 1200];
        tcx_scalar_quantization(
            &mut x,
            case.i16("x_e"),
            &mut xq,
            l_frame,
            case.i16("gain"),
            case.i16("gain_e"),
            case.i16("offset"),
            &i8s(case, "flags"),
            case.i16("alfe"),
        );
        xq.truncate(l_frame as usize);
        same(case, "xq", &xq, &case.out_i16s("xq"));
        same(case, "x", &x, &case.out_i32s("x"));
    });
}

#[test]
fn the_quantizer_rate_loop_matches_the_reference() {
    let mut tally = [0usize; 3];
    each("rateloop", |case| {
        let l_frame = case.i16("l_frame");
        let target = case.i16("target");
        let mut x = case.i32s("x");
        let mut xq = vec![0i16; 1200];
        let mut index_buffer = vec![0i16; 1200 + 2];
        let mut hm_cfg = ContextHmConfig::new(&mut index_buffer);
        let mapped = case.i16("mapped") != 0;
        if mapped {
            configure_context_hm(l_frame, target, case.i16("period"), -1, &mut hm_cfg);
        }
        let (mut gain, mut gain_e) = (case.i16("gain"), case.i16("gain_e"));
        let (mut lastnz, mut n_encoded, mut stop) =
            (case.i16("lastnz"), case.i16("n_encoded"), case.i16("stop"));
        let ret = tcx_scalar_quantization_rateloop(
            &mut x,
            case.i16("x_e"),
            &mut xq,
            l_frame,
            &mut gain,
            &mut gain_e,
            case.i16("offset"),
            &i8s(case, "flags"),
            &mut lastnz,
            target,
            &mut n_encoded,
            &mut stop,
            case.i16("sq_bits_no_stop"),
            case.i16("sq_bits"),
            case.i16("opt"),
            0,
            mapped.then_some(&mut hm_cfg),
        );
        same(case, "ret", &ret, &case.out_i16("ret"));
        same(case, "gain", &gain, &case.out_i16("gain"));
        same(case, "gain_e", &gain_e, &case.out_i16("gain_e"));
        same(case, "lastnz", &lastnz, &case.out_i16("lastnz"));
        same(case, "n_encoded", &n_encoded, &case.out_i16("n_encoded"));
        same(case, "stop", &stop, &case.out_i16("stop"));
        xq.truncate(l_frame as usize);
        same(case, "xq", &xq, &case.out_i16s("xq"));
        tally[case.i16("opt") as usize] += 1;
    });
    assert!(
        tally.iter().all(|&n| n > 100) || tally == [0; 3],
        "{tally:?}"
    );
}

#[test]
fn the_gain_quantizer_matches_the_reference() {
    each("quantize_gain", |case| {
        let (mut gain, mut gain_e, mut q) = (case.i16("gain"), case.i16("gain_e"), -1);
        quantize_gain(case.i16("n"), &mut gain, &mut gain_e, &mut q);
        same(case, "gain", &gain, &case.out_i16("gain"));
        same(case, "gain_e", &gain_e, &case.out_i16("gain_e"));
        same(case, "q", &q, &case.out_i16("q"));
    });
}

#[test]
fn the_noise_factor_matches_the_reference() {
    each("noise_factor", |case| {
        let (mut fac, mut qfac) = (-1, -1);
        tcx_noise_factor(
            &case.i32s("x_orig"),
            case.i16("x_orig_e"),
            &case.i32s("sq_q"),
            case.i16("first"),
            case.i16("lowpass"),
            case.i16("width"),
            case.i16("l_frame"),
            case.i16("gain"),
            case.i16("gain_e"),
            case.i16("tilt"),
            &mut fac,
            &mut qfac,
        );
        same(case, "fac", &fac, &case.out_i16("fac"));
        same(case, "qfac", &qfac, &case.out_i16("qfac"));
    });
}

#[test]
fn the_residual_gain_code_matches_the_reference() {
    each("res_q_gain", |case| {
        let (mut gain, mut gain_e) = (case.i16("gain"), case.i16("gain_e"));
        let mut prm = vec![0i16; 8];
        let bits = tcx_res_q_gain(
            case.i16("sq"),
            case.i16("sq_e"),
            &mut gain,
            &mut gain_e,
            &mut prm,
            case.i16("target"),
        );
        same(case, "bits", &bits, &case.out_i16("bits"));
        same(case, "gain", &gain, &case.out_i16("gain"));
        same(case, "gain_e", &gain_e, &case.out_i16("gain_e"));
        prm.truncate(3);
        same(case, "prm", &prm, &case.out_i16s("prm"));
    });
}

#[test]
fn the_residual_spectrum_quantization_matches_the_reference() {
    each("res_q_spec", |case| {
        let l_frame = case.i16("l_frame");
        let mut x_q = case.i32s("x_q");
        let mut prm = vec![0x7777i16; 200];
        let x_fac = case.i16s("x_fac");
        let ret = tcx_res_q_spec(
            &case.i32s("x_orig"),
            case.i16("x_orig_e"),
            &mut x_q,
            case.i16("x_q_e"),
            l_frame,
            case.i16("gain"),
            case.i16("gain_e"),
            &mut prm,
            case.i16("target"),
            case.i16("bits"),
            case.i16("round"),
            (case.i16("with_fac") != 0).then_some(x_fac.as_slice()),
        );
        same(case, "ret", &ret, &case.out_i16("ret"));
        same(case, "x_q", &x_q, &case.out_i32s("x_q"));
        prm.truncate(100);
        same(case, "prm", &prm, &case.out_i16s("prm"));
    });
}

#[test]
fn the_arithmetic_coder_residual_quantization_matches_the_reference() {
    each("ari_res_q_spec", |case| {
        let mut x_q = case.i32s("x_q");
        let mut prm = vec![0x7777i16; 200];
        let ret = tcx_ari_res_q_spec(
            &case.i32s("x_orig"),
            case.i16("x_orig_e"),
            &case.i16s("signs"),
            &mut x_q,
            case.i16("x_q_e"),
            case.i16("l_frame"),
            case.i16("gain"),
            case.i16("gain_e"),
            &mut prm,
            case.i16("target"),
            case.i16("bits"),
            case.i16("deadzone"),
            &case.i16s("x_fac"),
        );
        same(case, "ret", &ret, &case.out_i16("ret"));
        same(case, "x_q", &x_q, &case.out_i32s("x_q"));
        prm.truncate(case.out_i16s("prm").len());
        same(case, "prm", &prm, &case.out_i16s("prm"));
    });
}

#[test]
fn hb_autocorrelation_matches_the_reference_including_the_overflow_rescaling() {
    each("hb_autocorr", |case| {
        let l_frame = case.i16("l_frame");
        let mut cfg = TcxConfig::zeroed();
        init_tcx_config(
            &mut cfg,
            l_frame,
            case.i16("fscale"),
            l_frame,
            case.i16("fscale"),
        );
        cfg.tcx_offset = cfg.tcx_mdct_window_delay >> 1;
        cfg.tcx_offset_fb = cfg.tcx_mdct_window_delay_fb >> 1;
        let m = case.i16("m");
        let mut r = vec![0i32; 20];
        hb_autocorrelation(
            &cfg,
            case.i16("left"),
            case.i16("right"),
            &case.i16s("speech"),
            700,
            l_frame,
            &mut r,
            m,
        );
        r.truncate(m as usize + 1);
        same(case, "r", &r, &case.out_i32s("r"));
    });
}

#[test]
fn the_mdct_classifier_matches_the_reference() {
    let mut classes = [0usize; 4];
    each("mdct_classifier", |case| {
        let mut st = Box::new(EncoderState::zeroed());
        st.total_brate = case.i32("brate");
        st.clas_sec_old = case.i16("clas_sec_old");
        st.clas_final_old = case.i16("clas_final_old");
        st.last_gain1 = case.i32("last_gain1");
        st.last_gain2 = case.i32("last_gain2");
        st.last_ener_buffer_exp = case.i16("last_exp");
        st.mdct_sw_enable = case.i16("sw");
        st.flag_noisy_speech_snr = case.i16("noisy") as i8;
        let clas = mdct_classifier(
            &case.i16s("y"),
            &mut st,
            case.i16("vad"),
            &case.i32s("ener"),
            case.i16("exp"),
        );
        same(case, "clas", &clas, &case.out_i16("clas"));
        same(
            case,
            "clas_sec_old",
            &st.clas_sec_old,
            &case.out_i16("clas_sec_old"),
        );
        same(
            case,
            "clas_final_old",
            &st.clas_final_old,
            &case.out_i16("clas_final_old"),
        );
        same(
            case,
            "last_gain1",
            &st.last_gain1,
            &case.out_i32("last_gain1"),
        );
        same(
            case,
            "last_gain2",
            &st.last_gain2,
            &case.out_i32("last_gain2"),
        );
        same(
            case,
            "last_exp",
            &st.last_ener_buffer_exp,
            &case.out_i16("last_exp"),
        );
        classes[clas as usize] += 1;
    });
    assert!(
        classes[1] == 0 && classes[3] == 0 || classes[1] > 50 && classes[3] > 50,
        "{classes:?}"
    );
}

#[test]
fn shape_spectrum_matches_the_reference_including_the_igf_peak_reduction() {
    each("shape_spectrum", |case| {
        let mut st = Box::new(EncoderState::zeroed());
        st.gamma = case.i16("gamma");
        st.enable_tcx_lpc = case.i16("enable_tcx_lpc") as i8;
        st.last_core = case.i16("last_core");
        st.tcx_cfg.tcx_offset = case.i16("tcx_offset");
        st.tcx_cfg.tcx_coded_lines = case.i16("coded_lines");
        st.tcx_cfg.lfac_next = case.i16("lfac_next");
        st.total_brate = case.i32("brate");
        st.rf_mode = case.i16("rf_mode");
        st.bwidth = case.i16("bwidth");
        st.tcxltp = case.i16("tcxltp") as i8;
        st.tcxltp_gain = case.i16("tcxltp_gain");
        st.tcx_lpc_shaped_ari = case.i16("ari");
        st.noise_tilt_factor = case.i16("tilt");
        let l_spec = case.i16("l_spec");
        let mut spectrum = vec![0i32; 1200];
        let before = case.i32s("spectrum");
        spectrum[..before.len()].copy_from_slice(&before);
        let (mut gainlpc, mut gainlpc_e) = (vec![0i16; 64], vec![0i16; 64]);
        shape_spectrum(
            &mut st,
            &case.i16s("a"),
            &mut gainlpc,
            &mut gainlpc_e,
            case.i16("l_frame"),
            l_spec,
            &mut spectrum,
            case.i16("pf_use_tns") as i8,
        )
        .expect("ShapeSpectrum");
        same(case, "gainlpc", &gainlpc, &case.out_i16s("gainlpc"));
        same(case, "gainlpc_e", &gainlpc_e, &case.out_i16s("gainlpc_e"));
        spectrum.truncate(l_spec as usize);
        same(case, "spectrum", &spectrum, &case.out_i32s("spectrum"));
        same(case, "tilt", &st.noise_tilt_factor, &case.out_i16("tilt"));
    });
}
