//! The encoder's ACELP frame-mode coders against the reference encoder running on the
//! conformance inputs (`fn_enc_acelp_modes_capture`, link-time wraps around the reference's own
//! calls, so every input and every state is what the encoder really produces):
//! `encod_gen_voic_fx`, `encod_unvoiced_fx`, `encod_tran_fx` (and with them `transition_enc_fx`,
//! `tc_enc_fx`, `gain_trans_enc_fx`, `set_impulse_fx` and its helpers), `gain_enc_lbr_fx`,
//! `gain_enc_mless_fx`, `gain_enc_tc_fx` (and `Find_Opt_gainQ_fx`, `gain_quant_fx`),
//! `Es_pred_enc_fx`, `gaus_encode_fx` (and `gauss2v_fx`, `cod_2pos_fx`, `gain_enc_gaus_fx`),
//! `gsc_gainQ_fx` and `FEC_encode_fx`.
//!
//! The coders that take the encoder state are compared on the whole state before (`in.`) and after
//! (`st.`) the call, field for field (`enc_state_dump.rs`), and on every buffer they write; the
//! quantisers only touch the list of indices, compared on its occupied slots. The reference's
//! static helpers are proven through the functions that call them.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use siphon_rtp_codec::evs::com::bitstream::reset_indices_enc;
use siphon_rtp_codec::evs::com::gs_gains::gsc_gain_q;
use siphon_rtp_codec::evs::enc::enc_gen_voic::encod_gen_voic;
use siphon_rtp_codec::evs::enc::enc_tran::encod_tran;
use siphon_rtp_codec::evs::enc::enc_uv::encod_unvoiced;
use siphon_rtp_codec::evs::enc::fec_enc::fec_encode;
use siphon_rtp_codec::evs::enc::gain_enc::{
    es_pred_enc, gain_enc_lbr, gain_enc_mless, gain_enc_tc,
};
use siphon_rtp_codec::evs::enc::gaus_enc::gaus_encode;
use siphon_rtp_codec::evs::enc::init_enc::init_encoder;
use siphon_rtp_codec::evs::enc::set_impulse::set_impulse;
use siphon_rtp_codec::evs::enc::state::EncoderState;
use siphon_rtp_codec::evs::enc::transition_enc::transition_enc;

use crate::common::{mismatch, oracle_binary, parse_line, Case};
use crate::enc_state_dump;
use crate::evs_enc_cases::{all_cases, required, vectors_dir, EncCase};

/// `L_EXC_MEM`: the history in front of the excitation the reference's pointer points into.
pub(crate) const EXC_HIST: usize = 320;
/// `PIT16k_MAX * 2`: the history in front of the TBE excitation.
pub(crate) const BWE_HIST: usize = 578;
/// `M`: the history in front of the speech the reference's pointer points into.
pub(crate) const SPEECH_HIST: usize = 16;

/// Run the capture oracle for `case`, keeping every `stride`-th call up to `max` records.
pub(crate) fn capture(
    binary: &Path,
    root: &Path,
    function: &str,
    stride: u32,
    max: u32,
    case: &EncCase,
) -> Vec<Case> {
    let mut args = case.args.clone();
    *args.last_mut().expect("output argument") = "/dev/null".to_owned();
    let output = Command::new(binary)
        .current_dir(root)
        .args(["run", function, &stride.to_string(), &max.to_string()])
        .args(&args)
        .output()
        .expect("run fn_enc_acelp_modes_capture");
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .expect("ASCII")
        .lines()
        .map(parse_line)
        .collect()
}

/// Run `work` for every case on up to six threads and hand back the results in case order.
pub(crate) fn par_map<T: Send>(cases: &[&EncCase], work: impl Fn(&EncCase) -> T + Sync) -> Vec<T> {
    let threads = std::thread::available_parallelism()
        .map_or(1, usize::from)
        .min(6);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let results = std::sync::Mutex::new(Vec::new());
    std::thread::scope(|scope| {
        for _ in 0..threads {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let Some(case) = cases.get(index) else {
                    break;
                };
                let result = work(case);
                results.lock().expect("results").push((index, result));
            });
        }
    });
    let mut results = results.into_inner().expect("results");
    results.sort_by_key(|(index, _)| *index);
    results.into_iter().map(|(_, result)| result).collect()
}

/// Counters a test sums over its records to show what the records covered.
#[derive(Default)]
pub(crate) struct Tally(pub(crate) Vec<usize>);

impl Tally {
    pub(crate) fn add(&mut self, slot: usize, amount: usize) {
        if self.0.len() <= slot {
            self.0.resize(slot + 1, 0);
        }
        self.0[slot] += amount;
    }

    pub(crate) fn sum(results: Vec<Tally>) -> Vec<usize> {
        let mut total = Tally::default();
        for tally in results {
            for (slot, &amount) in tally.0.iter().enumerate() {
                total.add(slot, amount);
            }
        }
        total.0
    }
}

pub(crate) struct Setup {
    pub(crate) binary: PathBuf,
    pub(crate) root: PathBuf,
    pub(crate) cases: Vec<EncCase>,
}

pub(crate) fn setup() -> Option<Setup> {
    let binary = oracle_binary("enc_acelp_modes_capture")?;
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

/// The cases of one fixed rate and bandwidth without options: the ACELP core of the primary mode
/// at 12.8 kHz or 16 kHz, one input each. `rates` limits the core rates to the ones this
/// encoder's ACELP modes cover (at most 24.4 kbit/s).
fn plain<'a>(cases: &'a [EncCase], rates: &[i32]) -> Vec<&'a EncCase> {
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
        })
        .filter(|case| seen.insert(case.args[..case.args.len() - 1].join(" ")))
        .collect()
}

/// The twelve vectors of the 7.2 and 8.0 kbit/s NB and WB cases (every input).
pub(crate) fn phase_a(cases: &[EncCase]) -> Vec<&EncCase> {
    plain(cases, &[7200, 8000])
        .into_iter()
        .filter(|case| case.config.input_fs == 8000 || case.config.input_fs == 16000)
        .collect()
}

/// Higher ACELP rates (13.2, 16.4 and 24.4 kbit/s), one input per bandwidth.
pub(crate) fn higher_rates(cases: &[EncCase]) -> Vec<&EncCase> {
    let mut seen = BTreeSet::new();
    plain(cases, &[13200, 16400, 24400, 32000, 64000])
        .into_iter()
        .filter(|case| seen.insert((case.config.total_brate, case.config.input_fs)))
        .collect()
}

/// A state as the reference had it when the function was called.
pub(crate) fn state_before(case: &EncCase, record: &Case) -> Box<EncoderState> {
    let mut st = Box::new(EncoderState::zeroed());
    case.config.apply(&mut st);
    let _ = init_encoder(&mut st);
    enc_state_dump::load(&mut st, &record.inputs, "in.");
    st
}

/// Tables the state points at that `init_encoder` selects from the configuration at the start of
/// the run (the TCX window, the FD-CNG overlap windows, the IGF context tables); none of the
/// functions here assign them.
pub(crate) fn is_configuration_table(key: &str) -> bool {
    [
        "st.tcx_cfg.tcx_mdct_window",
        "st.hFdCngEnc_fx.hFdCngCom.olapWin",
        "st.hIGFEnc.",
    ]
    .iter()
    .any(|prefix| key.starts_with(prefix))
}

/// [`enc_state_dump::check`] without the tables of [`is_configuration_table`].
pub(crate) fn check_state(st: &mut EncoderState, record: &Case, context: &str) {
    let differences: Vec<String> = enc_state_dump::differences(st, &record.outputs, "st.")
        .into_iter()
        .filter(|(key, _)| !is_configuration_table(key))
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

pub(crate) fn context(case: &EncCase, index: usize) -> String {
    format!("{:?} record {index}", &case.args[..case.args.len() - 2])
}

pub(crate) fn check<T: PartialEq + std::fmt::Debug>(
    record: &Case,
    name: &str,
    rust: &T,
    reference: &T,
) {
    if let Some(message) = mismatch(record, name, rust, reference) {
        panic!("{message}");
    }
}

/// The list of indices as it stood before the call, from the `in_*` inputs.
pub(crate) fn indices_before(case: &Case) -> Box<EncoderState> {
    let mut st = Box::new(EncoderState::zeroed());
    reset_indices_enc(&mut st);
    let slots = &case.inputs["in_slot"];
    let values = &case.inputs["in_value"];
    let bits = &case.inputs["in_bits"];
    for ((&slot, &value), &width) in slots.iter().zip(values).zip(bits) {
        st.ind_list[slot as usize].value = value as u16;
        st.ind_list[slot as usize].nb_bits = width as i16;
    }
    st.next_ind = case.i16("in_next");
    st.last_ind = case.i16("in_last");
    st.nb_bits_tot = case.i16("in_total");
    st
}

/// The list of indices and its counters after the call against the reference's.
pub(crate) fn check_indices(case: &Case, st: &EncoderState) {
    let mut slots = Vec::new();
    let mut values = Vec::new();
    let mut bits = Vec::new();
    for (slot, indice) in st.ind_list.iter().enumerate() {
        if indice.nb_bits != -1 {
            slots.push(slot as i64);
            values.push(i64::from(indice.value));
            bits.push(i64::from(indice.nb_bits));
        }
    }
    check(case, "slots", &slots, &case.outputs["slot"]);
    check(case, "values", &values, &case.outputs["value"]);
    check(case, "bits", &bits, &case.outputs["bits"]);
    check(case, "next_ind", &st.next_ind, &case.out_i16("next"));
    check(case, "last_ind", &st.last_ind, &case.out_i16("last"));
    check(case, "nb_bits_tot", &st.nb_bits_tot, &case.out_i16("total"));
}

/// The buffers of a frame-mode coder call, as the capture recorded them.
pub(crate) struct Frame {
    pub(crate) l_frame: usize,
    pub(crate) speech: Vec<i16>,
    pub(crate) aw: Vec<i16>,
    pub(crate) aq: Vec<i16>,
    pub(crate) t_op: Vec<i16>,
    pub(crate) voicing: Vec<i16>,
    pub(crate) res: Vec<i16>,
    pub(crate) exc: Vec<i16>,
    pub(crate) bwe_exc: Vec<i16>,
    pub(crate) syn: Vec<i16>,
    pub(crate) pitch_buf: [i16; 5],
    pub(crate) voice_factors: [i16; 5],
    pub(crate) shift: i16,
    pub(crate) q_new: i16,
}

impl Frame {
    pub(crate) fn from(record: &Case) -> Self {
        let l_frame = record.i16("l_frame") as usize;
        Self {
            l_frame,
            speech: record.i16s("speech"),
            aw: record.i16s("aw"),
            aq: record.i16s("aq"),
            t_op: record.i16s("t_op"),
            voicing: record.i16s("voicing"),
            res: record.i16s("res"),
            exc: record.i16s("exc"),
            bwe_exc: record.i16s("bwe_exc"),
            syn: vec![0; l_frame],
            pitch_buf: [0; 5],
            voice_factors: [0; 5],
            shift: record.i16("shift"),
            q_new: record.i16("q_new"),
        }
    }

    /// The buffers the coder wrote against the reference's.
    pub(crate) fn check_outputs(&self, record: &Case) {
        let subframes = self.l_frame / 64;
        check(record, "syn", &self.syn, &record.out_i16s("syn"));
        check(record, "exc", &self.exc, &record.out_i16s("exc"));
        check(
            record,
            "bwe_exc",
            &self.bwe_exc,
            &record.out_i16s("bwe_exc"),
        );
        check(
            record,
            "pitch_buf",
            &self.pitch_buf[..subframes].to_vec(),
            &record.out_i16s("pitch_buf"),
        );
        check(
            record,
            "voice_factors",
            &self.voice_factors[..subframes].to_vec(),
            &record.out_i16s("voice_factors"),
        );
    }
}

/// Phase "a" plus the higher ACELP rates, for the coders that take the whole state.
pub(crate) fn state_cases(setup: &Setup) -> Vec<&EncCase> {
    let mut cases = phase_a(&setup.cases);
    cases.extend(higher_rates(&setup.cases));
    cases
}

/// [`state_cases`] and every super-wideband and full-band input at 13.2 kbit/s, where the audio
/// coder sees noisy speech (`GSC_noisy_speech`).
#[allow(dead_code)] // used by `enc_acelp_modes_audio.rs`, which needs `enc::gs_enc` (and so the hq bundle)
pub(crate) fn audio_cases(setup: &Setup) -> Vec<&EncCase> {
    let mut cases = state_cases(setup);
    let known: BTreeSet<_> = cases.iter().map(|case| case.args.clone()).collect();
    cases.extend(
        plain(&setup.cases, &[13200])
            .into_iter()
            .filter(|case| case.config.input_fs >= 32000 && !known.contains(&case.args)),
    );
    cases
}

#[test]
fn encod_gen_voic_matches_the_reference_on_the_whole_state() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = state_cases(&setup);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(&setup.binary, &setup.root, "gen_voic", 5, 30, case)
            .iter()
            .enumerate()
        {
            let mut st = state_before(case, record);
            let mut frame = Frame::from(record);
            let mut exc2 = vec![0i16; frame.l_frame];
            let mut unbits = record.i16("unbits");
            encod_gen_voic(
                &mut st,
                record.i16("l_frame"),
                record.i16("sharp"),
                &frame.speech,
                SPEECH_HIST,
                &frame.aw,
                &frame.aq,
                record.i16("coder_type"),
                record.i16("es_pred"),
                &frame.t_op,
                &frame.voicing,
                &frame.res,
                &mut frame.syn,
                &mut frame.exc,
                EXC_HIST,
                &mut exc2,
                &mut frame.pitch_buf,
                &mut frame.voice_factors,
                &mut frame.bwe_exc,
                BWE_HIST,
                &mut unbits,
                frame.shift,
                frame.q_new,
            )
            .expect("encod_gen_voic");
            frame.check_outputs(record);
            check(record, "exc2", &exc2, &record.out_i16s("exc2"));
            check(record, "unbits", &unbits, &record.out_i16("unbits"));
            check_state(&mut st, record, &context(case, index));
            tally.add(0, 1);
            tally.add(1, usize::from(st.core_brate <= 8000));
            tally.add(2, usize::from(st.core_brate > 8000));
            tally.add(3, usize::from(st.l_frame == 320));
            tally.add(4, usize::from(record.i16("coder_type") == 3));
            tally.add(5, usize::from(record.i16("coder_type") == 2));
        }
        tally
    });
    let total = Tally::sum(results);
    eprintln!(
        "encod_gen_voic: {} records, {} at 8 kbit/s or less, {} above, {} at 16 kHz, {} GENERIC, {} VOICED",
        total[0], total[1], total[2], total[3], total[4], total[5]
    );
    assert!(total[0] > 200, "{} records", total[0]);
    assert!(total[1] > 100 && total[2] > 50, "{total:?}");
}

#[test]
fn encod_unvoiced_matches_the_reference_on_the_whole_state() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = state_cases(&setup);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(&setup.binary, &setup.root, "unvoiced", 1, 30, case)
            .iter()
            .enumerate()
        {
            let mut st = state_before(case, record);
            let mut frame = Frame::from(record);
            let mut tmp_noise = 0i16;
            encod_unvoiced(
                &mut st,
                &frame.speech,
                SPEECH_HIST,
                &frame.aw,
                &frame.aq,
                record.i16("vad_flag"),
                &frame.res,
                &mut frame.syn,
                &mut tmp_noise,
                &mut frame.exc,
                EXC_HIST,
                &mut frame.pitch_buf,
                &mut frame.voice_factors,
                &mut frame.bwe_exc,
                BWE_HIST,
                frame.q_new,
                frame.shift,
            );
            frame.check_outputs(record);
            check(
                record,
                "tmp_noise",
                &tmp_noise,
                &record.out_i16("tmp_noise"),
            );
            check_state(&mut st, record, &context(case, index));
            tally.add(0, 1);
            tally.add(1, usize::from(st.core_brate <= 8000));
        }
        tally
    });
    let total = Tally::sum(results);
    eprintln!(
        "encod_unvoiced: {} records, {} at 8 kbit/s or less",
        total[0], total[1]
    );
    assert!(total[0] > 30, "{} records", total[0]);
}

#[test]
fn encod_tran_matches_the_reference_on_the_whole_state() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = state_cases(&setup);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(&setup.binary, &setup.root, "tran", 1, 30, case)
            .iter()
            .enumerate()
        {
            let mut st = state_before(case, record);
            let mut frame = Frame::from(record);
            let mut exc2 = vec![0i16; frame.l_frame];
            let mut unbits = record.i16("unbits");
            let tc_subfr = encod_tran(
                &mut st,
                record.i16("l_frame"),
                &frame.speech,
                SPEECH_HIST,
                &frame.aw,
                &frame.aq,
                record.i16("coder_type"),
                record.i16("es_pred"),
                &frame.t_op,
                &frame.voicing,
                &frame.res,
                &mut frame.syn,
                &mut frame.exc,
                EXC_HIST,
                &mut exc2,
                &mut frame.pitch_buf,
                &mut frame.voice_factors,
                &mut frame.bwe_exc,
                BWE_HIST,
                record.i16("attack"),
                record.i16("sharp"),
                &mut unbits,
                frame.shift,
                frame.q_new,
            )
            .expect("encod_tran");
            check(record, "unbits", &unbits, &record.out_i16("unbits"));
            frame.check_outputs(record);
            check(record, "exc2", &exc2, &record.out_i16s("exc2"));
            check(record, "ret", &tc_subfr, &record.out_i16("ret"));
            check_state(&mut st, record, &context(case, index));
            tally.add(0, 1);
            // the subframe of the first glottal impulse: 0 or TC_0_x, 64, 128, 192
            let slot = match tc_subfr {
                0 => 1,
                1..=4 => 2,
                64 => 3,
                128 => 4,
                192 => 5,
                _ => 6,
            };
            tally.add(slot, 1);
            tally.add(7, usize::from(st.l_frame == 320));
        }
        tally
    });
    let total = Tally::sum(results);
    eprintln!(
        "encod_tran: {} records, tc_subfr 0:{} TC_0_x:{} 64:{} 128:{} 192:{} other:{}, {} at 16 kHz",
        total[0], total[1], total[2], total[3], total[4], total[5], total[6], total[7]
    );
    assert!(total[0] > 30, "{} records", total[0]);
}

#[test]
fn transition_enc_matches_the_reference_for_both_core_sizes() {
    let Some(setup) = setup() else {
        return;
    };
    // 32 kbit/s is the lowest rate with the 16 kHz core (`L_frame == L_FRAME16k`); the function
    // itself needs nothing the unported higher-rate coders provide.
    let cases = plain(&setup.cases, &[7200, 8000, 13200, 32000]);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for record in capture(&setup.binary, &setup.root, "transition", 1, 150, case) {
            assert_eq!(record.i16("clip_var_is_state"), 1);
            let mut st = indices_before(&record);
            st.clip_var.copy_from_slice(&record.i16s("clip_var"));
            let l_frame = record.i16("l_frame");
            let i_subfr = record.i16("i_subfr");
            let (mut tc_subfr, mut jopt_flag, mut position) = (
                record.i16("tc_subfr"),
                record.i16("jopt"),
                record.i16("position"),
            );
            let (mut t0, mut t0_frac) = (record.i16("t0"), record.i16("t0_frac"));
            let (mut t0_min, mut t0_max) = (record.i16("t0_min"), record.i16("t0_max"));
            let mut exc = record.i16s("exc");
            let mut y1 = record.i16s("y1");
            let mut xn2 = record.i16s("xn2");
            let mut gain_pit = record.i16("gain_pit");
            let mut g_corr = record.i16s("g_corr");
            let mut clip_gain = record.i16("clip_gain");
            let mut pitch_buf = record.i16s("pitch_buf");
            let mut pt_pitch = (i_subfr / 64) as usize;
            let mut bwe_exc = record.i16s("bwe_exc");
            transition_enc(
                &mut st,
                record.i32("brate"),
                l_frame,
                record.i16("coder_type"),
                i_subfr,
                &mut tc_subfr,
                &mut jopt_flag,
                &mut position,
                &record.i16s("voicing"),
                &record.i16s("t_op"),
                &mut t0,
                &mut t0_frac,
                &mut t0_min,
                &mut t0_max,
                &mut exc,
                EXC_HIST,
                &mut y1,
                &record.i16s("res"),
                &record.i16s("h1"),
                &record.i16s("xn"),
                &mut xn2,
                &mut gain_pit,
                &mut g_corr,
                &mut clip_gain,
                &mut pitch_buf,
                &mut pt_pitch,
                &mut bwe_exc,
                BWE_HIST,
                record.i16("q_new"),
                record.i16("shift"),
            );
            check(&record, "tc_subfr", &tc_subfr, &record.out_i16("tc_subfr"));
            check(&record, "jopt", &jopt_flag, &record.out_i16("jopt"));
            check(&record, "position", &position, &record.out_i16("position"));
            check(&record, "t0", &t0, &record.out_i16("t0"));
            check(&record, "t0_frac", &t0_frac, &record.out_i16("t0_frac"));
            check(&record, "t0_min", &t0_min, &record.out_i16("t0_min"));
            check(&record, "t0_max", &t0_max, &record.out_i16("t0_max"));
            check(&record, "exc", &exc, &record.out_i16s("exc"));
            check(&record, "y1", &y1, &record.out_i16s("y1"));
            check(&record, "xn2", &xn2, &record.out_i16s("xn2"));
            check(
                &record,
                "clip_var",
                &st.clip_var.to_vec(),
                &record.out_i16s("clip_var"),
            );
            check(&record, "gain_pit", &gain_pit, &record.out_i16("gain_pit"));
            check(&record, "g_corr", &g_corr, &record.out_i16s("g_corr"));
            check(
                &record,
                "clip_gain",
                &clip_gain,
                &record.out_i16("clip_gain"),
            );
            check(
                &record,
                "pitch_buf",
                &pitch_buf,
                &record.out_i16s("pitch_buf"),
            );
            check(&record, "pt_pitch", &pt_pitch, &((i_subfr / 64) as usize));
            check(&record, "bwe_exc", &bwe_exc, &record.out_i16s("bwe_exc"));
            check_indices(&record, &st);
            tally.add(0, 1);
            tally.add(1, usize::from(l_frame == 320));
            let slot = match tc_subfr {
                0 => 2,
                1..=4 => 3,
                64 => 4,
                128 => 5,
                192 => 6,
                256 => 7,
                _ => 8,
            };
            tally.add(slot, 1);
            tally.add(9 + (i_subfr / 64) as usize, 1);
        }
        tally
    });
    let total = Tally::sum(results);
    eprintln!(
        "transition_enc: {} records, {} at 16 kHz, tc_subfr 0:{} TC_0_x:{} 64:{} 128:{} 192:{} 256:{} other:{}, subframes {:?}",
        total[0], total[1], total[2], total[3], total[4], total[5], total[6], total[7], total[8], &total[9..]
    );
    assert!(total[0] > 500 && total[1] > 100, "{total:?}");
}

/// The quantisers see far more calls than the whole-state coders, and only the list of indices
/// changes: every plain case up to 24.4 kbit/s, many records.
fn quantiser_cases(setup: &Setup) -> Vec<&EncCase> {
    plain(&setup.cases, &[7200, 8000, 13200, 16400, 24400, 32000])
}

#[test]
fn gain_enc_lbr_matches_the_reference() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = quantiser_cases(&setup);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        // the real calls, and the same calls with the pitch gain clipping flag raised
        let records: Vec<Case> = ["gain_lbr", "gain_lbr_clip"]
            .iter()
            .flat_map(|function| capture(&setup.binary, &setup.root, function, 1, 200, case))
            .collect();
        for record in records {
            let mut st = indices_before(&record);
            let (mut gain_pit, mut gain_code, mut gain_inov, mut norm_gain_code) =
                (0i16, 0i32, 0i16, 0i32);
            let mut gc_mem: Vec<i32> = record.i32s("gc_mem");
            let mut gp_mem = record.i16s("gp_mem");
            gain_enc_lbr(
                &mut st,
                record.i32("brate"),
                record.i16("coder_type"),
                record.i16("i_subfr"),
                &record.i16s("xn"),
                &record.i16s("y1"),
                record.i16("q_xn"),
                &record.i16s("y2"),
                &record.i16s("code"),
                &mut gain_pit,
                &mut gain_code,
                &mut gain_inov,
                &mut norm_gain_code,
                &record.i16s("g_corr"),
                &mut gc_mem,
                &mut gp_mem,
                record.i16("clip"),
            );
            check(&record, "gain_pit", &gain_pit, &record.out_i16("gain_pit"));
            check(
                &record,
                "gain_code",
                &gain_code,
                &record.out_i32("gain_code"),
            );
            check(
                &record,
                "gain_inov",
                &gain_inov,
                &record.out_i16("gain_inov"),
            );
            check(
                &record,
                "norm_gain_code",
                &norm_gain_code,
                &record.out_i32("norm_gain_code"),
            );
            check(&record, "gc_mem", &gc_mem, &record.out_i32s("gc_mem"));
            check(&record, "gp_mem", &gp_mem, &record.out_i16s("gp_mem"));
            check_indices(&record, &st);
            tally.add(0, 1);
            tally.add(1 + (record.i16("i_subfr") / 64) as usize, 1);
            tally.add(5, usize::from(record.i16("clip") == 1));
        }
        tally
    });
    let total = Tally::sum(results);
    eprintln!(
        "gain_enc_lbr: {} records, subframes {}/{}/{}/{}, {} clipped",
        total[0], total[1], total[2], total[3], total[4], total[5]
    );
    assert!(total[0] > 1000, "{} records", total[0]);
    assert!(
        total[1] > 0 && total[2] > 0 && total[3] > 0 && total[4] > 0,
        "{total:?}"
    );
}

#[test]
fn gain_enc_mless_matches_the_reference() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = quantiser_cases(&setup);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        // the real calls, and the same calls with each pitch gain clipping flag
        let records: Vec<Case> = ["gain_mless", "gain_mless_clip"]
            .iter()
            .flat_map(|function| capture(&setup.binary, &setup.root, function, 1, 300, case))
            .collect();
        for record in records {
            let mut st = indices_before(&record);
            let (mut gain_pit, mut gain_code, mut gain_inov, mut norm_gain_code) =
                (0i16, 0i32, 0i16, 0i32);
            gain_enc_mless(
                &mut st,
                record.i32("brate"),
                record.i16("l_frame"),
                record.i16("coder_type"),
                record.i16("i_subfr"),
                record.i16("tc_subfr"),
                &record.i16s("xn"),
                &record.i16s("y1"),
                record.i16("q_xn"),
                &record.i16s("y2"),
                &record.i16s("code"),
                record.i16("es_pred"),
                &mut gain_pit,
                &mut gain_code,
                &mut gain_inov,
                &mut norm_gain_code,
                &record.i16s("g_corr"),
                record.i16("clip"),
            );
            check(&record, "gain_pit", &gain_pit, &record.out_i16("gain_pit"));
            check(
                &record,
                "gain_code",
                &gain_code,
                &record.out_i32("gain_code"),
            );
            check(
                &record,
                "gain_inov",
                &gain_inov,
                &record.out_i16("gain_inov"),
            );
            check(
                &record,
                "norm_gain_code",
                &norm_gain_code,
                &record.out_i32("norm_gain_code"),
            );
            check_indices(&record, &st);
            tally.add(0, 1);
            let tc_third = (record.i16("tc_subfr") == 192 && record.i16("i_subfr") == 192)
                || (record.i16("tc_subfr") == 256 && record.i16("i_subfr") == 256);
            tally.add(1, usize::from(tc_third));
            tally.add(2, usize::from(record.i16("clip") == 1));
            tally.add(3, usize::from(record.i16("l_frame") == 320));
        }
        tally
    });
    let total = Tally::sum(results);
    eprintln!(
        "gain_enc_mless: {} records, {} scalar-quantised TC, {} clipped, {} at 16 kHz",
        total[0], total[1], total[2], total[3]
    );
    assert!(total[0] > 500, "{} records", total[0]);
}

#[test]
fn gain_enc_tc_matches_the_reference() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = quantiser_cases(&setup);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        // the real calls, and the same calls at the other rates and TC subframes with a 2 or 3 bit
        // gain codebook
        let records: Vec<Case> = ["gain_tc", "gain_tc_rates"]
            .iter()
            .flat_map(|function| capture(&setup.binary, &setup.root, function, 1, 300, case))
            .collect();
        for record in records {
            let mut st = indices_before(&record);
            let (mut gain_pit, mut gain_code, mut gain_inov, mut norm_gain_code) =
                (0i16, 0i32, 0i16, 0i32);
            gain_enc_tc(
                &mut st,
                record.i32("brate"),
                record.i16("l_frame"),
                record.i16("i_subfr"),
                record.i16("tc_subfr"),
                &record.i16s("xn"),
                &record.i16s("y2"),
                &record.i16s("code"),
                record.i16("es_pred"),
                &mut gain_pit,
                &mut gain_code,
                &mut gain_inov,
                &mut norm_gain_code,
                record.i16("q_xn"),
            );
            check(&record, "gain_pit", &gain_pit, &record.out_i16("gain_pit"));
            check(
                &record,
                "gain_code",
                &gain_code,
                &record.out_i32("gain_code"),
            );
            check(
                &record,
                "gain_inov",
                &gain_inov,
                &record.out_i16("gain_inov"),
            );
            check(
                &record,
                "norm_gain_code",
                &norm_gain_code,
                &record.out_i32("norm_gain_code"),
            );
            check_indices(&record, &st);
            tally.add(0, 1);
            // the gain index is the only one pushed
            let bits = st.nb_bits_tot - record.i16("in_total");
            tally.add(1 + bits.clamp(0, 6) as usize, 1);
        }
        tally
    });
    let total = Tally::sum(results);
    eprintln!(
        "gain_enc_tc: {} records, by bits {:?}",
        total[0],
        &total[1..]
    );
    assert!(total[0] > 100, "{} records", total[0]);
}

#[test]
fn es_pred_enc_matches_the_reference() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = quantiser_cases(&setup);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for record in capture(&setup.binary, &setup.root, "es_pred", 1, 200, case) {
            let (mut es_pred, mut indice) = (0i16, 0i16);
            es_pred_enc(
                &mut es_pred,
                &mut indice,
                record.i16("l_frame"),
                &record.i16s("res"),
                &record.i16s("voicing"),
                record.i16("nb_bits"),
                record.i16("no_ltp"),
                record.i16("q_new"),
            );
            check(&record, "es_pred", &es_pred, &record.out_i16("es_pred"));
            check(&record, "indice", &indice, &record.out_i16("indice"));
            tally.add(0, 1);
            tally.add(1 + record.i16("nb_bits").clamp(0, 6) as usize, 1);
        }
        tally
    });
    let total = Tally::sum(results);
    eprintln!(
        "es_pred_enc: {} records, by bits {:?}",
        total[0],
        &total[1..]
    );
    assert!(total[0] > 300, "{} records", total[0]);
}

#[test]
fn gaus_encode_matches_the_reference() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = quantiser_cases(&setup);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for record in capture(&setup.binary, &setup.root, "gaus", 1, 200, case) {
            assert_eq!(
                record.i16("args_are_state"),
                1,
                "the arguments are the state's fields"
            );
            let mut st = indices_before(&record);
            // the memories gaus_encode_fx updates, as the reference had them are overwritten
            let mut exc = vec![0i16; 256];
            let (mut code, mut y2) = (vec![0i16; 64], vec![0i16; 64]);
            let (mut gain_code, mut norm_gain_code) = (0i32, 0i32);
            let (mut gain_inov, mut voice_fac, mut gain_pit) = (0i16, 0i16, 0i16);
            let i_subfr = record.i16("i_subfr");
            let ret = gaus_encode(
                &mut st,
                i_subfr,
                &record.i16s("h1"),
                &record.i16s("xn"),
                &mut exc,
                &mut code,
                &mut gain_code,
                &mut y2,
                &mut gain_inov,
                &mut voice_fac,
                &mut gain_pit,
                record.i16("q_new"),
                record.i16("shift"),
                &mut norm_gain_code,
                record.i32("brate"),
            );
            check(
                &record,
                "exc",
                &exc[i_subfr as usize..i_subfr as usize + 64].to_vec(),
                &record.out_i16s("exc"),
            );
            check(
                &record,
                "mem_w0",
                &st.lp_dmem.mem_w0,
                &record.out_i16("mem_w0"),
            );
            check(
                &record,
                "clip_var",
                &st.clip_var.to_vec(),
                &record.out_i16s("clip_var"),
            );
            check(
                &record,
                "tilt_code",
                &st.lp_dmem.tilt_code,
                &record.out_i16("tilt_code"),
            );
            check(&record, "code", &code, &record.out_i16s("code"));
            check(
                &record,
                "gain_code",
                &gain_code,
                &record.out_i32("gain_code"),
            );
            check(&record, "y2", &y2, &record.out_i16s("y2"));
            check(
                &record,
                "gain_inov",
                &gain_inov,
                &record.out_i16("gain_inov"),
            );
            check(
                &record,
                "voice_fac",
                &voice_fac,
                &record.out_i16("voice_fac"),
            );
            check(&record, "gain_pit", &gain_pit, &record.out_i16("gain_pit"));
            check(
                &record,
                "norm_gain_code",
                &norm_gain_code,
                &record.out_i32("norm_gain_code"),
            );
            check(&record, "ret", &ret, &record.out_i16("ret"));
            check_indices(&record, &st);
            tally.add(0, 1);
        }
        tally
    });
    let total = Tally::sum(results);
    eprintln!("gaus_encode: {} records", total[0]);
    assert!(total[0] > 200, "{} records", total[0]);
}

#[test]
fn gsc_gain_q_matches_the_reference() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = quantiser_cases(&setup);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        // the real calls, and the same calls at other rates, bandwidths and coder types with
        // perturbed band gains
        let records: Vec<Case> = ["gsc_gain", "gsc_gain_variants"]
            .iter()
            .flat_map(|function| capture(&setup.binary, &setup.root, function, 1, 150, case))
            .collect();
        for record in records {
            assert_eq!(
                record.i16("same_buffer"),
                1,
                "the reference quantises in place"
            );
            let mut st = indices_before(&record);
            let mut gain_q = vec![0i16; 16];
            let mean = gsc_gain_q(
                &mut st,
                &record.i16s("y_gain4"),
                &mut gain_q,
                record.i32("brate"),
                record.i16("coder_type"),
                record.i16("bwidth"),
            );
            check(&record, "y_gain_q", &gain_q, &record.out_i16s("y_gain_q"));
            check(&record, "ret", &mean, &record.out_i16("ret"));
            check_indices(&record, &st);
            tally.add(0, 1);
            tally.add(1, usize::from(record.i16("bwidth") == 0));
            tally.add(2, usize::from(record.i32("brate") < 9600));
        }
        tally
    });
    let total = Tally::sum(results);
    eprintln!(
        "gsc_gainQ: {} records, {} NB, {} below 9.6 kbit/s",
        total[0], total[1], total[2]
    );
    assert!(total[0] > 100, "{} records", total[0]);
}

#[test]
fn fec_encode_matches_the_reference() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = quantiser_cases(&setup);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        // the real calls, and the same calls at the rates and coder types the side information is
        // sent for, with other energies, pitches and pulse positions
        let records: Vec<Case> = ["fec", "fec_variants"]
            .iter()
            .flat_map(|function| capture(&setup.binary, &setup.root, function, 1, 150, case))
            .collect();
        for record in records {
            let mut st = indices_before(&record);
            let mut last_pulse_pos = record.i16("last_pulse_pos");
            fec_encode(
                &mut st,
                &record.i16s("synth"),
                record.i16("coder_type"),
                record.i16("clas"),
                &record.i16s("fpit"),
                &record.i16s("res"),
                &mut last_pulse_pos,
                record.i16("l_frame"),
                record.i32("total_brate"),
                record.i32("core_brate"),
                record.i16("q_new"),
                record.i16("shift"),
            );
            check(
                &record,
                "last_pulse_pos",
                &last_pulse_pos,
                &record.out_i16("last_pulse_pos"),
            );
            check_indices(&record, &st);
            tally.add(0, 1);
            tally.add(1, usize::from(record.i32("core_brate") >= 11600));
        }
        tally
    });
    let total = Tally::sum(results);
    eprintln!(
        "FEC_encode: {} records, {} at 11.6 kbit/s or more",
        total[0], total[1]
    );
    assert!(total[0] > 300, "{} records", total[0]);
}

#[test]
fn set_impulse_matches_the_reference() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = quantiser_cases(&setup);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for record in capture(&setup.binary, &setup.root, "impulse", 1, 150, case) {
            let (mut exc, mut yy1) = (vec![0i16; 64], vec![0i16; 64]);
            let (mut imp_shape, mut imp_pos) = (0i16, record.i16("imp_pos"));
            let mut gain_trans = 0i32;
            set_impulse(
                &record.i16s("xn"),
                &record.i16s("h"),
                &mut exc,
                &mut yy1,
                &mut imp_shape,
                &mut imp_pos,
                &mut gain_trans,
                record.i16("q_new"),
            );
            check(&record, "exc", &exc, &record.out_i16s("exc"));
            check(&record, "yy1", &yy1, &record.out_i16s("yy1"));
            check(
                &record,
                "imp_shape",
                &imp_shape,
                &record.out_i16("imp_shape"),
            );
            check(&record, "imp_pos", &imp_pos, &record.out_i16("imp_pos"));
            check(
                &record,
                "gain_trans",
                &gain_trans,
                &record.out_i32("gain_trans"),
            );
            tally.add(0, 1);
            tally.add(1 + imp_shape as usize, 1);
            tally.add(9, usize::from(record.i16("imp_pos") < 8));
        }
        tally
    });
    let total = Tally::sum(results);
    eprintln!(
        "set_impulse: {} records, shapes {:?}, {} searching from the start",
        total[0],
        &total[1..9],
        total[9]
    );
    assert!(total[0] > 100, "{} records", total[0]);
}
