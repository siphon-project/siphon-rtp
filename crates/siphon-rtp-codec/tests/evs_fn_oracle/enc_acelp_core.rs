//! The encoder's ACELP core against the reference encoder running on the conformance inputs
//! (`fn_enc_acelp_core_capture`, link-time wraps around the reference's own calls of
//! `acelp_core_enc_fx` and `acelp_core_switch_enc_fx`, so every input and every state is what the
//! encoder really produces):
//!
//! * `acelp_core_enc_fx` on every call of the twelve 7.2 and 8.0 kbit/s NB and WB vectors, and on
//!   a stride of the calls of the higher ACELP rates and of the rate and bandwidth switching
//!   vectors (12.8 kHz <-> 16 kHz switching, NB -> WB, HQ -> ACELP);
//! * `acelp_core_switch_enc_fx` (and with it `encod_gen_voic_core_switch_fx`, `bwe_switch_enc_fx`
//!   and `dotprod_satcont`) on the ACELP -> HQ switching frames of the switching vectors.
//!
//! Each record holds the whole encoder state before (`in.`) and after (`st.`) the call and every
//! buffer the call reads or writes. The Rust state is loaded from the first, the call replayed, and
//! the whole state and every output buffer compared with the second; a mismatch names the record
//! and the state fields that differ, in the order of the reference's struct. The records are
//! streamed (one is 285 kB of text), never held.

use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, Command, Stdio};

use siphon_rtp_codec::evs::cnst::IND_CORE_SWITCHING_AUDIO_DELAY;
use siphon_rtp_codec::evs::enc::acelp_core_enc::{acelp_core_enc, AcelpCoreInput, AcelpCoreOutput};
use siphon_rtp_codec::evs::enc::acelp_core_switch_enc::acelp_core_switch_enc;
use siphon_rtp_codec::evs::enc::acelp_core_switch_enc::bwe_switch::dotprod_satcont;
use siphon_rtp_codec::CodecError;

use crate::common::{corpus_sized, mismatch, oracle_binary, parse_line, Case};
use crate::enc_acelp_modes::{
    check_state, context, higher_rates, is_configuration_table, par_map, phase_a, state_before,
    Tally,
};
use crate::evs_enc_cases::{all_cases, required, vectors_dir, EncCase};

/// `M`: the history in front of the input the reference's pointer points into.
const INPUT_HISTORY: usize = 16;

/// The records of one capture run, parsed as they arrive.
struct Records {
    child: Child,
    lines: std::io::Lines<BufReader<std::process::ChildStdout>>,
}

impl Iterator for Records {
    type Item = Case;

    fn next(&mut self) -> Option<Case> {
        let line = self.lines.next()?.expect("ASCII record");
        Some(parse_line(&line))
    }
}

impl Drop for Records {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Run the capture for `case` and stream every `stride`-th call of `function` (`core` or
/// `switch`), at most `max` of them.
fn stream(
    binary: &Path,
    root: &Path,
    function: &str,
    stride: u32,
    max: u32,
    case: &EncCase,
) -> Records {
    let mut args = case.args.clone();
    *args.last_mut().expect("output argument") = "/dev/null".to_owned();
    let mut child = Command::new(binary)
        .current_dir(root)
        .args(["run", function, &stride.to_string(), &max.to_string()])
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("run fn_enc_acelp_core_capture");
    let lines = BufReader::new(child.stdout.take().expect("piped stdout")).lines();
    Records { child, lines }
}

struct Setup {
    binary: std::path::PathBuf,
    root: std::path::PathBuf,
    cases: Vec<EncCase>,
}

fn setup() -> Option<Setup> {
    let binary = oracle_binary("enc_acelp_core_capture")?;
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

/// The first input of every rate or bandwidth switching command line without DTX, AMR-WB IO,
/// channel-aware or SC-VBR options (the sequences with the ACELP -> HQ and 12.8 kHz <-> 16 kHz
/// switches).
/// The MODE1 DTX vectors whose ACELP core codes the comfort noise or updates the CNG parameters:
/// the LP-CNG at 7.2 and 13.2 kbit/s, the FD-CNG at 8 kbit/s, and the 16 kHz core of 32 and 64
/// kbit/s (every input bandwidth).
fn dtx_cases(cases: &[EncCase]) -> Vec<&EncCase> {
    cases
        .iter()
        .filter(|case| {
            let config = &case.config;
            config.opt_dtx_on
                && !config.opt_amr_wb
                && !config.opt_rf_on
                && !config.opt_sc_vbr
                && config.rate_schedule.is_none()
                && config.bandwidth_schedule.is_none()
                && case.input.ends_with("c.INP")
                && matches!(config.total_brate, 7200 | 8000 | 13200 | 32000 | 64000)
                && matches!(config.input_fs, 8000 | 16000 | 32000 | 48000)
        })
        .collect()
}

fn switching_cases(cases: &[EncCase]) -> Vec<&EncCase> {
    let mut seen = std::collections::BTreeSet::new();
    cases
        .iter()
        .filter(|case| {
            let config = &case.config;
            (config.rate_schedule.is_some() || config.bandwidth_schedule.is_some())
                && !config.opt_amr_wb
                && !config.opt_dtx_on
                && !config.opt_rf_on
                && !config.opt_sc_vbr
                && config.rf_file.is_none()
                && case.input.ends_with("c.INP")
        })
        .filter(|case| seen.insert(case.args[..case.args.len() - 2].join(" ")))
        .collect()
}

/// Compare a buffer of the call with the reference's, naming the record.
fn check<T: PartialEq + std::fmt::Debug>(context: &str, name: &str, rust: &T, reference: &T) {
    assert!(
        rust == reference,
        "{context}: {name} differs\n  rust: {rust:?}\n  ref:  {reference:?}"
    );
}

/// The first index at which two buffers differ, for the message of a long buffer.
fn check_buffer<T: PartialEq + std::fmt::Debug + Copy>(
    context: &str,
    name: &str,
    rust: &[T],
    reference: &[T],
) {
    assert_eq!(rust.len(), reference.len(), "{context}: {name} length");
    if let Some(index) = rust.iter().zip(reference).position(|(a, b)| a != b) {
        panic!(
            "{context}: {name} differs at [{index}]: rust {:?} ref {:?}",
            &rust[index..(index + 8).min(rust.len())],
            &reference[index..(index + 8).min(reference.len())]
        );
    }
}

/// Counters over the records of a run: what the records covered.
const CALLS: usize = 0;
const UNVOICED: usize = 1;
const VOICED: usize = 2;
const GENERIC: usize = 3;
const TRANSITION: usize = 4;
const INACTIVE: usize = 5;
const AUDIO: usize = 6;
const L_FRAME_16K: usize = 7;
const RATE_SWITCH: usize = 8;
const FROM_HQ: usize = 9;
const BANDWIDTH_RESET: usize = 10;
const BELOW_8K: usize = 11;
const ABOVE_8K: usize = 12;
const BWE_SWITCH: usize = 13;
const SWITCH_16K: usize = 14;
const REFUSED_NELP: usize = 15;
const REFUSED_PPP: usize = 16;
const SID_FRAMES: usize = 17;
const NO_DATA_FRAMES: usize = 18;

/// Replay the calls of `core` for `case`; with `allow_refusal` a call the port refuses as
/// unsupported (NELP and PPP frames) must leave the state
/// as it was.
fn replay_core(setup: &Setup, case: &EncCase, stride: u32, max: u32, allow_refusal: bool) -> Tally {
    let mut tally = Tally::default();
    for (index, record) in stream(&setup.binary, &setup.root, "core", stride, max, case).enumerate()
    {
        let context = context(case, index);
        assert_eq!(record.i16("mem_is_lpdmem"), 1, "{context}: LPDmem");
        let mut st = state_before(case, &record);
        let coder_type = record.i16("coder_type");
        let l_frame = usize::try_from(record.i16("l_frame")).expect("frame length");
        let subframes = l_frame / 64;
        let inp = record.i16s("inp");
        let pitch = record.i16s("pitch");
        let voicing = record.i16s("voicing");
        let eps_p_h = record.i16s("epsp_h");
        let eps_p_l = record.i16s("epsp_l");
        let mut a = record.i16s("a");
        let mut aw = record.i16s("aw");
        let mut lsp_new = record.i16s("lsp_new");
        let mut lsp_mid = record.i16s("lsp_mid");
        let input = AcelpCoreInput {
            inp: &inp,
            inp_at: INPUT_HISTORY,
            vad_flag: record.i16("vad_flag"),
            pitch: &pitch,
            voicing: &voicing,
            eps_p_h: &eps_p_h,
            eps_p_l: &eps_p_l,
            coder_type,
            sharp_flag: record.i16("sharp"),
            vad_hover_flag: record.i16("vad_hover"),
            gsc_attack_flag: record.i16("attack"),
            q_new: record.i16("q_new"),
            shift: record.i16("shift"),
        };
        let mut bwe_exc_extended = vec![0i32; 640 + 12];
        let mut voice_factors = [0i16; 5];
        let mut old_syn_12k8_16k = [0i16; 320];
        let mut pitch_buf = [0i16; 5];
        let sc_vbr = st.opt_sc_vbr != 0;
        let (last_l_frame, last_core, last_bwidth, bwidth, ini_frame) = (
            st.last_l_frame,
            st.last_core,
            st.last_bwidth,
            st.bwidth,
            st.ini_frame,
        );
        let core_brate = st.core_brate;
        let mut unbits = record.i16("unbits");
        let result = acelp_core_enc(
            &mut st,
            &input,
            &mut a,
            &mut aw,
            &mut lsp_new,
            &mut lsp_mid,
            &mut AcelpCoreOutput {
                bwe_exc_extended: &mut bwe_exc_extended,
                voice_factors: &mut voice_factors,
                old_syn_12k8_16k: &mut old_syn_12k8_16k,
                pitch_buf: &mut pitch_buf,
                unbits: &mut unbits,
            },
        );
        match result {
            Ok(()) => {}
            Err(CodecError::Unsupported(what)) if allow_refusal => {
                let touched: Vec<_> =
                    crate::enc_state_dump::differences(&mut st, &record.inputs, "in.")
                        .into_iter()
                        .filter(|(key, _)| !is_configuration_table(&key.replacen("in.", "st.", 1)))
                        .collect();
                assert!(
                    touched.is_empty(),
                    "{context}: refused ({what}) after changing {:?}",
                    touched
                        .iter()
                        .map(|(key, _)| key)
                        .take(10)
                        .collect::<Vec<_>>()
                );
                tally.add(CALLS, 1);
                tally.add(REFUSED_NELP, usize::from(what.contains("NELP")));
                tally.add(REFUSED_PPP, usize::from(what.contains("PPP")));
                assert!(
                    what.contains("NELP") || what.contains("PPP"),
                    "{context}: unexpected refusal: {what}"
                );
                continue;
            }
            Err(CodecError::Unsupported(what)) => {
                panic!("{context}: refused as unsupported: {what}")
            }
            Err(error) => panic!("{context}: {error}"),
        }
        check_buffer(&context, "a", &a, &record.out_i16s("a"));
        check_buffer(&context, "aw", &aw, &record.out_i16s("aw"));
        check_buffer(&context, "lsp_new", &lsp_new, &record.out_i16s("lsp_new"));
        check_buffer(&context, "lsp_mid", &lsp_mid, &record.out_i16s("lsp_mid"));
        if !sc_vbr {
            check_buffer(
                &context,
                "bwe_exc_extended",
                &bwe_exc_extended[..640],
                &record.out_i32s("bwe_exc_extended"),
            );
        }
        check_buffer(
            &context,
            "voice_factors",
            &voice_factors[..subframes],
            &record.out_i16s("voice_factors"),
        );
        check_buffer(
            &context,
            "old_syn_12k8_16k",
            &old_syn_12k8_16k[..l_frame],
            &record.out_i16s("old_syn_12k8_16k"),
        );
        check_buffer(
            &context,
            "pitch_buf",
            &pitch_buf[..subframes],
            &record.out_i16s("pitch_buf"),
        );
        // the reference's `unbits` is only written by the coders above 24.4 kbit/s
        check(&context, "unbits", &unbits, &record.out_i16("unbits"));
        check_state(&mut st, &record, &context);

        tally.add(CALLS, 1);
        tally.add(UNVOICED, usize::from(coder_type == 1));
        tally.add(VOICED, usize::from(coder_type == 2));
        tally.add(GENERIC, usize::from(coder_type == 3));
        tally.add(TRANSITION, usize::from(coder_type == 4));
        tally.add(INACTIVE, usize::from(coder_type == 0));
        tally.add(AUDIO, usize::from(coder_type == 5));
        tally.add(L_FRAME_16K, usize::from(l_frame == 320));
        tally.add(
            RATE_SWITCH,
            usize::from(last_l_frame as usize != l_frame && last_core != 3),
        );
        tally.add(FROM_HQ, usize::from(last_core == 3));
        tally.add(
            BANDWIDTH_RESET,
            usize::from(last_bwidth == 0 && bwidth != 0 && ini_frame != 0),
        );
        tally.add(SID_FRAMES, usize::from(core_brate == 2400));
        tally.add(NO_DATA_FRAMES, usize::from(core_brate == 0));
        tally.add(BELOW_8K, usize::from(core_brate <= 8000));
        tally.add(ABOVE_8K, usize::from(core_brate > 8000));
    }
    eprintln!(
        "  {:?}: {} calls, {} at 16 kHz, {} rate switches, {} refused",
        &case.args[..case.args.len() - 2],
        tally.0.get(CALLS).copied().unwrap_or(0),
        tally.0.get(L_FRAME_16K).copied().unwrap_or(0),
        tally.0.get(RATE_SWITCH).copied().unwrap_or(0),
        tally.0.get(REFUSED_NELP).copied().unwrap_or(0)
            + tally.0.get(REFUSED_PPP).copied().unwrap_or(0)
    );
    tally
}

fn replay_switch(setup: &Setup, case: &EncCase, stride: u32, max: u32) -> Tally {
    let mut tally = Tally::default();
    for (index, record) in
        stream(&setup.binary, &setup.root, "switch", stride, max, case).enumerate()
    {
        let context = context(case, index);
        assert_eq!(record.i16("mem_is_lpdmem"), 1, "{context}: LPDmem");
        let mut st = state_before(case, &record);
        let inp12k8 = record.i16s("inp12k8");
        let inp16k = record.i16s("inp16k");
        let a = record.i16s("a");
        acelp_core_switch_enc(
            &mut st,
            &inp12k8,
            INPUT_HISTORY,
            &inp16k,
            INPUT_HISTORY,
            &record.i16s("t_op"),
            &record.i16s("voicing"),
            &a,
            record.i16("shift"),
            record.i16("q_new"),
        );
        check_state(&mut st, &record, &context);
        tally.add(CALLS, 1);
        tally.add(
            BWE_SWITCH,
            usize::from(st.ind_list[IND_CORE_SWITCHING_AUDIO_DELAY as usize].nb_bits != -1),
        );
        tally.add(SWITCH_16K, usize::from(record.i16("l_frame") == 320));
    }
    tally
}

#[test]
fn acelp_core_enc_matches_the_reference_on_every_call_of_the_phase_a_vectors() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = phase_a(&setup.cases);
    assert_eq!(
        cases.len(),
        12,
        "the twelve 7.2 and 8.0 kbit/s NB and WB vectors"
    );
    let total = Tally::sum(par_map(&cases, |case| {
        replay_core(&setup, case, 1, u32::MAX, false)
    }));
    eprintln!(
        "acelp_core_enc: {} calls, {} unvoiced, {} voiced, {} generic, {} transition, {} inactive, \
         {} audio, {} at 16 kHz, {} at 8 kbit/s or less, {} above",
        total[CALLS], total[UNVOICED], total[VOICED], total[GENERIC], total[TRANSITION],
        total[INACTIVE], total[AUDIO], total[L_FRAME_16K], total[BELOW_8K], total[ABOVE_8K]
    );
    assert!(total[CALLS] > 10_000, "{total:?}");
    for (name, count) in [
        ("unvoiced", UNVOICED),
        ("voiced", VOICED),
        ("generic", GENERIC),
        ("transition", TRANSITION),
        ("inactive", INACTIVE),
        ("audio", AUDIO),
        ("8 kbit/s or less", BELOW_8K),
    ] {
        assert!(total[count] > 100, "{name}: {total:?}");
    }
}

#[test]
fn acelp_core_enc_matches_the_reference_at_the_higher_acelp_rates() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = higher_rates(&setup.cases);
    assert!(cases.iter().any(|case| case.config.total_brate > 24400));
    let total = Tally::sum(par_map(&cases, |case| {
        replay_core(&setup, case, 5, 200, false)
    }));
    eprintln!(
        "acelp_core_enc (higher rates): {} calls, {} generic, {} voiced, {} audio, {} inactive",
        total[CALLS], total[GENERIC], total[VOICED], total[AUDIO], total[INACTIVE]
    );
    assert!(total[CALLS] > 100, "{total:?}");
    assert!(total[ABOVE_8K] == total[CALLS], "{total:?}");
}

#[test]
fn acelp_core_enc_matches_the_reference_on_the_comfort_noise_frames_and_the_dtx_updates() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = dtx_cases(&setup.cases);
    assert!(cases.len() >= 10, "{} DTX vectors", cases.len());
    let total = Tally::sum(par_map(&cases, |case| {
        replay_core(&setup, case, 1, 400, false)
    }));
    eprintln!(
        "acelp_core_enc (DTX): {} calls, {} SID frames, {} no-data frames, {} active",
        total[CALLS],
        total[SID_FRAMES],
        total[NO_DATA_FRAMES],
        total[ABOVE_8K] + total[BELOW_8K] - total[SID_FRAMES] - total[NO_DATA_FRAMES]
    );
    assert!(total[SID_FRAMES] > 5, "SID frames: {total:?}");
    assert!(total[NO_DATA_FRAMES] > 20, "no-data frames: {total:?}");
}

#[test]
fn acelp_core_enc_matches_the_reference_across_rate_and_bandwidth_switching() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = switching_cases(&setup.cases);
    assert!(cases.len() >= 6, "{} switching vectors", cases.len());
    let total = Tally::sum(par_map(&cases, |case| {
        replay_core(&setup, case, 2, 150, true)
    }));
    eprintln!(
        "acelp_core_enc (switching): {} calls, {} rate switches, {} after HQ, {} refused as NELP, \
         {} as PPP",
        total[CALLS], total[RATE_SWITCH], total[FROM_HQ], total[REFUSED_NELP], total[REFUSED_PPP]
    );
    assert!(total[CALLS] > 200, "{total:?}");
    assert!(total[RATE_SWITCH] > 0, "12.8 kHz <-> 16 kHz: {total:?}");
    assert!(total[FROM_HQ] > 0, "HQ -> ACELP: {total:?}");
}

#[test]
fn acelp_core_switch_enc_matches_the_reference_on_every_switching_frame() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = switching_cases(&setup.cases);
    let total = Tally::sum(par_map(&cases, |case| replay_switch(&setup, case, 1, 100)));
    eprintln!(
        "acelp_core_switch_enc: {} calls, {} with the BWE switching coder, {} at 16 kHz",
        total[CALLS], total[BWE_SWITCH], total[SWITCH_16K]
    );
    assert!(total[CALLS] > 20, "{total:?}");
    assert!(total[BWE_SWITCH] > 0, "bwe_switch_enc: {total:?}");
}

/// `dotprod_satcont`, static in the reference, on signals up to full scale: the conformance
/// sequences' speech is too quiet to saturate its accumulation, so the 2-bit rescaling loop (the
/// reference's `WHILE(Overflow != 0)`) is driven here.
#[test]
fn dotprod_satcont_matches_the_reference_including_the_overflow_rescaling() {
    let Some(cases) = corpus_sized("enc_acelp_core_switch", "dotprod_satcont", 20_000) else {
        return;
    };
    let mut rescaled = 0;
    for case in &cases {
        let mut qo = 0i16;
        let energy = dotprod_satcont(
            &case.i16s("x"),
            &case.i16s("y"),
            case.i16("qx"),
            case.i16("qy"),
            &mut qo,
            case.i16("len"),
            case.i16("delta"),
        );
        if let Some(message) = mismatch(case, "ener", &energy, &case.out_i16("ener")) {
            panic!("{message}");
        }
        if let Some(message) = mismatch(case, "qo", &qo, &case.out_i16("qo")) {
            panic!("{message}");
        }
        // does the plain accumulation saturate (so the reference rescales)?
        let (x, y) = (case.i16s("x"), case.i16s("y"));
        let mut sum = 0i64;
        let mut saturates = false;
        for index in (0..x.len()).step_by(case.i16("delta") as usize) {
            sum += i64::from(x[index]) * i64::from(y[index]);
            saturates |= i32::try_from(sum).is_err();
        }
        rescaled += usize::from(saturates);
    }
    assert!(
        rescaled > 1000,
        "{rescaled} of {} cases rescale",
        cases.len()
    );
}
