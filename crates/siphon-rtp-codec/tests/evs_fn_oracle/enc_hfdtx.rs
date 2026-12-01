//! The AMR-WB IO / DTX encoder functions against the reference encoder running on the conformance
//! inputs: `hf_cod_fx`, `dtx_fx`, `CNG_enc_fx` and `CNG_reset_enc_fx`.
//!
//! `fn_enc_hfdtx_capture` runs the reference's own `encoder.c` over a case and records calls of
//! one function (link-time wraps), so every input is what the encoder really produces: the
//! arguments of `hf_cod_fx`, and for the three that take the encoder state the whole state before
//! (`in.`) and after (`st.`) the call, compared field for field (`enc_state_dump.rs`). `CNG_enc_fx`
//! also calls the LSF quantiser, which this bundle does not port; the oracle records the state
//! right after that call (`q.`) and the Rust side replays it at the point where the reference
//! calls the quantiser, so everything of `CNG_enc_fx` around the call is proven on real data.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use siphon_rtp_codec::evs::enc::cng_enc::{cng_enc, CngLsfQuantiser};
use siphon_rtp_codec::evs::enc::dtx::dtx;
use siphon_rtp_codec::evs::enc::hf_cod_amrwb::hf_cod;
use siphon_rtp_codec::evs::enc::init_enc::init_encoder;
use siphon_rtp_codec::evs::enc::rst_enc::cng_reset_enc;
use siphon_rtp_codec::evs::enc::state::EncoderState;

use crate::common::{mismatch, oracle_binary, parse_line, Case};
use crate::enc_state_dump;
use crate::evs_enc_cases::{all_cases, required, vectors_dir, EncCase};

/// Run the capture oracle for `case`, keeping every `stride`-th call up to `max` records.
fn capture(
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
        .expect("run fn_enc_hfdtx_capture");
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

/// One case per distinct configuration (command line without the input and output), filtered.
fn distinct<'a>(cases: &'a [EncCase], keep: impl Fn(&EncCase) -> bool) -> Vec<&'a EncCase> {
    let mut seen = BTreeSet::new();
    cases
        .iter()
        .filter(|case| keep(case))
        .filter(|case| seen.insert(case.args[..case.args.len() - 2].join(" ")))
        .collect()
}

struct Setup {
    binary: PathBuf,
    root: PathBuf,
    cases: Vec<EncCase>,
}

fn setup() -> Option<Setup> {
    let binary = oracle_binary("enc_hfdtx_capture")?;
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

/// A state as the reference had it when the function was called.
fn state_before(case: &EncCase, record: &Case) -> Box<EncoderState> {
    let mut st = Box::new(EncoderState::zeroed());
    case.config.apply(&mut st);
    let _ = init_encoder(&mut st);
    enc_state_dump::load(&mut st, &record.inputs, "in.");
    st
}

/// Tables the state points at that `init_encoder` selects from the configuration at the start of
/// the run (the TCX window, the FD-CNG overlap windows). A run that switches rate or bandwidth has
/// moved on to other ones by the time of the call, and a pointer cannot be loaded; none of the
/// functions here assign them.
fn is_configuration_table(key: &str) -> bool {
    key.starts_with("st.tcx_cfg.tcx_mdct_window")
        || key.starts_with("st.hFdCngEnc_fx.hFdCngCom.olapWin")
}

/// [`enc_state_dump::check`] without the tables of [`is_configuration_table`].
fn check_state(st: &mut EncoderState, record: &Case, context: &str) {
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

fn context(case: &EncCase, index: usize) -> String {
    format!("{:?} record {index}", &case.args[..case.args.len() - 2])
}

fn check<T: PartialEq + std::fmt::Debug>(record: &Case, name: &str, rust: &T, reference: &T) {
    if let Some(message) = mismatch(record, name, rust, reference) {
        panic!("{message}");
    }
}

fn is_amr_wb_23850_or_switching(case: &EncCase) -> bool {
    case.config.opt_amr_wb
        && case.config.input_fs >= 16000
        && (case.config.total_brate == 23850 || case.config.rate_schedule.is_some())
}

#[test]
fn hf_cod_matches_the_reference_on_amr_wb_io_encoder_runs() {
    let Some(setup) = setup() else {
        return;
    };
    let mut records = 0;
    let mut hangover = 0;
    for case in distinct(&setup.cases, is_amr_wb_23850_or_switching) {
        for record in capture(&setup.binary, &setup.root, "hf_cod", 11, 24, case) {
            let mut synth = record.i16s("synth");
            let (mut seed, mut gain_alpha, mut hf_gain) =
                (record.i16("seed"), record.i16("gain_alpha"), 0);
            let (mut hp400, mut syn_hf) = (record.i16s("mem_hp400"), record.i16s("mem_syn_hf"));
            let (mut hf1, mut hf2) = (record.i16s("mem_hf1"), record.i16s("mem_hf2"));
            hf_cod(
                record.i32("core_brate"),
                &record.i16s("speech16k"),
                &record.i16s("aq"),
                &record.i16s("exc"),
                &mut synth,
                &mut seed,
                &mut hp400,
                &mut syn_hf,
                &mut hf1,
                &mut hf2,
                record.i16("hangover"),
                &mut gain_alpha,
                &mut hf_gain,
                record.i16("q_exc"),
                record.i16("q_syn"),
            );
            check(&record, "synth", &synth, &record.out_i16s("synth"));
            check(&record, "seed", &seed, &record.out_i16("seed"));
            check(&record, "mem_hp400", &hp400, &record.out_i16s("mem_hp400"));
            check(
                &record,
                "mem_syn_hf",
                &syn_hf,
                &record.out_i16s("mem_syn_hf"),
            );
            check(&record, "mem_hf1", &hf1, &record.out_i16s("mem_hf1"));
            check(&record, "mem_hf2", &hf2, &record.out_i16s("mem_hf2"));
            check(
                &record,
                "gain_alpha",
                &gain_alpha,
                &record.out_i16("gain_alpha"),
            );
            check(&record, "hf_gain", &hf_gain, &record.out_i16("hf_gain"));
            records += 1;
            hangover += usize::from(record.i16("hangover") >= 4);
        }
    }
    assert!(records > 50, "{records} hf_cod records");
    assert!(
        hangover > 0,
        "no record with the cross-fade hangover active"
    );
}

#[test]
fn dtx_matches_the_reference_on_the_whole_state() {
    let Some(setup) = setup() else {
        return;
    };
    let mut records = 0;
    let (mut amr_wb, mut vad_off, mut sid_chosen) = (0, 0, 0);
    for case in distinct(&setup.cases, |case| case.config.opt_dtx_on) {
        for (index, record) in capture(&setup.binary, &setup.root, "dtx", 4, 14, case)
            .iter()
            .enumerate()
        {
            let mut st = state_before(case, record);
            dtx(
                &mut st,
                record.i16("vad"),
                &record.i16s("speech"),
                record.i16("q_speech"),
            );
            check_state(&mut st, record, &context(case, index));
            records += 1;
            amr_wb += usize::from(case.config.opt_amr_wb);
            vad_off += usize::from(record.i16("vad") == 0);
            sid_chosen += usize::from(st.core_brate == 2400 || st.core_brate == 1750);
        }
    }
    assert!(records > 300, "{records} dtx records");
    assert!(
        amr_wb > 50 && vad_off > 50 && sid_chosen > 10,
        "{amr_wb} AMR-WB IO, {vad_off} inactive, {sid_chosen} SID"
    );
}

#[test]
fn cng_reset_enc_matches_the_reference_on_the_whole_state() {
    let Some(setup) = setup() else {
        return;
    };
    let mut records = 0;
    let (mut vbr, mut wide) = (0, 0);
    for case in distinct(&setup.cases, |case| case.config.opt_dtx_on) {
        for (index, record) in capture(&setup.binary, &setup.root, "cng_reset", 1, 4, case)
            .iter()
            .enumerate()
        {
            assert_eq!(record.i16("mem_is_lpdmem"), 1, "mem is not the state's own");
            let mut st = state_before(case, record);
            let mut pitch_buf = record.i16s("pitch_buf");
            let mut voice_factors = record.i16s("voice_factors");
            cng_reset_enc(
                &mut st,
                &mut pitch_buf,
                &mut voice_factors,
                record.i16("vbr_flag"),
            );
            check_state(&mut st, record, &context(case, index));
            check(
                record,
                "pitch_buf",
                &pitch_buf,
                &record.out_i16s("pitch_buf"),
            );
            check(
                record,
                "voice_factors",
                &voice_factors,
                &record.out_i16s("voice_factors"),
            );
            // the same reset with the SC-VBR flag, which the reference only passes from a coder
            // these runs do not use: the oracle ran it on the same state
            let mut st = state_before(case, record);
            let mut pitch_buf = record.i16s("pitch_buf");
            let mut voice_factors = record.i16s("voice_factors");
            vbr += usize::from(st.lp_dmem.mem_syn != [0; 16]);
            cng_reset_enc(&mut st, &mut pitch_buf, &mut voice_factors, 1);
            let differences = enc_state_dump::differences(&mut st, &record.inputs, "v.");
            let differences: Vec<_> = differences
                .into_iter()
                .filter(|(key, _)| !is_configuration_table(&key.replacen("v.", "st.", 1)))
                .collect();
            assert!(
                differences.is_empty(),
                "{}: {differences:?}",
                context(case, index)
            );
            check(
                record,
                "vbr_pitch_buf",
                &pitch_buf,
                &record.i16s("vbr_pitch_buf"),
            );
            check(
                record,
                "vbr_voice_factors",
                &voice_factors,
                &record.i16s("vbr_voice_factors"),
            );
            records += 1;
            wide += usize::from(st.l_frame == 320);
        }
    }
    assert!(records > 100, "{records} cng_reset records");
    assert!(
        vbr > 0 && wide > 0,
        "{vbr} VBR resets, {wide} 16 kHz-core resets"
    );
}

/// The LSF quantiser as the oracle recorded it: checks the arguments `CNG_enc_fx` passes, loads
/// the state the reference had right after the call and hands back the quantised vectors.
struct Replay<'a> {
    record: &'a Case,
    called: bool,
}

impl Replay<'_> {
    fn replay(
        &mut self,
        kind: i64,
        lsf_new: &mut [i16],
        lsp_new: &mut [i16],
        st: &mut EncoderState,
    ) {
        assert!(!self.called, "the quantiser was called twice");
        assert_eq!(self.record.inputs["quantiser"], [kind], "which quantiser");
        check(
            self.record,
            "qin_lsf",
            &lsf_new.to_vec(),
            &self.record.i16s("qin_lsf"),
        );
        check(
            self.record,
            "qin_lsp",
            &lsp_new.to_vec(),
            &self.record.i16s("qin_lsp"),
        );
        enc_state_dump::load(st, &self.record.inputs, "q.");
        lsf_new.copy_from_slice(&self.record.i16s("q_lsf"));
        lsp_new.copy_from_slice(&self.record.i16s("q_lsp"));
        self.called = true;
    }
}

impl CngLsfQuantiser for Replay<'_> {
    fn isf_enc_amr_wb(&mut self, st: &mut EncoderState, lsf_new: &mut [i16], lsp_new: &mut [i16]) {
        self.replay(1, lsf_new, lsp_new, st);
    }

    fn lsf_enc(
        &mut self,
        st: &mut EncoderState,
        l_frame: i16,
        lsf_new: &mut [i16],
        lsp_new: &mut [i16],
        q_new: i16,
    ) {
        check(
            self.record,
            "q_l_frame",
            &l_frame,
            &self.record.i16("q_l_frame"),
        );
        check(self.record, "q_q_new", &q_new, &self.record.i16("q_q_new"));
        // INACTIVE coder type, 100 frames and no mid-frame, A(z) or stability output
        assert_eq!(self.record.i16("q_coder_type"), 0);
        assert_eq!(self.record.i16("q_frames"), 100);
        assert_eq!(self.record.i16("q_null_mid_aq_stab"), 1);
        self.replay(2, lsf_new, lsp_new, st);
    }
}

#[test]
fn cng_enc_matches_the_reference_on_the_whole_state() {
    let Some(setup) = setup() else {
        return;
    };
    let mut records = 0;
    let (mut sid_amr_wb, mut sid_primary, mut no_data, mut wide, mut allow) = (0, 0, 0, 0, 0);
    for case in distinct(&setup.cases, |case| case.config.opt_dtx_on) {
        for (index, record) in capture(&setup.binary, &setup.root, "cng_enc", 3, 12, case)
            .iter()
            .enumerate()
        {
            assert_eq!(
                record.i16("exc_mem2_is_state"),
                1,
                "exc_mem2 is not the state's own"
            );
            let mut st = state_before(case, record);
            let l_frame = record.i16("l_frame");
            let mut aq = [0i16; 5 * 17];
            let (mut lsp_new, mut lsf_new) = (record.i16s("lsp_new"), record.i16s("lsf_new"));
            let (mut allow_cn_step, mut sid_bw) = (0, record.i16("sid_bw"));
            let mut q_env = record.i32s("q_env");
            let mut replay = Replay {
                record,
                called: false,
            };
            cng_enc(
                &mut st,
                &mut replay,
                l_frame,
                &mut aq,
                &record.i16s("speech"),
                16,
                record.i32("l_enr"),
                &mut lsp_new,
                &mut lsf_new,
                &mut allow_cn_step,
                record.i16("burst_ho_cnt"),
                record.i16("q_new"),
                &mut q_env,
                &mut sid_bw,
            );
            check_state(&mut st, record, &context(case, index));
            let used = (l_frame as usize >> 6) * 17;
            check(record, "aq", &aq[..used].to_vec(), &record.out_i16s("aq"));
            check(record, "lsp_new", &lsp_new, &record.out_i16s("lsp_new"));
            check(record, "lsf_new", &lsf_new, &record.out_i16s("lsf_new"));
            check(
                record,
                "allow_cn_step",
                &allow_cn_step,
                &record.out_i16("allow_cn_step"),
            );
            check(record, "q_env", &q_env, &record.out_i32s("q_env"));
            check(record, "sid_bw", &sid_bw, &record.out_i16("sid_bw"));
            check(
                record,
                "quantiser_called",
                &i16::from(replay.called),
                &record.out_i16("quantiser_called"),
            );
            records += 1;
            let sid = replay.called;
            sid_amr_wb += usize::from(sid && case.config.opt_amr_wb);
            sid_primary += usize::from(sid && !case.config.opt_amr_wb);
            no_data += usize::from(!sid);
            wide += usize::from(l_frame == 320);
            allow += usize::from(allow_cn_step != 0);
        }
    }
    assert!(records > 200, "{records} cng_enc records");
    assert!(
        sid_amr_wb > 20 && sid_primary > 20 && no_data > 20 && wide > 5,
        "{sid_amr_wb} AMR-WB IO SID, {sid_primary} primary SID, {no_data} no-data, {wide} 16 kHz"
    );
    eprintln!("cng_enc: {records} records, {allow} with allow_cn_step");
}
