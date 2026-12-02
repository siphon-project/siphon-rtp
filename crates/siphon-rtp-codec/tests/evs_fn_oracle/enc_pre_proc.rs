//! `pre_proc_fx` in lockstep with the reference encoder on the twelve EVS 7.2 / 8.0 kbit/s vectors
//! (NB 8 kHz and WB 16 kHz input, no DTX).
//!
//! Three views of the same run of the unchanged reference encoder: `fn_enc_lockstep` dumps the
//! whole encoder state entering `pre_proc_fx` (stage 4) and after it (stage 1), and
//! `fn_enc_pre_proc_capture` prints the call's results (the caller's buffers and decisions). Each
//! frame, the Rust state is loaded from the entering dump, `pre_proc` runs on it, and the whole
//! state and every result are compared with the reference's: a mismatch names the frame and the
//! first diverging state field (in the reference's struct order), then the diverging results.
//!
//! `SIPHON_RTP_PRE_PROC_FRAMES=<n>` sets the frames per vector (default 300) and
//! `SIPHON_RTP_PRE_PROC_FILTER=<text>` restricts the vectors to those whose reference name
//! contains it; `SIPHON_RTP_PRE_PROC_CASES=<text>` runs every case of the 818 whose reference name
//! contains it instead of the twelve (a configuration whose frames reach an unported branch fails
//! with that branch's `Unsupported`).

use std::io::{BufRead, BufReader};
use std::process::{Child, Command, Stdio};

use siphon_rtp_codec::evs::cnst::{L_FRAME16K, L_INP_MEM};
use siphon_rtp_codec::evs::enc::init_enc::init_encoder;
use siphon_rtp_codec::evs::enc::pre_proc::{pre_proc, PreProcFrame};
use siphon_rtp_codec::evs::enc::state::EncoderState;

use crate::common::{oracle_binary, parse_line, Case};
use crate::enc_state_dump;
use crate::evs_enc_cases::{all_cases, required, vectors_dir, EncCase};
use crate::lockstep::{self, ENTER_PRE_PROC, PRE_PROC};

/// The reference bitstreams of the twelve vectors of the EVS 7.2 / 8.0 phase.
const VECTORS: [&str; 12] = [
    "nb/stv8c_7200_8kHz",
    "nb/stv8c_8000_8kHz",
    "nb/stv8n1_7200_8kHz",
    "nb/stv8n1_8000_8kHz",
    "nb/stv8n2_7200_8kHz",
    "nb/stv8n2_8000_8kHz",
    "wb/stv16c_7200_16kHz",
    "wb/stv16c_8000_16kHz",
    "wb/stv16n1_7200_16kHz",
    "wb/stv16n1_8000_16kHz",
    "wb/stv16n2_7200_16kHz",
    "wb/stv16n2_8000_16kHz",
];

/// The capture driver, killed when dropped.
struct Capture {
    child: Child,
    lines: std::io::Lines<BufReader<std::process::ChildStdout>>,
}

impl Drop for Capture {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn capture(case: &EncCase, root: &std::path::Path, frames: usize) -> Option<Capture> {
    let binary = oracle_binary("enc_pre_proc_capture")?;
    let mut args = case.args.clone();
    *args.last_mut().expect("output argument") = "/dev/null".to_owned();
    let mut child = Command::new(binary)
        .current_dir(root)
        .args(["run", &frames.to_string()])
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("run fn_enc_pre_proc_capture");
    let lines = BufReader::new(child.stdout.take().expect("piped stdout")).lines();
    Some(Capture { child, lines })
}

/// The reference's result `name` (outputs side of the capture line).
fn reference(call: &Case, name: &str) -> Vec<i64> {
    call.outputs
        .get(name)
        .unwrap_or_else(|| panic!("no {name} in {}", call.line))
        .clone()
}

fn widen<T: Copy + Into<i64>>(values: &[T]) -> Vec<i64> {
    values.iter().map(|&value| value.into()).collect()
}

/// Every result of `pre_proc` against the capture of the reference, as the names that differ.
fn result_mismatches(
    frame: &PreProcFrame,
    call: &Case,
    input_fs: i32,
    cldfb_shape: (usize, usize),
) -> Vec<String> {
    let mut bad = Vec::new();
    let input_frame = reference_input_frame(call);
    // the scratch buffers hold what pre_proc_fx writes: all of the 12.8 kHz buffer; of the 16 kHz
    // one the old samples and the resampled frame (a narrow-band frame is not resampled)
    let wrote_16k = L_INP_MEM as usize
        + if input_fs > 8000 {
            L_FRAME16K as usize
        } else {
            input_frame
        };
    let new_16k = wrote_16k - L_INP_MEM as usize;
    check(&mut bad, call, "old_inp_12k8", widen(&frame.old_inp_12k8));
    let expected_16k = reference(call, "old_inp_16k");
    if frame.old_inp_16k[..wrote_16k]
        != expected_16k.iter().map(|&v| v as i16).collect::<Vec<_>>()[..wrote_16k]
    {
        bad.push("old_inp_16k differs in the written part".to_owned());
    }
    let expected_resampled = reference(call, "new_inp_resamp16k");
    if widen(&frame.new_inp_resamp16k[..new_16k]) != expected_resampled[..new_16k] {
        bad.push("new_inp_resamp16k differs in the written part".to_owned());
    }
    check(&mut bad, call, "inp_16k", vec![i64::from(frame.inp_is_16k)]);
    check(&mut bad, call, "inp_at", vec![frame.inp_at as i64]);
    check(
        &mut bad,
        call,
        "sp_aud_decision1",
        vec![i64::from(frame.sp_aud_decision1)],
    );
    check(
        &mut bad,
        call,
        "sp_aud_decision2",
        vec![i64::from(frame.sp_aud_decision2)],
    );
    check(&mut bad, call, "fr_bands", widen(&frame.fr_bands));
    check(&mut bad, call, "vad_flag", vec![i64::from(frame.vad_flag)]);
    check(
        &mut bad,
        call,
        "local_vad",
        vec![i64::from(frame.local_vad)],
    );
    check(&mut bad, call, "etot", vec![i64::from(frame.etot)]);
    check(&mut bad, call, "ener", vec![i64::from(frame.ener)]);
    check(&mut bad, call, "pitch", widen(&frame.pitch));
    check(&mut bad, call, "voicing", widen(&frame.voicing));
    check(&mut bad, call, "a", widen(&frame.a));
    check(&mut bad, call, "aw", widen(&frame.aw));
    check(&mut bad, call, "eps_p_h", widen(&frame.eps_p_h));
    check(&mut bad, call, "eps_p_l", widen(&frame.eps_p_l));
    check(&mut bad, call, "eps_p", widen(&frame.eps_p));
    check(&mut bad, call, "lsp_new", widen(&frame.lsp_new));
    check(&mut bad, call, "lsp_mid", widen(&frame.lsp_mid));
    check(
        &mut bad,
        call,
        "coder_type",
        vec![i64::from(frame.coder_type)],
    );
    check(
        &mut bad,
        call,
        "sharp_flag",
        vec![i64::from(frame.sharp_flag)],
    );
    check(
        &mut bad,
        call,
        "vad_hover_flag",
        vec![i64::from(frame.vad_hover_flag)],
    );
    check(
        &mut bad,
        call,
        "attack_flag",
        vec![i64::from(frame.attack_flag)],
    );
    check(
        &mut bad,
        call,
        "voicing_flag",
        vec![i64::from(frame.voicing_flag)],
    );
    // the analysis writes the slots and channels of the filter bank (the rest of the buffers
    // is the caller's uninitialised stack)
    let (no_col, no_channels) = cldfb_shape;
    for index in 0..no_col {
        let real = &frame.real_buffer[index];
        let imag = &frame.imag_buffer[index];
        let (real_name, imag_name) = (format!("real{index}"), format!("imag{index}"));
        let (expected_real, expected_imag) =
            (reference(call, &real_name), reference(call, &imag_name));
        if widen(&real[..no_channels]) != expected_real[..no_channels] {
            bad.push(format!("{real_name} differs"));
        }
        if widen(&imag[..no_channels]) != expected_imag[..no_channels] {
            bad.push(format!("{imag_name} differs"));
        }
    }
    check(
        &mut bad,
        call,
        "lb_scale",
        vec![i64::from(frame.cldfb_scale.lb_scale)],
    );
    check(
        &mut bad,
        call,
        "lb_scale16",
        vec![i64::from(frame.cldfb_scale.lb_scale16)],
    );
    check(
        &mut bad,
        call,
        "hb_scale",
        vec![i64::from(frame.cldfb_scale.hb_scale)],
    );
    check(
        &mut bad,
        call,
        "hq_core_type",
        vec![i64::from(frame.hq_core_type)],
    );
    check(&mut bad, call, "q_new", vec![i64::from(frame.q_new)]);
    check(&mut bad, call, "shift_out", vec![i64::from(frame.shift)]);
    check(&mut bad, call, "q_r", widen(&frame.q_r));
    bad
}

/// Record in `bad` the first element where the Rust result `rust` differs from the reference's.
fn check(bad: &mut Vec<String>, call: &Case, name: &str, rust: Vec<i64>) {
    let expected = reference(call, name);
    if rust != expected {
        let at = rust
            .iter()
            .zip(&expected)
            .position(|(a, b)| a != b)
            .unwrap_or(0);
        bad.push(format!(
            "{name}[{at}]: rust {:?} reference {:?}",
            rust.get(at),
            expected.get(at)
        ));
    }
}

fn reference_input_frame(call: &Case) -> usize {
    call.inputs["input_frame"][0] as usize
}

/// Run one vector for `frame_count` frames; the frames compared, or a description of the first
/// failure.
fn lockstep_vector(
    root: &std::path::Path,
    case: &EncCase,
    frame_count: usize,
) -> Result<Option<usize>, String> {
    let stages = format!("{ENTER_PRE_PROC}{PRE_PROC}");
    let Some(mut run) = lockstep::run(case, root, &stages, frame_count) else {
        return Ok(None);
    };
    let Some(mut calls) = capture(case, root, frame_count) else {
        return Ok(None);
    };
    let mut st = Box::new(EncoderState::zeroed());
    case.config.apply(&mut st);
    let _ = init_encoder(&mut st);
    let mut checked = 0;
    while let Some(entering) = run.next() {
        let after = run.next().ok_or("the dump after pre_proc_fx is missing")?;
        let line = calls
            .lines
            .next()
            .ok_or("the capture of pre_proc_fx is missing")?
            .map_err(|error| error.to_string())?;
        let call = parse_line(&line);
        let number = entering.frame;
        if (entering.stage, after.stage) != (ENTER_PRE_PROC, PRE_PROC)
            || after.frame != number
            || call.inputs["frame"][0] != number
        {
            return Err(format!("frame {number}: the three runs are out of step"));
        }

        enc_state_dump::load(&mut st, &entering.fields, "st.");
        let mut frame = Box::new(PreProcFrame::zeroed());
        frame.shift = call.inputs["shift"][0] as i16;
        pre_proc(&mut st, &mut frame).map_err(|error| format!("frame {number}: {error}"))?;

        let bank = st
            .cldfb_ana_fx
            .as_ref()
            .ok_or("no CLDFB analysis filter bank")?;
        let shape = (bank.no_col as usize, bank.no_channels as usize);
        let results = result_mismatches(&frame, &call, st.input_fs, shape);
        let divergence = lockstep::first_divergence(&mut st, &after);
        if divergence.is_some() || !results.is_empty() {
            let fields = enc_state_dump::differences(&mut st, &after.fields, "st.");
            let names: Vec<&str> = fields.iter().map(|(name, _)| name.as_str()).collect();
            return Err(format!(
                "frame {number}: first state divergence {}; {} state fields differ {:?}; results {:?}",
                divergence.map_or_else(|| "none".to_owned(), |d| d.description),
                names.len(),
                &names[..names.len().min(30)],
                results
            ));
        }
        checked += 1;
    }
    Ok(Some(checked))
}

#[test]
fn pre_proc_follows_the_reference_frame_by_frame_on_the_7_2_and_8_0_vectors() {
    let Some(root) = vectors_dir() else {
        assert!(
            !required(),
            "SIPHON_RTP_REQUIRE_VECTORS=1 but the test sequences are missing"
        );
        return;
    };
    let cases = all_cases(&root).expect("the 818 encoder cases parse");
    let frame_count: usize = std::env::var("SIPHON_RTP_PRE_PROC_FRAMES")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(300);
    let filter = std::env::var("SIPHON_RTP_PRE_PROC_FILTER").ok();
    let mut failures = Vec::new();
    let mut vectors = 0;
    let mut frames = 0;
    let selected: Vec<(String, &EncCase)> = match std::env::var("SIPHON_RTP_PRE_PROC_CASES") {
        Ok(text) => cases
            .iter()
            .filter(|case| case.reference.contains(&text))
            .map(|case| (case.reference.clone(), case))
            .collect(),
        Err(_) => VECTORS
            .iter()
            .map(|name| {
                let case = cases
                    .iter()
                    .find(|case| case.reference.contains(name))
                    .unwrap_or_else(|| panic!("no case for {name}"));
                ((*name).to_owned(), case)
            })
            .collect(),
    };
    for (name, case) in selected {
        if filter
            .as_ref()
            .is_some_and(|text| !name.contains(text.as_str()))
        {
            continue;
        }
        match lockstep_vector(&root, case, frame_count) {
            Ok(Some(count)) => {
                vectors += 1;
                frames += count;
            }
            Ok(None) => return,
            Err(failure) => failures.push(format!("{name}: {failure}")),
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
    assert!(
        filter.is_some()
            || std::env::var_os("SIPHON_RTP_PRE_PROC_CASES").is_some()
            || (vectors == 12 && frames > 12 * 100),
        "{vectors} vectors, {frames} frames"
    );
}
