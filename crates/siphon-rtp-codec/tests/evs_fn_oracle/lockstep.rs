//! Lockstep comparison of a Rust encoder state against the reference encoder, frame by frame.
//!
//! `fn_enc_lockstep` runs the reference encoder (`lib_enc/encoder.c`, unchanged) over a vector and
//! prints the whole `Encoder_State_fx` at chosen stages of every frame (`reference/evs/oracle/fn/
//! enc_lockstep.c`). [`run`] starts it and yields each dump as it arrives; [`first_divergence`]
//! compares a Rust state against a dump and names the first field, in the order of the reference's
//! struct, that differs. A port under development is stepped along the dumps (stage by stage,
//! frame by frame) and the first divergence it reports is the function to look at.

#![allow(dead_code)]

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::{Child, ChildStdout, Command, Stdio};

use siphon_rtp_codec::evs::enc::state::EncoderState;

use crate::common::{oracle_binary, parse_line};
use crate::enc_state_dump;
use crate::evs_enc_cases::EncCase;

/// After `init_encoder_fx` (frame -1).
pub const INIT: i64 = 0;
/// After `pre_proc_fx`.
pub const PRE_PROC: i64 = 1;
/// After the core encoding (`acelp_core_enc_fx`, `hq_core_enc_fx`, `enc_acelp_tcx_main`, or
/// `encod_amr_wb_fx` in AMR-WB IO mode).
pub const CORE: i64 = 2;
/// End of the frame, on entry to `write_indices_fx`: the list of indices still holds the frame.
pub const END: i64 = 3;
/// On entry to `pre_proc_fx`: the frame's input copied and high-pass filtered.
pub const ENTER_PRE_PROC: i64 = 4;

/// One dump of the reference state.
#[derive(Debug, Clone)]
pub struct Dump {
    pub stage: i64,
    pub frame: i64,
    /// Every field as `st.<C path>`.
    pub fields: BTreeMap<String, Vec<i64>>,
}

/// A running reference encoder; iterate it for its dumps in order.
pub struct Run {
    child: Child,
    lines: std::io::Lines<BufReader<ChildStdout>>,
}

impl Iterator for Run {
    type Item = Dump;

    fn next(&mut self) -> Option<Dump> {
        let line = self.lines.next()?.expect("ASCII dump line");
        let case = parse_line(&line);
        Some(Dump {
            stage: case.inputs["stage"][0],
            frame: case.inputs["frame"][0],
            fields: case.outputs,
        })
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Start the reference encoder on `case` (a command line the reference accepts, run from the test
/// sequences' directory `root`), dumping at `stages` (digits, as the constants above) for the first
/// `max_frames` frames. `None` when the driver is not built and vectors are not required.
pub fn run(case: &EncCase, root: &Path, stages: &str, max_frames: usize) -> Option<Run> {
    let binary = oracle_binary("enc_lockstep")?;
    let mut args = case.args.clone();
    // the output bitstream is not needed
    *args.last_mut().expect("output argument") = "/dev/null".to_owned();
    let mut child = Command::new(binary)
        .current_dir(root)
        .args(["run", stages, &max_frames.to_string()])
        .args(&args)
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("run fn_enc_lockstep");
    let lines = BufReader::new(child.stdout.take().expect("piped stdout")).lines();
    Some(Run { child, lines })
}

/// The first field that differs between `st` and the reference's `dump`.
#[derive(Debug, Clone)]
pub struct Divergence {
    pub stage: i64,
    pub frame: i64,
    /// The reference's path of the field, e.g. `st.old_pitch_fx`.
    pub field: String,
    pub description: String,
}

impl std::fmt::Display for Divergence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "frame {} stage {}: {}",
            self.frame, self.stage, self.description
        )
    }
}

/// Compare `st` with `dump`; `None` when every field of every struct the state reaches agrees.
pub fn first_divergence(st: &mut EncoderState, dump: &Dump) -> Option<Divergence> {
    enc_state_dump::differences(st, &dump.fields, "st.")
        .into_iter()
        .next()
        .map(|(field, description)| Divergence {
            stage: dump.stage,
            frame: dump.frame,
            field,
            description,
        })
}

/// Like [`first_divergence`], restricted to the listed C field names of the root struct (a test of
/// part of the state, such as the frame driver's configuration, before the rest is ported).
pub fn first_divergence_in(
    st: &mut EncoderState,
    dump: &Dump,
    fields: &[&str],
) -> Option<Divergence> {
    let wanted: std::collections::BTreeSet<String> =
        fields.iter().map(|f| format!("st.{f}")).collect();
    enc_state_dump::differences(st, &dump.fields, "st.")
        .into_iter()
        .find(|(field, _)| wanted.contains(field))
        .map(|(field, description)| Divergence {
            stage: dump.stage,
            frame: dump.frame,
            field,
            description,
        })
}
