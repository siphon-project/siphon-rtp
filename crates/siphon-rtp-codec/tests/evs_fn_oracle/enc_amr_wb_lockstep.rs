//! The AMR-WB IO encoder in lockstep with the reference: for each distinct configuration of the
//! AMR-WB IO sequences, the Rust encoder runs the frame loop of `encoder.c` and its whole state is
//! compared with the reference's at the end of every frame (the state on entry to
//! `write_indices_fx`, where the list of indices still holds the frame). A mismatch names the
//! first frame and the first state field, in the reference's order, that differs.
//!
//! `SIPHON_RTP_LOCKSTEP_FILTER=<text>` restricts the run to the sequences whose reference name
//! contains it and `SIPHON_RTP_LOCKSTEP_FRAMES=<n>` sets the number of frames.

use siphon_rtp_codec::evs::com::bitstream::write_indices;
use siphon_rtp_codec::evs::enc::amr_wb_enc::amr_wb_enc;
use siphon_rtp_codec::evs::enc::init_enc::init_encoder;
use siphon_rtp_codec::evs::enc::state::EncoderState;

use crate::enc_init::distinct_configurations;
use crate::evs_enc_cases::{cases, frames, required, vectors_dir, EncCase, FrameDriver, SCRIPTS};
use crate::lockstep::{self, first_divergence, END};

fn amr_wb_io_only(case: &EncCase) -> bool {
    case.config.opt_amr_wb
        && !case
            .config
            .rate_schedule
            .as_deref()
            .is_some_and(|schedule| schedule.ends_with("sw_amrwb_evs.bin"))
}

/// Run `case` for `frame_count` frames in lockstep; the first divergence, if any.
fn lockstep_case(root: &std::path::Path, case: &EncCase, frame_count: usize) -> Option<String> {
    let run = lockstep::run(case, root, &END.to_string(), frame_count)?;
    let mut st = Box::new(EncoderState::zeroed());
    case.config.apply(&mut st);
    let inputs = case.inputs(root).expect("case inputs");
    let pcm = inputs.pcm.clone();
    let frames = frames(
        &pcm,
        case.config.input_fs,
        case.config.input_frame,
        case.config.no_delay_cmp,
    );
    let mut driver = FrameDriver::new(&case.config, inputs, frame_count, &st);
    let _ = init_encoder(&mut st);
    for dump in run {
        let frame = &frames[usize::try_from(dump.frame).expect("frame number")];
        driver.prepare(&case.config, &mut st);
        amr_wb_enc(&mut st, frame, frame.len() as i16).expect("AMR-WB IO frame");
        if let Some(divergence) = first_divergence(&mut st, &dump) {
            let all = crate::enc_state_dump::differences(&mut st, &dump.fields, "st.");
            let names: Vec<&str> = all.iter().map(|(field, _)| field.as_str()).collect();
            return Some(format!(
                "{:?}: {divergence}; {} fields differ: {:?}",
                case.args,
                names.len(),
                &names[..names.len().min(40)]
            ));
        }
        // the writer empties the list of indices for the next frame
        let mut sink = Vec::new();
        write_indices(&mut st, &mut sink, &[], 0).expect("write to memory");
    }
    None
}

#[test]
fn the_amr_wb_io_encoder_state_follows_the_reference_frame_by_frame() {
    let Some(root) = vectors_dir() else {
        assert!(
            !required(),
            "SIPHON_RTP_REQUIRE_VECTORS=1 but the test sequences are missing"
        );
        return;
    };
    let all: Vec<EncCase> = cases(&root, SCRIPTS[1])
        .expect("the AMR-WB IO cases parse")
        .into_iter()
        .filter(amr_wb_io_only)
        .collect();
    let filter = std::env::var("SIPHON_RTP_LOCKSTEP_FILTER").ok();
    let frame_count: usize = std::env::var("SIPHON_RTP_LOCKSTEP_FRAMES")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(60);
    let selected: Vec<&EncCase> = match &filter {
        Some(text) => all
            .iter()
            .filter(|case| case.reference.contains(text))
            .collect(),
        None => distinct_configurations(&all),
    };
    let mut failures = Vec::new();
    let mut checked = 0;
    for case in selected {
        match lockstep_case(&root, case, frame_count) {
            Some(failure) => failures.push(failure),
            None => checked += 1,
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
    assert!(checked > 0 || filter.is_some());
}
