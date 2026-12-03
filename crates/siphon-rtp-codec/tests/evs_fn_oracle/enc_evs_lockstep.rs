//! The EVS primary mode encoder in lockstep with the reference over the whole frame loop of
//! `encoder.c`: the Rust encoder's whole state is compared with the reference's at the end of
//! every frame (the state on entry to `write_indices_fx`, where the list of indices still holds the
//! frame). A mismatch names the first frame and the first state field, in the reference's order,
//! that differs.
//!
//! `SIPHON_RTP_LOCKSTEP_FILTER=<text>` selects the sequences whose reference name contains it
//! (default: the sequences of the phase the test names) and
//! `SIPHON_RTP_LOCKSTEP_FRAMES=<n>` sets the number of frames (default: the whole sequence).

use siphon_rtp_codec::evs::com::bitstream::write_indices;
use siphon_rtp_codec::evs::enc::evs_enc::{evs_enc, EvsEncWorkspace};
use siphon_rtp_codec::evs::enc::init_enc::init_encoder;
use siphon_rtp_codec::evs::enc::state::EncoderState;

use crate::evs_enc_cases::FrameDriver;
use crate::evs_enc_cases::{cases, frames, required, vectors_dir, EncCase, SCRIPTS};
use crate::lockstep::{self, first_divergence, END};

/// The phase "b" sequences (EVS 13.2 kbit/s, no DTX, no channel-aware mode).
const PHASE_B: [&str; 9] = [
    "stv8c_13200_8kHz.COD",
    "stv8n1_13200_8kHz.COD",
    "stv8n2_13200_8kHz.COD",
    "stv16c_13200_16kHz.COD",
    "stv16n1_13200_16kHz.COD",
    "stv16n2_13200_16kHz.COD",
    "stv32c_13200_32kHz.COD",
    "stv32n1_13200_32kHz.COD",
    "stv32n2_13200_32kHz.COD",
];

/// The phase "c" sequences (EVS MODE2 at 9.6, 16.4, 24.4, 48, 96 and 128 kbit/s, no DTX, no
/// channel-aware mode).
const PHASE_C: [&str; 45] = [
    "stv8c_16400_8kHz.COD",
    "stv8c_24400_8kHz.COD",
    "stv8c_9600_8kHz.COD",
    "stv8n1_9600_8kHz.COD",
    "stv8n1_16400_8kHz.COD",
    "stv8n1_24400_8kHz.COD",
    "stv8n2_9600_8kHz.COD",
    "stv8n2_16400_8kHz.COD",
    "stv8n2_24400_8kHz.COD",
    "stv16c_9600_16kHz.COD",
    "stv16c_16400_16kHz.COD",
    "stv16c_24400_16kHz.COD",
    "stv16c_48000_16kHz.COD",
    "stv16c_96000_16kHz.COD",
    "stv16c_128000_16kHz.COD",
    "stv16n1_9600_16kHz.COD",
    "stv16n1_16400_16kHz.COD",
    "stv16n1_24400_16kHz.COD",
    "stv16n1_48000_16kHz.COD",
    "stv16n1_96000_16kHz.COD",
    "stv16n1_128000_16kHz.COD",
    "stv16n2_9600_16kHz.COD",
    "stv16n2_16400_16kHz.COD",
    "stv16n2_24400_16kHz.COD",
    "stv16n2_48000_16kHz.COD",
    "stv16n2_96000_16kHz.COD",
    "stv16n2_128000_16kHz.COD",
    "stv32c_16400_32kHz.COD",
    "stv32c_24400_32kHz.COD",
    "stv32c_9600_32kHz.COD",
    "stv32c_48000_32kHz.COD",
    "stv32c_96000_32kHz.COD",
    "stv32c_128000_32kHz.COD",
    "stv32n1_9600_32kHz.COD",
    "stv32n1_16400_32kHz.COD",
    "stv32n1_24400_32kHz.COD",
    "stv32n1_48000_32kHz.COD",
    "stv32n1_96000_32kHz.COD",
    "stv32n1_128000_32kHz.COD",
    "stv32n2_9600_32kHz.COD",
    "stv32n2_16400_32kHz.COD",
    "stv32n2_24400_32kHz.COD",
    "stv32n2_48000_32kHz.COD",
    "stv32n2_96000_32kHz.COD",
    "stv32n2_128000_32kHz.COD",
];

/// The phase "d" sequences (EVS HQ/MDCT at 32 and 64 kbit/s, no DTX).
const PHASE_D: [&str; 12] = [
    "stv16c_32000_16kHz.COD",
    "stv16c_64000_16kHz.COD",
    "stv16n1_32000_16kHz.COD",
    "stv16n1_64000_16kHz.COD",
    "stv16n2_32000_16kHz.COD",
    "stv16n2_64000_16kHz.COD",
    "stv32c_32000_32kHz.COD",
    "stv32c_64000_32kHz.COD",
    "stv32n1_32000_32kHz.COD",
    "stv32n1_64000_32kHz.COD",
    "stv32n2_32000_32kHz.COD",
    "stv32n2_64000_32kHz.COD",
];

/// The phase "e" sequences (`-max_band FB` at 9.6 to 128 kbit/s).
const PHASE_E: [&str; 21] = [
    "stv48c_48000_48kHz.COD",
    "stv48c_16400_48kHz.COD",
    "stv48c_32000_48kHz.COD",
    "stv48c_24400_48kHz.COD",
    "stv48c_64000_48kHz.COD",
    "stv48c_96000_48kHz.COD",
    "stv48c_128000_48kHz.COD",
    "stv48n1_16400_48kHz.COD",
    "stv48n1_24400_48kHz.COD",
    "stv48n1_32000_48kHz.COD",
    "stv48n1_48000_48kHz.COD",
    "stv48n1_64000_48kHz.COD",
    "stv48n1_96000_48kHz.COD",
    "stv48n1_128000_48kHz.COD",
    "stv48n2_16400_48kHz.COD",
    "stv48n2_24400_48kHz.COD",
    "stv48n2_32000_48kHz.COD",
    "stv48n2_48000_48kHz.COD",
    "stv48n2_64000_48kHz.COD",
    "stv48n2_96000_48kHz.COD",
    "stv48n2_128000_48kHz.COD",
];

/// The phase "f" sequences (`-dtx`: LP-CNG and FD-CNG, NB to FB).
const PHASE_F: [&str; 99] = [
    "stv8c_dtx_7200_8kHz.COD",
    "stv8c_dtx_8000_8kHz.COD",
    "stv8c_dtx_9600_8kHz.COD",
    "stv8c_dtx_13200_8kHz.COD",
    "stv8c_dtx_16400_8kHz.COD",
    "stv8c_dtx_24400_8kHz.COD",
    "stv8n1_dtx_7200_8kHz.COD",
    "stv8n1_dtx_8000_8kHz.COD",
    "stv8n1_dtx_9600_8kHz.COD",
    "stv8n1_dtx_13200_8kHz.COD",
    "stv8n1_dtx_16400_8kHz.COD",
    "stv8n1_dtx_24400_8kHz.COD",
    "stv8n2_dtx_7200_8kHz.COD",
    "stv8n2_dtx_8000_8kHz.COD",
    "stv8n2_dtx_9600_8kHz.COD",
    "stv8n2_dtx_13200_8kHz.COD",
    "stv8n2_dtx_16400_8kHz.COD",
    "stv8n2_dtx_24400_8kHz.COD",
    "stv16c_dtx_7200_16kHz.COD",
    "stv16c_dtx_8000_16kHz.COD",
    "stv16c_dtx_9600_16kHz.COD",
    "stv16c_dtx_13200_16kHz.COD",
    "stv16c_dtx_16400_16kHz.COD",
    "stv16c_dtx_24400_16kHz.COD",
    "stv16c_dtx_32000_16kHz.COD",
    "stv16c_dtx_48000_16kHz.COD",
    "stv16c_dtx_64000_16kHz.COD",
    "stv16c_dtx_96000_16kHz.COD",
    "stv16c_dtx_128000_16kHz.COD",
    "stv16n1_dtx_7200_16kHz.COD",
    "stv16n1_dtx_8000_16kHz.COD",
    "stv16n1_dtx_9600_16kHz.COD",
    "stv16n1_dtx_13200_16kHz.COD",
    "stv16n1_dtx_16400_16kHz.COD",
    "stv16n1_dtx_24400_16kHz.COD",
    "stv16n1_dtx_32000_16kHz.COD",
    "stv16n1_dtx_48000_16kHz.COD",
    "stv16n1_dtx_64000_16kHz.COD",
    "stv16n1_dtx_96000_16kHz.COD",
    "stv16n1_dtx_128000_16kHz.COD",
    "stv16n2_dtx_7200_16kHz.COD",
    "stv16n2_dtx_8000_16kHz.COD",
    "stv16n2_dtx_9600_16kHz.COD",
    "stv16n2_dtx_13200_16kHz.COD",
    "stv16n2_dtx_16400_16kHz.COD",
    "stv16n2_dtx_24400_16kHz.COD",
    "stv16n2_dtx_32000_16kHz.COD",
    "stv16n2_dtx_48000_16kHz.COD",
    "stv16n2_dtx_64000_16kHz.COD",
    "stv16n2_dtx_96000_16kHz.COD",
    "stv16n2_dtx_128000_16kHz.COD",
    "stv32c_dtx_9600_32kHz.COD",
    "stv32c_dtx_13200_32kHz.COD",
    "stv32c_dtx_16400_32kHz.COD",
    "stv32c_dtx_24400_32kHz.COD",
    "stv32c_dtx_32000_32kHz.COD",
    "stv32c_dtx_48000_32kHz.COD",
    "stv32c_dtx_64000_32kHz.COD",
    "stv32c_dtx_96000_32kHz.COD",
    "stv32c_dtx_128000_32kHz.COD",
    "stv32n1_dtx_9600_32kHz.COD",
    "stv32n1_dtx_13200_32kHz.COD",
    "stv32n1_dtx_16400_32kHz.COD",
    "stv32n1_dtx_24400_32kHz.COD",
    "stv32n1_dtx_32000_32kHz.COD",
    "stv32n1_dtx_48000_32kHz.COD",
    "stv32n1_dtx_64000_32kHz.COD",
    "stv32n1_dtx_96000_32kHz.COD",
    "stv32n1_dtx_128000_32kHz.COD",
    "stv32n2_dtx_9600_32kHz.COD",
    "stv32n2_dtx_13200_32kHz.COD",
    "stv32n2_dtx_16400_32kHz.COD",
    "stv32n2_dtx_24400_32kHz.COD",
    "stv32n2_dtx_32000_32kHz.COD",
    "stv32n2_dtx_48000_32kHz.COD",
    "stv32n2_dtx_64000_32kHz.COD",
    "stv32n2_dtx_96000_32kHz.COD",
    "stv32n2_dtx_128000_32kHz.COD",
    "stv48c_dtx_16400_48kHz.COD",
    "stv48c_dtx_24400_48kHz.COD",
    "stv48c_dtx_32000_48kHz.COD",
    "stv48c_dtx_48000_48kHz.COD",
    "stv48c_dtx_64000_48kHz.COD",
    "stv48c_dtx_96000_48kHz.COD",
    "stv48c_dtx_128000_48kHz.COD",
    "stv48n1_dtx_16400_48kHz.COD",
    "stv48n1_dtx_24400_48kHz.COD",
    "stv48n1_dtx_32000_48kHz.COD",
    "stv48n1_dtx_48000_48kHz.COD",
    "stv48n1_dtx_64000_48kHz.COD",
    "stv48n1_dtx_96000_48kHz.COD",
    "stv48n1_dtx_128000_48kHz.COD",
    "stv48n2_dtx_16400_48kHz.COD",
    "stv48n2_dtx_24400_48kHz.COD",
    "stv48n2_dtx_32000_48kHz.COD",
    "stv48n2_dtx_48000_48kHz.COD",
    "stv48n2_dtx_64000_48kHz.COD",
    "stv48n2_dtx_96000_48kHz.COD",
    "stv48n2_dtx_128000_48kHz.COD",
];

/// The phase "j" sequences (5.9 kbit/s SC-VBR with its DTX, NB and WB).
const PHASE_J: [&str; 6] = [
    "stv8c_dtx_5900_8kHz.COD",
    "stv8n1_dtx_5900_8kHz.COD",
    "stv8n2_dtx_5900_8kHz.COD",
    "stv16c_dtx_5900_16kHz.COD",
    "stv16n1_dtx_5900_16kHz.COD",
    "stv16n2_dtx_5900_16kHz.COD",

];

/// The phase "g" sequences (`-rf`: channel-aware mode at 13.2 kbit/s, WB and SWB, with and without
/// DTX, the fixed `HI 3` configuration and the `rf_config.cfg` schedule).
const PHASE_G: [&str; 24] = [
    "stv16c_rfHI3_13200_16kHz.COD",
    "stv16c_rfrf_config.cfg_13200_16kHz.COD",
    "stv16c_dtx_rfHI3_13200_16kHz.COD",
    "stv16c_dtx_rfrf_config.cfg_13200_16kHz.COD",
    "stv16n1_rfHI3_13200_16kHz.COD",
    "stv16n1_rfrf_config.cfg_13200_16kHz.COD",
    "stv16n1_dtx_rfHI3_13200_16kHz.COD",
    "stv16n1_dtx_rfrf_config.cfg_13200_16kHz.COD",
    "stv16n2_rfHI3_13200_16kHz.COD",
    "stv16n2_rfrf_config.cfg_13200_16kHz.COD",
    "stv16n2_dtx_rfHI3_13200_16kHz.COD",
    "stv16n2_dtx_rfrf_config.cfg_13200_16kHz.COD",
    "stv32c_rfHI3_13200_32kHz.COD",
    "stv32c_rfrf_config.cfg_13200_32kHz.COD",
    "stv32c_dtx_rfHI3_13200_32kHz.COD",
    "stv32c_dtx_rfrf_config.cfg_13200_32kHz.COD",
    "stv32n1_rfHI3_13200_32kHz.COD",
    "stv32n1_rfrf_config.cfg_13200_32kHz.COD",
    "stv32n1_dtx_rfHI3_13200_32kHz.COD",
    "stv32n1_dtx_rfrf_config.cfg_13200_32kHz.COD",
    "stv32n2_rfHI3_13200_32kHz.COD",
    "stv32n2_rfrf_config.cfg_13200_32kHz.COD",
    "stv32n2_dtx_rfHI3_13200_32kHz.COD",
    "stv32n2_dtx_rfrf_config.cfg_13200_32kHz.COD",
];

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
    let mut driver = FrameDriver::new(&case.config, inputs, frame_count.min(frames.len()), &st);
    let _ = init_encoder(&mut st);
    let mut workspace = EvsEncWorkspace::new();
    // the SC-VBR frames the sequence reaches: NELP, PPP and PPP frames bumped up to CELP
    let (mut nelp_frames, mut ppp_frames, mut bumped_frames) = (0usize, 0usize, 0usize);
    for dump in run {
        let frame = &frames[usize::try_from(dump.frame).expect("frame number")];
        driver.prepare(&case.config, &mut st);
        if let Err(error) = evs_enc(&mut st, &mut workspace, frame, frame.len() as i16) {
            return Some(format!("{}: frame {}: {error}", case.reference, dump.frame));
        }
        nelp_frames += usize::from(st.nelp_mode == 1);
        ppp_frames += usize::from(st.ppp_mode == 1);
        bumped_frames += usize::from(st.bump_up == 1);
        if let Some(divergence) = first_divergence(&mut st, &dump) {
            let all = crate::enc_state_dump::differences(&mut st, &dump.fields, "st.");
            let names: Vec<&str> = all.iter().map(|(field, _)| field.as_str()).collect();
            if std::env::var("SIPHON_RTP_LOCKSTEP_VERBOSE").is_ok() {
                let width: Vec<i16> = st.ind_list.iter().take(60).map(|i| i.nb_bits).collect();
                let value: Vec<u16> = st.ind_list.iter().take(60).map(|i| i.value).collect();
                eprintln!("rust nb_bits {width:?}\nrust value {value:?}\nref nb_bits {:?}\nref value {:?}\nnext_ind rust {} ref {:?}", dump.fields["st.ind_list_fx.nb_bits"].iter().take(60).collect::<Vec<_>>(), dump.fields["st.ind_list_fx.value"].iter().take(60).collect::<Vec<_>>(), st.next_ind, dump.fields["st.next_ind_fx"]);
            }
            return Some(format!(
                "{}: {divergence} (core {:?} last_core {:?} codec_mode {:?} extl {:?}); {} fields differ: {:?}",
                case.reference,
                dump.fields.get("st.core_fx"),
                dump.fields.get("st.last_core_fx"),
                dump.fields.get("st.codec_mode"),
                dump.fields.get("st.extl_fx"),
                names.len(),
                &names[..names.len().min(40)]
            ));
        }
        // the writer empties the list of indices for the next frame
        let mut sink = Vec::new();
        write_indices(&mut st, &mut sink, &[], 0).expect("write to memory");
    }
    if std::env::var("SIPHON_RTP_LOCKSTEP_STATS").is_ok() {
        eprintln!(
            "{}: nelp {nelp_frames} ppp {ppp_frames} bumped {bumped_frames}",
            case.reference
        );
    }
    None
}

fn run_phase(phase: &[&str]) {
    let Some(root) = vectors_dir() else {
        assert!(
            !required(),
            "SIPHON_RTP_REQUIRE_VECTORS=1 but the test sequences are missing"
        );
        return;
    };
    let all = cases(&root, SCRIPTS[0]).expect("the EVS encoder cases parse");
    let filter = std::env::var("SIPHON_RTP_LOCKSTEP_FILTER").ok();
    let frame_count: usize = std::env::var("SIPHON_RTP_LOCKSTEP_FRAMES")
        .ok()
        .and_then(|value| value.parse().ok())
        .unwrap_or(usize::MAX / 2);
    let selected: Vec<&EncCase> = all
        .iter()
        .filter(|case| match &filter {
            Some(text) => case.reference.contains(text.as_str()),
            None => phase.iter().any(|name| case.reference.ends_with(name)),
        })
        .collect();
    assert!(!selected.is_empty());
    let mut failures = Vec::new();
    for case in selected {
        if let Some(failure) = lockstep_case(&root, case, frame_count) {
            failures.push(failure);
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

#[test]
fn the_evs_encoder_state_follows_the_reference_frame_by_frame_at_13_2_kbit_s() {
    run_phase(&PHASE_B);
}

#[test]
fn the_evs_encoder_state_follows_the_reference_frame_by_frame_in_mode2() {
    run_phase(&PHASE_C);
}

#[test]
fn the_evs_encoder_state_follows_the_reference_frame_by_frame_with_hq_mdct_32_and_64_kbit_s() {
    run_phase(&PHASE_D);
}

#[test]
fn the_evs_encoder_state_follows_the_reference_frame_by_frame_with_full_band() {
    run_phase(&PHASE_E);
}

#[test]
fn the_evs_encoder_state_follows_the_reference_frame_by_frame_with_dtx() {
    run_phase(&PHASE_F);
}

#[test]
fn the_evs_encoder_state_follows_the_reference_frame_by_frame_with_sc_vbr() {
    run_phase(&PHASE_J);
}

#[test]
fn the_evs_encoder_state_follows_the_reference_frame_by_frame_with_channel_aware_mode() {
    run_phase(&PHASE_G);
}
