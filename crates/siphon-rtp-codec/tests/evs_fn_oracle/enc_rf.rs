//! The channel-aware (`-rf`) partial copy of the encoder against the reference:
//!
//! * `BITS_ALLOC_ACELP_config_rf`, `BITS_ALLOC_TCX_config_rf` and `closest_centroid_rf` on
//!   synthetic in-domain corpora (`fn_enc_rf_config`; the functions are called inside their own
//!   source file, so a link-time wrap cannot capture them);
//! * `coder_acelp_rf` on the whole encoder state before and after the call and on the excitation
//!   and synthesis buffers, from the reference encoder running the channel-aware conformance
//!   inputs (`fn_enc_rf_capture`).
//!
//! `enc_evs_lockstep` and `evs_enc_conformance` prove the whole frame loop on all 24 sequences.

use siphon_rtp_codec::evs::enc::core_enc_ol::{
    bits_alloc_acelp_config_rf, bits_alloc_tcx_config_rf, closest_centroid_rf,
};
use siphon_rtp_codec::evs::enc::enc_gen_voic_rf::coder_acelp_rf;
use siphon_rtp_codec::evs::rom::LSF_Q_DIFF_CB_8B_RF;
use siphon_rtp_codec::CodecError;

use crate::common::{corpus_sized, mismatch, oracle_binary};
use crate::enc_acelp_modes::{capture, check_state, context, par_map, state_before, Tally};
use crate::evs_enc_cases::{all_cases, required, vectors_dir};

const CASES: usize = 20000;

fn panic_on(message: Option<String>) {
    if let Some(message) = message {
        panic!("{message}");
    }
}

#[test]
fn bits_alloc_acelp_config_rf_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_rf_config", "bits_alloc_acelp", CASES) else {
        return;
    };
    let mut frame_types = [0usize; 8];
    for case in &cases {
        let (mut frame_type, mut target_bits) = (0x5555i16, 0x5555i16);
        bits_alloc_acelp_config_rf(
            case.i16("coder_type"),
            &case.i16s("tilt_code"),
            &mut frame_type,
            &mut target_bits,
            case.i16("nb_subfr"),
            case.i16("indicator"),
            &case.i16s("pitch_buf"),
        );
        frame_types[usize::try_from(frame_type).expect("frame type")] += 1;
        panic_on(mismatch(
            case,
            "frame_type",
            &frame_type,
            &case.out_i16("frame_type"),
        ));
        panic_on(mismatch(
            case,
            "target_bits",
            &target_bits,
            &case.out_i16("target_bits"),
        ));
    }
    // every ACELP partial copy type is reached: no data, all-pred, no-pred, gen-pred and NELP
    for frame_type in [0, 4, 5, 6, 7] {
        assert!(frame_types[frame_type] > 50, "{frame_types:?}");
    }
}

#[test]
fn bits_alloc_tcx_config_rf_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_rf_config", "bits_alloc_tcx", CASES) else {
        return;
    };
    let mut frame_types = [0usize; 4];
    for case in &cases {
        let (mut frame_type, mut target_bits) = (0x5555i16, 0x5555i16);
        bits_alloc_tcx_config_rf(
            &mut frame_type,
            &mut target_bits,
            case.i16("plc_mode"),
            case.i16("coder_type"),
            case.i16("last_core"),
            case.i16("td_mode"),
        );
        frame_types[usize::try_from(frame_type).expect("frame type")] += 1;
        panic_on(mismatch(
            case,
            "frame_type",
            &frame_type,
            &case.out_i16("frame_type"),
        ));
        panic_on(mismatch(
            case,
            "target_bits",
            &target_bits,
            &case.out_i16("target_bits"),
        ));
    }
    // no data, frequency domain, and both time domain types
    assert!(
        frame_types.iter().all(|&count| count > 100),
        "{frame_types:?}"
    );
}

#[test]
fn closest_centroid_rf_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_rf_config", "closest_centroid", CASES) else {
        return;
    };
    let mut indices = std::collections::BTreeSet::new();
    for case in &cases {
        let mut index = 0x5555i16;
        closest_centroid_rf(
            &case.i16s("data"),
            &case.i16s("weights"),
            &LSF_Q_DIFF_CB_8B_RF,
            256,
            16,
            &mut index,
        );
        indices.insert(index);
        panic_on(mismatch(case, "ind", &index, &case.out_i16("ind")));
    }
    assert!(indices.len() > 100, "{} distinct indices", indices.len());
}

#[test]
fn coder_acelp_rf_matches_the_reference_on_the_whole_state() {
    const CALLS: usize = 0;
    const ALL_PRED: usize = 1;
    const NO_PRED: usize = 2;
    const GEN_PRED: usize = 3;
    const NELP: usize = 4;
    const NELP_COMPARED: usize = 5;
    const AFTER_TCX: usize = 6;

    let Some(binary) = oracle_binary("enc_rf_capture") else {
        return;
    };
    let Some(root) = vectors_dir() else {
        assert!(
            !required(),
            "SIPHON_RTP_REQUIRE_VECTORS=1 but the test sequences are missing"
        );
        return;
    };
    let all = all_cases(&root).expect("the 818 encoder cases parse");
    let cases: Vec<_> = all
        .iter()
        .filter(|case| case.config.opt_rf_on && !case.config.opt_dtx_on)
        .collect();
    assert_eq!(cases.len(), 12);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(&binary, &root, "coder_acelp_rf", 5, 40, case)
            .iter()
            .enumerate()
        {
            let context = context(case, index);
            assert_eq!(record.i16("cfg_is_state"), 1, "{context}");
            assert_eq!(record.i16("speech_is_state"), 1, "{context}");
            let mut st = state_before(case, record);
            let mut exc = record.i16s("exc");
            let mut syn = record.i16s("syn");
            let rf_frame_type = record.i16("rf_frame_type");
            let last_core = st.last_core;
            let result = coder_acelp_rf(
                &mut st,
                record.i16("coder_type"),
                &record.i16s("a"),
                &record.i16s("aq"),
                &record.i16s("voicing"),
                &record.i16s("t_op"),
                record.i16("stab_fac"),
                record.i16("target_bits"),
                rf_frame_type,
                &mut exc,
                &mut syn,
                record.i16("q_new"),
                record.i16("shift"),
            );
            tally.add(CALLS, 1);
            tally.add(
                ALL_PRED + usize::from(rf_frame_type == 5) + 2 * usize::from(rf_frame_type == 6),
                usize::from(rf_frame_type != 7),
            );
            tally.add(AFTER_TCX, usize::from(last_core > 0));
            if rf_frame_type == 7 {
                // an RF_NELP partial copy needs `nelp_encoder_fx`: refused before the state is
                // touched until that function is ported
                tally.add(NELP, 1);
                match result {
                    Err(CodecError::Unsupported(text)) => {
                        assert!(text.contains("nelp_encoder_fx"), "{context}: {text}");
                        continue;
                    }
                    other => assert!(other.is_ok(), "{context}: {other:?}"),
                }
                tally.add(NELP_COMPARED, 1);
            } else {
                assert!(result.is_ok(), "{context}: {result:?}");
            }
            assert_eq!(exc, record.out_i16s("exc"), "{context}: exc");
            assert_eq!(syn, record.out_i16s("syn"), "{context}: syn");
            check_state(&mut st, record, &context);
        }
        tally
    });
    let tally = Tally::sum(results);
    eprintln!(
        "coder_acelp_rf: calls {}, all-pred {}, no-pred {}, gen-pred {}, nelp {} (compared {}), after tcx {}",
        tally[CALLS], tally[ALL_PRED], tally[NO_PRED], tally[GEN_PRED], tally[NELP],
        tally[NELP_COMPARED], tally[AFTER_TCX]
    );
    assert!(tally[CALLS] >= 100, "{tally:?}");
    for slot in [ALL_PRED, NO_PRED, GEN_PRED] {
        assert!(tally[slot] >= 5, "{tally:?}");
    }
}
