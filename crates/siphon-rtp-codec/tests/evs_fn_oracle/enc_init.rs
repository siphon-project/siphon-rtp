//! `lib_enc/init_enc_fx.c` against `fn_enc_init`: `init_encoder_fx` compared on the WHOLE encoder
//! state (every field of every struct the state reaches, the CLDFB banks and FD-CNG through their
//! handles; see `enc_state_dump.rs`), for every distinct (bit rate or switching schedule, sampling
//! rate, bandwidth, DTX, channel-aware, SC-VBR) configuration the 818 encoder vectors use.
//!
//! The oracle builds its state with the reference's own `io_ini_enc_fx` (so the configuration is the
//! reference's) and prints it before (`in.`) and after (`st.`) `init_encoder_fx`. The Rust side
//! applies the configuration its own parser derived from the same command line
//! (`evs_enc_cases`), checks that against the `in.` dump, runs `init_encoder` and checks the result
//! against the `st.` dump. Each configuration runs on a calloc'ed state and on one whose every
//! other field was first filled with a pattern (so a field init does not write, or one it reads
//! before writing, shows up).

use std::collections::BTreeSet;
use std::process::Command;

use siphon_rtp_codec::evs::enc::init_enc::{destroy_encoder, init_encoder};
use siphon_rtp_codec::evs::enc::state::EncoderState;

use crate::common::{oracle_binary, parse_line};
use crate::enc_state_dump;
use crate::evs_enc_cases::{all_cases, required, vectors_dir, EncCase};

/// The configurations to cover: one case per distinct command line (the input and output file
/// names left out).
pub fn distinct_configurations(cases: &[EncCase]) -> Vec<&EncCase> {
    let mut seen = BTreeSet::new();
    cases
        .iter()
        .filter(|case| seen.insert(case.args[..case.args.len() - 2].join(" ")))
        .collect()
}

/// Run `fn_enc_init` for `case` and return its line.
fn run_oracle(
    binary: &std::path::Path,
    root: &std::path::Path,
    case: &EncCase,
    filled: u32,
    pattern: u32,
) -> String {
    let mut args: Vec<String> = case.args.clone();
    // the output file is not used (init only), the input must exist
    *args.last_mut().expect("output argument") = "/dev/null".to_owned();
    let output = Command::new(binary)
        .current_dir(root)
        .args(["run", &filled.to_string(), &pattern.to_string()])
        .args(&args)
        .output()
        .expect("run fn_enc_init");
    assert!(
        output.status.success(),
        "fn_enc_init {args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout)
        .expect("ASCII")
        .trim_end()
        .to_owned()
}

#[test]
fn init_encoder_matches_the_reference_on_the_whole_state() {
    let Some(binary) = oracle_binary("enc_init") else {
        return;
    };
    let Some(root) = vectors_dir() else {
        assert!(
            !required(),
            "SIPHON_RTP_REQUIRE_VECTORS=1 but the test sequences are missing"
        );
        return;
    };
    let cases = all_cases(&root).expect("the 818 encoder cases parse");
    let configurations = distinct_configurations(&cases);
    assert!(
        configurations.len() > 100,
        "{} configurations",
        configurations.len()
    );

    for (index, case) in configurations.iter().enumerate() {
        for filled in [0u32, 1] {
            let pattern = 7919 * (index as u32 + 1) + filled;
            let line = run_oracle(&binary, &root, case, filled, pattern);
            let reference = parse_line(&line);
            let context = format!("{:?} filled={filled}", &case.args[..case.args.len() - 2]);

            let mut st = Box::new(EncoderState::zeroed());
            if filled != 0 {
                enc_state_dump::fill(&mut st, pattern);
            }
            case.config.apply(&mut st);
            enc_state_dump::check(
                &mut st,
                &reference.inputs,
                "in.",
                &format!("{context}: before init"),
            );

            let outcome = init_encoder(&mut st);
            // the reference prints the channel-aware warning exactly when it clears the option
            let cleared = reference.inputs["in.Opt_RF_ON"][0] != 0
                && reference.outputs["st.Opt_RF_ON"][0] == 0;
            assert_eq!(
                outcome.channel_aware_switched_off.is_some(),
                cleared,
                "{context}"
            );
            assert!(!outcome.igf_configuration_failed, "{context}");
            enc_state_dump::check(&mut st, &reference.outputs, "st.", &context);

            destroy_encoder(&mut st);
            assert!(
                st.cldfb_ana_fx.is_none() && st.cldfb_syn_fx.is_none() && st.h_fd_cng_enc.is_none(),
                "{context}: destroy_encoder leaves handles"
            );
        }
    }
}
