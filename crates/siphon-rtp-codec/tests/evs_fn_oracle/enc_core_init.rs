//! `lib_enc/core_enc_init.c` against `fn_enc_core_init`: `init_coder_ace_plus` (and `init_tcx`,
//! `init_sig_buffers`, `init_acelp`, `init_modes`, `core_coder_reconfig` under it) on the WHOLE
//! encoder state, in the situation `core_enc_switch.c` calls it: a running encoder switching to
//! another bit rate, bandwidth or codec mode, with its signal buffers and memories filled and the
//! rate-switching branches (core frame length change, MODE1 / HQ core to MODE2, AMR-WB IO to
//! primary, TCX-only to ACELP) taken. `init_encoder` (proven by `enc_init`) builds the state, the
//! oracle's `in.` dump is loaded over it, and the result after the call is compared field for field.

use std::process::Command;

use siphon_rtp_codec::evs::enc::core_enc_init::init_coder_ace_plus;
use siphon_rtp_codec::evs::enc::init_enc::init_encoder;
use siphon_rtp_codec::evs::enc::state::EncoderState;

use crate::common::{oracle_binary, parse_line};
use crate::enc_init::distinct_configurations;
use crate::enc_state_dump;
use crate::evs_enc_cases::{all_cases, required, vectors_dir};

const SEEDS: u32 = 6;

#[test]
fn init_coder_ace_plus_matches_the_reference_when_switching_rate_bandwidth_or_mode() {
    let Some(binary) = oracle_binary("enc_core_init") else {
        return;
    };
    let Some(root) = vectors_dir() else {
        assert!(
            !required(),
            "SIPHON_RTP_REQUIRE_VECTORS=1 but the test sequences are missing"
        );
        return;
    };
    let cases = all_cases(&root).expect("cases");
    let mut switches = 0;
    let mut from_amr_wb = 0;
    for case in distinct_configurations(&cases) {
        for seed in 1..=SEEDS {
            let mut args = case.args.clone();
            *args.last_mut().expect("output argument") = "/dev/null".to_owned();
            let output = Command::new(&binary)
                .current_dir(&root)
                .args(["run", &seed.to_string()])
                .args(&args)
                .output()
                .expect("run fn_enc_core_init");
            assert!(
                output.status.success(),
                "{args:?}: {}",
                String::from_utf8_lossy(&output.stderr)
            );
            let reference = parse_line(String::from_utf8(output.stdout).expect("ASCII").trim_end());
            let context = format!("{:?} seed {seed}", &args[..args.len() - 2]);

            let mut st = Box::new(EncoderState::zeroed());
            case.config.apply(&mut st);
            let _ = init_encoder(&mut st);
            enc_state_dump::load(&mut st, &reference.inputs, "in.");
            let shift = reference.i16("shift");
            let _ = init_coder_ace_plus(&mut st, shift);
            enc_state_dump::check(&mut st, &reference.outputs, "st.", &context);

            switches += 1;
            from_amr_wb += usize::from(case.config.opt_amr_wb);
        }
    }
    assert!(
        switches > 600 && from_amr_wb > 50,
        "{switches} switches, {from_amr_wb} from AMR-WB IO"
    );
}
