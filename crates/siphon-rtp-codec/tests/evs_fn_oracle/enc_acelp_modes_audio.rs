//! `encod_audio_fx` (the generic audio signal coder: `enc_pit_exc_fx`, `Pit_exc_contribution_len_fx`,
//! `gsc_enc_fx`, `edyn_fx` and the gain quantiser `gsc_gainQ_fx` below it) against the reference
//! encoder running on the conformance inputs, on the whole encoder state before and after the call
//! (see `enc_acelp_modes.rs`).

use siphon_rtp_codec::evs::enc::gs_enc::{edyn, encod_audio};

use crate::common::{corpus_sized, mismatch};
use crate::enc_acelp_modes::{
    audio_cases, capture, check, check_state, context, par_map, setup, state_before, Frame, Tally,
    BWE_HIST, EXC_HIST, SPEECH_HIST,
};

#[test]
fn encod_audio_matches_the_reference_on_the_whole_state() {
    let Some(setup) = setup() else {
        return;
    };
    let cases = audio_cases(&setup);
    let results = par_map(&cases, |case| {
        let mut tally = Tally::default();
        for (index, record) in capture(&setup.binary, &setup.root, "audio", 2, 40, case)
            .iter()
            .enumerate()
        {
            let mut st = state_before(case, record);
            let mut frame = Frame::from(record);
            let mut tmp_noise = 0i16;
            encod_audio(
                &mut st,
                &frame.speech,
                SPEECH_HIST,
                &frame.aw,
                &frame.aq,
                &frame.t_op,
                &frame.voicing,
                &frame.res,
                &mut frame.syn,
                &mut frame.exc,
                EXC_HIST,
                &mut frame.pitch_buf,
                &mut frame.voice_factors,
                &mut frame.bwe_exc[BWE_HIST..],
                record.i16("attack"),
                record.i16("coder_type"),
                &record.i16s("lsf_new"),
                &mut tmp_noise,
                frame.q_new,
                frame.shift,
            );
            // the reference writes the TBE excitation from the frame's start; the history is not
            // part of the call
            check(
                record,
                "bwe_exc",
                &frame.bwe_exc[BWE_HIST..].to_vec(),
                &record.out_i16s("bwe_exc")[BWE_HIST..].to_vec(),
            );
            let subframes = frame.l_frame / 64;
            check(
                record,
                "pitch_buf",
                &frame.pitch_buf[..subframes].to_vec(),
                &record.out_i16s("pitch_buf"),
            );
            check(
                record,
                "voice_factors",
                &frame.voice_factors[..subframes].to_vec(),
                &record.out_i16s("voice_factors"),
            );
            check(record, "syn", &frame.syn, &record.out_i16s("syn"));
            check(record, "exc", &frame.exc, &record.out_i16s("exc"));
            check(
                record,
                "tmp_noise",
                &tmp_noise,
                &record.out_i16("tmp_noise"),
            );
            check_state(&mut st, record, &context(case, index));
            tally.add(0, 1);
            tally.add(1, usize::from(st.core_brate <= 8000));
            tally.add(2, usize::from(record.i16("coder_type") == 0));
            tally.add(3, usize::from(st.gsc_noisy_speech != 0));
            tally.add(4, usize::from(record.i16("coder_type") == 5));
        }
        tally
    });
    let total = Tally::sum(results);
    eprintln!(
        "encod_audio: {} records, {} at 8 kbit/s or less, {} INACTIVE, {} noisy speech, {} AUDIO",
        total[0], total[1], total[2], total[3], total[4]
    );
    assert!(total[0] > 50, "{} records", total[0]);
}

#[test]
fn edyn_matches_the_reference() {
    let Some(cases) = corpus_sized("enc_acelp_modes", "edyn", 20_000) else {
        return;
    };
    for case in &cases {
        let dyn_ = edyn(&case.i16s("vec"), 16, case.i16("q_new"));
        if let Some(message) = mismatch(case, "dyn", &dyn_, &case.out_i16("dyn")) {
            panic!("{message}");
        }
    }
}
