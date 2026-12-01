//! The encoder half of `lib_com/bitstream_fx.c` against `fn_enc_bitstream`: the list of indices
//! (`push_indice_fx`, `push_next_indice_fx`, `push_next_bits_fx`, `reset_indices_enc_fx`) and its
//! serialisation (`indices_to_serial`, `indices_to_serial_generic`, `write_indices_fx` in G.192 and
//! MIME form). `write_indices` is also held to the reference's own `.COD` files in
//! `reference_cod_frames_are_written_back_byte_for_byte`.

use siphon_rtp_codec::evs::com::bitstream::{
    indices_to_serial, indices_to_serial_generic, push_indice, push_next_bits, push_next_indice,
    reset_indices_enc, write_indices,
};
use siphon_rtp_codec::evs::enc::state::EncoderState;

use crate::common::{corpus_sized, mismatch, Case};
use crate::evs_enc_cases::{all_cases, required, vectors_dir};

const CASES: usize = 1500;

fn fresh() -> Box<EncoderState> {
    let mut st = Box::new(EncoderState::zeroed());
    reset_indices_enc(&mut st);
    st
}

fn list_columns(
    case: &Case,
    side: &std::collections::BTreeMap<String, Vec<i64>>,
) -> (Vec<u16>, Vec<i16>) {
    let _ = case;
    (
        side["value"].iter().map(|&v| v as u16).collect(),
        side["nb_bits"].iter().map(|&v| v as i16).collect(),
    )
}

/// The state the oracle printed as inputs: the used slots of the list and the counters.
fn state_from_inputs(case: &Case) -> Box<EncoderState> {
    let mut st = fresh();
    let (values, widths) = list_columns(case, &case.inputs);
    for (slot, (value, width)) in values.iter().zip(&widths).enumerate() {
        st.ind_list[slot].value = *value;
        st.ind_list[slot].nb_bits = *width;
    }
    st.next_ind = case.i16("next_ind");
    st.last_ind = case.i16("last_ind");
    st.nb_bits_tot = case.i16("nb_bits_tot");
    st
}

fn bytes(values: &[i64]) -> Vec<u8> {
    values.iter().map(|&v| v as u8).collect()
}

#[test]
fn pushing_indices_matches_the_reference_list() {
    let Some(cases) = corpus_sized("enc_bitstream", "lists", CASES) else {
        return;
    };
    for case in &cases {
        let mut st = fresh();
        let kinds = &case.inputs["kind"];
        let (ids, widths, values) = (
            &case.inputs["id"],
            &case.inputs["width"],
            &case.inputs["value"],
        );
        let bits: Vec<i16> = case.i16s("bits");
        let mut bit_at = 0;
        for (i, &kind) in kinds.iter().enumerate() {
            match kind {
                0 => push_indice(&mut st, ids[i] as i16, values[i] as u16, widths[i] as i16),
                1 => push_next_indice(&mut st, values[i] as u16, widths[i] as i16),
                _ => {
                    push_next_bits(&mut st, &bits[bit_at..], widths[i] as i16);
                    bit_at += widths[i] as usize;
                }
            }
        }
        let (want_values, want_widths) = list_columns(case, &case.outputs);
        let used = want_values.len();
        let got_values: Vec<u16> = st.ind_list[..used].iter().map(|i| i.value).collect();
        let got_widths: Vec<i16> = st.ind_list[..used].iter().map(|i| i.nb_bits).collect();
        if let Some(message) = [
            mismatch(case, "values", &got_values, &want_values),
            mismatch(case, "nb_bits", &got_widths, &want_widths),
            mismatch(case, "next_ind", &st.next_ind, &case.out_i16("next_ind")),
            mismatch(case, "last_ind", &st.last_ind, &case.out_i16("last_ind")),
            mismatch(
                case,
                "nb_bits_tot",
                &st.nb_bits_tot,
                &case.out_i16("nb_bits_tot"),
            ),
        ]
        .into_iter()
        .flatten()
        .next()
        {
            panic!("{message}");
        }
    }
}

#[test]
fn indices_to_serial_matches_the_reference_for_primary_and_amr_wb_io_frames() {
    let Some(cases) = corpus_sized("enc_bitstream", "serial", CASES) else {
        return;
    };
    let mut sids = 0;
    for case in &cases {
        let mut st = state_from_inputs(case);
        st.opt_amr_wb = case.i16("opt_amr_wb");
        st.total_brate = case.i32("total_brate");
        let mut frame = [0xA5u8; 320];
        let mut frame_size = -1;
        indices_to_serial(&st, &mut frame, &mut frame_size);
        sids += i32::from(st.opt_amr_wb != 0 && st.nb_bits_tot == 35);
        let used = ((frame_size + 7) >> 3) as usize;
        if let Some(message) =
            mismatch(case, "frame_size", &frame_size, &case.out_i16("frame_size"))
        {
            panic!("{message}");
        }
        if let Some(message) = mismatch(
            case,
            "frame",
            &frame[..used].to_vec(),
            &bytes(&case.outputs["frame"]),
        ) {
            panic!("{message}");
        }
    }
    assert!(sids > 10, "the corpus holds {sids} SID frames");
}

#[test]
fn indices_to_serial_generic_appends_at_any_bit_offset() {
    let Some(cases) = corpus_sized("enc_bitstream", "generic", CASES) else {
        return;
    };
    for case in &cases {
        let st = state_from_inputs(case);
        let mut frame = [0u8; 320];
        let frame_in = bytes(&case.inputs["frame_in"]);
        frame[..frame_in.len()].copy_from_slice(&frame_in);
        let mut frame_size = case.i16("frame_size_in");
        indices_to_serial_generic(
            &st.ind_list,
            case.i16("num_indices"),
            &mut frame,
            &mut frame_size,
        );
        let used = ((frame_size + 7) >> 3) as usize;
        if let Some(message) =
            mismatch(case, "frame_size", &frame_size, &case.out_i16("frame_size"))
        {
            panic!("{message}");
        }
        if let Some(message) = mismatch(
            case,
            "frame",
            &frame[..used].to_vec(),
            &bytes(&case.outputs["frame"]),
        ) {
            panic!("{message}");
        }
    }
}

#[test]
fn write_indices_matches_the_reference_in_g192_and_mime_form() {
    let Some(cases) = corpus_sized("enc_bitstream", "write", CASES) else {
        return;
    };
    let (mut g192, mut mime) = (0, 0);
    for case in &cases {
        let mut st = state_from_inputs(case);
        st.opt_amr_wb = case.i16("opt_amr_wb");
        st.total_brate = case.i32("total_brate");
        st.bitstreamformat = case.i16("mime");
        let mut frame = [0u8; 320];
        let mut frame_size = 0;
        if st.bitstreamformat != 0 {
            indices_to_serial(&st, &mut frame, &mut frame_size);
            mime += 1;
        } else {
            g192 += 1;
        }
        let mut written = Vec::new();
        write_indices(&mut st, &mut written, &frame, frame_size).unwrap();
        let free_slots = st.ind_list.iter().filter(|i| i.nb_bits == -1).count() as i16;
        if let Some(message) = [
            mismatch(case, "written", &written, &bytes(&case.outputs["written"])),
            mismatch(case, "next_ind", &st.next_ind, &case.out_i16("next_ind")),
            mismatch(case, "last_ind", &st.last_ind, &case.out_i16("last_ind")),
            mismatch(
                case,
                "nb_bits_tot",
                &st.nb_bits_tot,
                &case.out_i16("nb_bits_tot"),
            ),
            mismatch(case, "free_slots", &free_slots, &case.out_i16("free_slots")),
        ]
        .into_iter()
        .flatten()
        .next()
        {
            panic!("{message}");
        }
    }
    assert!(
        g192 > 100 && mime > 100,
        "{g192} G.192 and {mime} MIME cases"
    );
}

/// Every frame of a reference bitstream, read back as the bits the encoder pushed, is written out
/// as the same G.192 bytes: the writer reproduces the reference's `.COD` layout.
#[test]
fn reference_cod_frames_are_written_back_byte_for_byte() {
    let Some(root) = vectors_dir() else {
        assert!(
            !required(),
            "SIPHON_RTP_REQUIRE_VECTORS=1 but the test sequences are missing"
        );
        return;
    };
    let cases = all_cases(&root).expect("cases");
    let mut files = 0;
    let mut frames = 0;
    for case in cases.iter().step_by(23) {
        let original = std::fs::read(root.join(&case.reference)).expect("reference bitstream");
        let words: Vec<u16> = original
            .as_chunks::<2>()
            .0
            .iter()
            .map(|word| u16::from_le_bytes(*word))
            .collect();
        let mut st = fresh();
        let mut written = Vec::new();
        let mut at = 0;
        while at < words.len() {
            // sync word, length, then one word per bit
            assert_eq!(
                words[at], 0x6b21,
                "{}: sync word at word {at}",
                case.reference
            );
            let length = words[at + 1] as usize;
            let body = &words[at + 2..at + 2 + length];
            // pack the bits 16 at a time as the encoder's `push_next_bits` does, the tail one by one
            let bits: Vec<i16> = body.iter().map(|&w| i16::from(w == 0x0081)).collect();
            push_next_bits(&mut st, &bits, length as i16);
            write_indices(&mut st, &mut written, &[], 0).unwrap();
            at += 2 + length;
            frames += 1;
        }
        assert!(
            written == original,
            "{}: rewritten stream differs",
            case.reference
        );
        files += 1;
    }
    assert!(
        files > 10 && frames > 1000,
        "{files} files, {frames} frames"
    );
}
