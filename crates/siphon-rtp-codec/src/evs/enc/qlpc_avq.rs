//! The variable-rate (AVQ) LPC quantiser and its bitstream writer (TS 26.442 `lib_enc/qlpc_avq.c`;
//! TS 26.445 §5.2.2.1.3).

use crate::evs::cnst::{M, NB_SPHERE, TCX_20_CORE};
use crate::evs::com::bitstream::push_next_indice;
use crate::evs::enc::state::EncoderState;
use crate::evs::enc::vlpc_1st_cod::vlpc_1st_cod;
use crate::evs::enc::vlpc_2st_cod::vlpc_2st_cod;
use crate::itu::basic_ops::{add, shl, sub};
use crate::CodecError;

/// `NPRM_LPC_NEW` = `2*(4+2*NB_SPHERE)`: the total number of quantised LPC parameters.
pub const NPRM_LPC_NEW: usize = 2 * (4 + 2 * NB_SPHERE as usize);

/// Words the second-stage indices of one LPC vector can take (`indxt[256]` in the reference).
const SCRATCH_INDICES: usize = 256;

/// `qlpc_avq`: quantise the LSFs `lsf` of the frame end (and, for a TCX10 `core`, `lsfmid` of the
/// middle) with the first-stage codebook and the AVQ (14Q1, x1.28). `lsf_q` / `lsfmid_q` receive
/// the quantised vectors, `index` the quantisation indices (`nb_indices` of them) and `nbbits` the
/// number of bits of each LPC vector (two entries for TCX10, one otherwise).
///
/// `index` must hold `NPRM_LPC_NEW` entries, `nbbits` one (two for TCX10); a shorter slice
/// returns an error before anything is written.
pub fn qlpc_avq(
    lsf: &[i16],
    lsfmid: &[i16],
    lsf_q: &mut [i16],
    lsfmid_q: &mut [i16],
    index: &mut [i16],
    nb_indices: &mut i16,
    nbbits: &mut [i16],
    core: i16,
    sr_core: i32,
) -> Result<(), CodecError> {
    let m = M as usize;
    let tcx10 = sub(core, TCX_20_CORE) != 0;
    if index.len() < NPRM_LPC_NEW || nbbits.len() < if tcx10 { 2 } else { 1 } {
        return Err(CodecError::Malformed("qlpc_avq output buffers too short"));
    }
    let mut lsfmid_q0 = [0_i16; M as usize];
    let mut indxt = [0_i16; SCRATCH_INDICES];
    let mut dummy = [0_i16; M as usize];

    // Init
    let mut tmp_index: usize = 0;
    *nb_indices = 0;

    index[0] = vlpc_1st_cod(lsf, lsf_q, &mut dummy, 0);

    let nbt = vlpc_2st_cod(lsf, lsf_q, &mut indxt, 0, sr_core);
    // nit = 1 + 2 + index[1] + index[2]; nit < NPRM_LPC_NEW(=50 in the comment, 136 in the build)
    let nit = add(add(3, indxt[0]), indxt[1]);
    store(index, 1, &indxt, nit - 1)?;

    tmp_index += usize::try_from(nit).unwrap_or(0);
    *nb_indices = add(*nb_indices, nit);
    nbbits[0] = add(8, nbt);

    *index
        .get_mut(tmp_index)
        .ok_or(CodecError::Malformed("qlpc_avq index overflow"))? = 0;

    if sub(core, TCX_20_CORE) == 0 {
        return Ok(());
    }

    // Quantize intermediate LPC (512 framing)
    tmp_index += 1;
    *nb_indices = add(*nb_indices, 1);

    // LPC2: Abs?
    *index
        .get_mut(tmp_index)
        .ok_or(CodecError::Malformed("qlpc_avq index overflow"))? =
        vlpc_1st_cod(lsfmid, lsfmid_q, &mut dummy, 0);

    let mut nbits = vlpc_2st_cod(lsfmid, lsfmid_q, &mut indxt, 0, sr_core);
    let mut nbt = add(8, nbits);
    let mut nit = add(add(3, indxt[0]), indxt[1]);
    store(index, tmp_index + 1, &indxt, nit - 1)?;

    // LPC2: RelR?
    lsfmid_q0.copy_from_slice(&lsf_q[..m]);
    let mut indxt_rel = [0_i16; SCRATCH_INDICES];
    nbits = vlpc_2st_cod(lsfmid, &mut lsfmid_q0, &mut indxt_rel, 3, sr_core);

    if sub(nbits, nbt) < 0 {
        nbt = nbits;
        nit = add(add(2, indxt_rel[0]), indxt_rel[1]);
        index[tmp_index - 1] = 1;

        lsfmid_q[..m].copy_from_slice(&lsfmid_q0);

        store(index, tmp_index, &indxt_rel, nit)?;
    }

    *nb_indices = add(*nb_indices, nit);
    nbbits[1] = add(1, nbt);

    Ok(())
}

/// `index[at..at + count] = scratch[..count]`, an error when either does not hold that many.
fn store(index: &mut [i16], at: usize, scratch: &[i16], count: i16) -> Result<(), CodecError> {
    let count = usize::try_from(count).unwrap_or(0);
    let target = index
        .get_mut(at..at + count)
        .ok_or(CodecError::Malformed("qlpc_avq index overflow"))?;
    target.copy_from_slice(
        scratch
            .get(..count)
            .ok_or(CodecError::Malformed("qlpc_avq index overflow"))?,
    );
    Ok(())
}

/// `unary_code`: write `ind - 1` one bits and the stop bit; returns the number of bits.
fn unary_code(ind: i16, st: &mut EncoderState) -> i16 {
    let mut nb_bits: i16 = 1;

    // Index bits
    let mut ind = sub(ind, 1);

    while ind > 0 {
        push_next_indice(st, 1, 1);
        nb_bits = add(nb_bits, 1);
        ind -= 1;
    }

    // Stop bit
    push_next_indice(st, 0, 1);

    nb_bits
}

/// `unpack4bits`: write `nbits` bits of `prm`, 4 bits per word (the last word the remainder), or
/// one empty index for none; returns the number of words read.
fn unpack4bits(nbits: i16, prm: &[i16], st: &mut EncoderState) -> i16 {
    let word = |i: i16| {
        usize::try_from(i)
            .ok()
            .and_then(|i| prm.get(i))
            .copied()
            .unwrap_or(0)
    };

    if nbits == 0 {
        push_next_indice(st, 0, 0);
        return 1;
    }
    let mut i: i16 = 0;
    let mut nbits = nbits;
    while nbits > 4 {
        push_next_indice(st, word(i) as u16, 4);
        i = add(i, 1);
        nbits -= 4;
    }
    push_next_indice(st, word(i) as u16, nbits);
    add(i, 1)
}

/// The length of the unary code of the quantiser number `qn` (Q5 = 0, Q6 = 10, Q0 = 110, Q7 =
/// 1110, ...), 0 for Q2, Q3 and Q4.
fn unary_length(qn: i16) -> i16 {
    let mut nb = qn;

    if sub(nb, 6) > 0 {
        nb = sub(nb, 3);
    } else if sub(nb, 4) > 0 {
        nb = sub(nb, 4);
    } else if nb == 0 {
        nb = 3;
    } else {
        nb = 0;
    }
    nb
}

/// `encode_lpc_avq`: write the quantisation indices `param_lpc` of `numlpc` LPC vectors to the
/// bitstream (quantiser type, first-stage index, the quantiser numbers and the AVQ words) and
/// return the number of bits. With `mode == 1` the second vector is not written (it is coded in
/// the TCX10 frame instead).
pub fn encode_lpc_avq(st: &mut EncoderState, numlpc: i16, param_lpc: &[i16], mode: i16) -> i16 {
    let param = |j: i16| {
        usize::try_from(j)
            .ok()
            .and_then(|j| param_lpc.get(j))
            .copied()
            .unwrap_or(0)
    };
    let mut st1: i16 = 0;
    let mut j: i16 = 0;
    let mut nb_bits: i16 = 0;

    for k in 0..numlpc {
        // Retrieve quantizer type
        let mut q_type: i16 = 0;
        if k != 0 {
            q_type = param(j);
            j = add(j, 1);
        }

        // Determine number of AVQ indices
        if q_type == 0 {
            st1 = param(j);
            j = add(j, 1);
        }
        let qn1 = param(j);
        j = add(j, 1);
        let qn2 = param(j);
        j = add(j, 1);
        let nb_ind = add(qn1, qn2);

        if k == 0 || (k == 1 && mode != 1) {
            // Encode quantizer type
            let mut nb: i16 = 0;
            if k != 0 {
                nb = 1;
                push_next_indice(st, q_type as u16, nb);
            }
            nb_bits = add(nb_bits, nb);

            // Encode quantizer data
            if q_type == 0 {
                // Absolute quantizer with 1st stage stochastic codebook
                push_next_indice(st, st1 as u16, 8);
                nb_bits = add(nb_bits, 8);
            }

            // 2 bits to specify Q2,Q3,Q4,ext
            nb_bits = add(nb_bits, 4);
            let mut i = sub(qn1, 2);

            if i < 0 || sub(i, 3) > 0 {
                i = 3;
            }
            push_next_indice(st, i as u16, 2);

            i = sub(qn2, 2);

            if i < 0 || sub(i, 3) > 0 {
                i = 3;
            }
            push_next_indice(st, i as u16, 2);

            // Unary code for abs and rel LPC0/LPC2
            // Q5 = 0, Q6=10, Q0=110, Q7=1110, ...
            nb = unary_length(qn1);
            if nb > 0 {
                unary_code(nb, st);
            }
            nb_bits = add(nb_bits, nb);

            nb = unary_length(qn2);
            if nb > 0 {
                unary_code(nb, st);
            }
            nb_bits = add(nb_bits, nb);

            let mut avq_bits = shl(qn1, 2);
            unpack4bits(
                avq_bits,
                usize::try_from(j)
                    .ok()
                    .and_then(|j| param_lpc.get(j..))
                    .unwrap_or(&[]),
                st,
            );
            j = add(j, qn1);
            nb_bits = add(nb_bits, avq_bits);

            avq_bits = shl(qn2, 2);
            unpack4bits(
                avq_bits,
                usize::try_from(j)
                    .ok()
                    .and_then(|j| param_lpc.get(j..))
                    .unwrap_or(&[]),
                st,
            );
            j = add(j, qn2);
            nb_bits = add(nb_bits, avq_bits);
        } else {
            j = add(j, nb_ind);
        }
    }

    nb_bits
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evs::com::bitstream::reset_indices_enc;
    use crate::evs::rom::DICO_LSF_ABS_8B;

    fn fresh() -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        reset_indices_enc(&mut st);
        st
    }

    fn written(st: &EncoderState) -> Vec<(u16, i16)> {
        st.ind_list[..st.next_ind as usize]
            .iter()
            .map(|indice| (indice.value, indice.nb_bits))
            .collect()
    }

    #[test]
    fn a_codebook_vector_is_coded_as_its_index_and_two_empty_avq_sets() {
        let entry = 5_usize;
        let lsf = &DICO_LSF_ABS_8B[entry * 16..(entry + 1) * 16];
        let (mut lsf_q, mut lsfmid_q) = ([0i16; 16], [0x5555i16; 16]);
        let (mut index, mut nb_indices, mut nbbits) =
            ([0x5555i16; NPRM_LPC_NEW], 0, [0x5555i16; 2]);
        qlpc_avq(
            lsf,
            lsf,
            &mut lsf_q,
            &mut lsfmid_q,
            &mut index,
            &mut nb_indices,
            &mut nbbits,
            TCX_20_CORE,
            12800,
        )
        .expect("buffers are long enough");
        assert_eq!(&lsf_q[..], lsf);
        // index, the two quantiser numbers (0: no AVQ words) and the type flag of a next vector
        assert_eq!(&index[..4], &[5, 0, 0, 0]);
        assert_eq!(index[4], 0x5555);
        assert_eq!(nb_indices, 3);
        // 8 bits of the first stage and the 10 of the empty second stage
        assert_eq!(nbbits, [18, 0x5555]);
        // a TCX20 frame leaves the middle LPC alone
        assert!(lsfmid_q.iter().all(|&value| value == 0x5555));
    }

    #[test]
    fn a_tcx10_frame_also_codes_the_middle_lpc() {
        let entry = 9_usize;
        let lsf = &DICO_LSF_ABS_8B[entry * 16..(entry + 1) * 16];
        let (mut lsf_q, mut lsfmid_q) = ([0i16; 16], [0i16; 16]);
        let (mut index, mut nb_indices, mut nbbits) = ([0x5555i16; NPRM_LPC_NEW], 0, [0i16; 2]);
        qlpc_avq(
            lsf,
            lsf,
            &mut lsf_q,
            &mut lsfmid_q,
            &mut index,
            &mut nb_indices,
            &mut nbbits,
            2,
            12800,
        )
        .expect("buffers are long enough");
        // the same vector as the middle LPC: absolute (type 0) and no AVQ words, or the relative
        // one with no words (type 1) when that is cheaper
        assert_eq!(&lsfmid_q[..], lsf);
        assert_eq!(&index[..3], &[9, 0, 0]);
        assert!(index[3] == 0 || index[3] == 1);
        assert!(nb_indices > 3);
        assert!(nbbits[1] <= 1 + 18);
    }

    #[test]
    fn short_output_buffers_are_refused_before_anything_is_written() {
        let lsf = [1000i16; 16];
        let (mut lsf_q, mut lsfmid_q) = ([0x5555i16; 16], [0x5555i16; 16]);
        let (mut nb_indices, mut nbbits) = (0, [0i16; 2]);
        let mut short = [0x5555i16; 12];
        assert!(qlpc_avq(
            &lsf,
            &lsf,
            &mut lsf_q,
            &mut lsfmid_q,
            &mut short,
            &mut nb_indices,
            &mut nbbits,
            1,
            12800
        )
        .is_err());
        assert!(short.iter().all(|&word| word == 0x5555));
        assert!(lsf_q.iter().all(|&word| word == 0x5555));
        let mut index = [0i16; NPRM_LPC_NEW];
        assert!(qlpc_avq(
            &lsf,
            &lsf,
            &mut lsf_q,
            &mut lsfmid_q,
            &mut index,
            &mut nb_indices,
            &mut nbbits[..1],
            2,
            12800
        )
        .is_err());
    }

    #[test]
    fn the_unary_code_of_a_quantiser_number() {
        // Q5 = 0, Q6 = 10, Q0 = 110, Q7 = 1110
        for (qn, length) in [
            (2, 0),
            (3, 0),
            (4, 0),
            (5, 1),
            (6, 2),
            (0, 3),
            (7, 4),
            (8, 5),
        ] {
            assert_eq!(unary_length(qn), length, "Q{qn}");
        }
        let mut st = fresh();
        assert_eq!(unary_code(3, &mut st), 3);
        assert_eq!(written(&st), [(1, 1), (1, 1), (0, 1)]);
    }

    #[test]
    fn avq_words_go_out_four_bits_at_a_time_and_none_as_an_empty_index() {
        let mut st = fresh();
        assert_eq!(unpack4bits(0, &[], &mut st), 1);
        assert_eq!(written(&st), [(0, 0)]);
        let mut st = fresh();
        assert_eq!(unpack4bits(10, &[0xA, 0xB, 0x3], &mut st), 3);
        assert_eq!(written(&st), [(0xA, 4), (0xB, 4), (3, 2)]);
    }

    #[test]
    fn the_first_lpc_is_written_with_its_first_stage_and_empty_avq_sets() {
        let mut st = fresh();
        // first stage index 5, both quantiser numbers 0
        let bits = encode_lpc_avq(&mut st, 1, &[5, 0, 0, 0], 0);
        assert_eq!(bits, 8 + 4 + 3 + 3);
        assert_eq!(
            written(&st),
            [
                (5, 8),
                (3, 2),
                (3, 2),
                (1, 1),
                (1, 1),
                (0, 1),
                (1, 1),
                (1, 1),
                (0, 1),
                (0, 0),
                (0, 0)
            ]
        );
    }

    #[test]
    fn the_second_lpc_is_left_to_the_tcx10_frame_in_mode_1() {
        // two vectors: [st1, qn1, qn2, flag, st1', qn1', qn2']
        let param = [5, 0, 0, 0, 7, 0, 0];
        let mut both = fresh();
        let mut first_only = fresh();
        let bits_both = encode_lpc_avq(&mut both, 2, &param, 0);
        let bits_first = encode_lpc_avq(&mut first_only, 2, &param, 1);
        assert_eq!(bits_first, 18);
        // the second vector adds its type flag, first stage, quantiser numbers and unary codes
        assert_eq!(bits_both, 18 + 1 + 8 + 4 + 3 + 3);
        assert!(both.next_ind > first_only.next_ind);
    }
}
