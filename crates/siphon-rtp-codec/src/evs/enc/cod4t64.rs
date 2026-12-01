//! The 20 to 88 bit algebraic codebook of 4 tracks x 16 positions, AMR-WB IO and EVS pulse
//! indexing (TS 26.442 `lib_enc/cod4t64_fx.c`; TS 26.445 §5.2.3.1.5).

use crate::evs::cnst::{L_SUBFR, NB_POS_FCB_4T, NB_TRACK_FCB_4T, NPMAXPT};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::math_op::i_mult2;
use crate::evs::enc::acelp_enc_util::{
    e_acelp_weighted_code, IND_ACELP_SUBFR_LOOP_START, TRACKPOS_FIXED_FIRST,
};
use crate::evs::enc::enc_acelp::{e_acelp_4tsearch, e_acelp_indexing};
use crate::evs::enc::enc_acelpx::e_acelp_4tsearchx;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::types::PulseConfig;
use crate::evs::rom::{PI_FACTOR_FX, PI_OFFSET_FX, PI_SELECT_TABLE_FX};
use crate::itu::basic_ops::{
    abs_s, add, extract_l, l_add, l_deposit_l, l_mult, l_shl, l_shr, l_sub, shl, shr, sub,
};

const SUBFR: usize = L_SUBFR as usize;

/// `IND_ALG_CDBK_4T64`, `IND_ALG_CDBK_4T64_1` and `IND_ALG_CDBK_4T64_2`: one slot of the list of
/// indices (they all name `TAG_ACELP_SUBFR_LOOP_START`).
const IND_ALG_CDBK_4T64: i16 = IND_ACELP_SUBFR_LOOP_START;
const IND_ALG_CDBK_4T64_1: i16 = IND_ACELP_SUBFR_LOOP_START;
const IND_ALG_CDBK_4T64_2: i16 = IND_ACELP_SUBFR_LOOP_START;

/// `acelp_4t64_fx`: 20, 36, 44, 52, 64, 72, 88 bit (AMR-WB IO) and 20 .. 87 bit (EVS) algebraic
/// codebook, 4 tracks x 16 positions = 64 samples (20 bits: 4 pulses, 36: 8, 44: 10, 52: 12, 64:
/// 16, 72: 18, 88: 24). Every pulse has two possible amplitudes (+1 or -1) and sixteen positions.
///
/// `dn` is the correlation between the target and `h` (made positive in place), `cn` the residual
/// after long-term prediction, `h` the impulse response of the weighted synthesis filter (Q12),
/// `r` the autocorrelation values (read when `acelpautoc` is set), `code` (Q9) and `y` (Q9) the
/// outputs, `cmpl_flag` the complexity reduction. The index is pushed to the list of indices of
/// `st`. Returns the number of saved bits, which is always zero in the reference.
pub fn acelp_4t64(
    st: &mut EncoderState,
    dn: &mut [i16],
    cn: &[i16],
    h: &[i16],
    r: &[i16],
    acelpautoc: i16,
    code: &mut [i16],
    y: &mut [i16],
    nbbits: i16,
    cmpl_flag: i16,
    opt_amr_wb: i16,
) -> i16 {
    let mut ind = [0i16; (NPMAXPT * NB_TRACK_FCB_4T) as usize + 32]; // VE3: why +32 ???
    let saved_bits = 0i16;
    let mut config = PulseConfig::zeroed();
    let mut indexing_indices = [0u16; 6];

    // `config.nbpos` entries a configuration does not set are never read.
    match nbbits {
        // EVS/AMR-WB pulse indexing: 20 bits, 4 pulses, 4 tracks
        20 => {
            config.nbiter = 4; // 4x12x16=768 loop
            config.alp = 16384; // 2 in Q13
            config.nb_pulse = 4;
            config.fixedpulses = 0;
            config.nbpos[0] = 4;
            config.nbpos[1] = 8;
        }
        // EVS pulse indexing: 28 bits, 6 pulses, 4 tracks
        28 => {
            config.nbiter = 4; // 4x20x16=1280 loops
            config.alp = 8192; // coeff for sign setting
            config.nb_pulse = 6;
            config.fixedpulses = 0;
            config.nbpos[0] = 6;
            config.nbpos[1] = 6;
            config.nbpos[2] = 8;
        }
        // EVS/AMR-WB pulse indexing: 36 bits, 8 pulses, 4 tracks
        36 => {
            config.nbiter = 4; // 4x20x16=1280 loops
            config.alp = 8192; // coeff for sign setting
            config.nb_pulse = 8;
            config.fixedpulses = 2;
            config.nbpos[0] = 4;
            config.nbpos[1] = 8;
            config.nbpos[2] = 8;
        }
        // EVS (43 bits) / AMR-WB (44 bits) pulse indexing: 10 pulses, 4 tracks
        43 | 44 => {
            config.nbiter = 4; // 4x26x16=1664 loops
            config.alp = 8192;
            config.nb_pulse = 10;
            config.fixedpulses = 2;
            config.nbpos[0] = 4;
            config.nbpos[1] = 6;
            config.nbpos[2] = 8;
            config.nbpos[3] = 8;
        }
        // EVS (50 bits) / AMR-WB (52 bits) pulse indexing: 12 pulses, 4 tracks
        50 | 52 => {
            config.nbiter = 4; // 4x26x16=1664 loops
            config.alp = 8192;
            config.nb_pulse = 12;
            config.fixedpulses = 4;
            config.nbpos[0] = 4;
            config.nbpos[1] = 6;
            config.nbpos[2] = 8;
            config.nbpos[3] = 8;
        }
        // EVS (62 bits) / AMR-WB (64 bits) pulse indexing: 16 pulses, 4 tracks
        62 | 64 => {
            config.nbiter = 3; // 3x36x16=1728 loops
            config.alp = 6554;
            config.nb_pulse = 16;
            config.fixedpulses = 4;
            config.nbpos[..6].copy_from_slice(&[4, 4, 6, 6, 8, 8]);
        }
        // AMR-WB pulse indexing: 72 bits, 18 pulses, 4 tracks
        72 => {
            config.nbiter = 3; // 3x35x16=1680 loops
            config.alp = 6144;
            config.nb_pulse = 18;
            config.fixedpulses = 4;
            config.nbpos[..7].copy_from_slice(&[2, 3, 4, 5, 6, 7, 8]);
        }
        // AMR-WB pulse indexing: 88 bits, 24 pulses, 4 tracks
        88 => {
            config.nbiter = 2; // 2x53x16=1696 loop
            config.alp = 4096;
            config.nb_pulse = 24;
            config.fixedpulses = 4;
            config.nbpos[..10].copy_from_slice(&[2, 2, 3, 4, 5, 6, 7, 8, 8, 8]);
        }
        // EVS pulse indexing: 87 bits, 26 pulses, 4 tracks
        87 => {
            config.nbiter = 1;
            config.alp = 4096;
            config.nb_pulse = 26;
            config.fixedpulses = 4;
            config.nbpos[..11].copy_from_slice(&[4, 6, 6, 8, 8, 8, 8, 8, 8, 8, 8]);
        }
        // The bit allocation tables only name the widths above; the reference leaves the
        // configuration uninitialised for any other (zeroed here: no pulse is searched).
        _ => {}
    }

    // reduce the number of iterations as a compromise between the performance and complexity
    if cmpl_flag > 0 {
        config.nbiter = cmpl_flag;
    }

    config.codetrackpos = TRACKPOS_FIXED_FIRST;
    config.bits = nbbits;

    if acelpautoc != 0 {
        e_acelp_4tsearchx(dn, cn, r, code, &config, &mut ind);

        // Generate weighted code
        e_acelp_weighted_code(code, h, 12, y);
    } else {
        e_acelp_4tsearch(dn, cn, h, code, &config, &mut ind, y);

        for value in &mut y[..SUBFR] {
            *value = shr(*value, 3); // Q9
        }
    }

    // Indexing
    if opt_amr_wb == 0 {
        // The arithmetic coding of the tracks accumulates through the STL `Carry`, which `st`
        // owns. The bits the joint coding saves are not reported: the reference resets them.
        let _saved = e_acelp_indexing(
            code,
            &config,
            NB_TRACK_FCB_4T,
            &mut indexing_indices,
            &mut st.stl,
        );

        let wordcnt = shr(nbbits, 4) as usize;
        let bitcnt = nbbits & 15;
        for &word in &indexing_indices[..wordcnt] {
            push_indice(st, IND_ALG_CDBK_4T64, word, 16);
        }
        if bitcnt != 0 {
            push_indice(st, IND_ALG_CDBK_4T64, indexing_indices[wordcnt], bitcnt);
        }
    } else {
        // AMR-WB pulse indexing
        let track_k = |track: i16| -> usize { i_mult2(track, NPMAXPT) as usize };
        match nbbits {
            20 => {
                for track in 0..NB_TRACK_FCB_4T {
                    let k = track_k(track);
                    let index = quant_1p_n1(ind[k], 4);
                    push_indice(st, IND_ALG_CDBK_4T64, index as u16, 5);
                }
            }
            36 => {
                for track in 0..NB_TRACK_FCB_4T {
                    let k = track_k(track);
                    let index = quant_2p_2n1(ind[k], ind[k + 1], 4);
                    push_indice(st, IND_ALG_CDBK_4T64, index as u16, 9);
                }
            }
            44 => {
                for track in 0..NB_TRACK_FCB_4T - 2 {
                    let k = track_k(track);
                    let index = quant_3p_3n1(ind[k], ind[k + 1], ind[k + 2], 4);
                    push_indice(st, IND_ALG_CDBK_4T64, index as u16, 13);
                }

                for track in 2..NB_TRACK_FCB_4T {
                    let k = track_k(track);
                    let index = quant_2p_2n1(ind[k], ind[k + 1], 4);
                    push_indice(st, IND_ALG_CDBK_4T64, index as u16, 9);
                }
            }
            52 => {
                for track in 0..NB_TRACK_FCB_4T {
                    let k = track_k(track);
                    let index = quant_3p_3n1(ind[k], ind[k + 1], ind[k + 2], 4);
                    push_indice(st, IND_ALG_CDBK_4T64, index as u16, 13);
                }
            }
            64 => {
                for track in 0..NB_TRACK_FCB_4T {
                    let k = track_k(track);
                    let l_index = quant_4p_4n(&ind[k..], 4);
                    let index = extract_l(l_shr(l_index, 14) & 3);
                    push_indice(st, IND_ALG_CDBK_4T64_1, index as u16, 2);
                }

                for track in 0..NB_TRACK_FCB_4T {
                    let k = track_k(track);
                    let l_index = quant_4p_4n(&ind[k..], 4);
                    let index = extract_l(l_index & 0x3FFF);
                    push_indice(st, IND_ALG_CDBK_4T64_2, index as u16, 14);
                }
            }
            72 => {
                for track in 0..NB_TRACK_FCB_4T - 2 {
                    let k = track_k(track);
                    let l_index = quant_5p_5n(&ind[k..], 4);
                    let index = extract_l(l_shr(l_index, 10) & 0x03FF);
                    push_indice(st, IND_ALG_CDBK_4T64_1, index as u16, 10);
                }

                for track in 2..NB_TRACK_FCB_4T {
                    let k = track_k(track);
                    let l_index = quant_4p_4n(&ind[k..], 4);
                    let index = extract_l(l_shr(l_index, 14) & 3);
                    push_indice(st, IND_ALG_CDBK_4T64_1, index as u16, 2);
                }

                for track in 0..NB_TRACK_FCB_4T - 2 {
                    let k = track_k(track);
                    let l_index = quant_5p_5n(&ind[k..], 4);
                    let index = extract_l(l_index & 0x03FF);
                    push_indice(st, IND_ALG_CDBK_4T64_2, index as u16, 10);
                }

                for track in 2..NB_TRACK_FCB_4T {
                    let k = track_k(track);
                    let l_index = quant_4p_4n(&ind[k..], 4);
                    let index = extract_l(l_index & 0x3FFF);
                    push_indice(st, IND_ALG_CDBK_4T64_2, index as u16, 14);
                }
            }
            88 => {
                for track in 0..NB_TRACK_FCB_4T {
                    let k = track_k(track);
                    let l_index = quant_6p_6n_2(&ind[k..], 4);
                    let index = extract_l(l_shr(l_index, 11) & 0x07FF);
                    push_indice(st, IND_ALG_CDBK_4T64_1, index as u16, 11);
                }

                for track in 0..NB_TRACK_FCB_4T {
                    let k = track_k(track);
                    let l_index = quant_6p_6n_2(&ind[k..], 4);
                    let index = extract_l(l_index & 0x07FF);
                    push_indice(st, IND_ALG_CDBK_4T64_2, index as u16, 11);
                }
            }
            _ => {}
        }
    }

    saved_bits
}

/// A row of `PI_select_table_fx` / `PI_offset_fx`; an index past the table (never reached by a
/// pulse configuration of the codebook) reads as zero.
fn pi_select(row: i32, column: i32) -> i32 {
    usize::try_from(row)
        .ok()
        .and_then(|row| PI_SELECT_TABLE_FX.get(row))
        .and_then(|values| {
            usize::try_from(column)
                .ok()
                .and_then(|column| values.get(column))
        })
        .copied()
        .unwrap_or(0)
}

/// `fcb_encode_cl_fx`: the class index of the pulses on a track.
fn fcb_encode_cl(buffer: &[i32], pulse_num: i32, pos_num: i32) -> i32 {
    let mut temp1 = l_sub(l_add(pos_num, pulse_num), 1);
    let mut temp2 = l_add(pulse_num, 0);

    let mut k = l_sub(pi_select(temp1, pulse_num), 1);
    temp1 = l_sub(temp1, 1);

    for &item in &buffer[..pulse_num.max(0) as usize] {
        k = l_sub(k, pi_select(l_sub(temp1, item), temp2));
        temp2 -= 1;
        temp1 = l_sub(temp1, 1);
    }

    k
}

/// `fcb_encode_PI_fx`: the index of the pulses on a track.
fn fcb_encode_pi(v: &[i16], pulse_num: i32) -> i32 {
    let mut sector_p = [0i16; 7];
    let mut sector_p_num = [0i32; 7];
    let mut pulse_pos_num = 0i32;

    // order the pulse position
    let sign = pre_process(v, &mut sector_p, &mut sector_p_num, &mut pulse_pos_num);

    // encode the position
    let mut code_index = fcb_encode_position(&sector_p, 16, pulse_pos_num, 1);
    // encode the class and compute class offset
    code_index = l_add(
        code_index,
        fcb_encode_class(&sector_p_num, pulse_num, pulse_pos_num),
    );

    let offset = usize::try_from(pulse_num)
        .ok()
        .and_then(|row| PI_OFFSET_FX.get(row))
        .and_then(|values| {
            usize::try_from(l_sub(l_add(pulse_num, 1), pulse_pos_num))
                .ok()
                .and_then(|column| values.get(column))
        })
        .copied()
        .unwrap_or(0);
    l_add(
        offset,
        l_add(l_shl(code_index, extract_l(pulse_pos_num)), sign),
    )
}

/// `fcb_encode_class_fx`: the class offset.
fn fcb_encode_class(sector_6p_num: &[i32], pulse_num: i32, pulse_pos_num: i32) -> i32 {
    let mut vector_class = [0i32; 6];
    let mut mn9_offet = l_deposit_l(0);

    if l_sub(pulse_pos_num, pulse_num) < 0 {
        let mut next = 0usize;
        for i in 0..pulse_pos_num.max(0) {
            for _ in 0..sector_6p_num[i as usize] - 1 {
                if let Some(slot) = vector_class.get_mut(next) {
                    *slot = i;
                }
                next += 1;
            }
        }
        let k = fcb_encode_cl(
            &vector_class,
            l_sub(pulse_num, pulse_pos_num),
            pulse_pos_num,
        );
        let factor = PI_FACTOR_FX
            .get(pulse_pos_num.max(0) as usize)
            .copied()
            .unwrap_or(0);
        for _ in 0..k.max(0) {
            mn9_offet = l_add(mn9_offet, i32::from(factor));
        }
    }
    mn9_offet
}

/// `fcb_encode_position_fx`: the index of the positions which have a pulse.
fn fcb_encode_position(pos_vector: &[i16], n: i32, pos_num: i32, flag: i32) -> i32 {
    let mut n = n;
    let mut mmm1 = l_sub(pi_select(n, pos_num), 1);
    let mut temp2 = pos_num;

    for &position in &pos_vector[..pos_num.max(0) as usize] {
        // flag: no decrease of n
        mmm1 = l_sub(
            mmm1,
            pi_select(l_sub(n, i32::from(add(position, 1))), temp2),
        );
        temp2 -= 1;
        if flag == 0 {
            n = l_sub(n, 1);
        }
    }

    mmm1
}

/// `quant_1p_N1_fx`: quantisation of 1 pulse with N+1 bits.
fn quant_1p_n1(pos: i16, n: i16) -> i16 {
    let mask = sub(shl(1, n), 1); // mask = ((1<<N)-1)

    let mut index = pos & mask;
    if pos & NB_POS_FCB_4T != 0 {
        index = add(index, shl(1, n)); // index += 1 << N
    }
    index
}

/// `quant_2p_2N1_fx`: quantisation of 2 pulses with 2*N+1 bits.
pub(crate) fn quant_2p_2n1(pos1: i16, pos2: i16, n: i16) -> i16 {
    let mask = sub(shl(1, n), 1); // mask = ((1<<N)-1)

    let mut index;
    if ((pos2 ^ pos1) & NB_POS_FCB_4T) == 0 {
        // sign of 1st pulse == sign of 2th pulse
        if sub(pos1, pos2) <= 0 {
            // index = ((pos1 & mask) << N) + (pos2 & mask)
            index = add(shl(pos1 & mask, n), pos2 & mask);
        } else {
            // index = ((pos2 & mask) << N) + (pos1 & mask)
            index = add(shl(pos2 & mask, n), pos1 & mask);
        }
        if (pos1 & NB_POS_FCB_4T) != 0 {
            let tmp = shl(n, 1);
            index = add(index, shl(1, tmp)); // index += 1 << (2*N)
        }
    } else if sub(pos1 & mask, pos2 & mask) <= 0 {
        // sign of 1st pulse != sign of 2th pulse
        // index = ((pos2 & mask) << N) + (pos1 & mask)
        index = add(shl(pos2 & mask, n), pos1 & mask);
        if (pos2 & NB_POS_FCB_4T) != 0 {
            let tmp = shl(n, 1); // index += 1 << (2*N)
            index = add(index, shl(1, tmp));
        }
    } else {
        // index = ((pos1 & mask) << N) + (pos2 & mask)
        index = add(shl(pos1 & mask, n), pos2 & mask);
        if (pos1 & NB_POS_FCB_4T) != 0 {
            let tmp = shl(n, 1);
            index = add(index, shl(1, tmp)); // index += 1 << (2*N)
        }
    }

    index
}

/// `quant_3p_3N1_fx`: quantisation of 3 pulses with 3*N+1 bits.
fn quant_3p_3n1(pos1: i16, pos2: i16, pos3: i16, n: i16) -> i16 {
    let nb_pos = shl(1, sub(n, 1)); // nb_pos = (1<<(N-1))

    if ((pos1 ^ pos2) & nb_pos) == 0 {
        let mut index = quant_2p_2n1(pos1, pos2, sub(n, 1));
        // index += (pos1 & nb_pos) << N
        index = add(index, shl(pos1 & nb_pos, n));
        // index += quant_1p_N1_fx(pos3, N) << (2*N)
        add(index, shl(quant_1p_n1(pos3, n), shl(n, 1)))
    } else if ((pos1 ^ pos3) & nb_pos) == 0 {
        let mut index = quant_2p_2n1(pos1, pos3, sub(n, 1));
        index = add(index, shl(pos1 & nb_pos, n));
        // index += quant_1p_N1_fx(pos2, N) << (2*N)
        add(index, shl(quant_1p_n1(pos2, n), shl(n, 1)))
    } else {
        let mut index = quant_2p_2n1(pos2, pos3, sub(n, 1));
        // index += (pos2 & nb_pos) << N
        index = add(index, shl(pos2 & nb_pos, n));
        // index += quant_1p_N1_fx(pos1, N) << (2*N)
        add(index, shl(quant_1p_n1(pos1, n), shl(n, 1)))
    }
}

/// `quant_4p_4N1_fx`: quantisation of 4 pulses with 4*N+1 bits.
fn quant_4p_4n1(pos1: i16, pos2: i16, pos3: i16, pos4: i16, n: i16) -> i32 {
    let nb_pos = shl(1, sub(n, 1)); // nb_pos = (1<<(N-1))

    if ((pos1 ^ pos2) & nb_pos) == 0 {
        let mut index = i32::from(quant_2p_2n1(pos1, pos2, sub(n, 1)));
        // index += (pos1 & nb_pos) << N
        index = l_add(index, l_shl(l_deposit_l(pos1 & nb_pos), n));
        // index += quant_2p_2N1_fx(pos3, pos4, N) << (2*N)
        l_add(
            index,
            l_shl(i32::from(quant_2p_2n1(pos3, pos4, n)), shl(n, 1)),
        )
    } else if ((pos1 ^ pos3) & nb_pos) == 0 {
        let mut index = i32::from(quant_2p_2n1(pos1, pos3, sub(n, 1)));
        index = l_add(index, l_shl(l_deposit_l(pos1 & nb_pos), n));
        // index += quant_2p_2N1_fx(pos2, pos4, N) << (2*N)
        l_add(
            index,
            l_shl(i32::from(quant_2p_2n1(pos2, pos4, n)), shl(n, 1)),
        )
    } else {
        let mut index = i32::from(quant_2p_2n1(pos2, pos3, sub(n, 1)));
        // index += (pos2 & nb_pos) << N
        index = l_add(index, l_shl(l_deposit_l(pos2 & nb_pos), n));
        // index += quant_2p_2N1_fx(pos1, pos4, N) << (2*N)
        l_add(
            index,
            l_shl(i32::from(quant_2p_2n1(pos1, pos4, n)), shl(n, 1)),
        )
    }
}

/// Split the first `count` positions of `pos` by bit `nb_pos` into `(pos_a, a, pos_b, b)`: the
/// ones without the bit in order into `pos_a`, the others into `pos_b`.
fn split_positions<const N: usize>(
    pos: &[i16],
    count: usize,
    nb_pos: i16,
) -> ([i16; N], usize, [i16; N]) {
    let mut pos_a = [0i16; N];
    let mut pos_b = [0i16; N];
    let (mut i, mut j) = (0, 0);
    for &position in &pos[..count] {
        if (position & nb_pos) == 0 {
            pos_a[i] = position;
            i += 1;
        } else {
            pos_b[j] = position;
            j += 1;
        }
    }
    (pos_a, i, pos_b)
}

/// `quant_4p_4N_fx`: quantisation of 4 pulses with 4*N bits.
fn quant_4p_4n(pos: &[i16], n: i16) -> i32 {
    let n_1 = n - 1;
    let nb_pos = shl(1, n_1); // nb_pos = (1<<n_1)

    let (pos_a, i, pos_b) = split_positions::<4>(pos, 4, nb_pos);

    let mut index = match i {
        0 => {
            let tmp = sub(shl(n, 2), 3); // index = 1 << ((4*N)-3)
            let index = l_shl(1, tmp);
            // index += quant_4p_4N1_fx(posB[0], posB[1], posB[2], posB[3], n_1)
            l_add(
                index,
                quant_4p_4n1(pos_b[0], pos_b[1], pos_b[2], pos_b[3], n_1),
            )
        }
        1 => {
            // index = quant_1p_N1_fx(posA[0], n_1) << ((3*n_1)+1)
            let tmp = add(extract_l(l_shr(l_mult(3, n_1), 1)), 1);
            let index = l_shl(i32::from(quant_1p_n1(pos_a[0], n_1)), tmp);
            // index += quant_3p_3N1_fx(posB[0], posB[1], posB[2], n_1)
            l_add(
                index,
                i32::from(quant_3p_3n1(pos_b[0], pos_b[1], pos_b[2], n_1)),
            )
        }
        2 => {
            // index = quant_2p_2N1_fx(posA[0], posA[1], n_1) << ((2*n_1)+1)
            let tmp = add(shl(n_1, 1), 1);
            let index = l_shl(i32::from(quant_2p_2n1(pos_a[0], pos_a[1], n_1)), tmp);
            // index += quant_2p_2N1_fx(posB[0], posB[1], n_1)
            l_add(index, i32::from(quant_2p_2n1(pos_b[0], pos_b[1], n_1)))
        }
        3 => {
            // index = quant_3p_3N1_fx(posA[0], posA[1], posA[2], n_1) << N
            let index = l_shl(
                i32::from(quant_3p_3n1(pos_a[0], pos_a[1], pos_a[2], n_1)),
                n,
            );
            // index += quant_1p_N1_fx(posB[0], n_1)
            l_add(index, i32::from(quant_1p_n1(pos_b[0], n_1)))
        }
        // `i` counts the positions of four: 4 is the only other value
        _ => quant_4p_4n1(pos_a[0], pos_a[1], pos_a[2], pos_a[3], n_1),
    };
    let tmp = sub(shl(n, 2), 2); // index += (i & 3) << ((4*N)-2)
    index = l_add(index, l_shl(l_deposit_l(i as i16) & 3, tmp));

    index
}

/// `quant_5p_5N_fx`: quantisation of 5 pulses with 5*N bits.
fn quant_5p_5n(pos: &[i16], n: i16) -> i32 {
    let n_1 = n - 1;
    let nb_pos = shl(1, n_1); // nb_pos = (1<<n_1)

    let (pos_a, i, pos_b) = split_positions::<5>(pos, 5, nb_pos);

    let high_bit = |_: ()| -> i32 {
        let tmp = sub(extract_l(l_shr(l_mult(5, n), 1)), 1); // ((5*N)-1)
        l_shl(1, tmp) // index = 1 << ((5*N)-1)
    };
    // index += quant_3p_3N1_fx(posB[0], posB[1], posB[2], n_1) << ((2*N)+1)
    let three_pulses_b = || -> i32 {
        let tmp = add(shl(n, 1), 1);
        l_shl(
            i32::from(quant_3p_3n1(pos_b[0], pos_b[1], pos_b[2], n_1)),
            tmp,
        )
    };
    // index = quant_3p_3N1_fx(posA[0], posA[1], posA[2], n_1) << ((2*N)+1)
    let three_pulses_a = || -> i32 {
        let tmp = add(shl(n, 1), 1);
        l_shl(
            i32::from(quant_3p_3n1(pos_a[0], pos_a[1], pos_a[2], n_1)),
            tmp,
        )
    };

    match i {
        0 => {
            let mut index = high_bit(());
            index = l_add(index, three_pulses_b());
            // index += quant_2p_2N1_fx(posB[3], posB[4], N)
            l_add(index, i32::from(quant_2p_2n1(pos_b[3], pos_b[4], n)))
        }
        1 => {
            let mut index = high_bit(());
            index = l_add(index, three_pulses_b());
            // index += quant_2p_2N1_fx(posB[3], posA[0], N)
            l_add(index, i32::from(quant_2p_2n1(pos_b[3], pos_a[0], n)))
        }
        2 => {
            let mut index = high_bit(());
            index = l_add(index, three_pulses_b());
            // index += quant_2p_2N1_fx(posA[0], posA[1], N)
            l_add(index, i32::from(quant_2p_2n1(pos_a[0], pos_a[1], n)))
        }
        3 => {
            let index = three_pulses_a();
            // index += quant_2p_2N1_fx(posB[0], posB[1], N)
            l_add(index, i32::from(quant_2p_2n1(pos_b[0], pos_b[1], n)))
        }
        4 => {
            let index = three_pulses_a();
            // index += quant_2p_2N1_fx(posA[3], posB[0], N)
            l_add(index, i32::from(quant_2p_2n1(pos_a[3], pos_b[0], n)))
        }
        // i == 5: the reference prints an error for anything outside 0..=5, which five positions
        // cannot reach
        _ => {
            let index = three_pulses_a();
            // index += quant_2p_2N1_fx(posA[3], posA[4], N)
            l_add(index, i32::from(quant_2p_2n1(pos_a[3], pos_a[4], n)))
        }
    }
}

/// `quant_6p_6N_2_fx`: quantisation of 6 pulses with (6*N)-2 bits.
fn quant_6p_6n_2(pos: &[i16], n: i16) -> i32 {
    // N and n_1 are constants: the reference does not use basic operators for them
    let n_1 = n - 1;
    let nb_pos = shl(1, n_1); // nb_pos = (1<<n_1)

    let (pos_a, mut i, pos_b) = split_positions::<6>(pos, 6, nb_pos);

    let mut index = match i {
        0 => {
            let mut index = l_shl(1, 6 * n - 5); // index = 1 << ((6*N)-5)
                                                 // index += quant_5p_5N_fx(posB, n_1) << N
            index = l_add(index, l_shl(quant_5p_5n(&pos_b, n_1), n));
            // index += quant_1p_N1_fx(posB[5], n_1)
            l_add(index, i32::from(quant_1p_n1(pos_b[5], n_1)))
        }
        1 => {
            let mut index = l_shl(1, 6 * n - 5);
            index = l_add(index, l_shl(quant_5p_5n(&pos_b, n_1), n));
            // index += quant_1p_N1_fx(posA[0], n_1)
            l_add(index, i32::from(quant_1p_n1(pos_a[0], n_1)))
        }
        2 => {
            let mut index = l_shl(1, 6 * n - 5);
            // index += quant_4p_4N_fx(posB, n_1) << ((2*n_1)+1)
            index = l_add(index, l_shl(quant_4p_4n(&pos_b, n_1), 2 * n_1 + 1));
            // index += quant_2p_2N1_fx(posA[0], posA[1], n_1)
            l_add(index, i32::from(quant_2p_2n1(pos_a[0], pos_a[1], n_1)))
        }
        3 => {
            // index = quant_3p_3N1_fx(posA[0], posA[1], posA[2], n_1) << ((3*n_1)+1)
            let index = l_shl(
                i32::from(quant_3p_3n1(pos_a[0], pos_a[1], pos_a[2], n_1)),
                3 * n_1 + 1,
            );
            // index += quant_3p_3N1_fx(posB[0], posB[1], posB[2], n_1)
            l_add(
                index,
                i32::from(quant_3p_3n1(pos_b[0], pos_b[1], pos_b[2], n_1)),
            )
        }
        4 => {
            i = 2;
            // index = quant_4p_4N_fx(posA, n_1) << ((2*n_1)+1)
            let index = l_shl(quant_4p_4n(&pos_a, n_1), 2 * n_1 + 1);
            // index += quant_2p_2N1_fx(posB[0], posB[1], n_1)
            l_add(index, i32::from(quant_2p_2n1(pos_b[0], pos_b[1], n_1)))
        }
        5 => {
            i = 1;
            // index = quant_5p_5N_fx(posA, n_1) << N
            let index = l_shl(quant_5p_5n(&pos_a, n_1), n);
            // index += quant_1p_N1_fx(posB[0], n_1)
            l_add(index, i32::from(quant_1p_n1(pos_b[0], n_1)))
        }
        // i == 6: the reference prints an error for anything outside 0..=6
        _ => {
            i = 0;
            let index = l_shl(quant_5p_5n(&pos_a, n_1), n);
            // index += quant_1p_N1_fx(posA[5], n_1)
            l_add(index, i32::from(quant_1p_n1(pos_a[5], n_1)))
        }
    };
    // index += (i & 3) << ((6*N)-4)
    index = l_add(index, l_shl(l_deposit_l(i as i16) & 3, 6 * n - 4));

    index
}

/// `pre_process_fx`: order the pulse positions of a track. Returns the sign bits of the pulses.
fn pre_process(
    v: &[i16],
    pos_vector: &mut [i16],
    pos_vector_num: &mut [i32],
    pulse_pos_num: &mut i32,
) -> i32 {
    let mut sign = l_deposit_l(0);
    let mut j = 0i16;
    for k in (0..SUBFR).step_by(4) {
        if v[k] != 0 {
            pos_vector[j as usize] = shr(k as i16, 2);
            pos_vector_num[j as usize] = l_shr(i32::from(abs_s(v[k])), 9); // Q9: 512 -> 1, Q0
            if v[k] > 0 {
                sign = l_shl(sign, 1);
            } else {
                sign = l_add(l_shl(sign, 1), 1);
            }
            j = add(j, 1);
        }
    }
    *pulse_pos_num = l_deposit_l(j);

    sign
}

/// `E_ACELP_code43bit`: fixed bit-length coding of the pulses of the 43-bit codebook (3 pulses on
/// each of the first two tracks, 2 on the others) into `idxs[0..3]`, the state of each track in
/// `ps` and its pulse count in `p`. Returns the bits saved by the joint coding of the first two
/// tracks.
pub fn e_acelp_code43bit(code: &[i16], ps: &mut [u32], p: &mut [i16], idxs: &mut [u16]) -> i16 {
    let mut ind = [0i16; 32];
    // offset for 3 pulses per track
    const JOINT_OFFSET: i32 = 3611648;
    let mut saved_bits = 0i16;

    for track in 0..2usize {
        ps[track] = fcb_encode_pi(&code[track..], 3) as u32;
        p[track] = 3;
    }

    for track in 2..NB_TRACK_FCB_4T {
        let i = i_mult2(track, NPMAXPT) as usize;
        let mut j = i;
        for k in (track as usize..SUBFR).step_by(4) {
            if code[k] != 0 {
                let mut tmp = shr(k as i16, 2);
                if code[k] < 0 {
                    tmp = add(tmp, 16);
                }
                ind[j] = tmp;
                if sub(abs_s(code[k]), 512) > 0 {
                    ind[j + 1] = tmp;
                    break;
                }
                j += 1;
            }
        }
        ps[track as usize] = quant_2p_2n1(ind[i], ind[i + 1], 4) as u32;
        p[track as usize] = 2;
    }

    // joint_index = ps[0]*5472 + ps[1]
    let mut l_tmp = l_shl(ps[0] as i32, 12);
    l_tmp = l_add(l_tmp, l_shl(ps[0] as i32, 10));
    l_tmp = l_add(l_tmp, l_shl(ps[0] as i32, 8));
    l_tmp = l_add(l_tmp, l_shl(ps[0] as i32, 6));
    l_tmp = l_add(l_tmp, l_shl(ps[0] as i32, 5));
    let mut joint_index = l_add(l_tmp, ps[1] as i32);
    let l_tmp = l_sub(joint_index, JOINT_OFFSET);
    if l_tmp >= 0 {
        joint_index = l_add(joint_index, JOINT_OFFSET);
    }
    if l_tmp < 0 {
        saved_bits = add(saved_bits, 1);
    }
    idxs[0] = extract_l(l_add(l_shl(ps[2] as i32, 9), ps[3] as i32)) as u16;
    idxs[1] = extract_l(l_add(l_shl(joint_index, 2), l_shr(ps[2] as i32, 7))) as u16;
    idxs[2] = extract_l(l_shr(joint_index, 14)) as u16;

    saved_bits
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        crate::evs::com::bitstream::reset_indices_enc(&mut st);
        st
    }

    #[test]
    fn one_pulse_quantisation_keeps_the_position_and_the_sign_bit() {
        assert_eq!(quant_1p_n1(5, 4), 5);
        assert_eq!(quant_1p_n1(16 + 5, 4), 5 + 16);
    }

    #[test]
    fn two_pulse_quantisation_orders_equal_signs_and_keeps_the_common_sign() {
        // both positive, ordered by position: (3 << 4) + 9
        assert_eq!(quant_2p_2n1(9, 3, 4), (3 << 4) + 9);
        assert_eq!(quant_2p_2n1(3, 9, 4), (3 << 4) + 9);
        // both negative: the same plus the sign bit at 1 << 8
        assert_eq!(quant_2p_2n1(16 + 9, 16 + 3, 4), (3 << 4) + 9 + 256);
    }

    #[test]
    fn two_pulse_quantisation_of_opposite_signs_carries_the_sign_of_the_later_position() {
        // positions 3 (positive) and 9 (negative): the one with the lower position goes low
        assert_eq!(quant_2p_2n1(3, 16 + 9, 4), (9 << 4) + 3 + 256);
        assert_eq!(quant_2p_2n1(16 + 9, 3, 4), (9 << 4) + 3 + 256);
    }

    #[test]
    fn four_pulse_quantisation_flags_the_count_of_pulses_in_the_lower_half() {
        // four pulses, all in the lower half (positions below 8): i = 4 goes through the 4N1 coder
        let all_low = quant_4p_4n(&[1, 2, 3, 4], 4);
        // the count 4 & 3 == 0 adds nothing at bit 14
        assert_eq!(all_low >> 14, 0);
        // none in the lower half: the 1 << (4N-3) marker with count 0
        let all_high = quant_4p_4n(&[8, 9, 10, 11], 4);
        assert!(all_high & (1 << 13) != 0);
    }

    #[test]
    fn code43bit_of_a_single_pulse_per_track_pattern_is_deterministic_and_saves_bits() {
        let mut code = [0i16; SUBFR];
        // 3 pulses on track 0, 3 on track 1, 2 on tracks 2 and 3
        for (k, value) in [
            (0usize, 512i16),
            (8, -512),
            (20, 512),
            (1, 512),
            (9, 512),
            (21, -512),
        ] {
            code[k] = value;
        }
        for (k, value) in [(2usize, 512i16), (30, -512), (3, 512), (35, 512)] {
            code[k] = value;
        }
        let mut ps = [0u32; 4];
        let mut p = [0i16; 4];
        let mut idxs = [0u16; 3];
        let saved = e_acelp_code43bit(&code, &mut ps, &mut p, &mut idxs);
        assert_eq!(p, [3, 3, 2, 2]);
        assert!(saved == 0 || saved == 1);
        // the same input codes to the same words
        let mut again = [0u16; 3];
        let (mut ps2, mut p2) = ([0u32; 4], [0i16; 4]);
        e_acelp_code43bit(&code, &mut ps2, &mut p2, &mut again);
        assert_eq!(idxs, again);
    }

    #[test]
    fn amr_wb_20_bit_codebook_pushes_four_5_bit_indices() {
        let mut st = state();
        // a target correlating with a pulse on every track
        let mut dn = [0i16; SUBFR];
        for (k, value) in [(0usize, 2000i16), (5, -1800), (10, 1500), (15, 1700)] {
            dn[k] = value;
        }
        let cn = dn;
        let mut h = [0i16; SUBFR];
        h[0] = 4096;
        h[1] = 1000;
        let r = [0i16; SUBFR];
        let mut code = [0i16; SUBFR];
        let mut y = [0i16; SUBFR];
        let saved = acelp_4t64(
            &mut st, &mut dn, &cn, &h, &r, 0, &mut code, &mut y, 20, 0, 1,
        );
        assert_eq!(saved, 0);
        assert_eq!(st.nb_bits_tot, 20);
        assert_eq!(code.iter().filter(|&&c| c != 0).count(), 4);
        // every pulse is +-1 in Q9
        assert!(code.iter().all(|&c| c == 0 || c.abs() == 512));
    }
}
