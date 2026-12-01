//! The 12-bit (2 pulses on 2 tracks of 32 positions) and 7-bit (1 pulse on 1 track of 64
//! positions) algebraic codebook searches (TS 26.442 `lib_enc/cod2t32_fx.c`).

use crate::evs::cnst::{L_SUBFR, NB_POS_FCB_2T, NB_TRACK_FCB_2T};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::tools::{emaximum, set16};
use crate::evs::enc::acelp_enc_util::IND_ACELP_SUBFR_LOOP_START;
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{
    add, extract_h, l_deposit_h, l_mac, l_msu, l_mult, mult, mult_r, negate, round_word, shl, shr,
    shr_r, sub,
};

const STEP: usize = 2;
const MSIZE: usize = 1024;
const SUBFR: usize = L_SUBFR as usize;
const POSITIONS: usize = NB_POS_FCB_2T as usize;

/// `IND_ALG_CDBK_2T32`.
const IND_ALG_CDBK_2T32: i16 = IND_ACELP_SUBFR_LOOP_START;
/// `IND_ALG_CDBK_1T64`.
const IND_ALG_CDBK_1T64: i16 = IND_ACELP_SUBFR_LOOP_START;

/// `acelp_2t32_fx`: 12-bit algebraic codebook, 2 tracks x 32 positions per track = 64 samples.
/// 12 bits -> 2 pulses in a frame of 64 samples; every pulse has two possible amplitudes (+1 or
/// -1) and 32 possible positions. Writes `code` (Q9) and the filtered `y`, and pushes the index.
pub fn acelp_2t32(st: &mut EncoderState, dn: &[i16], h: &[i16], code: &mut [i16], y: &mut [i16]) {
    let mut pol = [0i16; SUBFR];
    let mut dn_p = [0i16; SUBFR];
    let mut rrixix = [[0i16; POSITIONS]; NB_TRACK_FCB_2T as usize];
    let mut rrixiy = [0i16; MSIZE];

    // Compute rrixix[][] needed for the codebook search: p0 / p1 start at the last position of
    // rrixix[0] / rrixix[1] and walk down.
    let mut l_cor = l_deposit_h(1);
    for i in 0..POSITIONS {
        l_cor = l_mac(l_cor, h[2 * i], h[2 * i]);
        rrixix[1][POSITIONS - 1 - i] = extract_h(l_cor); // Q9 Q7
        l_cor = l_mac(l_cor, h[2 * i + 1], h[2 * i + 1]);
        rrixix[0][POSITIONS - 1 - i] = extract_h(l_cor); // Q9 Q7
    }

    for i in 0..POSITIONS {
        rrixix[0][i] = shr(rrixix[0][i], 1);
        rrixix[1][i] = shr(rrixix[1][i], 1);
    }

    // Compute rrixiy[][] needed for the codebook search.
    let mut pos = MSIZE as isize - 1;
    let mut pos2 = MSIZE as isize - 2;
    let mut ptr_hf = 1usize;
    for k in 0..POSITIONS {
        // Init pointers to last position of diagonals
        let mut p1 = pos;
        let mut p0 = pos2;

        let mut ptr_h1 = 0usize;
        let mut ptr_h2 = ptr_hf;

        let mut l_cor = l_mult(h[ptr_h1], h[ptr_h2]);
        ptr_h1 += 1;
        ptr_h2 += 1;
        for _ in k..POSITIONS - 1 {
            rrixiy[p1 as usize] = round_word(l_cor);
            l_cor = l_mac(l_cor, h[ptr_h1], h[ptr_h2]);
            ptr_h1 += 1;
            ptr_h2 += 1;
            // p0 runs one place past the start of the array after the last diagonal, but is not
            // written there.
            rrixiy[p0 as usize] = round_word(l_cor);
            l_cor = l_mac(l_cor, h[ptr_h1], h[ptr_h2]);
            ptr_h1 += 1;
            ptr_h2 += 1;

            p1 -= (POSITIONS + 1) as isize;
            p0 -= (POSITIONS + 1) as isize;
        }

        rrixiy[p1 as usize] = round_word(l_cor);

        pos -= POSITIONS as isize;
        pos2 -= 1;
        ptr_hf += STEP;
    }

    // computing reference vector and pre-selection of polarities
    let mut l_tmp = l_deposit_h(dn[0]);
    for i in 0..SUBFR {
        // FIR high-pass filtering
        if i == 0 {
            l_tmp = l_msu(l_tmp, dn[1], 11469);
        } else if sub(i as i16, L_SUBFR - 1) == 0 {
            l_tmp = l_deposit_h(dn[i]);
            l_tmp = l_msu(l_tmp, dn[i - 1], 11469);
        } else {
            l_tmp = l_deposit_h(dn[i]);
            l_tmp = l_msu(l_tmp, dn[i - 1], 11469);
            l_tmp = l_msu(l_tmp, dn[i + 1], 11469);
        }

        // pre-selection of polarities
        if l_tmp >= 0 {
            pol[i] = 1;
            dn_p[i] = dn[i];
        } else {
            pol[i] = -1;
            dn_p[i] = negate(dn[i]);
        }
    }

    // compute denominator (multiplied by polarity)
    let mut k = 0usize;
    let mut ii = 0usize;
    for _ in 0..POSITIONS {
        let mut jj = 1usize;
        for j in 0..POSITIONS {
            if (pol[ii] & pol[jj]) == 1 && (pol[ii] | pol[jj]) == -1 {
                rrixiy[k + j] = negate(rrixiy[k + j]);
            }
            jj += 2;
        }
        ii += 2;
        k += POSITIONS;
    }

    // search 2 pulses: all combinations are tested, 32 pos x 32 pos x 2 signs = 2048 tests
    let mut p2 = 0usize; // into rrixiy
    let mut psk: i16 = -1;
    let mut alpk: i16 = 1;
    let mut ix: usize = 0;
    let mut iy: usize = 1;

    for (p0, i0) in (0..SUBFR).step_by(STEP).enumerate() {
        let ps1 = dn_p[i0];
        let alp1 = rrixix[0][p0];
        let mut pos: i16 = -1;
        // rrixix[1] is walked from its start for every i0
        for (p1, i1) in (1..SUBFR).step_by(STEP).enumerate() {
            let ps2 = add(ps1, dn_p[i1]);
            let alp2 = add(alp1, add(rrixix[1][p1], rrixiy[p2]));
            p2 += 1;
            let sq = mult(ps2, ps2);
            let s = l_msu(l_mult(alpk, sq), psk, alp2);
            if s > 0 {
                psk = sq;
                alpk = alp2;
                pos = i1 as i16;
            }
        }

        if pos >= 0 {
            ix = i0;
            iy = pos as usize;
        }
    }

    let i0 = shr(ix as i16, 1);
    let i1 = shr(iy as i16, 1);

    let mut sign0 = shl(pol[ix], 9);
    let mut sign1 = shl(pol[iy], 9);

    // Build the codeword, the filtered codeword and index of codevector.
    set16(code, 0, L_SUBFR);

    code[ix] = sign0;
    code[iy] = sign1;

    let mut index = add(shl(i0, 6), i1);

    if sign0 < 0 {
        index = add(index, 0x800);
    }
    if sign1 < 0 {
        index = add(index, 0x20);
    }

    set16(y, 0, L_SUBFR);
    // y_Q9 = sign_Q9<<3 * h_Q12
    sign0 = shl(sign0, 3);
    sign1 = shl(sign1, 3);

    for i in ix..SUBFR {
        y[i] = mult_r(sign0, h[i - ix]);
    }
    for i in iy..SUBFR {
        y[i] = round_word(l_mac(l_deposit_h(y[i]), sign1, h[i - iy]));
    }

    // write index to array of indices
    push_indice(st, IND_ALG_CDBK_2T32, index as u16, 12);
}

/// `acelp_1t64_fx`: 7-bit algebraic codebook, 1 track x 64 positions = 64 samples. The pulse has
/// 64 possible positions and two possible amplitudes (+1 or -1).
pub fn acelp_1t64(st: &mut EncoderState, dn: &[i16], h: &[i16], code: &mut [i16], y: &mut [i16]) {
    // Find position and sign of maximum impulse.
    let mut l_tmp = 0i32;
    let pos = emaximum(0, dn, L_SUBFR, &mut l_tmp) as usize;

    let sgn: i16 = if dn[pos] < 0 { -512 } else { 512 };

    // Build the codeword, the filtered codeword and index of codevector.
    set16(code, 0, L_SUBFR);
    code[pos] = sgn;

    set16(y, 0, L_SUBFR);

    for i in pos..SUBFR {
        if sgn > 0 {
            y[i] = shr_r(h[i - pos], 3);
        } else {
            y[i] = negate(shr_r(h[i - pos], 3));
        }
    }

    let mut index = pos as i16;
    if sgn > 0 {
        index = add(index, L_SUBFR);
    }
    push_indice(st, IND_ALG_CDBK_1T64, index as u16, 7);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state() -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        crate::evs::com::bitstream::reset_indices_enc(&mut st);
        st
    }

    fn decay_response() -> [i16; SUBFR] {
        let mut h = [0i16; SUBFR];
        for (k, value) in h.iter_mut().enumerate() {
            *value = (4096 - 60 * k as i16) / (1 + (k as i16 & 1));
        }
        h
    }

    #[test]
    fn one_pulse_search_picks_the_strongest_positive_position() {
        let mut st = state();
        let mut dn = [0i16; SUBFR];
        dn[17] = 900;
        dn[40] = -500;
        let h = decay_response();
        let mut code = [3i16; SUBFR];
        let mut y = [3i16; SUBFR];
        acelp_1t64(&mut st, &dn, &h, &mut code, &mut y);
        assert_eq!(code[17], 512);
        assert_eq!(code.iter().filter(|&&c| c != 0).count(), 1);
        assert!(y[..17].iter().all(|&v| v == 0));
        assert_eq!(y[17], shr_r(h[0], 3));
        // a positive pulse sets the sign bit above the 6-bit position
        assert_eq!(
            st.ind_list[IND_ACELP_SUBFR_LOOP_START as usize].value,
            17 + 64
        );
        assert_eq!(st.ind_list[IND_ACELP_SUBFR_LOOP_START as usize].nb_bits, 7);
    }

    #[test]
    fn one_pulse_search_codes_a_negative_pulse_without_the_sign_bit() {
        let mut st = state();
        let mut dn = [0i16; SUBFR];
        dn[5] = -2000;
        let h = decay_response();
        let mut code = [0i16; SUBFR];
        let mut y = [0i16; SUBFR];
        acelp_1t64(&mut st, &dn, &h, &mut code, &mut y);
        assert_eq!(code[5], -512);
        assert_eq!(y[5], negate(shr_r(h[0], 3)));
        assert_eq!(st.ind_list[IND_ACELP_SUBFR_LOOP_START as usize].value, 5);
    }

    #[test]
    fn two_pulse_search_codes_the_two_strongest_correlations_with_their_signs() {
        let mut st = state();
        let mut dn = [0i16; SUBFR];
        // pulse 1 on an even position, pulse 2 on an odd position, opposite signs
        dn[20] = 3000;
        dn[33] = -2800;
        let mut h = [0i16; SUBFR];
        h[0] = 4096;
        h[1] = 512;
        let mut code = [0i16; SUBFR];
        let mut y = [0i16; SUBFR];
        acelp_2t32(&mut st, &dn, &h, &mut code, &mut y);
        assert_eq!(code[20], 512);
        assert_eq!(code[33], -512);
        assert_eq!(code.iter().filter(|&&c| c != 0).count(), 2);
        // index = (20/2 << 6) + 33/2, plus 0x20 for the negative second pulse
        let entry = &st.ind_list[IND_ACELP_SUBFR_LOOP_START as usize];
        assert_eq!(entry.value, (10 << 6) + 16 + 0x20);
        assert_eq!(entry.nb_bits, 12);
        // y is the weighted code: h scaled by the Q9 sign
        assert_eq!(y[20], mult_r(512 << 3, 4096));
        assert!(y[..20].iter().all(|&v| v == 0));
    }
}
