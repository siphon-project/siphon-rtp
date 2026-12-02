//! TS 26.442 `lib_enc/gaus_enc_fx.c`: encoding of the Gaussian excitation of unvoiced subframes
//! (TS 26.445 §5.2.3.1.5): the search of the two-vector Gaussian codebook, the gain quantisation
//! and the total excitation.

use crate::evs::basop::{l_extract_lc, madd_32_16, mpy_32_16_1, mult_32_16};
use crate::evs::cnst::{IND_GAIN, IND_GAUS_CDBK_INDEX, IND_TILT_FACTOR, L_SUBFR, UNVOICED};
use crate::evs::com::bitstream::{bit_alloc_idx, push_indice, tc_subfr2idx};
use crate::evs::com::math_op::{dot_product12, i_mult2, isqrt, isqrt_lc};
use crate::evs::com::tools::{conv, dot_product};
use crate::evs::enc::corr_xh::corr_xh;
use crate::evs::enc::gain_enc::gain_enc_gaus;
use crate::evs::enc::gp_clip::init_gp_clip;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{FCB_BITS_TBL, GAIN_BITS_TBL, GAUS_DICO_FX, INV_DELTA_TAB};
use crate::itu::basic_ops::{
    abs_s, add, div_s, extract_h, extract_l, l_abs, l_add, l_deposit_h, l_deposit_l, l_mac, l_msu,
    l_mult, l_negate, l_shl, l_shr, l_sub, mult, negate, norm_l, norm_s, round_word, shl, shr, sub,
};
use crate::itu::oper_32b::sad_32;

/// `NMAX`: control of the routine's complexity (the number of best vectors combined).
const NMAX: usize = 8;
/// `SFAC_DELTA`.
const SFAC_DELTA: i16 = 11;
/// The length of the Gaussian codebook.
const DICO: usize = 190;

/// `table[index]`, 0 past the table (a bit-allocation row no valid configuration selects).
fn at(table: &[i16], index: i32) -> i16 {
    usize::try_from(index)
        .ok()
        .and_then(|index| table.get(index))
        .copied()
        .unwrap_or(0)
}

/// `gaus_encode_fx`: encode the Gaussian excitation of the unvoiced subframe at `i_subfr`
/// (the two-vector codebook search, the gain, the total excitation `exc`) and update the
/// pitch-clipping, weighting-filter and tilt memories. Returns `L_SUBFR << 6`, the pitch value of
/// an unvoiced subframe.
///
/// The reference's `mem_w0`, `clip_gain` and `tilt_code` arguments are always `st->LPDmem.mem_w0`,
/// `st->clip_var_fx` and `st->LPDmem.tilt_code` (its only caller `encod_unvoiced_fx`), so they are
/// updated through `st` here.
#[allow(clippy::too_many_arguments)]
pub fn gaus_encode(
    st: &mut EncoderState,
    i_subfr: i16,
    h1: &[i16],
    xn: &[i16],
    exc: &mut [i16],
    code: &mut [i16],
    gain_code: &mut i32,
    y2: &mut [i16],
    gain_inov: &mut i16,
    voice_fac: &mut i16,
    gain_pit: &mut i16,
    q_new: i16,
    shift: i16,
    norm_gain_code: &mut i32,
    core_brate: i32,
) -> i16 {
    let mut dn = [0i16; L_SUBFR as usize];

    // Encode gaussian excitation
    corr_xh(xn, &mut dn, h1);
    let mut nb_bits = at(
        &FCB_BITS_TBL,
        bit_alloc_idx(core_brate, UNVOICED, i_subfr, tc_subfr2idx(-1)),
    );
    gauss2v(
        st,
        h1,
        xn,
        &dn,
        code,
        y2,
        gain_code,
        L_SUBFR,
        shift,
        q_new,
        shr(nb_bits, 1),
    );

    // Encode gaussian gain
    let mut exp_code = 0i16;
    let mut l_tmp = dot_product12(code, code, L_SUBFR, &mut exp_code);
    exp_code = sub(exp_code, 18 + 6); // exp: -18 (code in Q9), -6 (L_subfr = 64)
    l_tmp = isqrt_lc(l_tmp, &mut exp_code);
    *gain_inov = extract_h(l_shl(l_tmp, sub(exp_code, 3))); // g_code_inov in Q12

    nb_bits = at(
        &GAIN_BITS_TBL,
        bit_alloc_idx(core_brate, UNVOICED, i_subfr, tc_subfr2idx(-1)),
    );
    let idx = gain_enc_gaus(gain_code, nb_bits, -7680, 28160, 19065);
    push_indice(st, IND_GAIN, idx as u16, nb_bits);

    // Total excitation for Unvoiced coders
    let gcode = round_word(l_shl(*gain_code, q_new)); // scaled gain_code with Qnew
    for i in 0..L_SUBFR as usize {
        exc[i + i_subfr as usize] = round_word(l_shl(l_mult(gcode, code[i]), 15 - 9));
    }

    // Updates: last value of new target is stored in mem_w0
    l_tmp = l_mult(gcode, y2[L_SUBFR as usize - 1]);
    l_tmp = l_shl(l_tmp, add(5, shift));
    l_tmp = l_negate(l_tmp);
    l_tmp = l_mac(l_tmp, xn[L_SUBFR as usize - 1], 16384);
    l_tmp = l_shl(l_tmp, sub(1, shift));
    st.lp_dmem.mem_w0 = round_word(l_tmp);

    init_gp_clip(&mut st.clip_var); // reset pitch clipping parameters
    *gain_pit = 0;
    st.lp_dmem.tilt_code = 0;
    *voice_fac = -32768;

    let exp = sub(norm_s(*gain_inov), 1).max(0);
    let tmp = div_s(shr(8192, exp), *gain_inov);
    *norm_gain_code = l_shr(mult_32_16(*gain_code, tmp), sub(1, exp));

    L_SUBFR << 6
}

/// The sign and magnitude of the ratio of two correlation sums as `gauss2v_fx` forms it:
/// `shr(div_s(|num|, den), shift) * sign(num)` (Q13).
fn tilt_correlation(l_num: i32, l_den: i32) -> i16 {
    let exp_num = sub(norm_l(l_num), 1);
    let mut num = extract_h(l_shl(l_num, exp_num));
    let m_sign = shr(num, 16) | 1; // remove sign
    num = abs_s(num);
    let l_den = l_den.max(1);
    let exp_den = norm_l(l_den);
    let den = extract_h(l_shl(l_den, exp_den));
    let g = shr(div_s(num, den), sub(exp_num, sub(exp_den, 2))); // Q13
    i_mult2(g, m_sign) // apply sign
}

/// `gauss2v_fx`: encoder of the Gaussian codebook for unvoiced frames, the sum of two Gaussian
/// vectors out of one 190-value codebook (delayed by 2 between vectors) whose spectral tilt is
/// adapted to the target. `code` is the excitation (Q9), `y1` its zero-memory filtered form,
/// `gain` the excitation gain (Q16); the codebook index and the tilt index go to the list of
/// indices of `st`.
#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub fn gauss2v(
    st: &mut EncoderState,
    h: &[i16],
    xn: &[i16],
    dn: &[i16],
    code: &mut [i16],
    y1: &mut [i16],
    gain: &mut i32,
    lg: i16,
    shift: i16,
    q_new: i16,
    nb_bits: i16,
) {
    let lg_u = lg as usize;
    let mut hg = [0i16; DICO];
    let mut gaus_dico2 = [0i16; DICO];
    let mut dico2 = [0i16; L_SUBFR as usize * NMAX];

    // Encode the tilt of gaussian excitation
    let mut lc0 = l_mult(xn[1], xn[1]);
    let mut lc1 = l_mult(xn[1], xn[0]);
    for i in 2..L_SUBFR as usize {
        lc0 = l_mac(lc0, xn[i], xn[i]);
        lc1 = l_mac(lc1, xn[i], xn[i - 1]);
    }
    let gxx = tilt_correlation(lc1, lc0);

    // Compute spectral tilt of filtered codebook
    hg[..L_SUBFR as usize].copy_from_slice(&h[..L_SUBFR as usize]);
    conv(&GAUS_DICO_FX, &hg, &mut gaus_dico2, DICO as i16);
    lc0 = l_mult(gaus_dico2[1], gaus_dico2[1]);
    lc1 = l_mult(gaus_dico2[1], gaus_dico2[0]);
    for i in 2..DICO {
        lc0 = l_mac(lc0, gaus_dico2[i], gaus_dico2[i]);
        lc1 = l_mac(lc1, gaus_dico2[i], gaus_dico2[i - 1]);
    }
    let gcc = tilt_correlation(lc1, lc0);

    let l_num = l_sub(134_217_728, l_mult(gcc, gxx)); // Q30
    let l_den = l_mac(l_mult(gxx, 8192), gcc, 16384); // Q30
    let exp_num = sub(norm_l(l_num), 1);
    let mut num = extract_h(l_shl(l_num, exp_num));
    let m_sign = shr(num, 16) | 1; // remove sign
    num = abs_s(num);
    let l_den = l_den.max(1);
    let exp_den = norm_l(l_den);
    let den = extract_h(l_shl(l_den, exp_den));
    let mut delta = shr(div_s(num, den), sub(exp_num, exp_den)); // Q15
    delta = i_mult2(delta, m_sign); // apply sign

    let mut index_delta = shr(delta, SFAC_DELTA);
    index_delta = index_delta.max(0);
    index_delta = index_delta.min(7);
    delta = shl(index_delta, 11); // delta in Q15

    if delta > 0 {
        // Adapt spectral tilt of initial codebook
        let inv_delta = INV_DELTA_TAB[sub(index_delta, 1) as usize];
        gaus_dico2[0] = GAUS_DICO_FX[0];
        for i in 1..DICO {
            let l_num = l_msu(l_deposit_h(GAUS_DICO_FX[i]), delta, GAUS_DICO_FX[i - 1]);
            gaus_dico2[i] = round_word(mpy_32_16_1(l_num, inv_delta));
        }
    } else {
        gaus_dico2.copy_from_slice(&GAUS_DICO_FX);
    }

    // Initializations
    let mut ind1 = 0usize;
    let mut ind2 = 0usize;
    let nvec = shl(1, nb_bits);
    let step = shr(0x80, nb_bits) as usize;

    // dot product between dn and gaussian codevectors, keep NMAX best vectors
    let mut max = [0i32; NMAX + 1];
    let mut sign = [0i32; NMAX + 1];
    let mut pos = [0usize; NMAX + 1]; // offsets into `gaus_dico2`
    let mut cpt1 = 0usize;
    for _ in 0..nvec {
        let cor = dot_product(&gaus_dico2[cpt1..], dn, lg); // Q12 * Q12 * length of 64 + 1 left shift ==> Q31
        let cora = l_abs(cor);
        let mut j = NMAX as isize - 1;
        loop {
            let ju = j as usize;
            if l_sub(cora, max[ju]) >= 0 {
                max[ju + 1] = max[ju];
                pos[ju + 1] = pos[ju];
                sign[ju + 1] = sign[ju];
                max[ju] = cora;
                pos[ju] = cpt1;
                sign[ju] = cor;
            }
            j -= 1;
            if j < 0 {
                break;
            }
        }
        cpt1 += step;
    }

    // filter selected vectors, put sign, compute energy
    let mut ener = [0i32; NMAX + 1];
    let mut corr = [0i32; NMAX + 1];
    for i in 0..NMAX {
        let pt1 = &mut dico2[i * L_SUBFR as usize..(i + 1) * L_SUBFR as usize];
        conv(&gaus_dico2[pos[i]..], h, pt1, lg);
        if sign[i] < 0 {
            for value in pt1[..lg_u].iter_mut() {
                *value = negate(*value);
            }
        }
        ener[i] = dot_product(pt1, pt1, lg); // pt1 points to filtered vector in dico2, in Q12
        corr[i] = dot_product(pt1, xn, lg); // must be equal to sign[i] !!
    }

    // try all combinations of NMAX best vectors
    let enerw32 = l_deposit_h(0x80);
    let cor2w32 = l_deposit_l(-2);
    let mut enerw_norm = norm_l(enerw32);
    let mut cor2w_norm = norm_l(cor2w32);
    let mut cor2w_mantissa = round_word(l_shl(cor2w32, cor2w_norm));
    let mut enerw_mantissa = round_word(l_shl(enerw32, enerw_norm));

    for i in 0..NMAX {
        for j in i..NMAX {
            let cor32 = l_add(corr[i], corr[j]); // Q31
            let dotprod = dot_product(
                &dico2[i * L_SUBFR as usize..],
                &dico2[j * L_SUBFR as usize..],
                lg,
            ); // Q31
            let mut eneri = l_shl(dotprod, 1); // One left shift added for factor of 2
            eneri = l_add(ener[i], eneri);
            eneri = l_add(ener[j], eneri); // Q31

            let (hi1, lo1) = l_extract_lc(cor32);
            let cor2 = sad_32(0, hi1, lo1); // Square + Add

            let cor2_norm = norm_l(cor2);
            let eneri_norm = norm_l(eneri);
            let cor2_mantissa = round_word(l_shl(cor2, cor2_norm));
            let eneri_mantissa = round_word(l_shl(eneri, eneri_norm));

            let difference_norm = sub(add(cor2_norm, enerw_norm), add(cor2w_norm, eneri_norm));

            let update_best = if difference_norm > 0 {
                l_sub(
                    l_shr(l_mult(cor2_mantissa, enerw_mantissa), difference_norm),
                    l_mult(cor2w_mantissa, eneri_mantissa),
                ) > 0
            } else {
                l_msu(
                    l_shl(l_mult(cor2w_mantissa, eneri_mantissa), difference_norm),
                    cor2_mantissa,
                    enerw_mantissa,
                ) < 0
            };

            if update_best {
                cor2w_mantissa = cor2_mantissa;
                cor2w_norm = cor2_norm;
                enerw_mantissa = eneri_mantissa;
                enerw_norm = eneri_norm;
                ind1 = i;
                ind2 = j;
            }
        }
    }

    let enerw = round_word(l_shr(l_deposit_h(enerw_mantissa), enerw_norm));

    // Compute zero-memory filtered gauss. excitation y
    let pt1 = ind1 * L_SUBFR as usize;
    let pt2 = ind2 * L_SUBFR as usize;
    let shift_p3 = add(shift, 3);
    for i in 0..lg_u {
        y1[i] = shr(add(dico2[pt1 + i], dico2[pt2 + i]), shift_p3);
    }

    // signs of vectors
    let sign1: i16 = if sign[ind1] >= 0 { 32767 } else { -32768 };
    let sign2: i16 = if sign[ind2] >= 0 { 32767 } else { -32768 };

    // Compute code
    let (p1, p2) = (pos[ind1], pos[ind2]);
    for i in 0..lg_u {
        code[i] = shr(
            add(
                mult(gaus_dico2[p1 + i], sign1),
                mult(gaus_dico2[p2 + i], sign2),
            ),
            3,
        );
    }
    let cor = l_add(corr[ind1], corr[ind2]);

    // Compute index
    let i = (p1 / step) as i16;
    let j = (p2 / step) as i16;
    let idx = cod_2pos(i, j, sign1, sign2, nvec);
    push_indice(st, IND_GAUS_CDBK_INDEX, idx as u16, add(shl(nb_bits, 1), 1));
    push_indice(st, IND_TILT_FACTOR, index_delta as u16, 3);

    // Find quantized gain
    let cor_neg = cor < 0; // Make Num positive.
    let cor_abs = l_abs(cor);
    let mut exp_num = sub(norm_l(cor_abs), 1);
    let mut exp_den = norm_s(enerw);
    let mut num = round_word(l_shl(cor_abs, exp_num));
    let mut den = shl(enerw, exp_den);
    let mut gain_portion1 = l_deposit_l(0); // Unexpected division by zero: no contribution
    if den != 0 {
        // Protection against division by zero
        let mut div_result = div_s(num, den); // Q15
        if cor_neg {
            div_result = negate(div_result); // Retrieve sign
        }
        gain_portion1 = l_shr(l_deposit_l(div_result), sub(exp_num, exp_den));
    }

    let ener1 = dot_product(xn, xn, lg); // Q31
    exp_num = sub(norm_s(enerw), 1);
    exp_den = norm_l(ener1);
    num = shl(enerw, exp_num);
    den = round_word(l_shl(ener1, exp_den));
    let mut gain_portion2 = l_deposit_l(0);
    if den != 0 {
        let div_result = div_s(num, den); // Q15
        gain_portion2 = l_shr(l_deposit_l(div_result), sub(exp_num, exp_den));
    }

    let mut ener_sqrt = isqrt(l_shl(gain_portion2, 1)); // Make value a Q16 prior to division
    ener_sqrt = l_shr(ener_sqrt, 8); // Left-shift Q23 result to make a Q15 result

    let mut portion = mult_32_16(gain_portion1, 19661); // GainPortion1 * .6
    portion = madd_32_16(portion, ener_sqrt, 13107); // ener_sqrt * .4

    *gain = l_shl(portion, sub(13, q_new));
}

/// `cod_2pos_fx`: put the selected codevector positions and signs into the quantisation index.
pub fn cod_2pos(ind1: i16, ind2: i16, sign1: i16, sign2: i16, n: i16) -> i16 {
    let mut s1 = if sign1 > 0 { 0 } else { 1 };
    let s2 = if sign2 > 0 { 0 } else { 1 };
    let (i1, i2);
    if sub(s1, s2) == 0 {
        if sub(ind1, ind2) <= 0 {
            i1 = ind1;
            i2 = ind2;
        } else {
            i1 = ind2;
            i2 = ind1;
        }
    } else if sub(ind1, ind2) > 0 {
        i1 = ind1;
        i2 = ind2;
    } else {
        i1 = ind2;
        i2 = ind1;
        s1 = s2;
    }
    let mut index = extract_l(l_mult(i1, n));
    index = add(index, shl(i2, 1));
    add(index, s1)
}
