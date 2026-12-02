//! TS 26.442 `lib_enc/pvq_core_enc_fx.c`: the PVQ coding of the HQ / GSC spectra (TS 26.445
//! §5.3.4.2.7): the band splits, their angle-coded energies, the pulse vectors of every part and
//! the fine gains. The mirror of `dec::pvq_core_dec`.
//!
//! `Overflow` / `Carry`: nothing here reads them.

use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{
    MAX_SPLITS, NB_SFM, NB_SFM_MAX, PVQ_MAX_BAND_SIZE, RC_BITS_RESERVED, THR_ADD_SPLIT,
};
use crate::evs::com::fine_gain_bits::assign_gain_bits;
use crate::evs::com::low_rate_band_att::{fine_gain_pred, get_max_pulses};
use crate::evs::com::math_op::{i_mult2, sqrt_l};
use crate::evs::com::pvq_com::{
    apply_gain, atan2, band_bits_adjustment, conservative_l1_norm, density_angle2_rms_proj_enc,
    fine_gain_quant, int_lim_c_div_pos, near_opp_split_adjustment, obtain_energy_quantizer_density,
    shrt_c_div_signed_approx, srt_vec_ind16,
};
use crate::evs::com::range_com::range_coder_finalization_f_bits;
use crate::evs::com::tools::{ratio, set16};
use crate::evs::dec::pvq_core_dec::{mpy_fold, sqrt_dim};
use crate::evs::enc::pvq_encode::pvq_encode;
use crate::evs::enc::range_enc::{rc_enc_bits, rc_enc_finish, rc_enc_init, rc_encode};
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{BAND_LEN_ENER_SHIFT, BAND_LEN_IDX, LIM_NEG_INV_TBL_FX};
use crate::itu::basic_ops::{
    abs_s, add, extract_h, extract_l, l_add, l_deposit_l, l_mac, l_mult, l_shl, l_shr, l_sub,
    mult_r, negate, norm_l, shl, shr, sub,
};
use crate::itu::stl2009::{l_mac0, l_mult0, ul_deposit_l};

/// `L_FRAME48k`: the largest spectrum the pulse vector holds.
const L_FRAME48K: usize = 960;
/// `MAX_SPLITS` as an index.
const SPLITS: usize = MAX_SPLITS as usize;

/// `calc_pvq_splits_fx`: the number of segments the band is split into; the one signalling bit,
/// when one is sent, is written to the range coder and counted in `bits`.
pub fn calc_pvq_splits(
    st: &mut EncoderState,
    band_bits: i16,
    sfmsize: i16,
    y: &[i16],
    q_y: i16,
    bits: &mut i16,
) -> i16 {
    let mut e = [0i16; SPLITS];
    let mut np: i16;

    if band_bits == 0 {
        np = 1;
    } else {
        let acc = l_mult0(band_bits, 0x7a44);
        np = extract_l(l_shr(acc, 23)); // Get integer part.
        if (acc & 0x7f_ffff) != 0 {
            // If fractional part != 0, add 1.
            np = add(np, 1); // ceiling operation
        }
    }
    *bits = 0;

    if sub(np, MAX_SPLITS) < 0 {
        let acc = l_mult0(8 * THR_ADD_SPLIT, sfmsize);
        if l_sub(i32::from(band_bits), acc) > 0 {
            let npart = extract_l(int_lim_c_div_pos(ul_deposit_l(sfmsize as u16), np) as i32);
            *bits = 8;
            let mut e_total: i16 = 0;
            let mut p_y: usize = 0;
            let q_point = shl(q_y, 1); // acc in 2*Q_y
                                       // `np` < MAX_SPLITS here.
            for slot in e.iter_mut().take(np.max(0) as usize) {
                let mut acc = l_deposit_l(0);
                for _ in 0..npart.max(0) {
                    acc = l_mac0(acc, y[p_y], y[p_y]);
                    p_y += 1;
                }
                acc = l_shr(acc, q_point);

                // L_max needed to handle low subvector levels
                *slot = sub(30, norm_l(acc.max(1)));
                e_total = add(e_total, *slot);
            }

            let mut expo: i16 = 0;
            let mut e_mean = ratio(i32::from(e_total), i32::from(np), &mut expo);
            e_mean = shr(e_mean, add(14 - 8, expo)); // Emean in Q8

            let mut max_dev: i16 = -1;
            for &slot in e.iter().take(np.max(0) as usize) {
                let tmp = abs_s(sub(shl(slot, 8), e_mean)); // in Q8
                max_dev = tmp.max(max_dev);
            }

            let acc = l_sub(
                l_shl(i32::from(np), 5 + 3 + 8),
                l_shl(i32::from(band_bits), 8),
            ); // NB: max_dev in Q8
            let acc1 = l_shl(l_mult0(np, max_dev), 3);

            let mut tmp: i16 = 0;
            if l_sub(acc1, acc) > 0 {
                tmp = 1;
            }
            rc_enc_bits(st, tmp as u32, 1);
            np = add(np, tmp);
        }
    }

    // Check constraints for number of splits
    // The following code assumes that PVQ_MAX_BAND_SIZE is 64
    let mut i = shr(sfmsize, 6); // 6 = log2(64) = log2(PVQ_MAX_BAND_SIZE)
    if (sfmsize & 0x3f) != 0 {
        i = add(i, 1); // ceiling operation
    }

    np = i.max(np);
    np = MAX_SPLITS.min(np);
    sfmsize.min(np) // The code line assumes that MIN_BAND_SIZE is 1
}

/// `densityIndexSymbolEncode_fx`: range-code the split-angle index `index_phi` of an energy
/// quantiser of `density` levels for a split into `l_dim` / `r_dim` coefficients (nothing for an
/// odd density). The probability model is triangular, skewed by the split.
pub fn density_index_symbol_encode(
    st: &mut EncoderState,
    density: i16,
    r_dim: i16,
    l_dim: i16,
    index_phi: i16,
) {
    // s_and((Word16)0xFFFE, density) != 0
    if (-2i16 & density) == 0 {
        return;
    }

    let mut angle = atan2(sqrt_dim(r_dim), sqrt_dim(l_dim));
    angle = shl(angle, 1);
    angle = mult_r(angle, 20861);
    let c = mult_r(density, angle);

    let density_sub_index = sub(density, index_phi);
    let density_sub_c = sub(density, c);

    let (sym_freq, cum_freq, tot);
    if c == 0 {
        tot = l_mac0(1, density, add(density, 1));
        sym_freq = l_deposit_l(add(shl(sub(density, index_phi), 1), 1));
        cum_freq = l_mac0(l_mult(index_phi, density), index_phi, 1);
    } else if sub(c, density) == 0 {
        tot = l_mac0(1, density, add(density, 1));
        sym_freq = l_deposit_l(add(shl(index_phi, 1), 1));
        cum_freq = l_mult0(index_phi, index_phi);
    } else {
        let mut acc = l_mult0(density, c); // density*c
        acc = mpy_fold(acc, density_sub_c); // density*c*(density - c)
        acc = l_shr(acc, 1); // Compensate fractional mode multiply (Mpy_32_16_ss)
        tot = l_add(l_add(acc, i32::from(density)), 1); // density*c*(density - c) + density + 1
        if sub(index_phi, c) <= 0 {
            sym_freq = l_mac(1, index_phi, density_sub_c);
            acc = l_mult0(density_sub_c, sub(index_phi, 1));
            acc = l_add(acc, 1);
            acc = mpy_fold(acc, index_phi);
            cum_freq = l_shr(acc, 1);
        } else {
            sym_freq = l_mac(1, density_sub_index, c);
            acc = l_mult0(density_sub_index, add(density_sub_index, 1));
            acc = mpy_fold(acc, c);
            acc = l_shr(acc, 1);
            acc = l_sub(acc, i32::from(index_phi));
            acc = l_add(i32::from(add(density, 1)), acc);
            cum_freq = l_sub(tot, acc);
        }
    }

    rc_encode(st, cum_freq as u32, sym_freq as u32, tot as u32);
}

/// `encode_energies_fx`: code the split energies of a band split into `np` parts of dimensions
/// `dim_part` with `qband` quanta (Q3), recursively halving the split: scales the parts' (negated)
/// gains `g_part` and gives each part its quanta `bits_part`.
pub fn encode_energies(
    st: &mut EncoderState,
    coefs: &[i16],
    q_coefs: i16,
    np: i16,
    dim_part: &[i16],
    e_part: &mut [i32],
    bits_part: &mut [i16],
    g_part: &mut [i16],
    qband: i16,
    bits_left: &mut i16,
    enr: i32,
    dim: i16,
    strict_bits: i16,
) {
    let l_np = shr(np, 1);
    let r_np = sub(np, l_np);
    let (ln, n) = (l_np.max(0) as usize, np.max(0) as usize);

    let mut l_enr = l_deposit_l(0);
    let mut l_dim: i16 = 0;
    for &part in &dim_part[..ln] {
        l_dim = add(l_dim, part);
    }
    for &value in &coefs[..l_dim.max(0) as usize] {
        // This is of paramount importance that the number of bits down-shift must be identical to
        // that used to compute "enr" in pvq_encode_band().
        let tmp = shr(value, 2);
        l_enr = l_mac0(l_enr, tmp, tmp);
    }
    let r_enr = l_sub(enr, l_enr);
    let r_dim = sub(dim, l_dim);

    let density = obtain_energy_quantizer_density(dim, qband);
    let mut exp1: i16 = 0;
    let mut exp2: i16 = 0;
    let mut sqrt_r_enr = sqrt_l(r_enr, &mut exp1);
    let mut sqrt_l_enr = sqrt_l(l_enr, &mut exp2);

    if sub(exp1, exp2) < 0 {
        sqrt_l_enr = l_shr(sqrt_l_enr, shr(sub(exp2, exp1), 1));
    } else if sub(exp2, exp1) < 0 {
        sqrt_r_enr = l_shr(sqrt_r_enr, shr(sub(exp1, exp2), 1));
        exp1 = exp2;
    }

    exp1 = add(shl(sub(q_coefs, 2), 1), add(31, exp1)); // 2x exponent
    if sub(exp1 & 1, 1) == 0 {
        sqrt_r_enr = mult_32_16(sqrt_r_enr, 23170); // Q(exp1/2)
        sqrt_l_enr = mult_32_16(sqrt_l_enr, 23170); // Q(exp1/2)
    }

    let angle = if sqrt_r_enr != 0 {
        atan2(sqrt_r_enr, sqrt_l_enr) // Q14
    } else {
        0
    };

    let phi = mult_r(angle, 20861);

    let qzero = range_coder_finalization_f_bits(st.rc_num_bits, st.rc_range);
    let (index_phi, proj) = density_angle2_rms_proj_enc(density, phi);
    density_index_symbol_encode(st, density, r_dim, l_dim, index_phi);

    // The reference's out-parameters are (oppQ15, nearQ15, oppRatioQ3) = (&ir, &il, &oppRQ3).
    let l_gain = proj.near_q15; // Q15
    let r_gain = proj.opp_q15; // Q15

    for gain in &mut g_part[..ln] {
        *gain = mult_r(l_gain, *gain);
    }
    for gain in &mut g_part[ln..n] {
        *gain = mult_r(r_gain, *gain);
    }

    let split = near_opp_split_adjustment(
        qband,
        qzero,
        st.rc_num_bits,
        st.rc_range,
        *bits_left,
        strict_bits,
        np,
        dim_part[0],
        dim_part[n - 1],
        l_dim,
        r_dim,
        proj.opp_ratio_q3,
    );
    let l_bits = split.qnear;
    let r_bits = split.qopp;
    *bits_left = split.qglobalupd;

    if sub(l_np, 1) > 0 {
        encode_energies(
            st,
            coefs,
            q_coefs,
            l_np,
            dim_part,
            e_part,
            bits_part,
            g_part,
            l_bits,
            bits_left,
            l_enr,
            l_dim,
            strict_bits,
        );
    } else {
        e_part[0] = l_enr;
        bits_part[0] = l_bits;
    }
    if sub(r_np, 1) > 0 {
        encode_energies(
            st,
            &coefs[l_dim.max(0) as usize..],
            q_coefs,
            r_np,
            &dim_part[ln..],
            &mut e_part[ln..],
            &mut bits_part[ln..],
            &mut g_part[ln..],
            r_bits,
            bits_left,
            r_enr,
            r_dim,
            strict_bits,
        );
    } else {
        e_part[1] = r_enr;
        bits_part[1] = r_bits;
    }
}

/// `pvq_encode_band_fx`: encode one band of `sfmsize` coefficients with `band_bits` (Q3): its
/// split count, the split energies, and each part's pulses and gain-scaled vector.
pub fn pvq_encode_band(
    st: &mut EncoderState,
    coefs_norm: &[i16],
    q_coefs: i16,
    pulse_vector: &mut [i16],
    npulses: &mut i16,
    coefs_quant: &mut [i16],
    sfmsize: i16,
    band_bits: i16,
    bits_left: &mut i16,
    strict_bits: i16,
) {
    let mut e_part = [0i32; SPLITS + 1];
    let mut part_start = [0i16; SPLITS + 1];
    let mut dim_part = [0i16; SPLITS + 1];
    let mut bits_part = [0i16; SPLITS + 1];
    let mut g_part = [0i16; SPLITS];
    let mut g_part_neg = [0i16; SPLITS];
    let mut sg_part = [0i16; SPLITS + 1];
    let mut idx_sort = [0i16; SPLITS + 1];
    let mut l_coefs_quant = [0i32; PVQ_MAX_BAND_SIZE as usize];

    let mut split_bit: i16 = 0;
    let np = calc_pvq_splits(st, band_bits, sfmsize, coefs_norm, q_coefs, &mut split_bit);
    let band_bits_tot = sub(band_bits, split_bit);
    // calc_pvq_splits bounds np to 1..=MAX_SPLITS
    let n = np as usize;

    let mut enr = l_deposit_l(0);
    for &value in &coefs_norm[..sfmsize.max(0) as usize] {
        // This is of paramount importance that the number of bits down-shift here MUST BE
        // IDENTICAL to that used to compute "l_enr" in encode_energies(). If the number of bits
        // down-shift is changed here, that in encode_energies() must be changed as well!
        let tmp = shr(value, 2);
        enr = l_mac0(enr, tmp, tmp);
    }

    let dim_parts = extract_h(l_mult(negate(sfmsize), LIM_NEG_INV_TBL_FX[n]));
    set16(&mut dim_part, dim_parts, sub(np, 1));
    dim_part[n - 1] = sub(sfmsize, i_mult2(dim_parts, sub(np, 1)));

    part_start[0] = 0;
    for j in 1..n {
        part_start[j] = add(part_start[j - 1], dim_part[j - 1]);
    }

    // Encode energies
    set16(&mut g_part_neg, -32768, np); // -1.0 in Q15
    if sub(np, 1) > 0 {
        encode_energies(
            st,
            coefs_norm,
            q_coefs,
            np,
            &dim_part,
            &mut e_part,
            &mut bits_part,
            &mut g_part_neg,
            band_bits_tot,
            bits_left,
            enr,
            sfmsize,
            strict_bits,
        );
    } else {
        bits_part[0] = band_bits_tot;
    }

    let mut pool_tot: i16 = 0;

    for j in 0..n {
        g_part[j] = negate(g_part_neg[j]);
    }
    srt_vec_ind16(&g_part, &mut sg_part, &mut idx_sort, np);
    for j in 0..n {
        let js = idx_sort[n - 1 - j] as usize;
        let pool_part = shrt_c_div_signed_approx(pool_tot, sub(np, j as i16));
        bits_part[js] = add(bits_part[js], pool_part).clamp(0, 256);

        let norm = conservative_l1_norm(
            dim_part[js],
            bits_part[js],
            strict_bits,
            *bits_left,
            pool_tot,
            *npulses,
        );
        let k_val = norm.dvec;
        *bits_left = norm.qspare;
        pool_tot = norm.qreservplus;
        *npulses = norm.dspecplus;

        let start = part_start[js].max(0) as usize;
        if k_val > 0 {
            pvq_encode(
                st,
                &coefs_norm[start..],
                &mut pulse_vector[start..],
                &mut coefs_quant[start..],
                &mut l_coefs_quant,
                k_val,
                dim_part[js],
                g_part_neg[js],
            );
        } else {
            set16(&mut coefs_quant[start..], 0, dim_part[js]);
            set16(&mut pulse_vector[start..], 0, dim_part[js]);
        }
    }
}

/// `pvq_encode_frame_fx`: range-encode the pulse vectors (`pulse_vector`) and their gain-scaled
/// versions (`coefs_quant`, Q15 per band) of every band with a bit allocation `r` (Q3), with
/// `pvq_bits` bits for the whole frame; `npulses` receives each band's pulse count and `gopt` the
/// optimal shape gains.
pub fn pvq_encode_frame(
    st: &mut EncoderState,
    coefs_norm: &[i16],
    q_coefs: i16,
    coefs_quant: &mut [i16],
    gopt: &mut [i16],
    npulses: &mut [i16],
    pulse_vector: &mut [i16],
    sfm_start: &[i16],
    sfm_end: &[i16],
    sfmsize: &[i16],
    nb_sfm: i16,
    r: &[i16],
    pvq_bits: i16,
    core: i16,
) {
    let mut bit_pool: i16 = 0;
    let mut r_sort = [0i16; NB_SFM as usize];
    let mut i_sort = [0i16; NB_SFM as usize];
    // The reference's sort buffers hold NB_SFM bands; no caller passes more.
    let bands = (nb_sfm.max(0) as usize).min(NB_SFM as usize);

    rc_enc_init(st, pvq_bits);

    let bits = shl(sub(pvq_bits, RC_BITS_RESERVED), 3);

    let mut bands_to_code: i16 = 0;
    for &value in &r[..bands] {
        if value > 0 {
            bands_to_code = add(bands_to_code, 1);
        }
    }

    let strict_bits = if core == 0 {
        // ACELP_CORE
        srt_vec_ind16(r, &mut r_sort, &mut i_sort, bands as i16);
        1
    } else {
        for (i, slot) in i_sort.iter_mut().enumerate().take(bands) {
            *slot = i as i16;
        }
        0
    };

    let mut coded_bands: i16 = 0;
    for i in 0..bands {
        let is = i_sort[i] as usize;
        gopt[is] = 0;
        if r[is] > 0 {
            let adjustment = band_bits_adjustment(
                st.rc_num_bits,
                st.rc_range,
                bits,
                bands_to_code,
                bands_to_code - coded_bands,
                sfmsize[is],
                r[is],
                bit_pool,
            );
            let band_bits = adjustment.bband_adj;
            let mut bits_left = adjustment.brem;
            bit_pool = adjustment.breservplus;

            let start = sfm_start[is].max(0) as usize;
            pvq_encode_band(
                st,
                &coefs_norm[start..],
                q_coefs,
                &mut pulse_vector[start..],
                &mut npulses[is],
                &mut coefs_quant[start..],
                sfmsize[is],
                band_bits,
                &mut bits_left,
                strict_bits,
            );

            let mut xy_corr = l_deposit_l(0);
            let mut yy_corr = l_deposit_l(1);
            // `shr(sfmsize, 3)` indexes the table of band lengths 8 to 96; -1 marks an unused
            // length, which the reference reads one before the table.
            let shift = usize::try_from(shr(sfmsize[is], 3))
                .ok()
                .and_then(|index| BAND_LEN_IDX.get(index))
                .and_then(|&index| usize::try_from(index).ok())
                .and_then(|index| BAND_LEN_ENER_SHIFT.get(index))
                .copied()
                .unwrap_or(0);
            // The reference loops to `sfmsize[i]` (not `sfmsize[is]`); kept.
            for j in 0..sfmsize[i].max(0) as usize {
                let tmp = shr(coefs_quant[start + j], shift);
                // Q_coefs-1+15-shift
                xy_corr = l_mac0(xy_corr, shr(coefs_norm[start + j], 1), tmp);
                yy_corr = l_mac0(yy_corr, tmp, tmp); // 2*(15-shift)
            }

            let mut exp: i16 = 0;
            let tmp = ratio(xy_corr, yy_corr, &mut exp);
            gopt[is] = shl(tmp, sub(sub(sub(14, q_coefs), shift), exp));

            if gopt[is] == 0 {
                gopt[is] = 1;
            }

            // Updates
            coded_bands = add(coded_bands, 1);
        } else {
            for j in sfm_start[is].max(0) as usize..sfm_end[is].max(0) as usize {
                coefs_quant[j] = 0;
                pulse_vector[j] = 0;
            }
        }
    }

    rc_enc_finish(st);
}

/// `pvq_core_enc_fx`: encode the spectrum `coefs_norm` of `nb_sfm` bands into `coefs_quant` (Q12,
/// set in `q_coefs`) from `bits_tot` bits with the bit allocation `r` (Q3, zeroed for bands that
/// got no pulses, as `rs` is when given); `npulses` / `maxpulse` receive each band's pulse count
/// and largest pulse. Returns the bits used.
pub fn pvq_core_enc(
    st: &mut EncoderState,
    coefs_norm: &[i16],
    coefs_quant: &mut [i16],
    q_coefs: &mut i16,
    bits_tot: i16,
    nb_sfm: i16,
    sfm_start: &[i16],
    sfm_end: &[i16],
    sfmsize: &[i16],
    r: &mut [i16],
    rs: Option<&mut [i16]>,
    npulses: &mut [i16],
    maxpulse: &mut [i16],
    core: i16,
) -> i16 {
    let mut ord = [0i16; NB_SFM_MAX as usize];
    let mut fg_pred = [0i16; NB_SFM_MAX as usize];
    let mut pulse_vector = [0i16; L_FRAME48K];
    let mut gopt = [0i16; NB_SFM as usize];
    let mut gain_bits_array = [0i16; NB_SFM as usize];
    let bands = (nb_sfm.max(0) as usize).min(NB_SFM as usize);

    let mut r_upd = shl(bits_tot, 3);
    let gain_bits_tot =
        assign_gain_bits(core, nb_sfm, sfmsize, r, &mut gain_bits_array, &mut r_upd);
    let pvq_bits = shr(r_upd, 3);

    pvq_encode_frame(
        st,
        coefs_norm,
        *q_coefs,
        coefs_quant,
        &mut gopt,
        npulses,
        &mut pulse_vector,
        sfm_start,
        sfm_end,
        sfmsize,
        nb_sfm,
        r,
        pvq_bits,
        core,
    );

    let bits_tot = add(pvq_bits, gain_bits_tot);

    if let Some(rs) = rs {
        for i in 0..bands {
            if npulses[i] <= 0 {
                rs[i] = 0; // Update Rs in case no pulses were assigned
            }
        }
    }

    for i in 0..bands {
        ord[i] = i as i16;
        if npulses[i] <= 0 {
            r[i] = 0; // Update in case no pulses were assigned
        }
    }

    get_max_pulses(
        sfm_start,
        sfm_end,
        &ord,
        npulses,
        nb_sfm,
        &pulse_vector,
        maxpulse,
    );

    // Fine gain prediction
    fine_gain_pred(
        sfm_start,
        sfm_end,
        sfmsize,
        &ord,
        npulses,
        maxpulse,
        Some(r),
        nb_sfm,
        coefs_quant,
        &mut pulse_vector,
        &mut fg_pred,
        core,
    );

    fine_gain_quant(st, &ord, nb_sfm, &gain_bits_array, &mut fg_pred, &gopt);

    apply_gain(&ord, sfm_start, sfm_end, nb_sfm, &fg_pred, coefs_quant);
    *q_coefs = 12;

    bits_tot
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fresh() -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        crate::evs::com::bitstream::reset_indices_enc(&mut st);
        st
    }

    #[test]
    fn a_band_without_bits_is_not_split() {
        let mut st = fresh();
        let mut bits = 7;
        let np = calc_pvq_splits(&mut st, 0, 16, &[0; 16], 12, &mut bits);
        assert_eq!((np, bits), (1, 0));
    }

    #[test]
    fn a_wide_band_is_split_to_fit_the_vector_size() {
        let mut st = fresh();
        let mut bits = 0;
        let np = calc_pvq_splits(&mut st, 0, 100, &[0; 100], 12, &mut bits);
        assert_eq!(np, 2);
    }

    #[test]
    fn an_odd_density_codes_no_angle() {
        let mut st = fresh();
        rc_enc_init(&mut st, 64);
        density_index_symbol_encode(&mut st, 1, 4, 4, 0);
        assert_eq!(st.rc_num_bits, 0);
        assert_eq!(st.rc_range, u32::MAX);
    }

    #[test]
    fn an_even_density_narrows_the_range() {
        let mut st = fresh();
        rc_enc_init(&mut st, 64);
        density_index_symbol_encode(&mut st, 4, 4, 4, 2);
        assert!(st.rc_range < u32::MAX);
    }
}
