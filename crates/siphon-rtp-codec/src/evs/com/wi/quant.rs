//! The encoder's QPPP prototype quantiser (TS 26.442 `lib_com/wi_fx.c`; TS 26.445 §5.2.3.4): the
//! speech-domain band energies that weight the power quantisation (`getSpEngyFromResAmp_fx`,
//! `quant_target_fx`), the LPC power spectrum of the ERB bands (`LPCPowSpect_fx`), the differential
//! ERB amplitude search (`erb_diff_fx`), `DTFS_quant_cw_fx` above them and the pole filter of a
//! prototype (`DTFS_poleFilter_fx`).
//!
//! Harmonic indices are bounded by `lag / 2 <= MAX_LAG_PIT / 2 < MAXLAG_WI` on every path the
//! encoder takes. Where the reference would index a table or array out of bounds on input no
//! caller produces (an ERB count other than 22 or 24), the value read is 0 and the write is
//! skipped.

use super::ppp::unify_band_q;
use super::{
    at, dtfs_erb_inv, dtfs_set_engy_harm, dtfs_to_erb, erb_add, erb_slot, half_lag, DtfsStructure,
    LAG_MAX,
};
use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{EVS_LW_MAX, M, NUM_ERB_NB, NUM_ERB_WB};
use crate::evs::com::log2::{log10, pow_10};
use crate::evs::com::tools::erb_diff_search;
use crate::evs::rom::{
    AMPCB1_NB_FX, AMPCB1_WB_FX, AMPCB2_NB_FX, AMPCB2_WB_FX, COS_DIFF_TABLE, COS_TABLE,
    POWERCB_NB_FX, POWERCB_WB_FX, PWF78_FX,
};
use crate::itu::basic_ops::{
    abs_s, add, div_s, extract_h, extract_l, l_add, l_deposit_h, l_deposit_l, l_mac, l_msu, l_mult,
    l_negate, l_shl, l_shr, l_sub, mult_r, negate, norm_l, norm_s, round_word, shl, shr, sub,
};
use crate::itu::stl2009::l_mult0;

/// `ERB_CBSIZE1`: the entries of the first ERB amplitude codebook.
const ERB_CBSIZE1: i16 = 64;
/// `ERB_CBSIZE2`: the entries of the second ERB amplitude codebook.
const ERB_CBSIZE2: i16 = 64;
/// `P_CBSIZE`: the entries of the power codebook.
const P_CBSIZE: i16 = 64;

const NUM_ERB_MAX: usize = NUM_ERB_WB as usize;

/// `table[index]`, 0 outside it.
#[inline]
fn entry(table: &[i16], index: i32) -> i16 {
    usize::try_from(index)
        .ok()
        .and_then(|i| table.get(i))
        .copied()
        .unwrap_or(0)
}

/// `values[index] = value` unless `index` is outside the array.
#[inline]
fn store(values: &mut [i16], index: i16, value: i16) {
    if let Ok(index) = usize::try_from(index) {
        if let Some(slot) = values.get_mut(index) {
            *slot = value;
        }
    }
}

/// `getSpEngyFromResAmp_fx`: the energy (Q`2·X.Q - 13`) the harmonics of the residual prototype
/// `x_fx` have in the band `lband` to `hband` (Q15, normalised by 12800) once filtered by the
/// synthesis filter `curr_lpc` (`M + 1` coefficients, Q12).
#[must_use]
pub fn get_sp_engy_from_res_amp(
    x_fx: &DtfsStructure,
    lband: i16,
    mut hband: i16,
    curr_lpc: &[i16],
    sin_tab: &[i16],
    cos_tab: &[i16],
) -> i32 {
    let mut en: i32 = 0;

    if sub(hband, x_fx.upper_cut_off_freq) == 0 {
        hband = 0x2803; // 4001.0/12800 in Q15
    }
    let m_fx = shl(x_fx.lag, 2); // M_fx=4*lag
    let modulus = i32::from(m_fx);

    // fdiff = 1/lag, Q19
    let exp = norm_s(x_fx.lag);
    let tmp = div_s(shl(1, sub(14, exp)), x_fx.lag);
    let l_tmp = l_shl(i32::from(tmp), add(exp, 6));
    let fdiff = round_word(l_tmp);

    let half_lag = shr(x_fx.lag, 1).min(x_fx.nh_4khz);
    let mut k: i16 = 0;
    while k <= half_lag {
        let ltemp = l_mult(fdiff, k); // Ltemp=k*fdiff, Q20
        let freq = extract_h(l_shl(ltemp, 11)); // k*fdiff in Q15

        if sub(freq, hband) < 0 && sub(freq, lband) >= 0 {
            let mut lacc = l_add(0x1000_0000, 0); // Re=1.0, Q28
            let k4 = shl(k, 2); // k4=4*k

            let mut n = k4;
            for &coefficient in &curr_lpc[..M as usize + 1] {
                // Compute Re
                lacc = l_mac(lacc, coefficient, at(cos_tab, i32::from(n), modulus)); // Q28
                n = add(n, k4); // n=4*i*k
            }
            let re = l_shr(lacc, 1); // Q27

            n = k4;
            lacc = l_deposit_l(0);
            for &coefficient in &curr_lpc[..M as usize + 1] {
                // Compute Im
                lacc = l_msu(lacc, coefficient, at(sin_tab, i32::from(n), modulus)); // Q28
                n = add(n, k4); // n=4*i*k
            }
            let im = l_shr(lacc, 1); // Q27
            lacc = l_add(
                crate::evs::basop::mult_32_32(re, re),
                crate::evs::basop::mult_32_32(im, im),
            ); // Lacc=Re^2+Im^2 in Q23
            let a_k = x_fx.a.get(k as usize).copied().unwrap_or(0);
            let mut ltemp = l_mult0(a_k, a_k); // 2*a[k]^2 in 2Q

            if lacc < 0 {
                lacc = l_negate(lacc);
            }

            if lacc != 0 {
                let mut expa = norm_l(lacc);
                let fraca = extract_h(l_shl(lacc, expa));
                expa = sub(30, add(expa, 23));

                let mut expb = norm_l(ltemp);
                let mut fracb = round_word(l_shl(ltemp, expb));
                expb = sub(30, add(expb, shl(x_fx.q, 1)));

                let scale = shr(sub(fraca, fracb), 15);
                fracb = shl(fracb, scale);
                expb = sub(expb, scale);

                let tmp = div_s(fracb, fraca); // 15-exp
                let exp = sub(expb, expa);
                ltemp = l_shl(i32::from(tmp), sub(add(shl(x_fx.q, 1), exp), 27));
            } else {
                ltemp = l_deposit_l(0);
            }

            if x_fx.lag % 2 == 0 && sub(k, shr(x_fx.lag, 1)) == 0 {
                en = l_add(en, l_shr(ltemp, 1));
            } else {
                en = l_add(en, ltemp); // en in 2Q-13
            }
        }
        k += 1;
    }
    en // en in 2Q-13
}

/// `quant_target_fx`: the weights `w` (Q15) of the power quantisation and its target `target`
/// (the log powers of the low and high band, Q11) for the prototype `x_fx`, whose Q the call
/// leaves unified over both bands.
pub fn quant_target(
    x_fx: &mut DtfsStructure,
    curr_lpc: &[i16],
    w: &mut [i16; 2],
    target: &mut [i16; 2],
    sin_tab: &[i16],
    cos_tab: &[i16],
) {
    let tmp = sub(shl(x_fx.q, 1), 13); // tmp=2Q-13, Q factor of getSpEngy... output
    let ltemp3 = l_shl(l_mult(tmp, 24660), 9); // Ltemp3=(2Q-13)*10log10(2), Q23, 24660=10log10(2) in Q13

    let mut ltemp1 = get_sp_engy_from_res_amp(x_fx, 0, 2828, curr_lpc, sin_tab, cos_tab);
    ltemp1 = log10(ltemp1);

    // subtract 10log10(2)*(2Q-13), Q23
    ltemp1 = l_sub(ltemp1, ltemp3);
    ltemp1 = ltemp1.max(0);
    let upper = x_fx.upper_cut_off_freq;
    let mut ltemp2 = get_sp_engy_from_res_amp(x_fx, 2828, upper, curr_lpc, sin_tab, cos_tab);
    ltemp2 = log10(ltemp2); // Ltemp1=10log10(eng_hb), Q23, need to adjust for Q factor of energy (2Q-13)
    ltemp2 = l_sub(ltemp2, ltemp3); // Ltemp2 in Q23

    ltemp2 = ltemp2.max(0);

    // Getting the Speech Domain Energy LOG Ratio
    let lacc = l_add(ltemp1, ltemp2);
    let mut exp = norm_l(lacc);
    let mut tmp = round_word(l_shl(lacc, exp));
    exp = sub(sub(30, exp), 23);
    tmp = if tmp != 0 { div_s(16384, tmp) } else { 0 }; // 15+exp1
    let ltemp = l_deposit_h(tmp);

    let tmp = round_word(ltemp); // tmp in Q(22-n)
    ltemp1 = mult_32_16(ltemp1, tmp); // Q(30-n)
    let n = sub(8, exp);
    w[0] = round_word(l_shl(ltemp1, n)); // w[0] in Q15
    ltemp2 = mult_32_16(ltemp2, tmp);
    w[1] = round_word(l_shl(ltemp2, n)); // w[1] in Q15

    let log_lag = log10(i32::from(x_fx.lag)); // logLag=10*log10(lag), Q23
    let ltemp3 = l_shl(l_mult(shl(x_fx.q, 1), 24660), 9); // Ltemp3=2Q*10log10(2), Q23
    let mut ql: i16 = 0;
    let mut qh: i16 = 0;
    // Process low band
    let mut ltemp = dtfs_set_engy_harm(236, 2828, 0, 2828, 1, 0, &mut ql, x_fx); // Ql is norm factor of low band a[], Ltemp is energy in 2Q
                                                                                 // Compensate for Q factor of energy to get log10(lag*eng)
    ltemp = log10(ltemp); // Ltemp=10log10(eng), Q23
    ltemp = l_add(l_sub(ltemp, ltemp3), log_lag); // Ltemp=10*log10(lag*eng), Q23

    target[0] = round_word(l_shl(mult_32_16(ltemp, 0x6666), 1)); // Q11

    // Process high band
    let (of_interest, upper) = (x_fx.upper_cut_off_freq_of_interest, x_fx.upper_cut_off_freq);
    ltemp = dtfs_set_engy_harm(2828, of_interest, 2828, upper, 1, 0, &mut qh, x_fx);
    ltemp = log10(ltemp);
    ltemp = l_add(l_sub(ltemp, ltemp3), log_lag); // Ltemp=10*log10(lag*eng), Q23
    target[1] = round_word(l_shl(mult_32_16(ltemp, 0x6666), 1)); // Q11

    // Need to unify the Q factors of both bands
    unify_band_q(x_fx, ql, qh);
}

/// `LPCPowSpect_fx`: the power spectrum (Q7) of `1 / A(z)`, `A(z)` the `np` coefficients of
/// `lpc` (Q12), at the `nf` frequencies `freq` (Q15, normalised by 12800).
pub fn lpc_pow_spect(freq: &[i16], nf: i16, lpc: &[i16], np: i16, out: &mut [i16]) {
    for k in 0..nf.max(0) as usize {
        let mut re = l_add(0x800_0000, 0); // Re=1.0, Q27
        let mut im = l_deposit_l(0);
        let mut lw = l_deposit_l(freq[k]); // Q15
        for &coefficient in &lpc[..np.max(0) as usize] {
            let t1 = interpolated_cosine(lw);
            let ltemp = l_shr(l_mult(coefficient, t1), 1); // Ltemp in Q27
            re = l_add(re, ltemp); // Re=1-sum(LPC[i]*cos(Lw));
            let t1 = interpolated_cosine(l_add(lw, 0x6000)); // add 0.75, which is 3pi/2 to convert sin to cos
            let ltemp = l_shr(l_mult(coefficient, t1), 1); // Ltemp in Q27
            im = l_sub(im, ltemp); // Im=sum(LPC[i]*sin(Lw))
            lw = l_add(lw, i32::from(freq[k])); // Lw=(i+1)*freq[k]
        }
        // If necessary, we can block-normalize Re and Im to improve precision
        let mut dh = extract_h(re);
        let mut dl = extract_l(re);

        let mut lacc = if dl < 0 {
            let ltemp = l_shl(l_add(65536, i32::from(dl)), 14);
            let ltemp = mult_32_16(ltemp, dh);
            l_shl(ltemp, 1)
        } else {
            l_mult0(dh, dl)
        };

        lacc = l_add(l_shr(lacc, 15), l_shr(l_mult(dh, dh), 1)); // Lacc=Re*Re
        dh = extract_h(im);
        dl = extract_l(im);

        let ltemp = if dl < 0 {
            let ltemp = l_shl(l_add(65536, i32::from(dl)), 14);
            let ltemp = mult_32_16(ltemp, dh);
            l_shl(ltemp, 1)
        } else {
            l_mult0(dh, dl)
        };

        lacc = l_add(lacc, l_shr(ltemp, 15));
        lacc = l_add(lacc, l_shr(l_mult(dh, dh), 1)); // Lacc=Re^2+Im^2, Q22

        let mut exp = norm_l(lacc);
        let mut tmp = round_word(l_shl(lacc, exp));
        exp = sub(sub(30, exp), 22);

        // tmp may potentially become negative, when Lacc is a very large value
        tmp = if tmp > 0 { div_s(16384, tmp) } else { 0 }; // 15+exp1
        let ltemp = l_deposit_h(tmp);
        out[k] = round_word(l_shl(ltemp, negate(add(exp, 8))));
    }
}

/// The cosine of the angle `lw` (Q15, a full turn is 1.0) from `cos_table` by linear
/// interpolation, Q15, as `LPCPowSpect_fx` does it.
fn interpolated_cosine(lw: i32) -> i16 {
    let ltemp = l_shl(lw, 10); // Ltemp in Q25
    let w = extract_h(ltemp) & 511; // w in Q9
    let dl = extract_l(ltemp); // dl has 6 bits left-over
    let t1 = entry(&COS_TABLE, i32::from(w));
    let dt = entry(&COS_DIFF_TABLE, i32::from(w)); // dt=t2-t1, Q15

    let ltemp = if dl < 0 {
        let ltemp = l_shl(l_add(65536, i32::from(dl)), 14);
        let ltemp = mult_32_16(ltemp, dt);
        l_shl(ltemp, 1)
    } else {
        l_mult0(dt, dl) // Ltemp in Q31
    };

    add(t1, l_shr(ltemp, 16) as i16) // t1 is interpolated cos(w)
}

/// `erb_diff_fx` (static in the reference): the two codebook indices of the differential
/// quantisation of the ERB amplitudes `curr_erb_fx` (lag `l`) against those of the previous
/// prototype `prev_erb` (lag `pl`), the search weighted by the LPC power spectrum of `curr_lsp`.
pub fn erb_diff(
    prev_erb: &[i16],
    pl: i16,
    curr_erb: &[i16],
    l: i16,
    curr_lsp: &[i16],
    index: &mut [i16],
    num_erb: i16,
) {
    let mut pslot = [0_i16; NUM_ERB_MAX];
    let mut cslot = [0_i16; NUM_ERB_MAX];
    let mut t_prev_erb = [0_i16; NUM_ERB_MAX];
    let mut lpc = [0_i16; M as usize + 1];
    let mut mfreq = [0_i16; NUM_ERB_MAX];
    let mut pow_spect = [0_i16; NUM_ERB_MAX];
    let mut dif_erb = [0_i16; NUM_ERB_MAX];
    let num = (num_erb.max(0) as usize).min(NUM_ERB_MAX);

    let amp_cb1: &[i16] = if sub(num_erb, NUM_ERB_NB) == 0 {
        &AMPCB1_NB_FX
    } else if sub(num_erb, NUM_ERB_WB) == 0 {
        &AMPCB1_WB_FX
    } else {
        &[]
    };
    erb_slot(l, &mut cslot, &mut mfreq, num_erb); // cslot in Qo and mfreq in Q15
    erb_slot(pl, &mut pslot, &mut t_prev_erb, num_erb);

    for i in 0..=M as usize {
        lpc[i] = mult_r(curr_lsp[i], PWF78_FX[i]);
    }

    lpc_pow_spect(&mfreq, num_erb, &lpc, M + 1, &mut pow_spect); // Powspect in Q7

    for i in 0..num {
        if cslot[i] == 0 {
            pow_spect[i] = 0;
        }
    }
    t_prev_erb[..num].copy_from_slice(&prev_erb[..num]);
    if sub(pl, l) > 0 {
        let mut tmp = t_prev_erb[0];
        for i in 0..num {
            if pslot[i] != 0 {
                tmp = t_prev_erb[i];
            } else {
                t_prev_erb[i] = tmp;
            }
        }
    } else if sub(l, pl) > 0 {
        let mut tmp = t_prev_erb[num.saturating_sub(1)];

        for i in (0..num).rev() {
            if pslot[i] != 0 {
                tmp = t_prev_erb[i];
            } else {
                t_prev_erb[i] = tmp;
            }
        }
    }
    for i in 0..num {
        dif_erb[i] = sub(curr_erb[i], t_prev_erb[i]);
    }

    // First Band Amplitude Search
    index[0] = erb_diff_search(
        &t_prev_erb,
        curr_erb,
        &dif_erb,
        &pow_spect,
        amp_cb1,
        ERB_CBSIZE1,
        10,
        1,
    );
    if sub(num_erb, NUM_ERB_NB) == 0 {
        // Second Band Amplitude Search
        index[1] = erb_diff_search(
            &t_prev_erb,
            curr_erb,
            &dif_erb,
            &pow_spect,
            &AMPCB2_NB_FX,
            ERB_CBSIZE2,
            9,
            11,
        );
    } else if sub(num_erb, NUM_ERB_WB) == 0 {
        // Second Band Amplitude Search
        index[1] = erb_diff_search(
            &t_prev_erb,
            curr_erb,
            &dif_erb,
            &pow_spect,
            &AMPCB2_WB_FX,
            ERB_CBSIZE2,
            11,
            11,
        );
    }
}

/// `DTFS_quant_cw_fx`: quantise the prototype `x_fx` (polar domain, cut-offs normalised by 12800):
/// the power index (`power_idx`, log powers of the two bands differential against the last
/// frame's) and the two amplitude indices (`amp_idx`, the ERB amplitudes differential against the
/// last frame's), and leave the dequantised prototype in `x_fx`. The last frame's band gains
/// and ERB vector are updated. Returns 0 when the amplitude quantisation is not good enough (the
/// frame has to be bumped up), 1 otherwise.
pub fn dtfs_quant_cw(
    x_fx: &mut DtfsStructure,
    pl: i16,
    curr_lpc_fx: &[i16],
    power_idx: &mut i16,
    amp_idx: &mut [i16],
    last_lgain_e_fx: &mut i16,
    last_hgain_e_fx: &mut i16,
    lasterb_e_fx: &mut [i16],
    sin_tab: &[i16],
    cos_tab: &[i16],
) -> i16 {
    let mut num_erb: i16 = 0;
    let mut power_cb_fx: &[i16] = &[];
    let mut w = [0_i16; 2];
    let mut target = [0_i16; 2];
    let mut slot = [0_i16; NUM_ERB_MAX];
    let mut erb_uq = [0_i16; NUM_ERB_MAX];
    let mut mfreq = [0_i16; NUM_ERB_MAX];
    let mut curr_erb_fx = [0_i16; NUM_ERB_MAX];
    let mut ql: i16 = 0;
    let mut qh: i16 = 0;

    // upper_cute_off_freq are normalized to 12800
    if sub(x_fx.upper_cut_off_freq, 0x2800) == 0 {
        // 4000 hz normalized to 12800 in Q15
        num_erb = NUM_ERB_NB;
        power_cb_fx = &POWERCB_NB_FX;
    } else if sub(x_fx.upper_cut_off_freq, 0x4000) == 0 {
        // 6400 hz normalized to 12800 in Q15
        num_erb = NUM_ERB_WB;
        power_cb_fx = &POWERCB_WB_FX;
    }

    // Get weighting and target
    quant_target(x_fx, curr_lpc_fx, &mut w, &mut target, sin_tab, cos_tab);

    // Power Quantization in log domain
    target[0] = sub(target[0], *last_lgain_e_fx);
    target[1] = sub(target[1], *last_hgain_e_fx);

    let mut minerror = l_add(EVS_LW_MAX, 0);
    *power_idx = 0;

    let mut j: i16 = 0;
    let mut n: i16 = 0;
    while n < P_CBSIZE * 2 {
        // n=offset to current codebook entry
        let d1 = sub(target[0], entry(power_cb_fx, i32::from(n)));
        let d2 = sub(target[1], entry(power_cb_fx, i32::from(n) + 1));
        let mut ltemp = l_mult(w[0], abs_s(d1));
        ltemp = l_mac(ltemp, w[1], abs_s(d2)); // Ltemp=error

        if d1 >= 0 && d2 >= 0 {
            ltemp = mult_32_16(ltemp, 0x6666); // *=0.8
        }
        if l_sub(ltemp, minerror) < 0 {
            minerror = l_add(ltemp, 0);
            *power_idx = j;
        }
        j = add(j, 1);
        n += 2;
    }
    dtfs_to_erb(x_fx, &mut curr_erb_fx);

    let num = (num_erb.max(0) as usize).min(NUM_ERB_MAX);
    erb_uq[..num].copy_from_slice(&curr_erb_fx[..num]);
    erb_slot(x_fx.lag, &mut slot, &mut mfreq, num_erb);
    // Amplitude Quantization

    erb_diff(
        lasterb_e_fx,
        pl,
        &curr_erb_fx,
        x_fx.lag,
        curr_lpc_fx,
        amp_idx,
        num_erb,
    );

    // Determine IF the amplitude quantization is good enough
    erb_add(
        &mut curr_erb_fx,
        x_fx.lag,
        lasterb_e_fx,
        pl,
        amp_idx,
        num_erb,
    );

    curr_erb_fx[0] = mult_r(curr_erb_fx[1], 9830); // 0.3 inQ15 leaves curr_erb in Q13
    let before_last = mult_r(entry(&curr_erb_fx, i32::from(num_erb) - 3), 9830);
    store(&mut curr_erb_fx, sub(num_erb, 2), before_last); // Q13

    store(&mut curr_erb_fx, sub(num_erb, 1), 0);
    let mut flag: i16 = 1;

    let mut ltemp = l_deposit_l(0);
    let mut n: i16 = 0;
    for j in 1..10 {
        if slot[j] != 0 {
            ltemp = l_add(ltemp, i32::from(abs_s(sub(erb_uq[j], curr_erb_fx[j])))); // Q13
            n = add(n, 1); // n++
        }
    }

    let exp = norm_s(n);
    let tmp = div_s(shl(1, sub(14, exp)), n); // 29 - exp
    let lacc = l_shl(mult_32_16(ltemp, tmp), exp + 4);

    let tmp = round_word(lacc); // tmp in Q15

    if sub(tmp, 0x3C29) > 0 && add(target[0], 819) > 0 {
        flag = 0; // Bumping up
    }

    // mfreq normalized (2.56) in Q15
    dtfs_erb_inv(&curr_erb_fx, &slot, &mfreq, x_fx, num_erb);

    // Back up the lasterbD memory after power normalization
    dtfs_set_engy_harm(236, 2828, 0, 2828, 1, 0, &mut ql, x_fx);
    let (of_interest, upper) = (x_fx.upper_cut_off_freq_of_interest, x_fx.upper_cut_off_freq);
    dtfs_set_engy_harm(2828, of_interest, 2828, upper, 1, 0, &mut qh, x_fx);

    // Need to unify the Q factors of both bands
    unify_band_q(x_fx, ql, qh);

    let tmp = i32::from(shl(*power_idx, 1)); // tmp=2*POWER_IDX
    *last_lgain_e_fx = add(*last_lgain_e_fx, entry(power_cb_fx, tmp)); // Q11
    *last_hgain_e_fx = add(*last_hgain_e_fx, entry(power_cb_fx, tmp + 1)); // Q11

    let ltemp = log10(i32::from(x_fx.lag)); // Ltemp=10*log10(lag), Q23
    let log_lag_fx = mult_32_16(ltemp, 0x6666); // logLag=log10(lag), Q26

    let (ltemp, q_en) = band_target_energy(*last_lgain_e_fx, log_lag_fx);
    dtfs_set_engy_harm(236, 2828, 0, 2828, ltemp, q_en, &mut ql, x_fx);

    let (ltemp, q_en) = band_target_energy(*last_hgain_e_fx, log_lag_fx);
    let (of_interest, upper) = (x_fx.upper_cut_off_freq_of_interest, x_fx.upper_cut_off_freq);
    dtfs_set_engy_harm(2828, of_interest, 2828, upper, ltemp, q_en, &mut qh, x_fx);
    // Need to unify the Q factors of both bands
    unify_band_q(x_fx, ql, qh);

    flag
}

/// `10^(gain - log10(lag))` of a Q11 band gain (`pow_10`), normalised: the target energy and its
/// Q for [`dtfs_set_engy_harm`].
fn band_target_energy(gain: i16, log_lag_fx: i32) -> (i32, i16) {
    let ltemp = l_sub(l_shr(l_deposit_h(gain), 1), log_lag_fx); // Ltemp=Lgain-log10(lag), Q26

    let mut q: i16 = 0;
    let l_tmp = pow_10(ltemp, &mut q); // Lacc=10^Lgain/lag, Q15
    let n = norm_l(l_tmp);
    (l_shl(l_tmp, n), add(q, n)) // Ltemp in Q(15+n)
}

/// `DTFS_poleFilter_fx`: filter the prototype `x_fx` by `1 / A(z)`, `A(z)` the `n` coefficients
/// of `lpc` (Q12), evaluated at the harmonics through the sin / cos tables of the prototype's
/// lag, renormalising the harmonics to a common Q.
#[allow(clippy::needless_range_loop)] // `k` indexes a, b and Qab in step, as the C does
pub fn dtfs_pole_filter(x_fx: &mut DtfsStructure, lpc: &[i16], n: i16, s_fx: &[i16], c_fx: &[i16]) {
    let mut qab = [0_i16; LAG_MAX];
    let mut qmin: i16 = 32767;
    let half = half_lag(x_fx.lag, x_fx.nh);
    let modulus = 4 * i32::from(x_fx.lag);
    let order = n.max(0) as usize;

    for k in 0..half {
        let mut temp2 = k as i16;
        // Calculate sum1 and sum2
        let mut sum1_fx = l_deposit_h(4096); // 1: Q(12+15+1)

        let mut sum2_fx = l_deposit_l(0);
        for &coefficient in &lpc[..order] {
            sum1_fx = l_mac(
                sum1_fx,
                coefficient,
                at(c_fx, 4 * i32::from(temp2), modulus),
            ); // Q(12+15+1)
            sum2_fx = l_mac(
                sum2_fx,
                coefficient,
                at(s_fx, 4 * i32::from(temp2), modulus),
            ); // Q(12+15+1)
            temp2 = add(temp2, k as i16);
        }

        let mut temp1 = round_word(sum1_fx); // Q(12+15+1-16)=Q(12)
        let temp2 = round_word(sum2_fx); // Q(12)

        // Calculate the circular convolution
        let sum = l_mac(l_mult(temp1, temp1), temp2, temp2); // Q(12+12+1)=Q(25)

        let mut l_temp1 = l_mult(temp1, x_fx.a[k]);
        l_temp1 = l_mac(l_temp1, temp2, x_fx.b[k]); // Q(12+Q+1)=Q(13+Q)
        let mut l_temp2 = l_mult(temp1, x_fx.b[k]);
        l_temp2 = l_msu(l_temp2, temp2, x_fx.a[k]); // Q(12+Q+1)=Q(13+Q)

        let temp;
        if sum != 0 {
            let exp = norm_l(sum);
            temp1 = exp;
            let tmp = extract_h(l_shl(sum, exp));
            let tmp = div_s(16384, tmp); // Q(15+exp)
            temp = round_word(l_shl(i32::from(tmp), 16));
        } else {
            temp = 0;
            temp1 = 0;
        }
        let sum1_fx = mult_32_16(l_temp1, temp); // Q(13+Q+20-temp1-15)=Q(Q-temp1+18)
        let sum2_fx = mult_32_16(l_temp2, temp); // Q(Q-temp1+18)

        // normalization
        let mut na = norm_l(sum1_fx);
        if sum1_fx == 0 {
            na = 31;
        }
        let mut nb = norm_l(sum2_fx);
        if sum2_fx == 0 {
            nb = 31;
        }

        if sub(na, nb) < 0 {
            nb = na;
        }
        nb = sub(nb, 1); // leave one more sign bit
        x_fx.a[k] = round_word(l_shl(sum1_fx, nb)); // Q(Q-temp1+22+nb-16)=Q(Q-temp1+nb+2)
        x_fx.b[k] = round_word(l_shl(sum2_fx, nb)); // Q(Q-temp1+nb+2)

        qab[k] = add(sub(add(nb, 2), temp1), x_fx.q);

        if sub(qab[k], qmin) < 0 {
            qmin = qab[k];
        }
    }
    // bring to the same Q
    for k in 0..half {
        x_fx.a[k] = shl(x_fx.a[k], sub(qmin, qab[k])); // Q(Q+Qab[k]+Qmin-Qab[k])=Q(Q+Qmin)
        x_fx.b[k] = shl(x_fx.b[k], sub(qmin, qab[k]));
    }

    x_fx.q = qmin;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evs::com::wi::{dtfs_new, get_sin_cos_tab};

    fn silent_prototype(lag: i16) -> DtfsStructure {
        let mut x = dtfs_new();
        x.lag = lag;
        x.nh = lag / 2;
        x.nh_4khz = lag / 2;
        x.upper_cut_off_freq = 0x2800;
        x.upper_cut_off_freq_of_interest = 8448;
        x
    }

    #[test]
    fn the_power_spectrum_of_the_flat_filter_is_one() {
        // 1 / A(z) with A(z) = 1: 1.0 in Q7 at every frequency
        let mut out = [0_i16; 4];
        lpc_pow_spect(&[1000, 5000, 9000, 20000], 4, &[0; 17], 17, &mut out);
        assert_eq!(out, [128; 4]);
    }

    #[test]
    fn a_low_pass_synthesis_filter_has_more_power_at_low_frequencies() {
        // A(z) = 1 - 0.5 z^-1 (the reference adds the coefficients): |1/A|^2 is 4 at DC and 4/9 at
        // half the sampling rate, 512 and 57 in Q7
        let mut lpc = [0_i16; 17];
        lpc[0] = -2048;
        let mut out = [0_i16; 2];
        lpc_pow_spect(&[0, 16384], 2, &lpc, 1, &mut out);
        assert_eq!(out, [512, 57]);
    }

    #[test]
    fn the_speech_domain_energy_of_a_silent_prototype_is_zero() {
        let x = silent_prototype(40);
        let (mut s, mut c) = ([0_i16; 925], [0_i16; 925]);
        get_sin_cos_tab(40, &mut s, &mut c);
        let mut lpc = [0_i16; 17];
        lpc[0] = 4096;
        assert_eq!(get_sp_engy_from_res_amp(&x, 0, 2828, &lpc, &s, &c), 0);
    }

    #[test]
    fn the_speech_domain_energy_of_a_loud_low_harmonic_is_in_the_low_band_only() {
        let mut x = silent_prototype(40);
        x.q = 3;
        x.a[2] = 4000; // 640 Hz, below 2828 / 32768 * 12800 = 1105 Hz
        let (mut s, mut c) = ([0_i16; 925], [0_i16; 925]);
        get_sin_cos_tab(40, &mut s, &mut c);
        let mut lpc = [0_i16; 17];
        lpc[0] = 4096;
        assert!(get_sp_engy_from_res_amp(&x, 0, 2828, &lpc, &s, &c) > 0);
        assert_eq!(get_sp_engy_from_res_amp(&x, 2828, 0x2800, &lpc, &s, &c), 0);
    }

    #[test]
    fn the_erb_search_picks_the_entry_closest_to_the_difference() {
        // four entries of two bands: the second is the exact difference
        let codebook = [100, 100, 0, 0, -100, -100, 50, 50];
        let (prev, curr) = ([5000_i16, 5000], [5000_i16, 5000]);
        let difference = [0_i16, 0];
        let power = [128_i16, 128];
        let mut erb = [0_i16; 2];
        let mut index = [0_i16; 2];
        erb_diff_codebook_probe(
            &codebook,
            &prev,
            &curr,
            &difference,
            &power,
            &mut erb,
            &mut index,
        );
        assert_eq!(index[0], 1);
    }

    /// `erb_diff_search` through a two-band codebook of four entries.
    fn erb_diff_codebook_probe(
        codebook: &[i16],
        prev: &[i16],
        curr: &[i16],
        difference: &[i16],
        power: &[i16],
        _erb: &mut [i16],
        index: &mut [i16],
    ) {
        index[0] = erb_diff_search(prev, curr, difference, power, codebook, 4, 2, 0);
    }

    #[test]
    fn an_erb_count_without_codebooks_reads_nothing_out_of_bounds() {
        let (prev, curr) = ([0_i16; 24], [0_i16; 24]);
        let mut lpc = [0_i16; 17];
        lpc[0] = 4096;
        let mut index = [-7_i16; 2];
        erb_diff(&prev, 30, &curr, 30, &lpc, &mut index, 5);
        // the reference dereferences a null codebook; here every entry is zero
        assert!((-1..64).contains(&index[0]), "{index:?}");
    }

    #[test]
    fn the_pole_filter_with_no_coefficients_keeps_the_prototype_shape() {
        let mut x = silent_prototype(40);
        x.q = 5;
        for k in 0..=20 {
            x.a[k] = 3 * (20 - k as i16) + 1;
            x.b[k] = k as i16;
        }
        let before = x;
        let (mut s, mut c) = ([0_i16; 925], [0_i16; 925]);
        get_sin_cos_tab(40, &mut s, &mut c);
        dtfs_pole_filter(&mut x, &[0; 17], 0, &s, &c);
        // the harmonics are renormalised to a common Q: the shape of the spectrum is kept
        let scale = f64::from(1_i32 << (x.q - before.q).abs());
        for k in 1..=20 {
            let ratio = f64::from(x.a[k]) / f64::from(before.a[k]);
            let first = f64::from(x.a[1]) / f64::from(before.a[1]);
            assert!(
                (ratio - first).abs() < 0.2 * first.abs().max(scale),
                "{k}: {ratio} {first}"
            );
        }
    }

    #[test]
    fn the_quantiser_without_a_cut_off_it_knows_codes_nothing_and_stays_in_bounds() {
        // neither 4000 nor 6400 Hz: the reference dereferences a null codebook here
        let mut x = silent_prototype(40);
        x.upper_cut_off_freq = 1234;
        let (mut s, mut c) = ([0_i16; 925], [0_i16; 925]);
        get_sin_cos_tab(40, &mut s, &mut c);
        let mut lpc = [0_i16; 17];
        lpc[0] = 4096;
        let (mut power, mut amp) = (-1_i16, [-1_i16; 2]);
        let (mut last_l, mut last_h, mut erb) = (0_i16, 0_i16, [0_i16; 24]);
        let flag = dtfs_quant_cw(
            &mut x,
            40,
            &lpc,
            &mut power,
            &mut amp,
            &mut last_l,
            &mut last_h,
            &mut erb,
            &s,
            &c,
        );
        assert!(flag == 0 || flag == 1);
    }
}
