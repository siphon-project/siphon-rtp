//! The narrowband (`L_FRAME8k`, up to 13.2 kbps) band-energy modification and bit allocation of
//! `hq_lr_enc_fx` (TS 26.445 §5.3.4.2.2.3, "low band / high band" envelope adjustment).
//!
//! `Overflow` / `Carry`: nothing here reads them.

use super::{recip_q14, Alloc, AllocInput};
use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{ACELP_13K20, BANDS_MAX, IND_HQ2_LAST_BA_MAX_BAND};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::hq2_bit_alloc::hq2_bit_alloc;
use crate::evs::com::tools::{copy, copy32, set16};
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{
    add, div_s, extract_h, extract_l, l_abs, l_add, l_deposit_l, l_mult, l_shl, l_shr, l_sub, mult,
    norm_s, shl, sub,
};

/// Narrowband allocation: two bands' flags are signalled, the last bands' energies are
/// modified by the envelope variation and peak, then the bits are allocated.
pub(super) fn alloc_nb(
    st: &mut EncoderState,
    input: &AllocInput<'_>,
    p2a_flags: &mut [i16],
    ep_tmp: &[i32],
    l_band_energy: &[i32],
    bit_budget: &mut i16,
    l_rk: &mut [i32],
) -> Alloc {
    let bands = input.bands;
    let count = bands as usize;
    let mut out = Alloc::default();
    let mut lowband: i16 = 6;
    let trans_bit: i16 = 2;
    *bit_budget = sub(*bit_budget, trans_bit);
    let mut gama: i16 = 27852; // Q15 0.85f
    let mut beta: i16 = 17203; // Q14 1.05f
    let mut p2a_flags_tmp = [0i16; BANDS_MAX as usize];
    let tail = sub(bands, trans_bit) as usize;

    set16(&mut p2a_flags_tmp[tail..], 0, 2);

    if st.core_brate == i32::from(ACELP_13K20) {
        beta = 13107; // Q14 1.25f
        gama = 31130; // 0.95f
        copy(&p2a_flags[tail..], &mut p2a_flags_tmp[tail..], trans_bit);
    }
    // calculate the the low band/high band energy and the variance/avrage of the envelopes
    let mut ep_vari = l_deposit_l(0);
    let mut ep_avrg = l_deposit_l(0);
    let mut ep_avrg_l = l_deposit_l(0);
    let mut ep_peak = l_deposit_l(0);
    for i in 0..count {
        if sub(i as i16, lowband) >= 0 {
            ep_vari = l_add(ep_vari, l_abs(l_sub(ep_tmp[i], ep_tmp[i - 1]))); // Q15
            ep_avrg = l_add(ep_avrg, ep_tmp[i]); // Q15
        } else {
            ep_avrg_l = l_add(ep_avrg_l, ep_tmp[i]); // Q15
            if l_sub(ep_tmp[i], ep_peak) > 0 {
                ep_peak = l_add(ep_tmp[i], 0); // Q15
            }
        }
    }
    // modify the last p2a_bands subbands band_energies
    let mut l_band_energy_tmp = [0i32; BANDS_MAX as usize];
    copy32(l_band_energy, &mut l_band_energy_tmp, bands); // Q_band_energy
    let l_tmp = mult_32_16(ep_peak, 24576); // Q(13+14-15 = 12) 1.5 lowband = 6;
    let l_tmp2 = mult_32_16(ep_peak, shl(sub(bands, lowband), 9)); // Q(13+9-15 = 7)
    let l_tmp3 = mult_32_16(ep_avrg, 1126); // Q(13+9-15 = 7)

    if ((l_sub(l_tmp, l_shr(ep_avrg_l, 1)) < 0 && st.core_brate == i32::from(ACELP_13K20))
        || st.core_brate < i32::from(ACELP_13K20))
        && l_sub(l_tmp2, l_tmp3) < 0
        && l_sub(l_tmp2, l_shr(ep_avrg, 7)) > 0
    {
        for i in lowband as usize..count {
            let l_tmp = mult_32_16(ep_avrg, 24576); // Q(13+14-15 = 12) 1.5
            if l_sub(l_shr(ep_tmp[i], 1), l_tmp) < 0 {
                let l_tmp = mult_32_16(ep_peak, sub(bands, lowband)); // Q(13+0-15 = -2)
                let tmp = extract_h(l_shl(l_tmp, 14)); // Q-4
                let (tmp, exp) = recip_q14(tmp);
                // Q(13+exp-15 +13-exp +4 = 15)
                let l_tmp = l_shl(mult_32_16(ep_avrg, tmp), sub(13, exp));
                let l_tmp2 = l_add(l_tmp, 13107); // 15
                let tmp2 = extract_l(((l_tmp2).max(16384)).min(i32::from(gama))); // 15
                                                                                  // Q(Q_band_energy+15-15 = Q_band_energy)
                l_band_energy_tmp[i] = mult_32_16(l_band_energy_tmp[i], tmp2);
            }
        }
    } else {
        let mut j: usize = 0;
        for i in tail..count {
            let mut alpha: i16 = 16384; // Q14
            if sub(p2a_flags_tmp[i], 1) == 0 {
                let l_tmp = mult_32_16(ep_tmp[i], sub(bands, lowband)); // Q(13+0-15 = -2)
                let tmp = extract_h(l_shl(l_tmp, 14)); // Q-4
                let (tmp, exp) = recip_q14(tmp);
                let l_tmp = mult_32_16(ep_vari, 3277); // 13+15-15=13
                                                       // Q(13+exp-15 +12-exp +4 = 14)
                let l_tmp = l_shl(mult_32_16(l_tmp, tmp), sub(12, exp));

                let tmp2 = extract_h(ep_avrg); // Q13-16=-3
                let (tmp2, exp) = recip_q14(tmp2);
                let l_tmp2 = mult_32_16(ep_vari, 6554); // 13+15-15=13
                                                        // Q(13+exp-15 +13-exp +3 = 14)
                let l_tmp2 = l_shl(mult_32_16(l_tmp2, tmp2), sub(13, exp));
                let l_tmp = (l_tmp).min(l_tmp2); // 14
                let tmp = extract_l((l_tmp).min(13107)); // 14
                alpha = add(16384, tmp);
            }
            let last = st.last_bitalloc_max_band[j];
            j += 1;
            if sub(last, 1) == 0 {
                let l_tmp = mult_32_16(ep_tmp[i], sub(bands, lowband)); // Q(13+0-15 = -2)
                let tmp = extract_h(l_shl(l_tmp, 14)); // Q-2
                let (tmp, exp) = recip_q14(tmp);
                // Q(13+exp-15 +14-exp+2 = 14)
                let l_tmp = l_shl(mult_32_16(ep_avrg, tmp), sub(14, exp));
                let l_tmp = (l_tmp).max(16384); // 14
                let tmp = extract_l((l_tmp).min(i32::from(beta))); // 14
                alpha = shl(mult(alpha, tmp), 1); // 14+14-15 +1=14
            } else {
                let tmp2 = extract_h(ep_avrg); // 13 -16 =-3
                let (tmp2, exp) = recip_q14(tmp2);
                // Q(13+exp-15 +19-exp +3 = 20)
                let l_tmp = l_shl(mult_32_16(ep_tmp[i], tmp2), sub(19, exp));
                let l_tmp = mult_32_16(l_tmp, shl(sub(bands, lowband), 9)); // 20 +9 -15 =14
                let l_tmp = (l_tmp).max(13926); // 14
                let tmp2 = extract_l((l_tmp).min(16384)); // 14
                alpha = shl(mult(alpha, tmp2), 1); // 14+14-15+1 =14
            }
            // Q(Q_band_energy+14-15 +1= Q_band_energy)
            l_band_energy_tmp[i] = l_shl(mult_32_16(l_band_energy_tmp[i], alpha), 1);
        }
    }
    lowband = 3;
    ep_avrg = l_deposit_l(0);
    ep_avrg_l = l_deposit_l(0);
    ep_peak = l_deposit_l(0);
    for i in 0..count {
        if sub(i as i16, lowband) >= 0 {
            ep_avrg = l_add(ep_avrg, ep_tmp[i]); // Q15
        } else {
            ep_avrg_l = l_add(ep_avrg_l, l_shr(ep_tmp[i], 1)); // Q12
            if l_sub(ep_tmp[i], ep_peak) > 0 {
                ep_peak = l_add(ep_tmp[i], 0); // Q13
            }
        }
    }
    let l_tmp = mult_32_16(ep_peak, 28262); // Q(13+14-15 = 12) 1.725 lowband = 3;
    let l_tmp2 = mult_32_16(ep_avrg_l, 24576); // Q(12+14-15 = 11)
    if l_sub(l_shr(ep_avrg, 2), l_tmp2) > 0
        && l_sub(l_shr(ep_avrg, 4), l_tmp2) < 0
        && l_sub(l_tmp, ep_avrg_l) > 0
    {
        out.adjust_flag = 1;
        for slot in l_band_energy_tmp.iter_mut().take(lowband as usize) {
            let tmp = extract_h(ep_avrg_l); // Q-4
            let (tmp, exp) = recip_q14(tmp);
            let l_tmp = mult_32_16(ep_peak, tmp); // Q(13+exp-15+4 = exp+2)
            let l_tmp = mult_32_16(l_tmp, lowband); // Q(exp+2+0-15 = exp-13)
            let l_tmp = mult_32_16(l_tmp, 18842); // Q(exp-13+16-16 = exp-13)
            let l_tmp = l_shl(l_tmp, sub(27, exp)); // Q14 0.5
            let tmp2 = extract_l((l_tmp).min(19661)); // 14
            let l_tmp = mult_32_16(*slot, tmp2); // Q(Q_band_energy+14-15 = Q_band_energy-1)
            *slot = l_shl(l_tmp, 1); // Q_band_energy
        }
    }
    hq2_bit_alloc(
        &l_band_energy_tmp,
        bands,
        l_rk,
        bit_budget,
        p2a_flags,
        input.bit_alloc_weight,
        input.band_width,
        input.num_bits,
        input.hqswb_clas,
        st.bwidth,
        input.is_transient,
    );

    // encode the last p2a_bands-1 subbands bit-allocation index of the previous frame
    for i in 0..2 {
        let value = st.last_bitalloc_max_band[i];
        push_indice(st, IND_HQ2_LAST_BA_MAX_BAND, value as u16, 1);
    }
    let _ = (l_mult, norm_s, div_s);
    out
}
