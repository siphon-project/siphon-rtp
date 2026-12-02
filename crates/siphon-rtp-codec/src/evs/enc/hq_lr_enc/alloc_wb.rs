//! The wideband (`L_FRAME16k`) band-energy modification and bit allocation of `hq_lr_enc_fx`
//! (TS 26.445 §5.3.4.2.2.3): the energies of the last bands are adjusted by the envelope variation
//! and by how the energy divides between a low and a high band.
//!
//! `Overflow` / `Carry`: nothing here reads them.

use super::{recip_q14, Alloc, AllocInput};
use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{ACELP_13K20, BANDS_MAX, IND_HQ2_LAST_BA_MAX_BAND};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::hq2_bit_alloc::hq2_bit_alloc;
use crate::evs::com::tools::copy32;
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{
    add, extract_h, extract_l, l_abs, l_add, l_deposit_l, l_mult, l_shl, l_shr, l_sub, norm_l,
    norm_s, shl, sub,
};

/// Wideband allocation, see the module documentation. `ep_fx` is the band energy (Q-6) and
/// `ep_tmp` the energy per coefficient (Q13, here shifted up to Q15).
pub(super) fn alloc_wb(
    st: &mut EncoderState,
    input: &AllocInput<'_>,
    p2a_flags: &mut [i16],
    ep_fx: &[i32],
    ep_tmp: &mut [i32],
    l_band_energy: &[i32],
    bit_budget: &mut i16,
    l_rk: &mut [i32],
) -> Alloc {
    let bands = input.bands;
    let count = bands as usize;
    let p2a_bands = input.p2a_bands;
    let band_start = input.band_start;
    let band_end = input.band_end;
    let mut out = Alloc::default();

    *bit_budget = sub(*bit_budget, 2); // bits in high bands to indicate the last 2 subbands is allocated bits or not
    for value in ep_tmp.iter_mut().take(count) {
        *value = l_shl(*value, 2);
    }
    let (mut lowband, highband): (i16, i16);
    if st.core_brate == i32::from(ACELP_13K20) {
        lowband = 8;
        highband = 15;
    } else {
        lowband = 8;
        highband = 16;
    }
    out.bw_low = sub(band_start[highband as usize], band_start[lowband as usize]);
    out.bw_high = sub(add(band_end[count - 1], 1), band_start[highband as usize]);

    // calculate the the low band/high band energy and the variance/avrage of the envelopes
    let mut ener_l = l_deposit_l(0);
    let mut ener_h = l_deposit_l(0);
    let mut ep_vari = l_deposit_l(0);
    let mut ep_avrg = l_deposit_l(0);
    for i in 0..count {
        let band = i as i16;
        if sub(band, lowband) >= 0 && add(sub(band, bands), p2a_bands) < 0 {
            ep_vari = l_add(ep_vari, l_abs(l_sub(ep_tmp[i], ep_tmp[i - 1]))); // Q15
            ep_avrg = l_add(ep_avrg, ep_tmp[i]); // Q15
        }

        if sub(band, highband) >= 0 {
            ener_h = l_add(ener_h, l_shl(ep_fx[i], 2)); // Q0
        } else if sub(band, lowband) >= 0 {
            ener_l = l_add(ener_l, l_shl(ep_fx[i], 2)); // Q0
        }
    }

    // modify the last p2a_bands subbands band_energies
    let mut l_band_energy_tmp = [0i32; BANDS_MAX as usize];
    copy32(l_band_energy, &mut l_band_energy_tmp, bands); // Q_band_energy
    let l_tmp = (ener_h).max(ener_l);
    let tmp = out.bw_low.max(out.bw_high);
    let mut i = norm_l(l_tmp);
    let j = norm_s(tmp);
    let l_tmp = mult_32_16(l_shl(ener_h, i), shl(out.bw_low, j)); // i + j -15
    let l_tmp2 = mult_32_16(l_shl(ener_l, i), shl(out.bw_high, j)); // i + j -15
    let l_tmp2 = l_sub(l_tmp, l_tmp2);
    i = sub(bands, p2a_bands);
    while i < bands {
        let iu = i as usize;
        let mut alpha: i16;
        if sub(p2a_flags[iu], 1) == 0 || l_tmp2 > 0 {
            let tmp = sub(sub(bands, p2a_bands), lowband); // Q0

            let tmp1 = extract_h(l_shl(ep_avrg, 1)); // Q0
            let (tmp1, exp) = recip_q14(tmp1);
            let l_tmp = mult_32_16(ep_tmp[iu], tmp1); // Q(15+exp-15 = exp)
            let l_tmp = mult_32_16(l_tmp, tmp); // Q(exp+0-15 = exp-15)
            let l_tmp = mult_32_16(l_tmp, 16384); // Q(exp-15+13-15 = exp-17)
            let l_tmp = l_shl(l_tmp, sub(32, exp)); // Q15
            let tmp = extract_l((l_tmp).min(6554)); // Q15
            let l_tmp = mult_32_16(ep_vari, tmp1); // Q(15+exp-15 = exp)
            let l_tmp = mult_32_16(l_tmp, tmp); // Q(exp+15-15 = exp)
            let l_tmp = l_shl(l_tmp, sub(15, exp)); // Q15
            let tmp = extract_l(l_shr((l_tmp).min(13107), 1)); // Q14
            alpha = add(tmp, 16384); // Q14
        } else {
            alpha = 16384; // Q14
        }

        if add(sub(i, bands), p2a_bands) > 0 {
            let mut tmp = sub(bands, p2a_bands);
            // The reference indexes the two-entry memory with `i - (bands - p2a_bands + 1)`, which
            // stays inside it for the configurations that reach this branch (`p2a_bands` <= 3).
            let last = st
                .last_bitalloc_max_band
                .get((i - add(tmp, 1)).max(0) as usize)
                .copied()
                .unwrap_or(0);
            if sub(last, 1) == 0 {
                tmp = sub(tmp, lowband);
                let l_tmp = mult_32_16(ep_tmp[iu], tmp); // Q(15+0-15 = 0)
                let tmp = extract_h(l_shl(l_tmp, 16)); // Q0
                let (tmp, exp) = recip_q14(tmp);
                let l_tmp = mult_32_16(ep_avrg, tmp); // Q(15+exp-15 = exp)
                let l_tmp = l_shl(l_tmp, sub(14, exp)); // Q14
                let tmp = extract_l(l_tmp.clamp(16384, 20480)); // Q14
                let l_tmp = l_mult(alpha, tmp); // Q(14+14+1=29)
                alpha = extract_l(l_shr(l_tmp, 15)); // Q14
            } else {
                tmp = sub(tmp, lowband);

                let tmp1 = extract_h(l_shl(ep_avrg, 1)); // Q0
                let (tmp1, exp) = recip_q14(tmp1);
                let l_tmp = mult_32_16(ep_tmp[iu], tmp1); // Q(15+exp-15 = exp)
                let l_tmp = mult_32_16(l_tmp, tmp); // Q(exp+0-15 = exp-15)
                let l_tmp = l_shl(l_tmp, sub(29, exp)); // Q14
                let tmp = extract_l(l_tmp.clamp(13926, 16384)); // Q14
                let l_tmp = l_mult(alpha, tmp); // Q(14+14+1=29)
                alpha = extract_l(l_shr(l_tmp, 15)); // Q14
            }
        }
        let l_tmp = mult_32_16(l_band_energy_tmp[iu], alpha); // Q(Q_band_energy+14-15=Q_band_energy-1)
        l_band_energy_tmp[iu] = l_shl(l_tmp, 1); // Q Q_band_energy
        i += 1;
    }
    lowband = 6;
    ep_avrg = l_deposit_l(0);
    let mut ep_avrg_l = l_deposit_l(0);
    let mut ep_peak = l_deposit_l(0);
    for i in 0..count {
        if sub(i as i16, lowband) >= 0 {
            ep_avrg = l_add(ep_avrg, ep_tmp[i]); // Q15
        } else {
            ep_avrg_l = l_add(ep_avrg_l, ep_tmp[i]); // Q15
            if l_sub(ep_tmp[i], ep_peak) > 0 {
                ep_peak = l_add(ep_tmp[i], 0); // Q15
            }
        }
    }

    let l_tmp = mult_32_16(ep_peak, 24576); // Q(15+12-15 = 12) lowband = 6;
    let l_tmp2 = mult_32_16(ep_peak, 19661); // Q(15+14-15 = 14)
    let l_tmp3 = mult_32_16(ep_avrg_l, 24576); // Q(15+12-15 = 12)

    if (l_sub(l_shr(ep_avrg_l, 1), ep_avrg) > 0
        && l_sub(l_tmp, l_shr(ep_avrg_l, 2)) > 0
        && l_sub(l_shr(ep_avrg_l, 1), l_tmp2) < 0)
        || (l_sub(l_shr(ep_avrg, 1), ep_avrg_l) > 0
            && l_sub(l_shr(ep_avrg, 3), l_tmp3) < 0
            && l_sub(l_tmp, l_shr(ep_avrg_l, 2)) > 0)
    {
        out.adjust_flag = 1;
        for slot in l_band_energy_tmp.iter_mut().take(lowband as usize) {
            let tmp = extract_h(l_shl(ep_avrg_l, 1)); // Q0
            let (tmp, exp) = recip_q14(tmp);
            let l_tmp = mult_32_16(ep_peak, tmp); // Q(15+exp-15 = exp)
            let l_tmp = mult_32_16(l_tmp, lowband); // Q(exp+0-15 = exp-15)
            let l_tmp = l_shl(l_tmp, sub(28, exp)); // Q14 0.5
            let tmp = extract_l((l_tmp).min(19661)); // Q14
            let l_tmp = mult_32_16(*slot, tmp); // Q(Q_band_energy+14-15 = Q_band_energy-1)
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
    out.ener_l = ener_l;
    out.ener_h = ener_h;
    out
}
