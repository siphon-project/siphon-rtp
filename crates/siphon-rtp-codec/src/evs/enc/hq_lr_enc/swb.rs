//! The super wideband parts of `lib_enc/hq_lr_enc_fx.c` (HQ low rate at 13.2 and 16.4 kbps):
//! the tonality flags with the spectral peak tracking, the band powers, and the bandwidth
//! extension of the high band.
//!
//! `Overflow` / `Carry`: nothing here reads them.

#![allow(clippy::needless_range_loop)]

use super::p2a_threshold_quant;
use crate::evs::basop::l_extract_lc;
use crate::evs::cnst::{
    HQ_HARMONIC, HQ_NORMAL, HQ_TRANSIENT, IND_HQ2_SPT_SHORTEN, IND_HQ2_SWB_CLAS, L_FRAME32K,
    NUMC_N, SPT_SHORTEN_SBNUM, SWB_BWE_LR_QBE, SWB_BWE_LR_QS,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::hq2_core_com::{
    spt_shorten_domain_band_save, spt_shorten_domain_pre, spt_swb_peakpos_tmp_save,
};
use crate::evs::com::math_op::{isqrt_lc, pow2};
use crate::evs::com::swb_bwe_com_lr::{
    get_usebit_npswb, post_hq2_swb, preset_hq2_swb, return_bits_normal2,
};
use crate::evs::com::tools::{copy32, set16};
use crate::evs::enc::hq_classifier_enc::peak_avrg_ratio;
use crate::evs::enc::state::EncoderState;
use crate::evs::enc::swb_bwe_enc_lr::{swb_bwe_enc_lr, SwbBweLrInput};
use crate::evs::rom::BITS_LAGINDICES_MODENORMAL_FX;
use crate::itu::basic_ops::{
    add, div_s, extract_h, l_abs, l_deposit_h, l_deposit_l, l_shl, l_shr, l_sub, norm_l, shr, sub,
};

/// `spt_shorten_domain_set_fx`: track the spectral peak of the last `SPT_SHORTEN_SBNUM` bands. For
/// each of them flagged tonal by `p2a_flags`, one bit says (`IND_HQ2_SPT_SHORTEN`, taken from
/// `bit_budget`) whether the band was narrowed to the previous peak's neighbourhood
/// (`new_band_*`), which it is when the band had a peak in the previous frame and the current
/// peak lies inside the narrowed band; `band_start` / `band_end` / `band_width` are then replaced.
pub fn spt_shorten_domain_set(
    st: &mut EncoderState,
    l_t_audio: &[i32],
    p2a_flags: &[i16],
    new_band_start: &[i16],
    new_band_end: &[i16],
    new_band_width: &[i16],
    bands: i16,
    band_start: &mut [i16],
    band_end: &mut [i16],
    band_width: &mut [i16],
    bit_budget: &mut i16,
) {
    let mut kpos = 0usize;
    let mut j = 0usize;
    for k in sub(bands, SPT_SHORTEN_SBNUM)..bands {
        let band = k as usize;
        if sub(p2a_flags[band], 1) == 0 {
            let mut spt_shorten_flag: i16 = 0;
            if st.prev_swb_peak_pos[kpos] != 0 {
                let mut l_max_y2 = l_deposit_l(0);
                let mut max_y2_pos: i16 = 0;
                for i in band_start[band]..=band_end[band] {
                    if l_sub(l_max_y2, l_abs(l_t_audio[i as usize])) < 0 {
                        l_max_y2 = l_abs(l_t_audio[i as usize]);
                        max_y2_pos = i;
                    }
                }
                if sub(max_y2_pos, new_band_start[j]) >= 0 && sub(max_y2_pos, new_band_end[j]) <= 0
                {
                    band_start[band] = new_band_start[j];
                    band_end[band] = new_band_end[j];
                    band_width[band] = new_band_width[j];
                    spt_shorten_flag = 1;
                }
            }
            push_indice(st, IND_HQ2_SPT_SHORTEN, spt_shorten_flag as u16, 1);
            *bit_budget = sub(*bit_budget, 1);
        }

        kpos += 1;
        j += 1;
    }
}

/// The class of the frame and its coding at the start of `hq_lr_enc_fx`: for a low rate SWB frame
/// the class is HQ_TRANSIENT or from [`peak_avrg_ratio`] and costs two bits, otherwise one bit
/// carries the transient flag. Returns the class and whether the peak tracking applies (class
/// HQ_NORMAL).
pub(super) fn classify_and_code_class(
    st: &mut EncoderState,
    l_t_audio: &[i32],
    num_bits: &mut i16,
    is_transient: i16,
    swb_low_rate: bool,
) -> (i16, bool) {
    if !swb_low_rate {
        // write the transient bit into the bitstream
        push_indice(st, IND_HQ2_SWB_CLAS, is_transient as u16, 1);

        // subtract one bit for the transient flag
        *num_bits = num_bits.wrapping_sub(1);
        return (HQ_NORMAL, false);
    }

    let hqswb_clas = if sub(is_transient, 1) == 0 {
        HQ_TRANSIENT
    } else {
        peak_avrg_ratio(
            st.total_brate,
            l_t_audio,
            NUMC_N,
            &mut st.mode_count,
            &mut st.mode_count1,
            SWB_BWE_LR_QS,
        )
    };

    // write the classification information into the bitstream
    push_indice(st, IND_HQ2_SWB_CLAS, hqswb_clas as u16, 2);
    *num_bits = sub(*num_bits, 2);
    (hqswb_clas, sub(hqswb_clas, HQ_NORMAL) == 0)
}

/// After `hq2_core_configure_fx`, for a low rate SWB frame: reserve the bits of the HQ_NORMAL2
/// and HQ_HARMONIC modes, and forget the peak positions when the previous frame was not normal.
pub(super) fn reserve_swb_bits(
    st: &mut EncoderState,
    num_bits: &mut i16,
    hqswb_clas: i16,
    is_transient: i16,
) {
    if is_transient == 0 && (sub(hqswb_clas, HQ_NORMAL) == 0 || sub(hqswb_clas, HQ_HARMONIC) == 0) {
        *num_bits = sub(*num_bits, get_usebit_npswb(hqswb_clas));
    }
    if sub(st.prev_hqswb_clas, HQ_NORMAL) != 0 {
        // the reference clears the four entries for the last SPT_SHORTEN_SBNUM bands
        st.prev_swb_peak_pos = [0; SPT_SHORTEN_SBNUM as usize];
    }
}

/// The band layout of a frame (`band_start`, `band_end`, `band_width`).
pub(super) struct BandTables<'a> {
    pub(super) start: &'a mut [i16],
    pub(super) end: &'a mut [i16],
    pub(super) width: &'a mut [i16],
}

/// The band layout of the last `SPT_SHORTEN_SBNUM` bands before the peak tracking narrowed them.
pub(super) struct OriginalBands {
    pub(super) start: [i16; SPT_SHORTEN_SBNUM as usize],
    pub(super) end: [i16; SPT_SHORTEN_SBNUM as usize],
    pub(super) width: [i16; SPT_SHORTEN_SBNUM as usize],
}

/// What the tonality detection needs.
pub(super) struct TonalityInput {
    pub(super) hqswb_clas: i16,
    pub(super) swb_low_rate: bool,
    pub(super) flag_spt: bool,
    pub(super) bands: i16,
    pub(super) p2a_bands: i16,
    pub(super) p2a_th: i16,
    pub(super) l_bwe_br: i32,
}

/// The tonality flags `p2a_flags` of the high bands (all set in the harmonic mode, otherwise
/// from the peak-to-average ratio, which also costs `bit_budget` its bits) and, for the normal
/// mode of the low rate SWB frame, the peak tracking that narrows the last bands. Returns the
/// bands as they were before the narrowing, if any.
pub(super) fn tonality_and_peak_tracking(
    st: &mut EncoderState,
    l_t_audio: &[i32],
    input: &TonalityInput,
    bands_table: &mut BandTables,
    p2a_flags: &mut [i16],
    bit_budget: &mut i16,
) -> Option<OriginalBands> {
    let TonalityInput {
        hqswb_clas,
        swb_low_rate,
        flag_spt,
        bands,
        p2a_bands,
        p2a_th,
        l_bwe_br,
    } = *input;

    if swb_low_rate && sub(hqswb_clas, HQ_HARMONIC) == 0 {
        set16(p2a_flags, 1, bands); // har_bands = bands
    } else {
        // High band tonality detector based on per band peak-to-average ratio
        let pbits = p2a_threshold_quant(
            st,
            l_t_audio,
            bands_table.start,
            bands_table.end,
            bands_table.width,
            bands,
            p2a_bands,
            p2a_th,
            p2a_flags,
        );
        *bit_budget = sub(*bit_budget, pbits);

        if swb_low_rate && sub(hqswb_clas, HQ_NORMAL) == 0 {
            return_bits_normal2(bit_budget, p2a_flags, bands, &BITS_LAGINDICES_MODENORMAL_FX);
        }
    }

    if !flag_spt {
        return None;
    }
    let mut original = OriginalBands {
        start: [0; SPT_SHORTEN_SBNUM as usize],
        end: [0; SPT_SHORTEN_SBNUM as usize],
        width: [0; SPT_SHORTEN_SBNUM as usize],
    };
    let mut new_start = [0i16; SPT_SHORTEN_SBNUM as usize];
    let mut new_end = [0i16; SPT_SHORTEN_SBNUM as usize];
    let mut new_width = [0i16; SPT_SHORTEN_SBNUM as usize];
    spt_shorten_domain_band_save(
        bands,
        bands_table.start,
        bands_table.end,
        bands_table.width,
        &mut original.start,
        &mut original.end,
        &mut original.width,
    );
    spt_shorten_domain_pre(
        bands_table.start,
        bands_table.end,
        &st.prev_swb_peak_pos,
        bands,
        l_bwe_br,
        &mut new_start,
        &mut new_end,
        &mut new_width,
    );
    spt_shorten_domain_set(
        st,
        l_t_audio,
        p2a_flags,
        &new_start,
        &new_end,
        &new_width,
        bands,
        bands_table.start,
        bands_table.end,
        bands_table.width,
        bit_budget,
    );
    Some(original)
}

/// The band powers of `hq_lr_enc_fx`: `ep_fx` (Q-6) from the band energies, and `ep_tmp` (Q13),
/// the square root of the ratio of the band width to it.
pub(super) fn band_envelope_powers(
    l_band_energy: &[i32],
    band_width: &[i16],
    count: usize,
    ep_fx: &mut [i32],
    ep_tmp: &mut [i32],
) {
    let q_band_energy = SWB_BWE_LR_QBE;

    for i in 0..count {
        let l_tmp = l_shl(l_band_energy[i], sub(16, q_band_energy)); // Q16

        let (exp, frac1) = l_extract_lc(l_tmp); // Extract exponent of L_tmp
        let l_tmp = pow2(30, frac1);
        let exp = sub(exp, 30);
        ep_fx[i] = l_shl(l_tmp, sub(exp, 6).max(-31)); // Q -6
    }

    for i in 0..count {
        let l_tmp2 = ep_fx[i];
        let l_tmp = (1).max(l_tmp2);
        let exp = norm_l(l_tmp);
        let tmp = extract_h(l_shl(l_tmp, exp));

        let l_tmp3 = i32::from(band_width[i]);
        let mut exp2 = norm_l(l_tmp3);
        let mut tmp2 = extract_h(l_shl(l_tmp3, exp2));

        exp2 = sub(exp, exp2); // Denormalize and substract

        let tmp3 = sub(tmp2, tmp);
        if tmp3 > 0 {
            tmp2 = shr(tmp2, 1);
        }
        if tmp3 > 0 {
            exp2 = add(exp2, 1);
        }
        let tmp = div_s(tmp2, tmp);
        let l_tmp = l_deposit_h(tmp);
        let l_tmp = isqrt_lc(l_tmp, &mut exp2); // Q(31-exp2)
        ep_tmp[i] = l_shr(l_tmp, sub(15, exp2)); // Q13
    }
}

/// What the high band bandwidth extension reads of the frame.
pub(super) struct SwbFrame<'a> {
    pub(super) hqswb_clas: i16,
    pub(super) bands: i16,
    pub(super) length: i16,
    pub(super) p2a_bands: i16,
    pub(super) l_bwe_br: i32,
    pub(super) band_start: &'a [i16],
    pub(super) band_end: &'a [i16],
    pub(super) band_width: &'a [i16],
    pub(super) p2a_flags: &'a [i16],
    pub(super) l_band_energy: &'a [i32],
    pub(super) l_y2_ni: &'a [i32],
}

/// The end of `hq_lr_enc_fx` for a low rate SWB frame: code the high band of the normal and the
/// harmonic class with the bandwidth extension (`l_y2` receives it, `npulses` counts the filled
/// bands, the peak positions of the normal mode go to `prev_swb_peak_pos_tmp`); a transient frame
/// takes the noise filled spectrum.
pub(super) fn swb_bandwidth_extension(
    st: &mut EncoderState,
    l_t_audio: &[i32],
    frame: &SwbFrame,
    l_y2: &mut [i32],
    npulses: &mut [i16],
    prev_swb_peak_pos_tmp: &mut [i16],
    ni_seed: &mut i16,
) {
    let hqswb_clas = frame.hqswb_clas;
    let bands = frame.bands;
    let count = bands.max(0) as usize;
    if sub(hqswb_clas, HQ_NORMAL) != 0 && sub(hqswb_clas, HQ_HARMONIC) != 0 {
        // HQ_TRANSIENT
        copy32(frame.l_y2_ni, l_y2, add(frame.band_end[count - 1], 1));
        return;
    }

    let mut l_m = [0i32; L_FRAME32K as usize];
    let mut har_bands = bands;
    let (mut lowlength, mut highlength) = (0i16, 0i16);
    preset_hq2_swb(
        hqswb_clas,
        frame.band_end,
        &mut har_bands,
        frame.p2a_bands,
        frame.length,
        bands,
        &mut lowlength,
        &mut highlength,
        &mut l_m,
    );

    let swb_input = SwbBweLrInput {
        qsl: SWB_BWE_LR_QS,
        l_total_brate: frame.l_bwe_br,
        bands,
        band_start: frame.band_start,
        band_end: frame.band_end,
        qbe: SWB_BWE_LR_QBE,
        p2a_flags: frame.p2a_flags,
        hqswb_clas,
        lowlength,
        highlength,
        har_bands,
        band_width: frame.band_width,
    };
    swb_bwe_enc_lr(
        st,
        l_y2,
        l_t_audio,
        &mut l_m,
        &swb_input,
        frame.l_band_energy,
        frame.l_y2_ni,
        ni_seed,
    );

    post_hq2_swb(
        &l_m,
        lowlength,
        highlength,
        hqswb_clas,
        har_bands,
        bands,
        frame.p2a_flags,
        frame.band_start,
        frame.band_end,
        l_y2,
        npulses,
    );

    if sub(hqswb_clas, HQ_NORMAL) == 0 {
        spt_swb_peakpos_tmp_save(
            l_y2,
            bands,
            frame.band_start,
            frame.band_end,
            prev_swb_peak_pos_tmp,
        );
        for k in 0..SPT_SHORTEN_SBNUM as usize {
            let band = count - SPT_SHORTEN_SBNUM as usize + k;
            if frame.p2a_flags[band] == 0 || npulses[band] == 0 {
                prev_swb_peak_pos_tmp[k] = 0;
            }
        }
    }
    copy32(frame.l_y2_ni, l_y2, lowlength);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_outside_the_low_rate_swb_mode_codes_the_transient_bit() {
        let mut st = Box::new(EncoderState::zeroed());
        crate::evs::com::bitstream::reset_indices_enc(&mut st);
        let mut num_bits = 100i16;
        let spectrum = [0i32; 640];
        let (class, flag_spt) =
            classify_and_code_class(&mut st, &spectrum, &mut num_bits, 1, false);
        assert_eq!((class, flag_spt, num_bits), (HQ_NORMAL, false, 99));
        let slot = &st.ind_list[IND_HQ2_SWB_CLAS as usize];
        assert_eq!((slot.value, slot.nb_bits), (1, 1));
    }

    #[test]
    fn a_transient_low_rate_swb_frame_codes_two_bits_and_skips_the_peak_tracking() {
        let mut st = Box::new(EncoderState::zeroed());
        crate::evs::com::bitstream::reset_indices_enc(&mut st);
        let mut num_bits = 100i16;
        let spectrum = [0i32; 640];
        let (class, flag_spt) = classify_and_code_class(&mut st, &spectrum, &mut num_bits, 1, true);
        assert_eq!((class, flag_spt, num_bits), (HQ_TRANSIENT, false, 98));
        let slot = &st.ind_list[IND_HQ2_SWB_CLAS as usize];
        assert_eq!((slot.value, slot.nb_bits), (HQ_TRANSIENT as u16, 2));
    }

    #[test]
    fn the_peak_tracking_narrows_a_band_that_holds_the_previous_peak() {
        let mut st = Box::new(EncoderState::zeroed());
        crate::evs::com::bitstream::reset_indices_enc(&mut st);
        st.prev_swb_peak_pos = [5, 0, 0, 0];
        let mut spectrum = [0i32; 64];
        spectrum[12] = 5000;
        let mut p2a_flags = [0i16, 0, 0, 0, 1, 1, 0, 0];
        let new_start = [10i16, 0, 0, 0];
        let new_end = [14i16, 0, 0, 0];
        let new_width = [5i16, 0, 0, 0];
        let mut band_start = [0i16, 0, 0, 0, 8, 20, 30, 40];
        let mut band_end = [0i16, 0, 0, 0, 19, 29, 39, 49];
        let mut band_width = [0i16, 0, 0, 0, 12, 10, 10, 10];
        p2a_flags[4] = 1;
        let mut bit_budget = 50i16;
        spt_shorten_domain_set(
            &mut st,
            &spectrum,
            &p2a_flags,
            &new_start,
            &new_end,
            &new_width,
            8,
            &mut band_start,
            &mut band_end,
            &mut band_width,
            &mut bit_budget,
        );
        // band 4 is flagged and its peak (bin 12) lies inside the narrowed band; band 5 is flagged
        // but had no previous peak; bands 6 and 7 are not flagged
        assert_eq!((band_start[4], band_end[4], band_width[4]), (10, 14, 5));
        assert_eq!((band_start[5], band_end[5], band_width[5]), (20, 29, 10));
        assert_eq!(bit_budget, 48);
    }
}
