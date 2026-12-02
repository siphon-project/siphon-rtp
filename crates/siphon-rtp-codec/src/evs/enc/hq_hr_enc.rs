//! TS 26.442 `lib_enc/hq_hr_enc_fx.c`: the HQ high rate encoder (TS 26.445 §5.3.4.2): the HQ class,
//! the norms, the HQ generic high band, the bit allocation and the PVQ or harmonic VQ of the
//! spectral fine structure.
//!
//! `Overflow` / `Carry`: nothing here reads them.

use crate::evs::cnst::{
    DIM_FB, FLAGS_BITS, HQ_32K, HQ_CORE, HQ_GENERIC_SP_EXC, HQ_GEN_FB, HQ_GEN_SWB, HQ_HARMONIC,
    HQ_HVQ, HVQ_BWE_NOISE_BANDS, HVQ_NF_GROUPS, IND_NF_IDX, L_FRAME16K, L_FRAME48K, NB_SFM,
    NORM0_BITS, NORMAL_HQ_CORE, SWB_BWE_LR_QS, SWB_FENV, SWB_SB_BW_LEN0_16KBPS_HAR,
    SWB_SB_BW_LEN1_16KBPS_HAR,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::hq_bit_allocation::hq_bit_allocation;
use crate::evs::com::hq_conf::hq_configure;
use crate::evs::com::hq_tools::{calc_nor_delta_hf, map_hq_generic_fenv_norm};
use crate::evs::com::interleave_spectrum::interleave_spectrum;
use crate::evs::com::logqnorm::calc_norm;
use crate::evs::com::swb_bwe_com_lr::har_est;
use crate::evs::enc::hq_classifier_enc::hq_classifier_enc;
use crate::evs::enc::hq_env_enc::{diff_envelope_coding, encode_envelope_indices};
use crate::evs::enc::hvq_enc::hvq_enc;
use crate::evs::enc::noise_adjust::noise_adjust;
use crate::evs::enc::normalizecoefs::normalizecoefs;
use crate::evs::enc::pvq_core_enc::pvq_core_enc;
use crate::evs::enc::state::EncoderState;
use crate::evs::enc::swb_bwe_enc::hq_generic_encoding;
use crate::evs::rom::SUBBAND_SEARCH_OFFSETS_13P2KBPS_HAR_FX;
use crate::itu::basic_ops::{add, l_deposit_l, l_shl, l_sub, sub};

/// `HVQ_MAX_PEAKS` (`HVQ_MAX_PEAKS_32k + 1`)
const HVQ_MAX_PEAKS: usize = 24;
/// `HQ_FB_FENV` (`SWB_FENV + DIM_FB`)
const HQ_FB_FENV: usize = (SWB_FENV + DIM_FB) as usize;

/// `hq_hr_enc_fx`: encode the `length` coefficients `t_audio` (Q12; interleaved in place for a
/// transient frame) of the frame with the HQ high rate coder, within `num_bits` bits (updated to
/// what is left). `is_transient` is the transient flag.
pub fn hq_hr_enc(
    st: &mut EncoderState,
    t_audio: &mut [i32],
    length: i16,
    num_bits: &mut i16,
    is_transient: i16,
) {
    let mut difidx = [0i16; NB_SFM as usize];
    let mut normqlg2 = [0i16; NB_SFM as usize];
    let mut ynrm = [0i16; NB_SFM as usize];
    let mut lc_mode: i16 = 0;
    let mut hqswb_clas: i16 = 0;
    let mut npeaks: i16 = 0;
    let mut r = [0i16; NB_SFM as usize];
    let mut peaks = [0i16; HVQ_MAX_PEAKS];
    let mut npulses = [0i16; NB_SFM as usize];
    let mut maxpulse = [0i16; NB_SFM as usize];
    let mut rsubband = [0i16; NB_SFM as usize]; // Q3
    let mut t_audio_q = [0i32; L_FRAME48K as usize]; // Q12
    let mut nf_gains = [0i32; HVQ_NF_GROUPS as usize]; // Q12
    let mut pe_gains = [0i32; HVQ_NF_GROUPS as usize]; // Q12
    let mut noise_level = [0i16; HVQ_BWE_NOISE_BANDS as usize]; // Q15
    let mut hq_generic_offset: i16 = 0;
    let mut hq_generic_fenv = [0i16; HQ_FB_FENV]; // Q1
    let mut hq_generic_exc_clas: i16 = 0;
    let mut core_sfm: i16 = 0;
    let mut har_freq_est1: i16 = 0;
    let mut har_freq_est2: i16 = 0;
    let mut flag_dis: i16 = 1;
    let mut t_audio_norm = [0i16; L_FRAME48K as usize];
    let mut t_audio_q_norm = [0i16; L_FRAME48K as usize];
    let mut q_audio: i16 = 0; // to avoid compilation warnings
    let mut sum: i16 = 0;

    // Classification
    let bits = hq_classifier_enc(
        st,
        length,
        t_audio,
        is_transient,
        &mut npeaks,
        &mut peaks,
        &mut pe_gains,
        &mut nf_gains,
        &mut hqswb_clas,
    );

    *num_bits = sub(*num_bits, bits);

    // set quantization parameters
    let mut num_sfm: i16 = 0;
    let mut nb_sfm: i16 = 0;
    let mut start_norm: i16 = 0;
    let mut num_env_bands: i16 = 0;
    let mut numnrmibits: i16 = 0;
    let mut sfmsize: &'static [i16] = &[];
    let mut sfm_start: &'static [i16] = &[];
    let mut sfm_end: &'static [i16] = &[];
    hq_configure(
        length,
        hqswb_clas,
        st.core_brate,
        &mut num_sfm,
        &mut nb_sfm,
        &mut start_norm,
        &mut num_env_bands,
        &mut numnrmibits,
        &mut hq_generic_offset,
        &mut sfmsize,
        &mut sfm_start,
        &mut sfm_end,
    );

    // Transient frame handling: interleave MLT coefficients of 4 sub-vectors in case of transient
    if sub(is_transient, 1) == 0 {
        interleave_spectrum(t_audio, length);
    }

    // Scalar quantization of norms, encode norm indices: calculate and quantize norms
    calc_norm(
        t_audio,
        12,
        &mut ynrm,
        &mut normqlg2,
        start_norm,
        num_env_bands,
        sfmsize,
        sfm_start,
    );

    // create differential code of quantized norm indices
    diff_envelope_coding(
        is_transient,
        num_env_bands,
        start_norm,
        &mut ynrm,
        &mut normqlg2,
        &mut difidx,
    );

    // Find coding mode and calculate bit rate
    let hcode_l = encode_envelope_indices(
        st,
        num_env_bands,
        numnrmibits,
        &mut difidx,
        &mut lc_mode,
        0,
        NORMAL_HQ_CORE,
        is_transient,
    );
    *num_bits = sub(*num_bits, add(hcode_l, NORM0_BITS + FLAGS_BITS));

    // Encode norm indices
    encode_envelope_indices(
        st,
        num_env_bands,
        numnrmibits,
        &mut difidx,
        &mut lc_mode,
        1,
        NORMAL_HQ_CORE,
        is_transient,
    );

    // HQ Generic HF encoding
    if sub(hqswb_clas, HQ_GEN_SWB) == 0 || sub(hqswb_clas, HQ_GEN_FB) == 0 {
        hq_generic_encoding(
            t_audio,
            &mut hq_generic_fenv,
            hq_generic_offset,
            st,
            &mut hq_generic_exc_clas,
        );
        if sub(hq_generic_exc_clas, HQ_GENERIC_SP_EXC) == 0 {
            // conditional 1 bit saving for representing FD3 BWE excitation class
            *num_bits = add(*num_bits, 1);
        }
        map_hq_generic_fenv_norm(
            hqswb_clas,
            &hq_generic_fenv,
            &mut ynrm,
            &mut normqlg2,
            num_env_bands,
            nb_sfm,
            hq_generic_offset,
        );
    }

    // Bit allocation
    hq_bit_allocation(
        st.core_brate,
        length,
        hqswb_clas,
        num_bits,
        &normqlg2,
        nb_sfm,
        sfmsize,
        &mut noise_level,
        &mut r,
        &mut rsubband,
        &mut sum,
        &mut core_sfm,
        num_env_bands,
    );

    // Normalize coefficients with quantized norms
    if hqswb_clas != HQ_HVQ {
        if hqswb_clas == HQ_GEN_SWB || hqswb_clas == HQ_GEN_FB {
            let b_delta_env = calc_nor_delta_hf(
                st,
                t_audio,
                &mut ynrm,
                &mut rsubband,
                num_env_bands,
                nb_sfm,
                sfmsize,
                sfm_start,
                core_sfm,
            );
            // `sum -= b_delta_env` is `int` arithmetic stored back to a Word16
            sum = sum.wrapping_sub(b_delta_env);
        }
        normalizecoefs(
            t_audio,
            &ynrm,
            nb_sfm,
            sfm_start,
            sfm_end,
            &mut t_audio_norm,
        );
        q_audio = 12;
    }

    // Quantize/code spectral fine structure using PVQ or HVQ
    if sub(hqswb_clas, HQ_HVQ) == 0 {
        sum = hvq_enc(
            st,
            st.core_brate,
            *num_bits,
            npeaks,
            &ynrm,
            &mut r,
            &mut peaks,
            &mut nf_gains,
            &mut noise_level,
            &pe_gains,
            t_audio,
            &mut t_audio_q,
        );
        *num_bits = sub(*num_bits, sum);
    } else {
        let shape_bits = pvq_core_enc(
            st,
            &t_audio_norm,
            &mut t_audio_q_norm,
            &mut q_audio,
            sum,
            nb_sfm,
            sfm_start,
            sfm_end,
            sfmsize,
            &mut rsubband,
            Some(&mut r),
            &mut npulses,
            &mut maxpulse,
            HQ_CORE,
        );
        *num_bits = add(*num_bits, sub(sum, shape_bits));
    }

    if sub(hqswb_clas, HQ_HVQ) == 0 || sub(hqswb_clas, HQ_HARMONIC) == 0 {
        let subband_search_offset = &SUBBAND_SEARCH_OFFSETS_13P2KBPS_HAR_FX;
        let w_bands = [SWB_SB_BW_LEN0_16KBPS_HAR, SWB_SB_BW_LEN1_16KBPS_HAR];

        if sub(hqswb_clas, HQ_HARMONIC) == 0 {
            let q_shift = sub(SWB_BWE_LR_QS, q_audio);
            for i in 0..300 {
                t_audio_q[i] = l_shl(l_deposit_l(t_audio_q_norm[i]), q_shift); // Q12
            }
        }

        har_est(
            &t_audio_q,
            300,
            &mut har_freq_est1,
            &mut har_freq_est2,
            &mut flag_dis,
            &mut st.prev_frm_hfe2,
            subband_search_offset,
            &w_bands,
            &mut st.prev_stab_hfe2,
        );

        st.prev_frm_hfe2 = har_freq_est2;
    }

    // As in the reference, the class cannot be both harmonic and HVQ: this always resets.
    if sub(hqswb_clas, HQ_HARMONIC) != 0 || sub(hqswb_clas, HQ_HVQ) != 0 || flag_dis == 0 {
        st.prev_frm_hfe2 = 0; // reset
        st.prev_stab_hfe2 = 0; // reset
    }

    if sub(is_transient, 1) != 0
        && sub(hqswb_clas, HQ_HVQ) != 0
        && !(sub(length, L_FRAME16K) == 0 && l_sub(st.core_brate, i32::from(HQ_32K)) == 0)
    {
        let nf_idx = if sub(hqswb_clas, HQ_GEN_SWB) == 0 || sub(hqswb_clas, HQ_GEN_FB) == 0 {
            noise_adjust(
                &t_audio_norm,
                12,
                &r,
                sfm_start,
                sfm_end,
                core_sfm.max(sub(num_env_bands, 1)),
            )
        } else {
            noise_adjust(&t_audio_norm, 12, &r, sfm_start, sfm_end, core_sfm)
        };
        push_indice(st, IND_NF_IDX, nf_idx as u16, 2);
    }

    // updates
    st.prev_hqswb_clas = hqswb_clas;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evs::cnst::{HQ_NORMAL, IND_HQ_SWB_CLAS, SWB};
    use crate::evs::com::bitstream::reset_indices_enc;

    fn swb_state() -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        reset_indices_enc(&mut st);
        st.core_brate = 32000;
        st.total_brate = 32000;
        st.bwidth = SWB;
        st.last_bwidth = SWB;
        st.last_core = HQ_CORE;
        st
    }

    /// A flat spectrum with a pseudo random sign: no peaks, so not harmonic.
    fn noise(length: usize) -> Vec<i32> {
        let mut seed = 12345u32;
        (0..length)
            .map(|_| {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                (seed >> 20) as i32 - 2048
            })
            .collect()
    }

    #[test]
    fn a_flat_swb_frame_is_sent_as_the_generic_class_and_uses_the_bits() {
        let mut st = swb_state();
        let mut t_audio = noise(640);
        let mut num_bits: i16 = 640 - 8;
        hq_hr_enc(&mut st, &mut t_audio, 640, &mut num_bits, 0);

        // the class is sent as normal (0, two bits) and becomes the generic one afterwards
        let first = st.ind_list.iter().find(|index| index.nb_bits != -1);
        let first = first.map(|index| (index.value, index.nb_bits));
        assert_eq!(first, Some((HQ_NORMAL as u16, 2)));
        assert_eq!(st.prev_hqswb_clas, HQ_GEN_SWB);
        // the pulses took the bits that were left, apart from what the range coder reserves
        assert!(num_bits < 640 - 8 - 60, "{num_bits}");
        assert!(st
            .ind_list
            .iter()
            .any(|index| index.nb_bits != -1 && index.value as i16 >= 0));
        let _ = IND_HQ_SWB_CLAS;
    }

    #[test]
    fn the_harmonic_hangover_memory_is_reset_by_a_frame_that_is_not_harmonic() {
        let mut st = swb_state();
        st.prev_frm_hfe2 = 77;
        st.prev_stab_hfe2 = 5;
        let mut t_audio = noise(640);
        let mut num_bits: i16 = 640 - 8;
        hq_hr_enc(&mut st, &mut t_audio, 640, &mut num_bits, 0);
        assert_eq!((st.prev_frm_hfe2, st.prev_stab_hfe2), (0, 0));
    }

    #[test]
    fn a_transient_frame_is_interleaved_and_sent_as_the_transient_class() {
        let mut st = swb_state();
        let mut t_audio = noise(640);
        let original = t_audio.clone();
        let mut num_bits: i16 = 640 - 8;
        hq_hr_enc(&mut st, &mut t_audio, 640, &mut num_bits, 1);
        let first = st.ind_list.iter().find(|index| index.nb_bits != -1);
        assert_eq!(first.map(|index| index.value), Some(1));
        assert_eq!(st.prev_hqswb_clas, 1);
        assert_ne!(t_audio[..160], original[..160]);
    }
}
