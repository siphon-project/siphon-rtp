//! TS 26.442 `lib_enc/hq_lr_enc_fx.c`: the HQ low rate encoder (the LR-MDCT core, TS 26.445
//! §5.3.4.2): the band energies, the bit allocation, the TCQ / USQ coding of the band shapes and
//! the fine gains, for narrowband and wideband frames.
//!
//! The super wideband low rate mode at 13.2 and 16.4 kbps (`hqswb_clas`, the spectral peak
//! tracking `spt_shorten_domain_*`, the bandwidth extension `swb_bwe_enc_lr_fx`) is not ported:
//! [`hq_lr_enc`] refuses a frame that needs it with [`CodecError::Unsupported`] before it touches
//! the state, so nothing in this file runs for it.
//!
//! `Overflow` / `Carry`: nothing here reads them.

mod alloc_nb;
mod alloc_wb;
mod energy;
mod gain;

use crate::evs::basop::l_extract_lc;
use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{
    ACELP_13K20, BANDS_MAX, HQ_13K20, HQ_16K40, HQ_NORMAL, IND_HQ2_SWB_CLAS, L_FRAME16K,
    L_FRAME32K, L_FRAME48K, L_FRAME8K, NUM_TIME_SWITCHING_BLOCKS, SPT_SHORTEN_SBNUM, SWB,
    SWB_BWE_LR_QBE,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::hq2_bit_alloc::hq2_bit_alloc;
use crate::evs::com::hq2_core_com::{hq2_core_configure, mdct_spectrum_denorm};
use crate::evs::com::hq2_noise_inject::hq2_noise_inject;
use crate::evs::com::math_op::{isqrt_lc, pow2};
use crate::evs::com::swb_bwe_com_lr::updat_prev_frm;
use crate::evs::com::tools::{copy32, set16, set32};
use crate::evs::enc::state::EncoderState;
use crate::evs::enc::tcq_core_enc::tcq_core_lr_enc;
use crate::itu::basic_ops::{
    add, div_s, extract_h, l_deposit_h, l_deposit_l, l_mult, l_shl, l_shr, norm_l, norm_s,
    round_word, shl, shr, sub,
};
use crate::CodecError;
pub use energy::{band_energy_quant, large_symbol_enc, small_symbol_enc, small_symbol_enc_tran};
pub use gain::{mdct_spectrum_fine_gain_enc, p2a_threshold_quant};

/// The reciprocal `16384 / tmp` of the reference's recurring "divide by a possibly zero value"
/// step: the mantissa and the exponent `29 - norm_s(tmp)`; `0x7fff` and 0 when `tmp == 0` (which
/// "happens rarely").
fn recip_q14(tmp: i16) -> (i16, i16) {
    if tmp != 0 {
        let exp = norm_s(tmp);
        let normalised = shl(tmp, exp); // Q(exp)
        (div_s(16384, normalised), sub(29, exp)) // Q(15+14-exp=29-exp)
    } else {
        (0x7fff, 0)
    }
}

/// What the band-energy adjustment and bit allocation of the narrowband and wideband frames read.
pub(self) struct AllocInput<'a> {
    bands: i16,
    p2a_bands: i16,
    band_start: &'a [i16],
    band_end: &'a [i16],
    band_width: &'a [i16],
    bit_alloc_weight: i16,
    num_bits: i16,
    hqswb_clas: i16,
    is_transient: i16,
}

/// What they give back.
#[derive(Default)]
pub(self) struct Alloc {
    adjust_flag: i16,
    ener_l: i32,
    ener_h: i32,
    bw_low: i16,
    bw_high: i16,
}

/// `hq_lr_enc_fx`: encode the MDCT spectrum `l_t_audio` (Q12) of `inner_frame` coefficients with the
/// HQ low rate core. `num_bits` is the bits available on entry and 0 on return (all are used).
///
/// # Errors
/// [`CodecError::Unsupported`] for a super wideband frame at 13.2 or 16.4 kbps, whose spectral
/// peak tracking and bandwidth extension (`peak_avrg_ratio_fx`, `spt_shorten_domain_set_fx`,
/// `preset_hq2_swb_fx`, `swb_bwe_enc_lr_fx`, `post_hq2_swb_fx`) are not ported. Nothing is written
/// before the check.
pub fn hq_lr_enc(
    st: &mut EncoderState,
    l_t_audio: &mut [i32],
    inner_frame: i16,
    num_bits: &mut i16,
    is_transient: i16,
) -> Result<(), CodecError> {
    let l_bwe_br = st.core_brate;
    if sub(st.bwidth, SWB) == 0
        && (l_bwe_br == i32::from(HQ_16K40) || l_bwe_br == i32::from(HQ_13K20))
    {
        return Err(CodecError::Unsupported(
            "hq_lr_enc_fx for SWB at 13.2 and 16.4 kbps needs the HQ SWB bandwidth extension \
             (swb_bwe_enc_lr_fx, peak_avrg_ratio_fx, preset_hq2_swb_fx, post_hq2_swb_fx), which \
             is not ported yet",
        ));
    }

    let mut inp_vector = [0i16; L_FRAME48K as usize];
    let mut l_y2 = [0i32; L_FRAME48K as usize];
    let mut l_y2_ni = [0i32; L_FRAME48K as usize];
    let mut p2a_flags = [0i16; BANDS_MAX as usize];
    let mut band_start = [0i16; BANDS_MAX as usize];
    let mut band_end = [0i16; BANDS_MAX as usize];
    let mut band_width = [0i16; BANDS_MAX as usize];
    let mut l_band_energy = [0i32; BANDS_MAX as usize];
    let mut l_rk = [0i32; BANDS_MAX as usize];
    let mut k_sort = [0i16; BANDS_MAX as usize];
    let mut npulses = [0i16; BANDS_MAX as usize];
    let mut ep_fx = [0i32; BANDS_MAX as usize];
    let mut ep_tmp = [0i32; BANDS_MAX as usize];
    let prev_swb_peak_pos_tmp = [0i16; SPT_SHORTEN_SBNUM as usize];

    let (mut bands, mut length) = (0i16, 0i16);
    let (mut l_qint, mut eref, mut bit_alloc_weight) = (0i32, 0i16, 0i16);
    let (mut gqlevs, mut ngq, mut p2a_bands, mut p2a_th) = (0i16, 0i16, 0i16, 0i16);
    let (mut pd_thresh, mut ld_slope, mut ni_coef) = (0i16, 0i16, 0i16);

    set32(&mut l_y2, 0, L_FRAME48K);
    set16(&mut inp_vector, 0, inner_frame);
    // The reference classifies only a super wideband frame at the two rates refused above.
    let hqswb_clas = HQ_NORMAL;

    // write the transient bit into the bitstream
    push_indice(st, IND_HQ2_SWB_CLAS, is_transient as u16, 1);

    // subtract one bit for the transient flag
    *num_bits = num_bits.wrapping_sub(1);

    hq2_core_configure(
        inner_frame,
        *num_bits,
        is_transient,
        &mut bands,
        &mut length,
        &mut band_width,
        &mut band_start,
        &mut band_end,
        &mut l_qint,
        &mut eref,
        &mut bit_alloc_weight,
        &mut gqlevs,
        &mut ngq,
        &mut p2a_bands,
        &mut p2a_th,
        &mut pd_thresh,
        &mut ld_slope,
        &mut ni_coef,
        l_bwe_br,
    );
    let count = bands.clamp(0, BANDS_MAX) as usize;

    // Check if input frame is larger than coded bandwidth
    if sub(inner_frame, length) > 0 && is_transient != 0 {
        // If so, collapse transient frame (4 short transforms) to remove uncoded coefficients
        let k1_step = shr(length, 2); // k1 = length/NUM_TIME_SWITCHING_BLOCKS
        let k2_step = shr(inner_frame, 2); // k2 = inner_frame/NUM_TIME_SWITCHING_BLOCKS
        let mut k1 = k1_step;
        let mut k2 = k2_step;
        for _ in 1..NUM_TIME_SWITCHING_BLOCKS {
            l_t_audio.copy_within(k2 as usize..(k2 + k1_step) as usize, k1 as usize);

            k1 = add(k1, k1_step);
            k2 = add(k2, k2_step);
        }
    }

    // Spectral energy calculation/quantization
    let ebits = band_energy_quant(
        st,
        l_t_audio,
        &band_start,
        &band_end,
        &mut l_band_energy,
        bands,
        l_qint,
        eref,
        is_transient,
    );

    // First pass bit budget for TCQ of spectral band information
    let exp_norm = norm_s(gqlevs); // gqbits = (short int) log2_f ((float) gqlevs);
    let gqbits = sub(14, exp_norm);

    // (*num_bits) - (short) ceil (ebits) - Ngq * gqbits;
    let mut bit_budget = sub(
        sub(*num_bits, ebits),
        round_word(l_shl(l_mult(ngq, gqbits), 15)),
    );

    // High band tonality detector based on per band peak-to-average ratio
    let pbits = p2a_threshold_quant(
        st,
        l_t_audio,
        &band_start,
        &band_end,
        &band_width,
        bands,
        p2a_bands,
        p2a_th,
        &mut p2a_flags,
    );
    bit_budget = sub(bit_budget, pbits);

    // Estimate number of bits per band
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

    let input = AllocInput {
        bands,
        p2a_bands,
        band_start: &band_start,
        band_end: &band_end,
        band_width: &band_width,
        bit_alloc_weight,
        num_bits: *num_bits,
        hqswb_clas,
        is_transient,
    };
    let mut alloc = Alloc {
        bw_low: 0,
        bw_high: 20,
        ..Alloc::default()
    };
    if is_transient == 0 && inner_frame == L_FRAME8K && st.core_brate <= i32::from(ACELP_13K20) {
        alloc = alloc_nb::alloc_nb(
            st,
            &input,
            &mut p2a_flags,
            &ep_tmp,
            &l_band_energy,
            &mut bit_budget,
            &mut l_rk,
        );
        alloc.bw_low = 0;
        alloc.bw_high = 20;
    } else if is_transient == 0 && inner_frame == L_FRAME16K {
        alloc = alloc_wb::alloc_wb(
            st,
            &input,
            &mut p2a_flags,
            &ep_fx,
            &mut ep_tmp,
            &l_band_energy,
            &mut bit_budget,
            &mut l_rk,
        );
    } else {
        // estimate number of bits per band
        hq2_bit_alloc(
            &l_band_energy,
            bands,
            &mut l_rk,
            &mut bit_budget,
            &mut p2a_flags,
            bit_alloc_weight,
            &band_width,
            *num_bits,
            hqswb_clas,
            st.bwidth,
            is_transient,
        );
    }

    let last_bitalloc = st.last_bitalloc_max_band;
    tcq_core_lr_enc(
        st,
        &mut inp_vector,
        l_t_audio,
        &mut l_y2,
        bit_budget,
        bands,
        &band_start,
        &band_end,
        &band_width,
        &mut l_rk,
        &mut npulses,
        &mut k_sort,
        &p2a_flags,
        p2a_bands,
        &last_bitalloc,
        inner_frame,
        alloc.adjust_flag,
        is_transient,
    );

    if (inner_frame == L_FRAME8K && st.core_brate <= i32::from(ACELP_13K20))
        || inner_frame == L_FRAME16K
    {
        let mut j = 0;
        for i in (1..=2usize).rev() {
            st.last_bitalloc_max_band[j] = i16::from(npulses[count - i] > 0);
            j += 1;
        }
    }

    // Denormalize the coded MDCT spectrum
    mdct_spectrum_denorm(
        &inp_vector,
        &mut l_y2,
        &band_start,
        &band_end,
        &band_width,
        &l_band_energy,
        &npulses,
        bands,
        ld_slope,
        pd_thresh,
    );

    // Apply fine gain quantization to denormalized coded spectrum
    mdct_spectrum_fine_gain_enc(
        st,
        l_t_audio,
        &mut l_y2,
        &band_start,
        &band_end,
        &k_sort,
        bands,
        l_qint,
        ngq,
        gqlevs,
        gqbits,
    );

    // Inject noise into components having relatively low pulse energy per band
    let ni_seed = add(add(add(npulses[0], npulses[1]), npulses[2]), npulses[3]);

    copy32(&l_y2, &mut l_y2_ni, add(band_end[count - 1], 1));
    // `ni_coef` and the noise-injected copy are read by the SWB bandwidth extension only; the
    // noise injection itself updates the frame-to-frame state.
    let _ = ni_coef;
    hq2_noise_inject(
        &mut l_y2_ni,
        &band_start,
        &band_end,
        &band_width,
        &mut ep_fx,
        &l_rk,
        &npulses,
        ni_seed,
        bands,
        0,
        alloc.bw_low,
        alloc.bw_high,
        alloc.ener_l,
        alloc.ener_h,
        &mut st.last_ni_gain,
        &mut st.last_env,
        &mut st.last_max_pos_pulse,
        &p2a_flags,
        p2a_bands,
        hqswb_clas,
        st.bwidth,
        l_bwe_br,
    );

    updat_prev_frm(
        &l_y2,
        l_t_audio,
        l_bwe_br,
        length,
        inner_frame,
        bands,
        st.bwidth,
        is_transient,
        hqswb_clas,
        &mut st.prev_hqswb_clas,
        &mut st.prev_swb_peak_pos,
        &prev_swb_peak_pos_tmp,
        &mut st.prev_frm_hfe2,
        &mut st.prev_stab_hfe2,
        0,
    );

    if sub(st.bwidth, SWB) != 0 {
        // reset HQ classifier memories
        st.mode_count = 0;
        st.mode_count1 = 0;
    }

    // update number of unused bits
    *num_bits = 0;

    st.hvq_hangover = 0;
    let _ = (L_FRAME32K, l_deposit_l, mult_32_16);
    Ok(())
}
