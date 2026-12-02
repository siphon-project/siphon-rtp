//! TS 26.442 `lib_enc/hq_lr_enc_fx.c`: the HQ low rate encoder (the LR-MDCT core, TS 26.445
//! §5.3.4.2): the band energies, the bit allocation, the TCQ / USQ coding of the band shapes and
//! the fine gains, for narrowband and wideband frames.
//!
//! The super wideband low rate mode at 13.2 and 16.4 kbps classifies the frame
//! ([`peak_avrg_ratio`](crate::evs::enc::hq_classifier_enc::peak_avrg_ratio)), tracks the spectral
//! peak of the highest bands ([`spt_shorten_domain_set`]) and codes the high band with
//! [`swb_bwe_enc_lr`](crate::evs::enc::swb_bwe_enc_lr::swb_bwe_enc_lr).
//!
//! `Overflow` / `Carry`: nothing here reads them (the `Overflow` of the bandwidth extension is
//! handled in `swb_bwe_enc_lr`).

#![allow(clippy::needless_range_loop, clippy::explicit_counter_loop)]

mod alloc_nb;
mod alloc_wb;
mod energy;
mod gain;
mod swb;

use crate::evs::cnst::{
    ACELP_13K20, BANDS_MAX, HQ_13K20, HQ_16K40, HQ_HARMONIC, L_FRAME16K, L_FRAME48K, L_FRAME8K,
    NUM_TIME_SWITCHING_BLOCKS, SPT_SHORTEN_SBNUM, SWB,
};
use crate::evs::com::hq2_bit_alloc::{hq2_bit_alloc, hq2_bit_alloc_har};
use crate::evs::com::hq2_core_com::{
    hq2_core_configure, mdct_spectrum_denorm, spt_shorten_domain_band_restore,
};
use crate::evs::com::hq2_noise_inject::hq2_noise_inject;
use crate::evs::com::swb_bwe_com_lr::updat_prev_frm;
use crate::evs::com::tools::{copy32, set16, set32};
use crate::evs::enc::state::EncoderState;
use crate::evs::enc::tcq_core_enc::tcq_core_lr_enc;
use crate::itu::basic_ops::{add, div_s, l_mult, l_shl, l_sub, norm_s, round_word, shl, shr, sub};
use crate::CodecError;
pub use energy::{band_energy_quant, large_symbol_enc, small_symbol_enc, small_symbol_enc_tran};
pub use gain::{mdct_spectrum_fine_gain_enc, p2a_threshold_quant};
pub use swb::spt_shorten_domain_set;
use swb::{
    band_envelope_powers, classify_and_code_class, reserve_swb_bits, swb_bandwidth_extension,
    tonality_and_peak_tracking, BandTables, SwbFrame, TonalityInput,
};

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

/// If the input frame is larger than the coded bandwidth, collapse the transient frame (4 short
/// transforms) to remove the uncoded coefficients.
fn collapse_transient_frame(l_t_audio: &mut [i32], length: i16, inner_frame: i16) {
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

/// The frame as the end of `hq_lr_enc_fx` needs it.
struct FrameInfo {
    l_bwe_br: i32,
    length: i16,
    inner_frame: i16,
    bands: i16,
    is_transient: i16,
    hqswb_clas: i16,
    swb_low_rate: bool,
}

/// Update the memories of the previous frame and reset the HQ classifier and the lag memories.
fn update_previous_frame(
    st: &mut EncoderState,
    l_y2: &[i32],
    l_t_audio: &mut [i32],
    frame: &FrameInfo,
    prev_swb_peak_pos_tmp: &[i16],
) {
    updat_prev_frm(
        l_y2,
        l_t_audio,
        frame.l_bwe_br,
        frame.length,
        frame.inner_frame,
        frame.bands,
        st.bwidth,
        frame.is_transient,
        frame.hqswb_clas,
        &mut st.prev_hqswb_clas,
        &mut st.prev_swb_peak_pos,
        prev_swb_peak_pos_tmp,
        &mut st.prev_frm_hfe2,
        &mut st.prev_stab_hfe2,
        0,
    );

    if sub(st.bwidth, SWB) != 0 {
        // reset HQ classifier memories
        st.mode_count = 0;
        st.mode_count1 = 0;
    }

    if sub(frame.hqswb_clas, HQ_HARMONIC) != 0 && frame.swb_low_rate {
        st.prev_frm_index[0] = -1;
        st.prev_frm_index[1] = -1;
    }
}

/// What the band-energy adjustment and bit allocation of the narrowband and wideband frames read.
struct AllocInput<'a> {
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
struct Alloc {
    adjust_flag: i16,
    ener_l: i32,
    ener_h: i32,
    bw_low: i16,
    bw_high: i16,
}

/// `hq_lr_enc_fx`: encode the MDCT spectrum `l_t_audio` (Q12) of `inner_frame` coefficients with the
/// HQ low rate core. `num_bits` is the bits available on entry and 0 on return (all are used).
///
/// A super wideband frame at 13.2 or 16.4 kbps takes the SWB path of the reference: the class is
/// coded, the peak of the highest bands tracked and the high band coded by the bandwidth extension.
///
/// # Errors
/// None: every path of the reference is ported (the `Result` is the encoder core's signature).
pub fn hq_lr_enc(
    st: &mut EncoderState,
    l_t_audio: &mut [i32],
    inner_frame: i16,
    num_bits: &mut i16,
    is_transient: i16,
) -> Result<(), CodecError> {
    let l_bwe_br = st.core_brate;
    let swb_low_rate = sub(st.bwidth, SWB) == 0
        && (l_sub(l_bwe_br, i32::from(HQ_16K40)) == 0 || l_sub(l_bwe_br, i32::from(HQ_13K20)) == 0);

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
    let mut prev_swb_peak_pos_tmp = [0i16; SPT_SHORTEN_SBNUM as usize];

    let (mut bands, mut length) = (0i16, 0i16);
    let (mut l_qint, mut eref, mut bit_alloc_weight) = (0i32, 0i16, 0i16);
    let (mut gqlevs, mut ngq, mut p2a_bands, mut p2a_th) = (0i16, 0i16, 0i16, 0i16);
    let (mut pd_thresh, mut ld_slope, mut ni_coef) = (0i16, 0i16, 0i16);

    set32(&mut l_y2, 0, L_FRAME48K);
    set16(&mut inp_vector, 0, inner_frame);
    let (hqswb_clas, flag_spt) =
        classify_and_code_class(st, l_t_audio, num_bits, is_transient, swb_low_rate);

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

    if swb_low_rate {
        reserve_swb_bits(st, num_bits, hqswb_clas, is_transient);
    }

    // Check if input frame is larger than coded bandwidth
    if sub(inner_frame, length) > 0 && is_transient != 0 {
        collapse_transient_frame(l_t_audio, length, inner_frame);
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

    let tonality = TonalityInput {
        hqswb_clas,
        swb_low_rate,
        flag_spt,
        bands,
        p2a_bands,
        p2a_th,
        l_bwe_br,
    };
    let original_bands = tonality_and_peak_tracking(
        st,
        l_t_audio,
        &tonality,
        &mut BandTables {
            start: &mut band_start,
            end: &mut band_end,
            width: &mut band_width,
        },
        &mut p2a_flags,
        &mut bit_budget,
    );

    // Estimate number of bits per band
    band_envelope_powers(&l_band_energy, &band_width, count, &mut ep_fx, &mut ep_tmp);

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
    } else if swb_low_rate && sub(hqswb_clas, HQ_HARMONIC) == 0 {
        // bit allocation for harmonic mode
        hq2_bit_alloc_har(
            &l_band_energy,
            bit_budget,
            bands,
            &mut l_rk,
            p2a_bands,
            l_bwe_br,
            &mut p2a_flags,
            &band_width,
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

    // Restore the band information
    if let Some(original) = &original_bands {
        spt_shorten_domain_band_restore(
            bands,
            &mut band_start,
            &mut band_end,
            &mut band_width,
            &original.start,
            &original.end,
            &original.width,
        );
    }

    // Inject noise into components having relatively low pulse energy per band
    let mut ni_seed = add(add(add(npulses[0], npulses[1]), npulses[2]), npulses[3]);

    copy32(&l_y2, &mut l_y2_ni, add(band_end[count - 1], 1));
    // `ni_coef` is configured by `hq2_core_configure` and read by nothing in this function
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

    if swb_low_rate {
        let frame = SwbFrame {
            hqswb_clas,
            bands,
            length,
            p2a_bands,
            l_bwe_br,
            band_start: &band_start,
            band_end: &band_end,
            band_width: &band_width,
            p2a_flags: &p2a_flags,
            l_band_energy: &l_band_energy,
            l_y2_ni: &l_y2_ni,
        };
        swb_bandwidth_extension(
            st,
            l_t_audio,
            &frame,
            &mut l_y2,
            &mut npulses,
            &mut prev_swb_peak_pos_tmp,
            &mut ni_seed,
        );
    }

    update_previous_frame(
        st,
        &l_y2,
        l_t_audio,
        &FrameInfo {
            l_bwe_br,
            length,
            inner_frame,
            bands,
            is_transient,
            hqswb_clas,
            swb_low_rate,
        },
        &prev_swb_peak_pos_tmp,
    );

    // update number of unused bits
    *num_bits = 0;

    st.hvq_hangover = 0;
    Ok(())
}
