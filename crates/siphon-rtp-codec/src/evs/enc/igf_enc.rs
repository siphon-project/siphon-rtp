//! TS 26.442 `lib_enc/igf_enc.c`: the integral gap filling encoder (TS 26.445 clause 5.3.3.2.11
//! for the tool): the envelope, the whitening levels, the spectrum erosion and the bitstream
//! writer, with the TCX10 bitstream concatenation.
//!
//! The reference's `Encoder_State_fx *st` is split into what the functions use of it: the list of
//! indices a bit goes to ([`IndiceSink`], where `NULL` is `None`: bits are only counted) and the
//! transient detector's attack flag. The reference's `Overflow` and `Carry` flags are not read
//! anywhere in this file.

use crate::evs::basop::mpy_32_16_1;
use crate::evs::cnst::{
    BITBUFSIZE, IGF_BITRATE_FB_16400, IGF_BITRATE_FB_24400, IGF_BITRATE_FB_32000,
    IGF_BITRATE_RF_SWB_13200, IGF_BITRATE_RF_WB_13200, IGF_BITRATE_SWB_13200,
    IGF_BITRATE_SWB_16400, IGF_BITRATE_SWB_24400, IGF_BITRATE_SWB_32000, IGF_BITRATE_SWB_9600,
    IGF_BITRATE_WB_9600, IGF_GRID_LB_NORM, IGF_MAX_SFB, IGF_MAX_TILES, IGF_START_MN,
    IGF_WHITENING_MID, IGF_WHITENING_OFF, IGF_WHITENING_STRONG, N_MAX, N_MAX_TCX,
};
use crate::evs::com::basop_util::{
    basop_util_add_mant_exp, basop_util_divide1616_scale, basop_util_divide3216_scale,
    basop_util_divide3232_uu_1616_scale, basop_util_divide_mant_exp, basop_util_log2,
    basop_util_pow2, isqrt32, norm_ll_q31,
};
use crate::evs::com::bitstream::{indices_to_serial_generic, IndiceSink};
use crate::evs::com::igf_base::{
    igf_common_funcs_calc_sfb_energy_power_spec_flags, igf_common_funcs_igf_configuration,
    igf_common_funcs_mdct_square_spec, igf_common_funcs_write_serial_bit,
};
use crate::evs::enc::igf_scf_enc::{
    igf_scf_encoder_encode, igf_scf_encoder_open, igf_scf_encoder_reset,
    igf_scf_encoder_restore_context_state, igf_scf_encoder_save_context_state,
};
use crate::evs::enc::state::{IgfEncInstance, Indice};
use crate::itu::basic_ops::{
    add, extract_h, l_add, l_deposit_h, l_deposit_l, l_mult, l_negate, l_shl, l_shr, l_sub, norm_l,
    round_word, shl, shr, sub,
};
use crate::itu::stl2009::{l_add_c, l_mac0, l_mac_ns, StlFlags};

/// `IGF_write_bit`: write a single bit to the stream.
fn igf_write_bit(sink: Option<&mut IndiceSink<'_>>, bit_count: &mut i16, bit: i16) {
    igf_common_funcs_write_serial_bit(sink, bit_count, bit);
}

/// `IGF_write_bits`: write the `bits` low bits of `value`, MSB first.
fn igf_write_bits(
    mut sink: Option<&mut IndiceSink<'_>>,
    bit_count: &mut i16,
    value: i16,
    bits: i16,
) {
    let mut bits = bits;
    while bits != 0 {
        bits = sub(bits, 1);
        let tmp = value & shl(1, bits);
        if tmp == 0 {
            igf_write_bit(sink.as_deref_mut(), bit_count, 0);
        } else {
            igf_write_bit(sink.as_deref_mut(), bit_count, 1);
        }
    }
}

/// `IGF_CalculateEnvelope`: envelope estimation. Quantises the gain of every scale-factor band
/// into `igfScfQuantized` and keeps a copy of the MDCT spectrum for the flattening trigger.
fn igf_calculate_envelope(
    h_instance: &mut IgfEncInstance,
    p_mdct_spectrum: &[i32],
    mdct_spectrum_e: i16,
    p_power_spectrum: Option<&[i32]>,
    power_spectrum_e: i16,
    igf_grid_idx: i16,
    flags: &mut StlFlags,
) {
    let mut sfb_energy_r = [0i32; IGF_MAX_SFB as usize];
    let mut sfb_energy_r_exp = [0i16; IGF_MAX_SFB as usize];
    let mut sfb_energy_c = [0i32; IGF_MAX_SFB as usize]; // the energy of the destination region of the tile
    let mut sfb_energy_c_exp = [0i16; IGF_MAX_SFB as usize];
    let mut sfb_energy_tile_r = [0i32; IGF_MAX_SFB as usize];
    let mut sfb_energy_tile_r_exp = [0i16; IGF_MAX_SFB as usize];
    let mut sfb_energy_tile_c = [0i32; IGF_MAX_SFB as usize]; // the energy of the destination region of the tile
    let mut sfb_energy_tile_c_exp = [0i16; IGF_MAX_SFB as usize];
    let mut lf_mdct_spectrum = [0i32; N_MAX as usize];
    let mut lf_mdct_spectrum_exp: i16 = 0;
    let mut lf_power_spectrum = [0i32; N_MAX as usize];

    // initialize variables
    let copied = usize::try_from(sub(h_instance.info_stop_line, IGF_START_MN)).unwrap_or(0);
    let from = IGF_START_MN as usize;
    h_instance.spec_be_igf[..copied].copy_from_slice(&p_mdct_spectrum[from..from + copied]);
    let private_data = &mut h_instance.igf_data;
    let grid = &private_data.igf_info.grid[igf_grid_idx as usize];
    let swb_offset = &grid.swb_offset;
    h_instance.spec_be_igf_e = mdct_spectrum_e;
    let mut zero_nrg: i16 = 0;

    if let Some(p_power_spectrum) = p_power_spectrum {
        for tile_idx in 0..grid.n_tiles as usize {
            let mut strt_cpy = grid.sb_wrap[tile_idx];
            for sfb in grid.sfb_wrap[tile_idx]..grid.sfb_wrap[tile_idx + 1] {
                for tb in swb_offset[sfb as usize]..swb_offset[sfb as usize + 1] {
                    lf_mdct_spectrum[tb as usize] = p_mdct_spectrum[strt_cpy as usize];
                    lf_power_spectrum[tb as usize] = p_power_spectrum[strt_cpy as usize];
                    strt_cpy = add(strt_cpy, 1);
                }
            }
        }
        igf_common_funcs_calc_sfb_energy_power_spec_flags(
            grid.start_sfb,
            grid.stop_sfb,
            swb_offset,
            Some(p_power_spectrum),
            &power_spectrum_e,
            &mut sfb_energy_c,
            &mut sfb_energy_c_exp,
            flags,
        );
        igf_common_funcs_calc_sfb_energy_power_spec_flags(
            grid.start_sfb,
            grid.stop_sfb,
            swb_offset,
            Some(&lf_power_spectrum),
            &power_spectrum_e,
            &mut sfb_energy_tile_c,
            &mut sfb_energy_tile_c_exp,
            flags,
        );
        // the reference squares LFMDCTSpectrum into itself, line by line
        let lf_input = lf_mdct_spectrum;
        igf_common_funcs_mdct_square_spec(
            grid.start_line,
            grid.stop_line,
            &lf_input,
            mdct_spectrum_e,
            &mut lf_mdct_spectrum,
            &mut lf_mdct_spectrum_exp,
            0,
        );
        igf_common_funcs_calc_sfb_energy_power_spec_flags(
            grid.start_sfb,
            grid.stop_sfb,
            swb_offset,
            Some(&lf_mdct_spectrum),
            &lf_mdct_spectrum_exp,
            &mut sfb_energy_tile_r,
            &mut sfb_energy_tile_r_exp,
            flags,
        );
    } else {
        igf_common_funcs_mdct_square_spec(
            grid.start_line,
            grid.stop_line,
            p_mdct_spectrum,
            mdct_spectrum_e,
            &mut lf_mdct_spectrum,
            &mut lf_mdct_spectrum_exp,
            0,
        );
        igf_common_funcs_calc_sfb_energy_power_spec_flags(
            grid.start_sfb,
            grid.stop_sfb,
            swb_offset,
            Some(&lf_mdct_spectrum),
            &lf_mdct_spectrum_exp,
            &mut sfb_energy_r,
            &mut sfb_energy_r_exp,
            flags,
        );
    }

    for tile_idx in 0..grid.n_tiles as usize {
        for sfb in grid.sfb_wrap[tile_idx]..grid.sfb_wrap[tile_idx + 1] {
            let sfb = sfb as usize;
            let width = sub(swb_offset[sfb + 1], swb_offset[sfb]);
            let mut gain: i16 = 0;
            let mut gain_exp: i16 = 0;
            let mut l_tmp;

            if p_power_spectrum.is_some() {
                if sfb_energy_tile_r[sfb] == 0 {
                    sfb_energy_tile_r[sfb] = 0x0001_0000;
                    sfb_energy_tile_r_exp[sfb] = 0;
                    zero_nrg = 1;
                }
                if sfb_energy_tile_c[sfb] == 0 {
                    sfb_energy_tile_c[sfb] = 0x0001_0000;
                    sfb_energy_tile_c_exp[sfb] = 0;
                    zero_nrg = 1;
                }
                if sfb_energy_c[sfb] == 0 {
                    sfb_energy_c[sfb] = 0x0001_0000;
                    sfb_energy_c_exp[sfb] = 0;
                    zero_nrg = 1;
                }

                basop_util_divide_mant_exp(
                    round_word(sfb_energy_tile_r[sfb]),
                    sfb_energy_tile_r_exp[sfb],
                    width,
                    15,
                    &mut gain,
                    &mut gain_exp,
                );
                let mut tmp: i16 = 0;
                let mut tmp_exp: i16 = 0;
                basop_util_divide_mant_exp(
                    round_word(sfb_energy_c[sfb]),
                    sfb_energy_c_exp[sfb],
                    round_word(sfb_energy_tile_c[sfb]),
                    sfb_energy_tile_c_exp[sfb],
                    &mut tmp,
                    &mut tmp_exp,
                );
                l_tmp = l_mult(gain, tmp);
                gain_exp = add(gain_exp, tmp_exp);
            } else {
                if sfb_energy_r[sfb] == 0 {
                    sfb_energy_r[sfb] = 0x0001_0000;
                    sfb_energy_r_exp[sfb] = 0;
                    zero_nrg = 1;
                }
                basop_util_divide_mant_exp(
                    round_word(sfb_energy_r[sfb]),
                    sfb_energy_r_exp[sfb],
                    width,
                    15,
                    &mut gain,
                    &mut gain_exp,
                );
                l_tmp = l_deposit_h(gain);
            }

            // gain = 0.5f + (float)((2.885390081777927f * log(gain) + 16.f));
            l_tmp = basop_util_log2(l_tmp);
            l_tmp = l_add(l_tmp, l_deposit_h(shl(gain_exp, 15 - 6)));
            let shift = norm_l(l_tmp);
            gain = round_word(l_shl(l_tmp, shift));
            gain_exp = sub(7, shift);
            let mut sum: i16 = 0;
            gain_exp =
                basop_util_add_mant_exp(gain, gain_exp, 32767 /* 16 Q11 */, 4, &mut sum);
            gain = sum;
            gain_exp = basop_util_add_mant_exp(gain, gain_exp, 0x4000, 0, &mut sum);
            gain = sum;
            gain = shr(gain, sub(15, gain_exp).min(15));

            if gain > 91 {
                gain = gain.min(91); // 13+15+63, see arithocde encode residual
            }
            if gain < 0 {
                gain = gain.max(0);
            }

            // set gain to zero if the signal contains too less energy
            if zero_nrg != 0 {
                gain = 0;
            }

            private_data.igf_scf_quantized[sfb] = gain;
        }
    }
}

/// `IGF_WriteEnvelope`: write the IGF scale factors. Returns the reference's `*igfAllZero`: 1 when
/// all of them are zero.
fn igf_write_envelope(
    h_instance: &mut IgfEncInstance,
    mut sink: Option<&mut IndiceSink<'_>>,
    p_bit_offset: &mut i16,
    igf_grid_idx: i16,
    is_indep_flag: i16,
) -> i16 {
    let private_data = &mut h_instance.igf_data;
    let grid = &private_data.igf_info.grid[igf_grid_idx as usize];

    let mut igf_all_zero = 1;
    for sfb in grid.start_sfb..grid.stop_sfb {
        if private_data.igf_scf_quantized[sfb as usize] != 0 {
            igf_all_zero = 0;
            break;
        }
    }

    if igf_all_zero != 0 {
        igf_write_bit(sink.as_deref_mut(), p_bit_offset, 1);
        if sink.is_none() {
            igf_scf_encoder_save_context_state(&mut private_data.h_igfscf_arith_enc);
        }
        igf_scf_encoder_reset(&mut private_data.h_igfscf_arith_enc);
        if sink.is_none() {
            igf_scf_encoder_restore_context_state(&mut private_data.h_igfscf_arith_enc);
        }
    } else {
        igf_write_bit(sink.as_deref_mut(), p_bit_offset, 0);
        if sink.is_none() {
            igf_scf_encoder_save_context_state(&mut private_data.h_igfscf_arith_enc);
        }

        let counting_only = sink.is_none();
        *p_bit_offset = igf_scf_encoder_encode(
            &mut private_data.h_igfscf_arith_enc,
            sink,
            *p_bit_offset,
            &private_data.igf_scf_quantized[grid.start_sfb as usize..],
            is_indep_flag,
        );

        if counting_only {
            igf_scf_encoder_restore_context_state(&mut private_data.h_igfscf_arith_enc);
        }
    }
    igf_all_zero
}

/// `IGF_ErodeSpectrum`: identify significant spectral content: lines that are not significant
/// compared with the high-pass energy below the IGF range are moved or deleted, and the scale
/// factor of a band that still has core-coded lines is lowered by one. Returns the exponent of
/// the high-pass energy (the reference's `*highPassEner_exp`).
fn igf_erode_spectrum(
    h_instance: &mut IgfEncInstance,
    p_spectrum: &mut [i32],
    p_power_spectrum: Option<&mut [i32]>,
    p_power_spectrum_exp: i16,
    igf_grid_idx: i16,
    flags: &mut StlFlags,
) -> i16 {
    let private_data = &mut h_instance.igf_data;
    let grid = &private_data.igf_info.grid[igf_grid_idx as usize];
    let mut igf_bgn = grid.start_line;
    let igf_end = grid.stop_line;
    let swb_offset = &grid.swb_offset;
    let start_sfb = grid.start_sfb;
    let stop_sfb = grid.stop_sfb;
    let igf_scale_f = &mut private_data.igf_scf_quantized;
    let mut high_pass_ener_exp: i16 = 0;
    let mut high_pass_ener: i32 = 0;

    let Some(p_power_spectrum) = p_power_spectrum else {
        for i in igf_bgn..grid.info_granule_len {
            p_spectrum[i as usize] = 0;
        }
        return high_pass_ener_exp;
    };

    if igf_bgn > 0 {
        let mut l_c: i32 = 0;
        let mut i: i16 = 0;
        while i < igf_bgn {
            flags.carry = false;
            high_pass_ener = l_add_c(
                high_pass_ener,
                mpy_32_16_1(p_power_spectrum[i as usize], shl(i, 4)), /* Q20, pPowerSpectrum_exp */
                flags,
            );
            flags.overflow = false;
            l_c = l_mac_ns(l_c, 0, 0, flags);
            i += 1;
        }

        high_pass_ener = norm_ll_q31(l_c, high_pass_ener, &mut high_pass_ener_exp, flags); // Q20, highPassEner_exp
        high_pass_ener_exp = add(high_pass_ener_exp, p_power_spectrum_exp);
        let bit_rate_index = private_data.igf_info.bit_rate_index;
        if sub(bit_rate_index, IGF_BITRATE_SWB_9600) != 0
            && sub(bit_rate_index, IGF_BITRATE_RF_SWB_13200) != 0
            && sub(bit_rate_index, IGF_BITRATE_SWB_13200) != 0
        {
            igf_bgn = shl(igf_bgn, 1);
        }
        let mut s: i16 = 0;
        high_pass_ener = l_deposit_l(basop_util_divide3216_scale(high_pass_ener, igf_bgn, &mut s)); // Q15, highPassEner_exp+11-16+s
        high_pass_ener_exp = add(add(high_pass_ener_exp, s), 12 - 16 + (31 - 15)); // Q15->Q31, highPassEner_exp
        let mut last_line = p_spectrum[i as usize - 1];
        let mut next_line: i32 = 0;

        // May overflow - just for threshold comparison
        // negate because the negated may be 1 larger in abs, so whenever compared to the negation
        // of a maximum possible pPowerspectrum, it is still larger
        let high_pass_ener_ovfl = l_shl(
            l_negate(high_pass_ener),
            sub(high_pass_ener_exp, p_power_spectrum_exp),
        );
        let mut l_tmp = l_add(p_power_spectrum[i as usize - 1], high_pass_ener_ovfl);

        if l_tmp >= 0 {
            next_line = l_add(p_spectrum[i as usize], 0);
        }
        let tmploop = sub(igf_end, 1);
        while i < tmploop {
            // May overflow - just for threshold comparison
            l_tmp = l_add(p_power_spectrum[i as usize], high_pass_ener_ovfl);

            if l_tmp < 0 {
                last_line = l_add(p_spectrum[i as usize], 0);
                p_spectrum[i as usize] = next_line;
                next_line = 0;
            } else {
                p_spectrum[i as usize - 1] = last_line;
                last_line = l_add(p_spectrum[i as usize], 0);
                next_line = l_add(p_spectrum[i as usize + 1], 0);
            }
            i += 1;
        }

        // May overflow - just for threshold comparison
        l_tmp = l_add(p_power_spectrum[i as usize], high_pass_ener_ovfl);
        if l_tmp < 0 {
            p_spectrum[i as usize] = 0;
        }
    }

    // delete spectrum above igfEnd:
    for i in igf_end..grid.info_granule_len {
        p_spectrum[i as usize] = 0;
        p_power_spectrum[i as usize] = 0;
    }

    for sfb in start_sfb..stop_sfb {
        let sfb = sfb as usize;
        let mut flag = false;
        for line in swb_offset[sfb]..swb_offset[sfb + 1] {
            if p_spectrum[line as usize] != 0 {
                flag = true;
            }
        }
        let mut tmp = igf_scale_f[sfb];
        if flag {
            tmp = sub(igf_scale_f[sfb], 1);
        }
        if igf_scale_f[sfb] != 0 {
            igf_scale_f[sfb] = tmp;
        }
    }
    high_pass_ener_exp
}

/// `IGF_getCrest`: crest factor of the power spectrum lines `start..stop`, with its exponent.
fn igf_get_crest(
    power_spectrum: &[i32],
    power_spectrum_exp: i16,
    start: i16,
    stop: i16,
) -> (i16, i16) {
    let mut x_eff32: i32 = 0;
    let mut x_max: i16 = 0;
    let mut crest: i16 = 16384; // .5f Q15
    let mut crest_exp: i16 = 1;

    for i in start..stop {
        // x = max(0, (int)(log(powerSpectrum[i]) * INV_LOG_2)); see IGF_getSFM for more comment
        let line = power_spectrum[i as usize];
        let mut x = sub(sub(power_spectrum_exp, norm_l(line)), 1); // Q0
        if line == 0 {
            // special case: energy is zero
            x = 0;
        }
        x = x.max(0);
        x_eff32 = l_mac0(x_eff32, x, x); // Q0
        x_max = x_max.max(x);
    }

    // x_eff /= (stop - start);
    let mut s: i16 = 0;
    x_eff32 = i32::from(basop_util_divide3216_scale(
        x_eff32,
        sub(stop, start),
        &mut s,
    )); // Q-1, s
    s = add(s, 32); // make x_eff Q31

    // truncate to int
    x_eff32 = l_shr(x_eff32, sub(31, s));
    x_eff32 = l_shl(x_eff32, sub(31, s));

    if x_eff32 > 0 && x_max > 0 {
        // crest = max(1.f, (float)x_max/sqrt(x_eff));
        let mut tmp32 = isqrt32(x_eff32, &mut s); // Q31, s
        tmp32 = mpy_32_16_1(tmp32 /* Q31, s */, x_max /* Q0 */); // Q16, s
        let i = norm_l(tmp32);
        tmp32 = l_shl(tmp32, i); // Q31, s-i+15
        crest = extract_h(tmp32);
        crest_exp = add(sub(s, i), 15);

        // limit crest factor to a lower bound of 1, may overflow
        let mut tmp = shl(-1, sub(15, crest_exp)); // build negative threshold
        tmp = add(crest, tmp);
        if tmp < 0 {
            crest = 1;
        }
        if tmp < 0 {
            crest_exp = 15;
        }
    }

    (crest, crest_exp)
}

/// `IGF_getSFM`: spectral flatness measure of the energies `start..stop`, with its exponent.
fn igf_get_sfm(
    energy: &[i32],
    energy_exp: i16,
    start: i16,
    stop: i16,
    flags: &mut StlFlags,
) -> (i16, i16) {
    let mut l_c: i32 = 0;
    let mut num: i32 = 0;
    let mut denom = l_shr(
        2_147_483, /* 0,001 in Q31 - float is "1", here */
        energy_exp.min(31),
    );
    denom = denom.max(1);
    let mut sfm_exp: i16 = 0;
    let mut sfm: i16 = 32767; // 1.0f Q15

    for i in start..stop {
        // ln(x * 2^-Qx * 2^xExp) = ln(x) - Qx + xExp
        let line = energy[i as usize];
        let mut n = sub(sub(energy_exp, norm_l(line)), 1); // <-- short form

        if line == 0 {
            // special case: energy is zero
            n = 0;
        }

        n = n.max(0);
        num = l_add(num, l_deposit_l(n)); // Q0

        flags.carry = false;
        denom = l_add_c(line, denom, flags);
        flags.overflow = false;

        l_c = l_mac_ns(l_c, 0, 0, flags);
    }

    let mut denom_exp: i16 = 0;
    denom = norm_ll_q31(l_c, denom, &mut denom_exp, flags); // Q31
    denom_exp = add(denom_exp, energy_exp);

    // calculate SFM only if signal is present
    if denom != 0 {
        // numf = (float)num / (float)(stop - start);
        let mut s: i16 = 0;
        let numf =
            basop_util_divide3216_scale(num /* Q0 */, sub(stop, start) /* Q0 */, &mut s); // Q-1 s
        let numf_exp = add(s, 16); // -> numf Q15 numf_exp
                                   // denom /= (float)(stop - start);
                                   // SFM= ((float)pow(2.0, numf + 0.5f) * invDenom);
        let inv_denom = basop_util_divide3232_uu_1616_scale(
            l_deposit_l(sub(stop, start)), /* Q0 */
            denom,                         /* Q31, denom_exp */
            &mut s,
        ); // Q-16, s-denom_exp
        let inv_denom_exp = add(sub(s, denom_exp), 31); // invDenom: Q15, invDenom_exp

        // add .5f to numf
        let mut sfm32 = l_add(
            l_shl(l_deposit_l(numf), numf_exp), /* 16Q15 */
            16384,                              /* .5f Q15 */
        ); // 16Q15
        s = norm_l(sfm32);
        sfm32 = l_shl(sfm32, s);
        s = sub(16, s); // SFM32(numf) is Q31 now

        // do the pow2 and the mult
        let mut pow_exp: i16 = 0;
        sfm32 = basop_util_pow2(sfm32, s, &mut pow_exp);
        s = pow_exp;
        sfm32 = mpy_32_16_1(sfm32, inv_denom);
        sfm_exp = add(s, inv_denom_exp);

        // Transform to Q15
        s = norm_l(sfm32);
        sfm = round_word(l_shl(sfm32, s));
        sfm_exp = sub(sfm_exp, s);

        // *SFM_exp = s_min(*SFM_exp, 0);
        if sfm_exp > 0 {
            sfm_exp = 0;
            sfm = 32767; // 1.0f Q15
        }
    }

    (sfm, sfm_exp)
}

/// `IGF_Whitening`: calculate the IGF whitening levels by SFM and crest factor.
fn igf_whitening(
    h_instance: &mut IgfEncInstance,
    power_spectrum: Option<&[i32]>,
    power_spectrum_exp: i16,
    igf_grid_idx: i16,
    is_transient: i16,
    last_core_acelp: i16,
    flags: &mut StlFlags,
) {
    let private_data = &mut h_instance.igf_data;
    let grid = &private_data.igf_info.grid[igf_grid_idx as usize];
    let bit_rate_index = private_data.igf_info.bit_rate_index;

    if igf_grid_idx != IGF_GRID_LB_NORM {
        for p in 0..grid.n_tiles as usize {
            // reset filter
            private_data.prev_sfm_fir[p] = 0;
            private_data.prev_sfm_iir[p] = 0;

            // preset values:
            private_data.igf_curr_whitening_level[p] = IGF_WHITENING_OFF;
        }
    }
    for p in 0..IGF_MAX_TILES as usize {
        // update prev data:
        private_data.igf_prev_whitening_level[p] = private_data.igf_curr_whitening_level[p];
        // preset values:
        private_data.igf_curr_whitening_level[p] = IGF_WHITENING_OFF;
    }

    if (is_transient | private_data.was_transient) == 0 {
        if let Some(power_spectrum) = power_spectrum {
            let mut n_t = grid.n_tiles;
            match bit_rate_index {
                IGF_BITRATE_WB_9600
                | IGF_BITRATE_SWB_9600
                | IGF_BITRATE_SWB_16400
                | IGF_BITRATE_SWB_24400
                | IGF_BITRATE_SWB_32000
                | IGF_BITRATE_FB_16400
                | IGF_BITRATE_FB_24400
                | IGF_BITRATE_FB_32000 => n_t = sub(n_t, 1),
                _ => {}
            }
            for p in 0..n_t as usize {
                // tmp = IGF_getSFM(powerSpectrum, tile[p], tile[p+1]) / IGF_getCrest(...)
                let (sfm, sfm_exp) = igf_get_sfm(
                    power_spectrum,
                    power_spectrum_exp,
                    grid.tile[p],
                    grid.tile[p + 1],
                    flags,
                );
                let (crest, crest_exp) = igf_get_crest(
                    power_spectrum,
                    power_spectrum_exp,
                    grid.tile[p],
                    grid.tile[p + 1],
                );

                let mut s: i16 = 0;
                let tmp = basop_util_divide1616_scale(sfm, crest, &mut s); // Q15
                s = add(s, sub(sfm_exp, crest_exp));
                let tmp32 = l_shl(l_deposit_l(tmp) /* 16Q15, s */, add(s, 1)); // 15Q16

                if last_core_acelp != 0 || private_data.was_transient != 0 {
                    private_data.prev_sfm_fir[p] = tmp32; // 15Q16
                    private_data.prev_sfm_iir[p] = shr(tmp, 2); // 2Q13
                }

                // SFM = tmp + prevSFM_FIR[p] + 0.5f * prevSFM_IIR[p];
                let mut sfm32 = l_add(tmp32, private_data.prev_sfm_fir[p]);
                sfm32 = l_mac0(
                    sfm32,
                    private_data.prev_sfm_iir[p], /* Q13 */
                    4,                            /* .5f Q3 */
                ); // 15Q16

                // SFM = min(2.7f, SFM); overflow possible in shift, intended
                let sfm = 22118_i16 /* 2.7f Q13 */
                    .min(
                        extract_h(l_shr(sfm32, 16 - 29) /* -> Q29 */), /* -> Q13 */
                    );

                private_data.prev_sfm_fir[p] = tmp32; // 15Q16
                private_data.prev_sfm_iir[p] = sfm;

                if sub(sfm, grid.whitening_threshold[1][p]) > 0 {
                    private_data.igf_curr_whitening_level[p] = IGF_WHITENING_STRONG;
                } else if sub(sfm, grid.whitening_threshold[0][p]) > 0 {
                    private_data.igf_curr_whitening_level[p] = IGF_WHITENING_MID;
                }
            }
            match bit_rate_index {
                IGF_BITRATE_WB_9600
                | IGF_BITRATE_RF_WB_13200
                | IGF_BITRATE_RF_SWB_13200
                | IGF_BITRATE_SWB_9600
                | IGF_BITRATE_SWB_16400
                | IGF_BITRATE_SWB_24400
                | IGF_BITRATE_SWB_32000
                | IGF_BITRATE_FB_16400
                | IGF_BITRATE_FB_24400
                | IGF_BITRATE_FB_32000 => {
                    let last = grid.n_tiles as usize - 1;
                    private_data.igf_curr_whitening_level[last] =
                        private_data.igf_curr_whitening_level[last - 1];
                }
                _ => {}
            }
        } else {
            for level in &mut private_data.igf_curr_whitening_level[..grid.n_tiles as usize] {
                *level = IGF_WHITENING_MID;
            }
        }
    } else {
        // reset filter
        for p in 0..IGF_MAX_TILES as usize {
            private_data.prev_sfm_fir[p] = 0;
            private_data.prev_sfm_iir[p] = 0;
        }
    }
    private_data.was_transient = is_transient;
}

/// `IGF_WriteWhiteningTile`: write the whitening level of one tile.
fn igf_write_whitening_tile(
    mut sink: Option<&mut IndiceSink<'_>>,
    p_bit_offset: &mut i16,
    whitening_level: i16,
) {
    if l_sub(i32::from(whitening_level), i32::from(IGF_WHITENING_MID)) == 0 {
        igf_write_bits(sink, p_bit_offset, 0, 1);
    } else {
        igf_write_bits(sink.as_deref_mut(), p_bit_offset, 1, 1);
        if l_sub(i32::from(whitening_level), i32::from(IGF_WHITENING_OFF)) == 0 {
            igf_write_bits(sink, p_bit_offset, 0, 1);
        } else {
            igf_write_bits(sink, p_bit_offset, 1, 1);
        }
    }
}

/// `IGF_WriteWhiteningLevels`: write the whitening levels.
fn igf_write_whitening_levels(
    h_instance: &IgfEncInstance,
    mut sink: Option<&mut IndiceSink<'_>>,
    p_bit_offset: &mut i16,
    igf_grid_idx: i16,
    is_indep_flag: i16,
) {
    let private_data = &h_instance.igf_data;
    let n_tiles = private_data.igf_info.grid[igf_grid_idx as usize].n_tiles;
    let current = &private_data.igf_curr_whitening_level;
    let previous = &private_data.igf_prev_whitening_level;
    let mut is_same: i16 = 1;

    if is_indep_flag != 0 {
        is_same = 0;
    } else {
        let mut p: i16 = 0;
        let mut tmp32: i32 = 0;

        while sub(p, n_tiles) < 0 && tmp32 == 0 {
            tmp32 = l_sub(
                i32::from(current[p as usize]),
                i32::from(previous[p as usize]),
            );
            if tmp32 != 0 {
                is_same = 0;
            }
            p += 1;
        }
    }
    if is_same != 0 {
        igf_write_bits(sink, p_bit_offset, 1, 1);
    } else {
        if is_indep_flag == 0 {
            igf_write_bits(sink.as_deref_mut(), p_bit_offset, 0, 1);
        }
        igf_write_whitening_tile(sink.as_deref_mut(), p_bit_offset, current[0]);
        let mut p: i16 = 1;
        let mut tmp32: i32 = 0;
        if sub(p, n_tiles) < 0 {
            is_same = 1;
        }

        while sub(p, n_tiles) < 0 && tmp32 == 0 {
            tmp32 = l_sub(
                i32::from(current[p as usize]),
                i32::from(current[p as usize - 1]),
            );
            if tmp32 != 0 {
                is_same = 0;
            }
            p += 1;
        }

        if is_same == 0 {
            igf_write_bits(sink.as_deref_mut(), p_bit_offset, 1, 1);
            for &level in &current[1..n_tiles as usize] {
                igf_write_whitening_tile(sink.as_deref_mut(), p_bit_offset, level);
            }
        } else {
            igf_write_bits(sink, p_bit_offset, 0, 1);
        }
    }
}

/// `IGF_WriteFlatteningTrigger`: write the flattening trigger.
fn igf_write_flattening_trigger(
    h_instance: &IgfEncInstance,
    sink: Option<&mut IndiceSink<'_>>,
    p_bit_offset: &mut i16,
) {
    igf_write_bits(sink, p_bit_offset, h_instance.flattening_trigger, 1);
}

/// `IGF_UpdateInfo`: update the start/stop frequency of IGF according to `igf_grid_idx`.
fn igf_update_info(h_instance: &mut IgfEncInstance, igf_grid_idx: i16) {
    let grid = &h_instance.igf_data.igf_info.grid[igf_grid_idx as usize];
    h_instance.info_start_frequency = grid.start_frequency;
    h_instance.info_stop_frequency = grid.stop_frequency;
    h_instance.info_start_line = grid.start_line;
    h_instance.info_stop_line = grid.stop_line;
}

/// The reference's `pBitOffset` argument of [`igf_enc_write_bitstream`], a pointer to a bit counter.
#[derive(Debug)]
pub enum BitOffset<'a> {
    /// A counter of the caller's.
    Separate(&'a mut i16),
    /// The instance's own `infoTotalBitsPerFrameWritten`: both reference callers pass
    /// `&hInstance->infoTotalBitsPerFrameWritten`, so the counter and the instance field are one
    /// object there.
    TotalBitsPerFrameWritten,
}

/// `IGFEncWriteBitstream`: the IGF bitstream writer; returns the number of bits written per frame.
/// `sink` is the list of indices to write to; without one the bits are only counted (the
/// reference's `st == NULL`).
pub fn igf_enc_write_bitstream(
    h_instance: &mut IgfEncInstance,
    mut sink: Option<&mut IndiceSink<'_>>,
    p_bit_offset: BitOffset<'_>,
    igf_grid_idx: i16,
    is_indep_flag: i16,
) -> i16 {
    let mut own_offset = h_instance.info_total_bits_per_frame_written;
    let (offset, aliased) = match p_bit_offset {
        BitOffset::Separate(offset) => (offset, false),
        BitOffset::TotalBitsPerFrameWritten => (&mut own_offset, true),
    };

    let start_bit_count = *offset;
    h_instance.info_total_bits_per_frame_written = 0;
    if aliased {
        *offset = 0; // the same object as the field just cleared
    }

    if is_indep_flag != 0 {
        h_instance.info_total_bits_written = 0;
    }

    let _igf_all_zero = igf_write_envelope(
        h_instance,
        sink.as_deref_mut(),
        offset,
        igf_grid_idx,
        is_indep_flag,
    );

    igf_write_whitening_levels(
        h_instance,
        sink.as_deref_mut(),
        offset,
        igf_grid_idx,
        is_indep_flag,
    );

    igf_write_flattening_trigger(h_instance, sink, offset);

    h_instance.info_total_bits_per_frame_written = sub(*offset, start_bit_count);
    h_instance.info_total_bits_written = add(
        h_instance.info_total_bits_written,
        h_instance.info_total_bits_per_frame_written,
    );

    h_instance.info_total_bits_per_frame_written
}

/// Whether `IGFEncSetMode` found an IGF configuration for the bit rate and bandwidth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IgfConfiguration {
    /// The IGF range is set.
    Configured,
    /// No configuration: the reference prints an error and leaves the range invalid.
    Failed,
}

/// `IGFEncSetMode`: configure the encoder for a bit rate, bandwidth mode and RF mode, and reset
/// its memories. A bit rate without an IGF configuration leaves the info fields at the reference's
/// error values; where the reference prints "IGFEncSetMode: initialization error!", this returns
/// [`IgfConfiguration::Failed`] for the caller to report.
#[must_use]
pub fn igf_enc_set_mode(
    h_instance: &mut IgfEncInstance,
    bit_rate: i32,
    mode: i16,
    rf_mode: i16,
) -> IgfConfiguration {
    let private_data = &mut h_instance.igf_data;
    private_data.igf_bitstream_bits = 0;
    private_data.igf_scf_quantized[..IGF_MAX_SFB as usize].fill(0);
    private_data.igf_curr_whitening_level[..IGF_MAX_TILES as usize].fill(0);
    private_data.igf_prev_whitening_level[..IGF_MAX_TILES as usize].fill(0);
    private_data.igf_bitstream[..(BITBUFSIZE / 8) as usize].fill(0);
    private_data.was_transient = 0;
    private_data.prev_sfm_fir[..IGF_MAX_TILES as usize].fill(0);
    private_data.prev_sfm_iir[..IGF_MAX_TILES as usize].fill(0);

    let configured =
        igf_common_funcs_igf_configuration(bit_rate, mode, &mut private_data.igf_info, rf_mode)
            != 0;
    if configured {
        igf_scf_encoder_open(
            &mut private_data.h_igfscf_arith_enc,
            sub(
                private_data.igf_info.grid[0].stop_sfb,
                private_data.igf_info.grid[0].start_sfb,
            ),
            bit_rate,
            mode,
            rf_mode,
        );
        h_instance.info_sampling_rate = private_data.igf_info.sample_rate;
        h_instance.info_start_frequency = private_data.igf_info.grid[0].start_frequency;
        h_instance.info_stop_frequency = private_data.igf_info.grid[0].stop_frequency;
        h_instance.info_start_line = private_data.igf_info.grid[0].start_line;
        h_instance.info_stop_line = private_data.igf_info.grid[0].stop_line;
    } else {
        // IGF configuration failed -> error!
        h_instance.info_sampling_rate = 0;
        h_instance.info_start_frequency = -1;
        h_instance.info_stop_frequency = -1;
        h_instance.info_start_line = -1;
        h_instance.info_stop_line = -1;
    }

    let outcome = if configured {
        IgfConfiguration::Configured
    } else {
        IgfConfiguration::Failed
    };

    // reset remaining variables
    h_instance.info_total_bits_written = 0;
    h_instance.info_total_bits_per_frame_written = 0;
    h_instance.flattening_trigger = 0;
    h_instance.spec_be_igf_e = 0;
    h_instance.tns_prediction_gain = 0;
    h_instance.spec_be_igf[..(N_MAX_TCX - IGF_START_MN) as usize].fill(0);
    outcome
}

/// `IGFEncConcatenateBitstream`: move the `bs_bits` indices IGF wrote last for a TCX10 frame from
/// the list of indices into the instance's own bitstream, and take them off the bit count.
pub fn igf_enc_concatenate_bitstream(
    h_instance: &mut IgfEncInstance,
    bs_bits: i16,
    next_ind: &mut i16,
    nb_bits: &mut i16,
    ind_list: &[Indice],
) {
    let private_data = &mut h_instance.igf_data;
    // int arithmetic stored back to a Word16
    *next_ind = next_ind.wrapping_sub(bs_bits);

    let first = usize::try_from(*next_ind).unwrap_or(0).min(ind_list.len());
    indices_to_serial_generic(
        &ind_list[first..],
        bs_bits,
        &mut private_data.igf_bitstream,
        &mut private_data.igf_bitstream_bits,
    );

    *nb_bits = sub(*nb_bits, bs_bits);
}

/// `IGFEncResetTCX10BitCounter`: reset the bitstream bit counter for TCX10 modes.
pub fn igf_enc_reset_tcx10_bit_counter(h_instance: &mut IgfEncInstance) {
    h_instance.igf_data.igf_bitstream_bits = 0;
    h_instance.info_total_bits_written = 0;
}

/// `IGFEncWriteConcatenatedBitstream`: write the bitstream concatenated for the TCX10 modes to
/// the list of indices, a byte at a time and then the bits left; returns the total number of bits
/// written.
pub fn igf_enc_write_concatenated_bitstream(
    h_instance: &IgfEncInstance,
    sink: &mut IndiceSink<'_>,
) -> i16 {
    let private_data = &h_instance.igf_data;
    let bitstream = &private_data.igf_bitstream;

    let tmp = shr(private_data.igf_bitstream_bits, 3);
    let mut i: usize = 0;
    while i < usize::try_from(tmp).unwrap_or(0) {
        sink.push_next_indice(u16::from(bitstream[i]), 8);
        i += 1;
    }

    let bits_left = private_data.igf_bitstream_bits & 0x7;
    if bits_left > 0 {
        sink.push_next_indice(u16::from(bitstream[i] >> sub(8, bits_left)), bits_left);
    }

    h_instance.info_total_bits_written
}

/// `IGFEncApplyMono`: apply the IGF encoder, the main encoder interface. `is_attack_present` is
/// the reference's `st->transientDetection.transientDetector.bIsAttackPresent`; the power spectrum
/// (the reference's `NULL` is `None`) is eroded in place.
#[allow(clippy::too_many_arguments)] // the reference's interface
pub fn igf_enc_apply_mono(
    h_instance: &mut IgfEncInstance,
    igf_grid_idx: i16,
    is_attack_present: i16,
    p_mdct_spectrum: &mut [i32],
    mdct_spectrum_e: i16,
    p_power_spectrum: Option<&mut [i32]>,
    power_spectrum_e: i16,
    is_tcx20: i16,
    is_tns_active: i16,
    last_core_acelp: i16,
    flags: &mut StlFlags,
) {
    // None informs a function that specific handling is needed
    let power_spectrum_for_envelope = if is_tns_active == 0 && is_tcx20 != 0 {
        p_power_spectrum.as_deref()
    } else {
        None
    };
    let power_spectrum_for_whitening = if is_tcx20 != 0 {
        p_power_spectrum.as_deref()
    } else {
        None
    };

    igf_update_info(h_instance, igf_grid_idx);

    igf_calculate_envelope(
        h_instance,
        p_mdct_spectrum,
        mdct_spectrum_e,
        power_spectrum_for_envelope,
        power_spectrum_e,
        igf_grid_idx,
        flags,
    );

    igf_whitening(
        h_instance,
        power_spectrum_for_whitening,
        power_spectrum_e,
        igf_grid_idx,
        i16::from(is_attack_present == 1),
        last_core_acelp,
        flags,
    );

    let power_spectrum_for_erosion = if is_tcx20 != 0 {
        p_power_spectrum
    } else {
        None
    };

    let _high_pass_ener_exp = igf_erode_spectrum(
        h_instance,
        p_mdct_spectrum,
        power_spectrum_for_erosion,
        power_spectrum_e,
        igf_grid_idx,
        flags,
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evs::cnst::IGF_MODE_SWB;

    #[test]
    fn a_configured_mode_publishes_the_igf_range() {
        let mut instance = Box::new(IgfEncInstance::zeroed());
        instance.spec_be_igf.fill(9);
        assert_eq!(
            igf_enc_set_mode(&mut instance, 24400, IGF_MODE_SWB, 0),
            IgfConfiguration::Configured
        );
        assert!(instance.info_stop_frequency > instance.info_start_frequency);
        assert!(instance.info_start_line > 0);
        assert!(instance.spec_be_igf[..836].iter().all(|&v| v == 0));
    }

    #[test]
    fn an_unconfigured_bit_rate_marks_the_range_invalid() {
        let mut instance = Box::new(IgfEncInstance::zeroed());
        assert_eq!(
            igf_enc_set_mode(&mut instance, 7200, IGF_MODE_SWB, 0),
            IgfConfiguration::Failed
        );
        assert_eq!(instance.info_sampling_rate, 0);
        assert_eq!(
            (
                instance.info_start_frequency,
                instance.info_stop_frequency,
                instance.info_start_line,
                instance.info_stop_line
            ),
            (-1, -1, -1, -1)
        );
    }

    /// `enc_prm` writes the IGF bitstream with the transition grid after an ACELP frame and the
    /// regular grid otherwise. The writer reads only a grid's SFB range and its tile count, so the
    /// choice cannot change a bit as long as the two grids agree on those for every configuration
    /// the encoder sets up; this pins that.
    #[test]
    fn the_transition_and_regular_grids_agree_on_what_the_writer_reads() {
        use crate::evs::cnst::{IGF_GRID_LB_NORM, IGF_GRID_LB_TRAN, IGF_MODE_FB, IGF_MODE_WB};
        let mut configured = 0;
        for bit_rate in [
            9600, 13200, 16400, 24400, 32000, 48000, 64000, 96000, 128000,
        ] {
            for mode in [IGF_MODE_WB, IGF_MODE_SWB, IGF_MODE_FB] {
                let mut instance = Box::new(IgfEncInstance::zeroed());
                if igf_enc_set_mode(&mut instance, bit_rate, mode, 0)
                    != IgfConfiguration::Configured
                {
                    continue;
                }
                configured += 1;
                let grids = &instance.igf_data.igf_info.grid;
                let (norm, tran) = (
                    &grids[IGF_GRID_LB_NORM as usize],
                    &grids[IGF_GRID_LB_TRAN as usize],
                );
                assert_eq!(
                    (norm.start_sfb, norm.stop_sfb, norm.n_tiles),
                    (tran.start_sfb, tran.stop_sfb, tran.n_tiles),
                    "{bit_rate} {mode}"
                );
            }
        }
        assert!(configured >= 8, "{configured}");
    }
}
