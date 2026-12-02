//! TS 26.442 `lib_enc/tcq_core_enc_fx.c`: the low rate MDCT core's coding of the band shapes with
//! trellis coded quantisation (TCQ) and uniform scalar quantisation (USQ), arithmetic coded
//! (TS 26.445 §5.3.4.2.2.4).
//!
//! `Overflow` / `Carry`: nothing here reads them.

#![allow(clippy::needless_range_loop, clippy::explicit_counter_loop)]

use crate::evs::basop::{l_extract_lc, mult_32_16};
use crate::evs::cnst::{
    IND_HQ2_SUBBAND_TCQ, L_FRAME16K, L_FRAME32K, L_FRAME8K, MAX_PULSES, NB_SFM, TCQ_AMP,
    TCQ_MAX_BAND_SIZE,
};
use crate::evs::com::bitstream::push_indice;
use crate::evs::com::hq2_core_com::bit_allocation_second;
use crate::evs::com::tcq_position_arith::{
    ar_div, ar_encoder_done, ar_encoder_start, encode_magnitude_tcq, encode_magnitude_usq,
    encode_position_ari, encode_signs, get_isc_scale, init_lsb_tcq, restore_tcq, save_tcq_data,
    srt_vec_ind, tcq_lsb, ArCodec, LsbBuffers,
};
use crate::evs::com::tools::{copy32, set32};
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{
    add, extract_l, l_add, l_deposit_l, l_shl, l_shr, l_sub, norm_l, shl, shr, sub,
};
use crate::itu::stl2009::{l_mac0, l_mult0};

/// The buffers one frame's coding shares between its steps (the reference's locals).
struct Work {
    /// `arenc_fx`, owning `bs_fx`
    parenc: ArCodec,
    /// `USQ_TCQ`: 1 for a band coded with USQ
    usq_tcq: [i16; NB_SFM as usize],
    /// `coefs_norm_dec_fx`: the integer pulse vectors
    coefs_norm_dec: [i16; L_FRAME32K as usize],
    /// `savedstates`
    savedstates: [i32; TCQ_MAX_BAND_SIZE as usize],
    /// `step_scale_fx`
    step_scale: [i32; NB_SFM as usize],
    /// `bcount`
    bcount: i16,
    /// `abuffer_fx`
    abuffer: [i32; MAX_PULSES as usize],
    /// `mbuffer_fx`
    mbuffer: [i16; MAX_PULSES as usize],
    /// `sbuffer_fx`
    sbuffer: [i32; MAX_PULSES as usize],
    /// `est_frame_bits_fx`
    est_frame_bits: i32,
    /// `surplus_fx`
    surplus: i32,
}

/// The band geometry of the frame.
struct Bands<'a> {
    sfm_start: &'a [i16],
    sfmsize: &'a [i16],
}

/// Code band `band` (an index into the frame's bands): its integer pulse vector by
/// [`get_isc_scale`] with the budget `bits` (queueing it for the trellis over the LSBs when
/// `with_lsb`), then its position, magnitudes (by TCQ when `no_tcq == 0`) and signs.
///
/// Returns the pulse count of the band.
fn code_band(
    w: &mut Work,
    coefs_quant: &[i32],
    band: usize,
    geometry: &Bands<'_>,
    bits: i32,
    no_tcq: i32,
    with_lsb: bool,
) -> i16 {
    let size = geometry.sfmsize[band];
    let start = geometry.sfm_start[band] as usize;
    let mut pulses: i16 = 0;
    let mut nzp: i16 = 0;
    let lsb = if with_lsb {
        Some(LsbBuffers {
            bcount: &mut w.bcount,
            abuffer: &mut w.abuffer,
            mbuffer: &mut w.mbuffer,
            sbuffer: &mut w.sbuffer,
        })
    } else {
        None
    };

    // Determine scale step, ISC and TCQ quantizer
    get_isc_scale(
        &coefs_quant[start..],
        size,
        bits,
        &mut w.coefs_norm_dec[start..],
        &mut w.step_scale[band],
        &mut w.surplus,
        &mut pulses,
        &mut w.savedstates,
        no_tcq,
        &mut nzp,
        lsb,
    );

    // Encode Position Info, NZ Info, Signs
    encode_position_ari(
        &mut w.parenc,
        &w.coefs_norm_dec[start..],
        size,
        &mut w.est_frame_bits,
    );
    if no_tcq == 0 {
        encode_magnitude_tcq(
            &mut w.parenc,
            &w.coefs_norm_dec[start..],
            size,
            pulses,
            nzp,
            &w.savedstates,
            &mut w.est_frame_bits,
        );
    } else {
        encode_magnitude_usq(
            &mut w.parenc,
            &w.coefs_norm_dec[start..],
            size,
            pulses,
            nzp,
            &mut w.est_frame_bits,
        );
    }
    encode_signs(
        &mut w.parenc,
        &w.coefs_norm_dec[start..],
        size,
        nzp,
        &mut w.est_frame_bits,
    );
    pulses
}

/// The narrowband and wideband (`L_FRAME16k` and below, stationary, not adjusted) passes: the bands
/// are coded in order of importance; the two bands `k_num` come last with the bit surplus.
fn code_frame_nb_wb(
    w: &mut Work,
    coefs_quant: &[i32],
    r: &mut [i32],
    bands: i16,
    geometry: &Bands<'_>,
    npulses: &mut [i16],
    k_sort: &[i16],
    k_num: &[i16; 2],
    input_frame: i16,
) {
    let count = bands.max(0) as usize;
    let mut leftbits: i32 = 0;
    let mut sepbits: i32 = 0;
    let mut nzbands: i16 = 0;
    let mut delta: i32 = 0;
    let mut divider: i32;

    for j in 0..count {
        let band = k_sort[j] as usize;
        if sub(j as i16, k_num[0]) != 0 && sub(j as i16, k_num[1]) != 0 {
            leftbits = l_add(leftbits, r[band]);
            if r[band] > 0 {
                nzbands = add(nzbands, 1);
            }
        } else {
            sepbits = l_add(sepbits, r[band]);
        }
    }
    // Separate the position information from the input signal(coefs_norm)
    // Gather the NZ coefficients
    for k in 0..count {
        if sub(k as i16, k_num[0]) != 0 && sub(k as i16, k_num[1]) != 0 {
            let band = k_sort[k] as usize;
            if r[band] > 0 {
                // Then have non-zero block: TCQ coded when USQ_TCQ is 0, else USQ coded
                let no_tcq = i32::from(w.usq_tcq[band]);
                let bits = l_add(r[band], delta);
                npulses[band] = code_band(w, coefs_quant, band, geometry, bits, no_tcq, false);
                leftbits = l_sub(leftbits, l_add(r[band], delta));
                nzbands = nzbands.wrapping_sub(1);
            } else {
                // Then have zero block
                npulses[band] = 0;
            }

            delta = l_deposit_l(0);
            if r[band] > 0 && w.surplus < 0 {
                // delta   = L_deposit_h( div_l( surplus_fx, nzbands ) );
                divider = if nzbands <= 1 { 0 } else { 2 };

                if l_add(l_add(w.surplus, sepbits), ar_div(leftbits, divider)) < 0 {
                    // Overflow possible => start to distribute negative surplus
                    delta = ar_div(w.surplus.wrapping_add(sepbits), i32::from(nzbands));
                } else {
                    delta = 0;
                }
                w.surplus = l_sub(w.surplus, delta);
            }
        }
    }

    let bit_surplus: [i32; 2] = if (l_sub(w.surplus, 524_288) > 0
        && sub(input_frame, L_FRAME8K) == 0)
        || (l_sub(w.surplus, 786_432) > 0 && sub(input_frame, L_FRAME16K) == 0)
    {
        [
            mult_32_16(w.surplus, 24576), // Q16
            mult_32_16(w.surplus, 8192),  // Q16
        ]
    } else {
        [w.surplus, l_deposit_l(0)]
    };

    for k in 0..count {
        for j in 0..2 {
            if sub(k as i16, k_num[j]) == 0 {
                let band = k_sort[k] as usize;
                r[band] = l_add(r[band], bit_surplus[j]);

                if r[band] > 0 {
                    // Then have non-zero block: TCQ coded when USQ_TCQ is 0, else USQ coded
                    let no_tcq = i32::from(w.usq_tcq[band]);
                    npulses[band] =
                        code_band(w, coefs_quant, band, geometry, r[band], no_tcq, false);
                } else {
                    // Then have zero block
                    npulses[band] = 0;
                }
            }
        }
    }
}

/// The other frames (wider, transient or adjusted): every band is USQ coded, with its nonzero
/// positions queued for the trellis over the LSBs, and the bit surplus is passed on band by band.
fn code_frame_generic(
    w: &mut Work,
    coefs_quant: &[i32],
    r: &[i32],
    bands: i16,
    geometry: &Bands<'_>,
    npulses: &mut [i16],
    k_sort: &[i16],
    nzbands_start: i16,
) {
    let mut nzbands = nzbands_start;
    let mut delta: i32 = 0;
    w.surplus = l_deposit_l(0);

    // Separate the position information from the input signal(coefs_norm)
    // Gather the NZ coefficients
    for k in 0..bands.max(0) as usize {
        let band = k_sort[k] as usize;
        if r[band] > 0 {
            // R_fx[k_sort[k]] + delta_fx: a plain C addition, no saturation
            let bits = r[band].wrapping_add(delta);
            npulses[band] = code_band(w, coefs_quant, band, geometry, bits, 1, true);

            nzbands = sub(nzbands, 1);
        } else {
            // Then have zero block
            npulses[band] = 0;
        }

        // Surplus distribution
        if w.surplus > 0 && nzbands > 0 {
            // delta = surplus / nzbands; surplus -= delta;
            delta = ar_div(w.surplus, i32::from(nzbands));
            w.surplus = l_sub(w.surplus, delta);
        }
    }
}

/// `tcq_core_LR_enc_fx`: code the band shapes `coefs_norm` (Q12) of `bands` bands with the bit
/// allocation `r` (Q16, rewritten) and `bit_budget` bits, writing the arithmetic coded bytes to the
/// bitstream; `coefs_quant` receives the quantised shapes (Q12) and `inp_vector` their integer
/// pulse vectors, `npulses` each band's pulse count and `k_sort` the bands in order of bits.
pub fn tcq_core_lr_enc(
    st: &mut EncoderState,
    inp_vector: &mut [i16],
    coefs_norm: &[i32],
    coefs_quant: &mut [i32],
    bit_budget: i16,
    bands: i16,
    sfm_start: &[i16],
    sfm_end: &[i16],
    sfmsize: &[i16],
    r: &mut [i32],
    npulses: &mut [i16],
    k_sort: &mut [i16],
    p2a_flags: &[i16],
    p2a_bands: i16,
    last_bitalloc: &[i16],
    input_frame: i16,
    adjust_flag: i16,
    is_transient: i16,
) {
    let count = bands.clamp(0, NB_SFM) as usize;
    let mut w = Work {
        parenc: ArCodec::new(),
        usq_tcq: [0; NB_SFM as usize],
        coefs_norm_dec: [0; L_FRAME32K as usize],
        savedstates: [0; TCQ_MAX_BAND_SIZE as usize],
        step_scale: [0; NB_SFM as usize],
        bcount: 0,
        abuffer: [0; MAX_PULSES as usize],
        mbuffer: [0; MAX_PULSES as usize],
        sbuffer: [0; MAX_PULSES as usize],
        est_frame_bits: 0,
        surplus: 0,
    };
    let mut rk_sort = [0i32; NB_SFM as usize];
    let mut dpath = [0i16; 280];
    let mut k_num = [0i16; 2];
    let geometry = Bands { sfm_start, sfmsize };

    // initialization
    init_lsb_tcq(&mut w.bcount);

    let mut flag_wbnb = false;
    let mut lsbtcq_bits: i16 = TCQ_AMP;
    let mut tcq_arbits: i16 = 2;
    if input_frame <= L_FRAME16K && adjust_flag == 0 && is_transient == 0 {
        flag_wbnb = true;
        lsbtcq_bits = 0;
        tcq_arbits = 0;
    }

    // TCQ Index initialize
    w.parenc.bs_inst.cur_pos = 7;
    w.parenc.bs_inst.numbits = l_deposit_l(0);
    w.parenc.bs_inst.num_byte = l_deposit_l(0);
    w.parenc.bs_inst.buf.fill(0);
    ar_encoder_start(&mut w.parenc, l_deposit_l(bit_budget));

    // Bits distribution analysis
    let mut nzbands: i16 = 0;
    for i in 0..count {
        if l_sub(ar_div(r[i], i32::from(sfmsize[i])), 49152) >= 0 {
            // USQ used for high importance bands
            w.usq_tcq[i] = 1;
        } else {
            // TCQ used for usual bands
            w.usq_tcq[i] = 0;
        }

        if r[i] > 0 {
            nzbands = add(nzbands, 1);
        }
    }

    let mut nzb: i16 = 0;
    for &value in &r[..count] {
        if value > 0 {
            nzb = nzb.wrapping_add(1);
        }
    }

    let mut bsub = l_shl(i32::from(add(tcq_arbits, lsbtcq_bits)), 16); // Q16
    if bsub > 0 {
        bsub = l_add(bsub, 2048);
    }
    for j in (0..count).rev() {
        if r[j] > 0 {
            r[j] = l_sub(r[j], ar_div(bsub, i32::from(nzb)));

            if r[j] < 0 {
                bsub = l_sub(bsub, l_add(ar_div(bsub, i32::from(nzb)), r[j]));
                r[j] = l_deposit_l(0);
            } else {
                bsub = l_sub(bsub, ar_div(bsub, i32::from(nzb)));
            }
            nzb = sub(nzb, 1);
        }
    }

    // Sort the bit allocation table (R) in ascending order, figure out number of pulses per band
    srt_vec_ind(r, &mut rk_sort, k_sort, bands);

    // Quantize spectral band shapes using TCQ
    // Select ISC
    let last = (add(sfm_end[count - 1], 1)).max(0);
    set32(coefs_quant, 0, last);
    copy32(coefs_norm, coefs_quant, last);

    w.est_frame_bits = l_deposit_l(0);

    if input_frame <= L_FRAME16K && adjust_flag == 0 && is_transient == 0 {
        w.surplus = -131_072;
        bit_allocation_second(
            r,
            &rk_sort,
            bands,
            sfmsize,
            k_sort,
            &mut k_num,
            p2a_flags,
            p2a_bands,
            last_bitalloc,
            input_frame,
        );
        code_frame_nb_wb(
            &mut w,
            coefs_quant,
            r,
            bands,
            &geometry,
            npulses,
            k_sort,
            &k_num,
            input_frame,
        );
    } else {
        code_frame_generic(
            &mut w,
            coefs_quant,
            r,
            bands,
            &geometry,
            npulses,
            k_sort,
            nzbands,
        );
    }

    tcq_lsb(w.bcount, &w.abuffer, &mut w.mbuffer, &w.sbuffer, &mut dpath);

    // Save TCQ path to bitstream
    save_tcq_data(&mut w.parenc, &dpath, lsbtcq_bits);

    // Add tcq sequence to decoding buffer
    init_lsb_tcq(&mut w.bcount);

    ar_encoder_done(&mut w.parenc);

    // Loop through non-zero blocks
    for value in w.coefs_norm_dec.iter_mut() {
        *value = extract_l(l_mult0(*value, 5));
    }
    if !flag_wbnb {
        for k in 0..count {
            let band = k_sort[k] as usize;
            if r[band] > 0 {
                let start = sfm_start[band] as usize;
                restore_tcq(
                    &mut w.coefs_norm_dec[start..],
                    sfmsize[band],
                    &mut w.bcount,
                    &w.mbuffer,
                );
            }
        }
    }

    let nb_bytes = shr(bit_budget, 3);
    let j = sub(bit_budget, shl(nb_bytes, 3));
    for i in 0..nb_bytes.max(0) as usize {
        push_indice(
            st,
            IND_HQ2_SUBBAND_TCQ,
            u16::from(w.parenc.bs_inst.buf[i]),
            8,
        );
    }
    if j > 0 {
        let byte = i16::from(w.parenc.bs_inst.buf[nb_bytes.max(0) as usize]);
        push_indice(st, IND_HQ2_SUBBAND_TCQ, shr(byte, sub(8, j)) as u16, j);
    }
    // Clear decoding buffer
    set32(coefs_quant, 0, last);

    // New analysis of decoded frame
    for i in 0..count {
        let band = k_sort[i] as usize;
        if r[band] > 0 {
            let start = sfm_start[band] as usize;
            let mut crosscorr = l_deposit_l(0);
            let mut selfcorr = l_deposit_l(0);

            for j in 0..sfmsize[band].max(0) as usize {
                let decoded = w.coefs_norm_dec[start + j];
                crosscorr = l_add(
                    crosscorr,
                    mult_32_16(coefs_norm[start + j], shl(decoded, 2)),
                ); // 1
                selfcorr = l_mac0(selfcorr, decoded, decoded);
            }

            let exp = sub(norm_l(crosscorr), 1);
            let mut gain = ar_div(l_shl(crosscorr, exp), selfcorr); // 1 + exp
            gain = l_shl(gain, sub(16, 1 + exp) + 2); // 0.2 * Q16
            let (hi, lo) = l_extract_lc(gain);
            // Use optimal gain
            for j in 0..sfmsize[band].max(0) as usize {
                let decoded = w.coefs_norm_dec[start + j];
                inp_vector[start + j] = decoded;
                coefs_quant[start + j] = l_add(
                    l_shl(l_mult0(hi, decoded), 12),
                    l_shr(l_mult0(lo, decoded), 3),
                ); // Q12
            }
        }
    }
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
    fn an_all_zero_allocation_writes_only_the_arithmetic_coder_flush() {
        let mut st = fresh();
        let bands = 2;
        let (sfm_start, sfm_end, sfmsize) = ([0i16, 8], [7i16, 15], [8i16, 8]);
        let mut inp_vector = [0i16; 16];
        let norm = [0i32; 16];
        let mut quant = [0i32; 16];
        let mut r = [0i32; 2];
        let mut npulses = [0i16; 2];
        let mut k_sort = [0i16; 2];
        tcq_core_lr_enc(
            &mut st,
            &mut inp_vector,
            &norm,
            &mut quant,
            16,
            bands,
            &sfm_start,
            &sfm_end,
            &sfmsize,
            &mut r,
            &mut npulses,
            &mut k_sort,
            &[1, 1],
            2,
            &[0, 0],
            160,
            0,
            0,
        );
        assert_eq!(npulses, [0, 0]);
        assert_eq!(quant, [0; 16]);
        assert_eq!(st.nb_bits_tot, 16);
    }
}
