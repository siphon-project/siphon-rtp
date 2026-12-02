//! The context-based arithmetic encoder of the TCX spectrum and its bit-budget estimator
//! (TS 26.442 `lib_enc/ACcontextMapping_enc.c`; TS 26.445 §5.3.3.2.4).
//!
//! `Overflow` and `Carry`: nothing in this file reads them.

use crate::evs::basop::mpy_32_16_1;
use crate::evs::cnst::{
    A_THRES, A_THRES_SHIFT, BITBUFSIZE, NBITS_CONTEXT, NBITS_RATEQ, N_MAX, VAL_ESC,
};
use crate::evs::com::ac_context_mapping::{
    get_next_coeff_mapped, get_next_coeff_unmapped, update_mixed_context,
};
use crate::evs::com::ari_hm::ContextHmConfig;
use crate::evs::com::bitstream::{push_next_bits, push_next_indice};
use crate::evs::enc::ari_enc::{
    ari_copy_states, ari_done_encoding_14bits, ari_encode_14bits_ext, ari_start_encoding_14bits,
};
use crate::evs::enc::state::{EncoderState, TastatEnc};
use crate::evs::rom::{ARI_LOOKUP_S17_LC, ARI_PK_S17_LC_EXT, TAB_ESC_NB};
use crate::itu::basic_ops::{
    abs_s, add, extract_l, l_deposit_l, l_shl, negate, norm_l, norm_s, shl, shr, sub,
};
use crate::itu::stl2009::lshr;

/// The next coefficient of the mapped order when `hm_cfg` is given, else of the natural order
/// (which leaves `p` alone: the caller zeroed it).
fn get_next_coeff(
    ii: &mut [i16; 2],
    p: &mut i16,
    idx: &mut i16,
    hm_cfg: Option<&ContextHmConfig<'_>>,
) -> i16 {
    match hm_cfg {
        Some(hm_cfg) => get_next_coeff_mapped(ii, p, idx, hm_cfg),
        None => get_next_coeff_unmapped(ii, idx),
    }
}

/// `ACcontextMapping_encode2_no_mem_s17_LC`: arithmetic-encode the quantized spectrum `x`
/// (`nt` lines, `lastnz` the end of the coded lines) into the bit budget `nbbits`, followed by
/// the sign bits, the residual quantization bits `x[nt..nt + res_q_max_bits]` and filler, all
/// pushed to the bitstream. Returns the bits used by the spectrum and the escaped LSBs.
/// With `hm_cfg` the coefficients run in the harmonic model's order (and its peak and hole
/// indices are pruned beyond `lastnz`, as the reference leaves them).
pub fn ac_context_mapping_encode2_no_mem_s17_lc(
    st: &mut EncoderState,
    x: &mut [i16],
    nt: i16,
    lastnz: i16,
    nbbits: i16,
    res_q_max_bits: i16,
    mut hm_cfg: Option<&mut ContextHmConfig<'_>>,
) -> i16 {
    let mut lastnz = lastnz;
    let mut ptr = [0i16; BITBUFSIZE as usize];
    let mut as_state = TastatEnc::zeroed();
    let mut as_overflow = TastatEnc::zeroed();
    let mut signs = [0i16; N_MAX as usize];
    let mut c = [0i16; 2];
    let mut ii = [0i16; 2];
    let (mut p1, mut p2) = (0i16, 0i16);
    let (mut idx1, mut idx2) = (0i16, 0i16);

    // Rate flag
    let mut rate_flag: i16 = 0;
    if sub(nbbits, 400) > 0 {
        rate_flag = 2 << NBITS_CONTEXT;
    }

    // Init
    let nt_half = shr(nt, 1);

    // Bits for encoding the number of encoded tuples
    let nbbits_ntuples = sub(14, norm_s(negate(nt)));

    let mut bp = nbbits_ntuples;
    let mut nbbits_signs: i16 = 0;
    let mut nbbits_lsbs: i16 = 0;
    let nbbits_m2 = sub(nbbits, 2);
    let mut flag_overflow: i16 = 0;

    if let Some(hm_cfg) = hm_cfg.as_deref_mut() {
        // mapped domain
        let num_peak_indices_orig = hm_cfg.num_peak_indices;
        hm_cfg.num_peak_indices = hm_cfg.num_peak_indices.min(lastnz);
        let num_hole_indices = sub(lastnz, hm_cfg.num_peak_indices);

        // Mark hole indices beyond lastnz as pruned
        let mut k = num_hole_indices;
        while k < hm_cfg.num_hole_indices {
            let at = hm_cfg.hole_indices_at + k as usize;
            hm_cfg.index_buffer[at] = add(hm_cfg.index_buffer[at], nt);
            k += 1;
        }

        ii[0] = num_peak_indices_orig;
        ii[1] = 0;
    } else {
        // unmapped domain
        ii[0] = 0;

        // Find last non-zero tuple; ensure termination of the loop by a dummy value
        let a1 = x[0];
        x[0] = 1;

        while (x[(lastnz - 1) as usize] | x[(lastnz - 2) as usize]) == 0 {
            lastnz = sub(lastnz, 2);
        }
        x[0] = a1;
    }

    let mut lsbs_at = i32::from(nbbits) - 1;

    // Start Encoding
    ari_start_encoding_14bits(&mut as_state);

    // Main Loop through the 2-tuples
    let mut k: i16 = 0;
    while k < lastnz {
        // First coefficient
        let a1_i = get_next_coeff(&mut ii, &mut p1, &mut idx1, hm_cfg.as_deref());

        // Second coefficient
        let b1_i = get_next_coeff(&mut ii, &mut p2, &mut idx2, hm_cfg.as_deref());

        let idx = idx1.min(idx2);

        // Get context
        let ctx = (p1 | p2) as usize;

        let mut t = add(c[ctx], rate_flag);
        if sub(idx, nt_half) > 0 {
            t = add(t, 1 << NBITS_CONTEXT);
        }

        // Init current 2-tuple encoding
        if flag_overflow != 0 {
            x[a1_i as usize] = 0;
        }
        if flag_overflow != 0 {
            x[b1_i as usize] = 0;
        }

        let mut a1 = abs_s(x[a1_i as usize]);
        let mut b1 = abs_s(x[b1_i as usize]);

        let mut lev1: i16 = -1;

        // Copy states
        ari_copy_states(&as_state, &mut as_overflow);
        let bp_overflow = bp;
        let nbbits_signs_overflow = nbbits_signs;
        let nbbits_lsbs_overflow = nbbits_lsbs;

        // Signs encoding
        signs[nbbits_signs as usize] = lshr(x[a1_i as usize], 15);
        if a1 > 0 {
            nbbits_signs = add(nbbits_signs, 1);
        }
        signs[nbbits_signs as usize] = lshr(x[b1_i as usize], 15);
        if b1 > 0 {
            nbbits_signs = add(nbbits_signs, 1);
        }

        // MSBs coding
        while sub(a1.max(b1), A_THRES) >= 0 {
            let tmp = add(t, TAB_ESC_NB[(lev1 + 1) as usize]);
            let pki = ARI_LOOKUP_S17_LC[tmp as usize] as usize;
            bp = ari_encode_14bits_ext(
                &mut ptr,
                bp,
                &mut as_state,
                i32::from(VAL_ESC),
                &ARI_PK_S17_LC_EXT[pki],
            );

            ptr[lsbs_at as usize] = a1 & 1;
            lsbs_at -= 1;
            ptr[lsbs_at as usize] = b1 & 1;
            lsbs_at -= 1;

            // LSBs bit counting
            nbbits_lsbs = add(nbbits_lsbs, 2);

            a1 = shr(a1, 1);
            b1 = shr(b1, 1);

            lev1 = add(lev1, 1).min(2);
        }

        let tmp = add(t, TAB_ESC_NB[(lev1 + 1) as usize]);
        let pki = ARI_LOOKUP_S17_LC[tmp as usize] as usize;
        bp = ari_encode_14bits_ext(
            &mut ptr,
            bp,
            &mut as_state,
            i32::from(add(a1, shl(b1, A_THRES_SHIFT))),
            &ARI_PK_S17_LC_EXT[pki],
        );

        // Check bit budget
        if sub(
            add(
                add(add(bp, extract_l(i32::from(as_state.vobf))), nbbits_signs),
                nbbits_lsbs,
            ),
            nbbits_m2,
        ) > 0
        {
            ari_copy_states(&as_overflow, &mut as_state);
            bp = bp_overflow;

            if flag_overflow == 0 {
                nbbits_signs = nbbits_signs_overflow;
                nbbits_lsbs = nbbits_lsbs_overflow;
                if hm_cfg.is_some() {
                    flag_overflow = 1;

                    // Code from now only zeros
                    x[a1_i as usize] = 0;
                    x[b1_i as usize] = 0;
                    lev1 = -1;

                    let pki = ARI_LOOKUP_S17_LC[t as usize] as usize;
                    bp = ari_encode_14bits_ext(
                        &mut ptr,
                        bp,
                        &mut as_state,
                        0,
                        &ARI_PK_S17_LC_EXT[pki],
                    );

                    if sub(
                        add(
                            add(add(bp, extract_l(i32::from(as_state.vobf))), nbbits_signs),
                            nbbits_lsbs,
                        ),
                        nbbits_m2,
                    ) > 0
                    {
                        ari_copy_states(&as_overflow, &mut as_state);
                        bp = bp_overflow;
                        break;
                    }
                } else {
                    break;
                }
            } else {
                break;
            }
        }

        // Update context for next 2-tuple
        if sub(p1, p2) == 0 {
            // peak-peak or hole-hole context
            if lev1 > 0 {
                t = add(12, lev1);
            }
            if lev1 <= 0 {
                t = add(a1, b1);
            }
            if lev1 == 0 {
                t = add(t, t);
            }

            c[ctx] = add(shl(c[ctx] & 0xf, 4), add(t, 1));
        } else {
            // mixed context
            if (idx1 & 1) != 0 {
                // update first context
                c[p1 as usize] = update_mixed_context(c[p1 as usize], abs_s(x[a1_i as usize]));
            }

            if (idx2 & 1) != 0 {
                // update second context
                c[p2 as usize] = update_mixed_context(c[p2 as usize], abs_s(x[b1_i as usize]));
            }
        }
        k += 2;
    }

    // End arithmetic coder, overflow management
    bp = ari_done_encoding_14bits(&mut ptr, bp, &as_state);

    // Overflow is detected
    if sub(k, lastnz) != 0 {
        if hm_cfg.is_some() {
            // Fill with zero to be sure that the decoder finishes the MSB decoding at the same
            // position
            let tmp = sub(nbbits, add(nbbits_signs, nbbits_lsbs));
            let n = sub(tmp, bp).max(0) as usize;
            ptr[bp as usize..bp as usize + n].fill(0);
            bp = tmp;
        }
        if hm_cfg.is_none() {
            lastnz = k;
        }
    }

    // Push number of encoded tuples
    let value = sub(shr(lastnz, 1), 1);
    push_next_indice(st, value as u16, nbbits_ntuples);

    // Push arithmetic coded bits
    push_next_bits(st, &ptr[nbbits_ntuples as usize..], sub(bp, nbbits_ntuples));

    // Push sign bits
    push_next_bits(st, &signs, nbbits_signs);
    bp = add(bp, nbbits_signs);

    // write residual Quantization bits
    let mut tmp = sub(sub(nbbits, bp), nbbits_lsbs).min(res_q_max_bits);
    let mut k: i16 = 0;
    while k < tmp {
        ptr[(nbbits - 1 - nbbits_lsbs - k) as usize] = x[(nt + k) as usize];
        k += 1;
    }
    // Write filler bits
    tmp = sub(nbbits, add(bp, nbbits_lsbs));
    while k < tmp {
        ptr[(nbbits - 1 - nbbits_lsbs - k) as usize] = 0;
        k += 1;
    }

    // Push the rest of the buffer
    push_next_bits(st, &ptr[bp as usize..], sub(nbbits, bp));

    add(bp, nbbits_lsbs)
}

/// `find_last_nz_pair`: the end of the last pair holding a non-zero line (at least 2), searched
/// from the top in stages of the upper half, quarter and eighth of the spectrum; `hm_cfg`
/// selects the mapped order.
fn find_last_nz_pair(x: &[i16], length: i16, hm_cfg: Option<&ContextHmConfig<'_>>) -> i16 {
    let mut lobs = [0i16; 4];
    lobs[0] = 4;
    lobs[1] = shr(length, 1); // length/2
    lobs[2] = add(lobs[1], shr(length, 2));
    lobs[3] = add(lobs[2], shr(length, 3));

    let mut last_nz: i16 = 0;
    let mut i = length;
    let mut stage: i16 = 3;
    while stage >= 0 {
        if let Some(hm_cfg) = hm_cfg {
            // mapped kernel
            while i >= lobs[stage as usize] {
                let at = |k: i16| hm_cfg.index_buffer[k as usize] as usize;
                if x[at(i - 2)] != 0 {
                    last_nz = last_nz.max(i);
                }
                if x[at(i - 1)] != 0 {
                    last_nz = last_nz.max(i);
                }
                i -= 2;
            }
        } else {
            // unmapped kernel
            while i >= lobs[stage as usize] {
                if x[(i - 2) as usize] != 0 {
                    last_nz = last_nz.max(i);
                }
                if x[(i - 1) as usize] != 0 {
                    last_nz = last_nz.max(i);
                }
                i -= 2;
            }
        }
        if last_nz > 0 {
            break;
        }
        stage -= 1;
    }

    last_nz.max(2)
}

/// `ACcontextMapping_encode2_estimate_no_mem_s17_LC`: estimate the bits of arithmetic-coding the
/// spectrum `x` (`nt` lines) against the budget `target`. `lastnz_out` receives the end of the
/// last non-zero pair, `n_encoded` the lines that fit; `stop` is on input whether to stop
/// at the budget and on output the bits at the first overflow (0 when none). Returns the
/// estimate without the overflow tail. With `hm_cfg` the coefficients run in the harmonic
/// model's order (its indices are pruned for the call and restored).
pub fn ac_context_mapping_encode2_estimate_no_mem_s17_lc(
    x: &[i16],
    nt: i16,
    lastnz_out: Option<&mut i16>,
    n_encoded: &mut i16,
    target: i16,
    stop: &mut i16,
    mut hm_cfg: Option<&mut ContextHmConfig<'_>>,
) -> i16 {
    const LEVEL: i16 = 1 << (NBITS_CONTEXT + NBITS_RATEQ);
    let mut c = [0i16; 2];
    let mut ii = [0i16; 2];
    let (mut p1, mut p2) = (0i16, 0i16);
    let (mut idx1, mut idx2) = (0i16, 0i16);
    let mut num_peak_indices_orig: i16 = 0;
    let mut num_hole_indices: i16 = 0;

    // Rate flag
    let mut rate_flag: i16 = 0;
    if sub(target, 400) > 0 {
        rate_flag = 2 << NBITS_CONTEXT;
    }

    // proba coded on 14bits -> proba=1
    let mut proba = l_deposit_l(16384);

    // Init
    let nt_half = shr(nt, 1);
    let mut stop2: i16 = 0;

    // bits to encode lastnz + 2 bits headroom
    let mut nbits = sub(2 + 14, norm_s(sub(nt, 1)));
    let mut nbits_old = nbits;
    nbits = sub(nbits, target);

    // Find last non-zero tuple in the mapped domain signal
    let lastnz = find_last_nz_pair(x, nt, hm_cfg.as_deref());

    // At least one tuple is coded
    let mut lastnz2: i16 = 2;

    if let Some(hm_cfg) = hm_cfg.as_deref_mut() {
        // mapped domain
        num_peak_indices_orig = hm_cfg.num_peak_indices;
        hm_cfg.num_peak_indices = hm_cfg.num_peak_indices.min(lastnz);
        num_hole_indices = sub(lastnz, hm_cfg.num_peak_indices);

        // Mark hole indices beyond lastnz as pruned
        let mut k = num_hole_indices;
        while k < hm_cfg.num_hole_indices {
            let at = hm_cfg.hole_indices_at + k as usize;
            hm_cfg.index_buffer[at] = add(hm_cfg.index_buffer[at], nt);
            k += 1;
        }

        ii[0] = num_peak_indices_orig;
        ii[1] = 0;
    } else {
        // unmapped domain
        ii[0] = 0;
    }

    // Main Loop through the 2-tuples
    let mut k: i16 = 0;
    while k < lastnz {
        // First coefficient
        let a1_i = get_next_coeff(&mut ii, &mut p1, &mut idx1, hm_cfg.as_deref());

        // Second coefficient
        let b1_i = get_next_coeff(&mut ii, &mut p2, &mut idx2, hm_cfg.as_deref());

        let idx = idx1.min(idx2);

        // Get context
        let ctx = (p1 | p2) as usize;

        let mut t = add(c[ctx], rate_flag);
        if sub(idx, nt_half) > 0 {
            t = add(t, 1 << NBITS_CONTEXT);
        }

        // Init current 2-tuple encoding
        let mut a1 = abs_s(x[a1_i as usize]);
        let mut b1 = abs_s(x[b1_i as usize]);

        let mut lev1: i16 = -LEVEL;
        // Signs Bits
        if a1 > 0 {
            nbits = add(nbits, 1);
        }

        if b1 > 0 {
            nbits = add(nbits, 1);
        }

        // MSBs coding
        let lookup_at = t as isize + LEVEL as isize;
        while sub(a1.max(b1), A_THRES) >= 0 {
            let pki = ARI_LOOKUP_S17_LC[(lookup_at + lev1 as isize) as usize] as usize;
            let cum_freq = &ARI_PK_S17_LC_EXT[pki][VAL_ESC as usize..];
            // p1*p2=proba on 28 bits: p=0.5->power(2,27)

            let cum_freq_norm_e = norm_s(cum_freq[0] as i16);
            let cum_freq_norm = shl(cum_freq[0] as i16, cum_freq_norm_e);
            proba = mpy_32_16_1(proba, cum_freq_norm);
            proba = l_shl(proba, sub(14, cum_freq_norm_e));

            // Number of leading zero computed in one cycle=norm_l() in BASOP
            let nlz = sub(norm_l(proba), 2);
            proba = l_shl(proba, sub(nlz, 15));

            nbits = add(nbits, nlz);
            // proba is rounded down on 14 bits -> automatic over-estimation of bit consumption

            a1 = shr(a1, 1);
            b1 = shr(b1, 1);
            lev1 = add(lev1, LEVEL).min(2 * LEVEL);
        }

        let pki = ARI_LOOKUP_S17_LC[(lookup_at + lev1 as isize) as usize] as usize;
        let symbol = add(a1, shl(b1, A_THRES_SHIFT)) as usize;
        let cum_freq = &ARI_PK_S17_LC_EXT[pki][symbol..];
        // p1*p2=proba on 28 bits: p=0.5->power(2,27)

        let mut cum_freq_norm = sub(cum_freq[0] as i16, cum_freq[1] as i16);
        let cum_freq_norm_e = norm_s(cum_freq_norm);
        cum_freq_norm = shl(cum_freq_norm, cum_freq_norm_e);
        proba = mpy_32_16_1(proba, cum_freq_norm);
        proba = l_shl(proba, sub(15, cum_freq_norm_e));

        // Number of leading zero computed in one cycle=norm_l() in BASOP
        let nlz = sub(norm_l(proba), 3);
        proba = l_shl(proba, sub(nlz, 14));

        nbits = add(nbits, nlz);

        // Should we truncate?
        if nbits > 0 {
            stop2 = 1;

            if *stop != 0 {
                break;
            }
        } else if hm_cfg.is_some() || k == 0 || (x[a1_i as usize] | x[b1_i as usize]) != 0 {
            nbits_old = add(nbits, target);
            lastnz2 = add(b1_i, 1);
        }

        // Update context for next 2-tuple
        if sub(p1, p2) == 0 {
            // peak-peak or hole-hole context
            lev1 = shr(lev1, NBITS_CONTEXT + NBITS_RATEQ);
            if lev1 > 0 {
                t = add(12, lev1);
            }
            if lev1 <= 0 {
                t = add(a1, b1);
            }
            if lev1 == 0 {
                t = add(t, t);
            }

            c[ctx] = add(shl(c[ctx] & 0xf, 4), add(t, 1));
        } else {
            // mixed context
            if (idx1 & 1) != 0 {
                c[p1 as usize] = update_mixed_context(c[p1 as usize], abs_s(x[a1_i as usize]));
            }

            if (idx2 & 1) != 0 {
                c[p2 as usize] = update_mixed_context(c[p2 as usize], abs_s(x[b1_i as usize]));
            }
        }
        k += 2;
    }

    nbits = add(nbits, target);

    // Output
    if *stop != 0 {
        nbits = nbits_old;
    }

    if stop2 != 0 {
        stop2 = nbits;
    }
    *n_encoded = lastnz2;
    *stop = stop2;
    if let Some(lastnz_out) = lastnz_out {
        *lastnz_out = lastnz;
    }

    if let Some(hm_cfg) = hm_cfg.as_deref_mut() {
        // Restore hole indices beyond lastnz
        let mut k = num_hole_indices;
        while k < hm_cfg.num_hole_indices {
            let at = hm_cfg.hole_indices_at + k as usize;
            hm_cfg.index_buffer[at] = sub(hm_cfg.index_buffer[at], nt);
            k += 1;
        }
        hm_cfg.num_peak_indices = num_peak_indices_orig;
    }

    nbits_old
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_last_non_zero_pair_is_at_least_two() {
        assert_eq!(find_last_nz_pair(&[0i16; 64], 64, None), 2);
    }

    #[test]
    fn the_last_non_zero_pair_ends_at_the_pair_holding_it() {
        let mut x = [0i16; 64];
        x[41] = 3;
        assert_eq!(find_last_nz_pair(&x, 64, None), 42);
    }

    #[test]
    fn an_all_zero_spectrum_estimates_to_the_lastnz_header_plus_zero_tuple() {
        let x = [0i16; 64];
        let (mut n_encoded, mut stop) = (0, 0);
        let bits = ac_context_mapping_encode2_estimate_no_mem_s17_lc(
            &x,
            64,
            None,
            &mut n_encoded,
            200,
            &mut stop,
            None,
        );
        assert_eq!((n_encoded, stop), (2, 0));
        assert!(bits > 0);
    }
}
