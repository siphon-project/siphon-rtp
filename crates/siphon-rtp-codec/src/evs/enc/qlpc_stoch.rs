//! TS 26.442 `lib_enc/qlpc_stoch.c`: the LPC quantiser front end (`lpc_quantization`) and the LSF
//! weighting of the quantiser (TS 26.445 §5.2.2.1.1).

use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{
    ENDLSF_NBITS, GENERIC, INT_FS_16K, LSF_GAP_MID_FX, L_FFT, M, SID_2K40, STAB_FAC_LIMIT_FX,
    TCX_10_CORE, TCX_20_CORE, UNVOICED, VOICED,
};
use crate::evs::com::basop_util::{basop_util_add_mant_exp, inv16};
use crate::evs::com::log2::log2_norm_lc;
use crate::evs::com::lsf_msvq_ma::midlsf_dec;
use crate::evs::com::lsf_tools::{
    e_lpc_lsf_lsp_conversion, e_lpc_lsp_lsf_conversion, lsf2lsp, lsf_stab, lsp2lsf, reorder_lsf,
};
use crate::evs::com::math_op::isqrt_lc;
use crate::evs::enc::fec_enc::fec_lsf_estim_enc;
use crate::evs::enc::gp_clip::gp_clip_test_lsf;
use crate::evs::enc::lsf_enc::{lsf_end_enc, LsfQuantizerMemory, Mode2Output, MODE2_PARAMETERS};
use crate::evs::enc::lsf_msvq_ma_enc::midlsf_enc;
use crate::evs::enc::qlpc_avq::{qlpc_avq, NPRM_LPC_NEW};
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{
    FREQ_WEIGHT_COM_FX, FREQ_WEIGHT_UV_FX, INVINTTABLE, LSF_UNIFIED_FIT_MODEL_NB,
    LSF_UNIFIED_FIT_MODEL_WB, LSF_UNIFIED_FIT_MODEL_WBHB,
};
use crate::itu::basic_ops::{
    abs_s, add, div_s, extract_l, l_add, l_deposit_h, l_deposit_l, l_shl, l_shr, l_sub, mult_r,
    norm_l, norm_s, round_word, shl, shr, sub,
};
use crate::itu::oper_32b::mpy_32_16;
use crate::itu::stl2009::{l_mac0, l_mult0};
use crate::CodecError;

/// Where `lpc_quantization` returns the number of bits of the quantised LPC vectors: one value
/// (the frame end) or, for the algebraic quantiser of a TCX10 frame, one per vector.
pub trait LpcBitCounts {
    /// The bit count slots, the frame end first.
    fn counts(&mut self) -> &mut [i16];
}

impl LpcBitCounts for i16 {
    fn counts(&mut self) -> &mut [i16] {
        core::slice::from_mut(self)
    }
}

impl LpcBitCounts for [i16] {
    fn counts(&mut self) -> &mut [i16] {
        self
    }
}

impl<const N: usize> LpcBitCounts for [i16; N] {
    fn counts(&mut self) -> &mut [i16] {
        self
    }
}

/// `to[..k] = from[..k]` for the length `k` both hold.
fn copy_prefix(to: &mut [i16], from: &[i16]) {
    let count = to.len().min(from.len());
    to[..count].copy_from_slice(&from[..count]);
}

/// `lpc_quantization`: quantise the LSPs `lsp` (Q15) of the frame end and, with the mid-frame LPC,
/// the mid-frame vector `lspmid` into the quantised `lsp_q`, `lsf_q` (x2.56) and `lspmid_q`, with
/// the indices in `param_lpc` (`bits_param_lpc` bits each, `no_param_lpc` of them, plus the
/// mid-frame index) and `seed_acelp` the pseudo-random seed derived from them.
///
/// `lpc_quantization` selects the quantiser: 1 is the low-rate multi-stage one (`lsf_end_enc`);
/// 0 is the variable-rate algebraic one (`qlpc_avq`; for a TCX10 `core` it also quantises the
/// middle LPC `lspmid`, and `nbits_lpc` receives the bits of both vectors). The algebraic
/// quantiser writes up to `NPRM_LPC_NEW` indices, so `param_lpc` must hold that many and
/// `nbits_lpc` one entry (two for TCX10), or the call returns an error before anything is
/// touched. The low-rate one writes and reads `MODE2_PARAMETERS` words of `param_lpc` and
/// `bits_param_lpc` and one `nbits_lpc`.
///
/// The reference's `lsfold_q`, `clip_var`, `mem_MA`, `mem_AR`, `seed_acelp`, `Bin_Ener` and
/// `Bin_Ener_old` arguments are, at all three callers, the state's own `lsf_old`, `clip_var`,
/// `mem_MA`, `mem_AR`, `seed_acelp`, `Bin_E` and `Bin_E_old`, so they are read from `st`.
/// `lspq_ind` is the optional unquantised-prediction LSP output (NULL in the TCX10 caller).
pub fn lpc_quantization(
    st: &mut EncoderState,
    core: i16,
    lpc_quantization: i16,
    lsp: &[i16],
    lspmid: &[i16],
    lsp_q: &mut [i16],
    lsf_q: &mut [i16],
    lspmid_q: &mut [i16],
    lspq_ind: Option<&mut [i16]>,
    narrow_band: i8,
    coder_type: i16,
    acelp_mid_lpc: i8,
    param_lpc: &mut [i16],
    nbits_lpc: &mut impl LpcBitCounts,
    bits_param_lpc: &mut [i16],
    no_param_lpc: &mut i16,
    q_ener: i16,
) -> Result<(), CodecError> {
    let mut lsfmid_q = [0i16; M as usize];
    let mut lsf = [0i16; M as usize];
    let mut lsfmid = [0i16; M as usize];
    let sr_core = st.sr_core;
    let lsfold_q = st.lsf_old;
    let mut nb_indices: i16 = 0;

    if nbits_lpc.counts().is_empty() {
        return Err(CodecError::Malformed(
            "lpc_quantization needs a bit count slot",
        ));
    }

    match lpc_quantization {
        0 => {
            // the quantiser writes up to NPRM_LPC_NEW indices and one bit count per LPC vector
            let counts_needed = if sub(core, TCX_20_CORE) == 0 { 1 } else { 2 };
            if param_lpc.len() < NPRM_LPC_NEW || nbits_lpc.counts().len() < counts_needed {
                return Err(CodecError::Malformed("qlpc_avq output buffers too short"));
            }

            // High-rate LPC quantizer
            e_lpc_lsp_lsf_conversion(lsp, &mut lsf, M);

            // check resonance for pitch clipping algorithm
            gp_clip_test_lsf(&lsf, &mut st.clip_var, M);

            if sub(core, TCX_10_CORE) == 0 {
                e_lpc_lsp_lsf_conversion(lspmid, &mut lsfmid, M);
            }

            // LPC quantizer
            qlpc_avq(
                &lsf,
                &lsfmid,
                lsf_q,
                &mut lsfmid_q,
                param_lpc,
                &mut nb_indices,
                nbits_lpc.counts(),
                core,
                sr_core,
            )?;

            e_lpc_lsf_lsp_conversion(lsf_q, lsp_q, M);

            if sub(core, TCX_10_CORE) == 0 {
                e_lpc_lsf_lsp_conversion(&lsfmid_q, lspmid_q, M);
            }
        }
        1 => {
            // Low-rate LPC quantizer
            lsp2lsf(lsp, &mut lsf, M, i32::from(extract_l(sr_core)));

            gp_clip_test_lsf(&lsf, &mut st.clip_var, M);

            let mut force_sf: i16 = 0;
            // Force safety net when possible in case of transitions
            if st.tc_cnt >= 1
                || l_sub(st.last_core_brate, SID_2K40.into()) <= 0
                || st.next_force_safety_net == 1
            {
                force_sf = 1;
                st.next_force_safety_net = 0;
            }

            if sub(st.next_force_safety_net, 1) == 0 && sub(st.opt_rf_on, 1) == 0 {
                force_sf = 1;
                st.next_force_safety_net = 0;
            }

            // The memories and the state's own bin energies are taken out of `st` for the call and put
            // back after it, as the reference's pointers into `st` alias them.
            let mut fec_lsf = [0i16; M as usize];
            let (mut mem_ar, mut mem_ma) = (st.mem_ar, st.mem_ma);
            let (mut streaklimit, mut pstreaklen) = (st.streaklimit, st.pstreaklen);
            let bin_e = st.bin_e;
            let (bwidth, core_brate) = (st.bwidth, st.core_brate);
            let coder_type_for_lsf =
                if l_sub(sr_core, INT_FS_16K.into()) == 0 && sub(coder_type, UNVOICED) == 0 {
                    GENERIC
                } else {
                    coder_type
                };
            // the quantiser works on its own `MODE2_PARAMETERS` words of the (longer) output vectors
            let mut lpc_param = [0i16; MODE2_PARAMETERS];
            let mut bits_param = [0i16; MODE2_PARAMETERS];
            copy_prefix(&mut lpc_param, param_lpc);
            copy_prefix(&mut bits_param, bits_param_lpc);
            lsf_end_enc(
                st,
                &lsf,
                lsf_q,
                &mut LsfQuantizerMemory {
                    mem_ar: &mut mem_ar,
                    mem_ma: &mut mem_ma,
                    streaklimit: &mut streaklimit,
                    pstreaklen: &mut pstreaklen,
                },
                ENDLSF_NBITS,
                coder_type_for_lsf,
                bwidth,
                &bin_e,
                q_ener,
                sr_core,
                core_brate,
                force_sf,
                0,
                Some(Mode2Output {
                    lpc_param: &mut lpc_param,
                    no_indices: no_param_lpc,
                    bits_param_lpc: &mut bits_param,
                }),
                coder_type_for_lsf,
            );
            copy_prefix(param_lpc, &lpc_param);
            copy_prefix(bits_param_lpc, &bits_param);
            st.mem_ar = mem_ar;
            st.mem_ma = mem_ma;
            st.streaklimit = streaklimit;
            st.pstreaklen = pstreaklen;

            nb_indices = *no_param_lpc;

            fec_lsf_estim_enc(st, st.l_frame, &mut fec_lsf);

            // FEC - calculate LSF stability
            let stab = lsf_stab(lsf_q, &fec_lsf, 0, st.l_frame); // Q15

            if sub(stab, add(STAB_FAC_LIMIT_FX, 6553)) < 0 // 0.2 in Q15
            && (sub(coder_type, VOICED) == 0 || sub(coder_type, GENERIC) == 0)
            && sub(st.opt_rf_on, 1) == 0
            {
                st.next_force_safety_net = 1;
            }

            lsf2lsp(lsf_q, lsp_q, M, sr_core);

            nbits_lpc.counts()[0] = ENDLSF_NBITS;
        }
        _ => return Err(CodecError::Malformed("LPC quantizer not supported")),
    }
    if let Some(lspq_ind) = lspq_ind {
        e_lpc_lsf_lsp_conversion(lsf_q, lspq_ind, M);
    }

    st.seed_acelp = 0;
    // A SID frame leaves `no_param_lpc` unset in the reference (its CNG quantiser writes to the
    // bitstream list), which then reads past `param_lpc`; the callers never quantise one here.
    for i in (0..nb_indices).rev() {
        let parameter = param_lpc.get(i as usize).copied().unwrap_or(0);
        st.seed_acelp = extract_l(l_mac0(
            l_mac0(13849, shr(st.seed_acelp, 1), 31821),
            parameter,
            31821,
        ));
    }

    // Mid-frame LPC quantization
    if lpc_quantization != 0 && acelp_mid_lpc != 0 {
        if st.rate_switching_reset == 0 {
            lsp2lsf(lspmid, &mut lsfmid, M, i32::from(extract_l(sr_core)));

            let mut lsfmid_idx: i16 = 0;
            midlsf_enc(
                &lsfold_q,
                lsf_q,
                &lsfmid,
                &mut lsfmid_idx,
                M,
                &st.bin_e_old,
                q_ener,
                narrow_band,
                sr_core,
                coder_type,
            );
            // the reference then increments `nb_indices`, which nothing reads after this
            if let Some(slot) = param_lpc.get_mut(nb_indices as usize) {
                *slot = lsfmid_idx;
            }
            midlsf_dec(
                &lsfold_q,
                lsf_q,
                lsfmid_idx,
                &mut lsfmid_q,
                coder_type,
                None,
                0,
                1,
            );

            reorder_lsf(&mut lsfmid_q, LSF_GAP_MID_FX, M, sr_core);
            lsf2lsp(&lsfmid_q, lspmid_q, M, sr_core);
        } else {
            if let Some(slot) = param_lpc.get_mut(nb_indices as usize) {
                *slot = 0;
            }
        }
    }
    Ok(())
}

const MIN_LOG_FX: i32 = 0;
/// -60.0 in Q8.
const MIN_LOG_VAL_FX: i16 = -15360;

/// `Unified_weighting_fx`: the weights `w` (Q8, `order` of them) of the LSF vector `lsf`
/// (x2.56) from the FFT bin energies `bin_ener_128` (Q `q_ener`, 128 bins of the second FFT
/// set), combining a spectral-envelope weight with the inverse harmonic mean weight through a
/// fitted model. `narrow_band` and `unvoiced` are flags, `sr_core` the core sampling rate.
///
/// A bin index past the 128 bins (an LSF at exactly 6400 Hz, which the quantiser never produces)
/// reads as 0 where the reference reads the next array element.
pub fn unified_weighting(
    bin_ener_128: &[i32],
    q_ener: i16,
    lsf: &[i16],
    w: &mut [i16],
    narrow_band: i16,
    unvoiced: i16,
    sr_core: i32,
    order: i16,
) {
    let mut bin_ener_160 = [0i32; 160];

    // Config. weighting
    let (ptr_lsf_fit_model, nf, last_bin, use_160): (&[[i16; 16]; 4], i16, i16, bool) =
        if narrow_band != 0 {
            (&LSF_UNIFIED_FIT_MODEL_NB, 16384, 127, false)
        } else if l_sub(sr_core, 12800) == 0 {
            (&LSF_UNIFIED_FIT_MODEL_WB, 16384, 127, false)
        } else {
            // Fill the missing part (128~159) of the bin energy
            let half = L_FFT as usize / 2;
            bin_ener_160[..half].copy_from_slice(&bin_ener_128[..half]);

            // Find average bin energy (32 Energy)
            let mut l_tmp = l_deposit_l(0);
            for &bin in &bin_ener_160[95..127] {
                l_tmp = l_add(l_tmp, bin);
            }
            l_tmp = l_shr(l_tmp, 5);
            for bin in &mut bin_ener_160[127..160] {
                *bin = l_tmp;
            }
            (&LSF_UNIFIED_FIT_MODEL_WBHB, 20480, 159, true)
        };
    let bin_ener_fx: &[i32] = if use_160 { &bin_ener_160 } else { bin_ener_128 };
    let bin = |index: i32| -> i32 {
        usize::try_from(index)
            .ok()
            .and_then(|index| bin_ener_fx.get(index))
            .copied()
            .unwrap_or(0)
    };

    // 1) FFT weights
    let freq_w_table: &[i32; 160] = if unvoiced != 0 {
        &FREQ_WEIGHT_UV_FX
    } else {
        &FREQ_WEIGHT_COM_FX
    };

    let mut w_fft_fx = [0i16; M as usize];
    let mut norm_lsf_fx = [0i16; M as usize];

    // Use Envelope
    let mut min_fx = i16::MAX;
    for i in 0..M as usize {
        norm_lsf_fx[i] = mult_r(lsf[i], 256);
        let norm = i32::from(norm_lsf_fx[i]);

        let mut l_tmp = if norm_lsf_fx[i] == 0 {
            l_add(bin(1), 0)
        } else if norm_lsf_fx[i] == last_bin {
            l_add(bin(i32::from(last_bin) - 1), 0)
        } else {
            let l_tmp = bin(norm).max(bin(norm - 1)); // Q_ener
            bin(norm + 1).max(l_tmp) // Q_ener
        };

        if l_sub(l_tmp, MIN_LOG_FX) <= 0 {
            w_fft_fx[i] = MIN_LOG_VAL_FX; // Q8
        } else {
            let mut exp = norm_l(l_tmp);
            let frac = if l_tmp == 0 {
                0
            } else {
                log2_norm_lc(l_shl(l_tmp, exp))
            };
            exp = sub(sub(30, exp), q_ener);
            l_tmp = mpy_32_16(exp, frac, 24660); // Q14, 10*log10(2) in Q13
            w_fft_fx[i] = round_word(l_shl(l_tmp, 10)); // Q8
        }

        if sub(w_fft_fx[i], min_fx) < 0 {
            min_fx = w_fft_fx[i];
        }
    }

    for i in 0..M as usize {
        if sub(w_fft_fx[i], min_fx) == 0 {
            w_fft_fx[i] = 2048; // 2.0 in Q10
        } else {
            let mut l_tmp = l_shl(l_deposit_l(sub(w_fft_fx[i], min_fx)), 13); // Q21
            let mut exp = norm_l(l_tmp);
            let frac = round_word(l_shl(l_tmp, exp));
            exp = sub(add(exp, 21), 30);
            let tmp_fx = div_s(16384, frac);
            l_tmp = isqrt_lc(l_deposit_h(tmp_fx), &mut exp); // Q(31-exp)
            w_fft_fx[i] = round_word(l_shl(l_tmp, sub(exp, 5))); // Q10
            w_fft_fx[i] = add(w_fft_fx[i], 2048); // Q10; 2.0 in Q10
        }
        let freq_weight = freq_w_table
            .get(usize::try_from(norm_lsf_fx[i]).unwrap_or(0))
            .copied()
            .unwrap_or(0);
        w_fft_fx[i] = round_word(mult_32_16(freq_weight, w_fft_fx[i])); // Q10
    }

    // 2) IHM weights
    for i in 0..usize::try_from(order).unwrap_or(0) {
        let mut tmp1_fx = lsf[i];
        if i > 0 {
            tmp1_fx = sub(tmp1_fx, lsf[i - 1]);
        }

        let mut tmp2_fx = nf;
        if sub(i as i16, order - 1) != 0 {
            tmp2_fx = lsf[i + 1];
        }
        tmp2_fx = sub(tmp2_fx, lsf[i]);

        let mut s1: i16 = 15;
        let mut s2: i16 = 15;
        if tmp1_fx == 0 {
            tmp1_fx = 8;
        }
        tmp1_fx = inv16(tmp1_fx, &mut s1);
        if tmp2_fx == 0 {
            tmp2_fx = 8;
        }
        tmp2_fx = inv16(tmp2_fx, &mut s2);
        let first = tmp1_fx;
        s1 = basop_util_add_mant_exp(first, s1, tmp2_fx, s2, &mut tmp1_fx); // x * 2.56 / pow(2.0, 15 + |s1|)
        let mut tmp_fx = mult_r(nf, 10430);
        s2 = norm_s(tmp_fx);
        tmp_fx = shl(tmp_fx, s2);
        s1 = sub(s1, s2);

        tmp1_fx = mult_r(tmp1_fx, tmp_fx); // |s1|
        s1 = abs_s(s1);

        // 3) Fitting model combining the two weights
        let mut l_tmp = l_add(i32::from(ptr_lsf_fit_model[0][i]), 0); // Q10
        l_tmp = l_add(
            l_tmp,
            l_shl(l_mult0(ptr_lsf_fit_model[1][i], tmp1_fx), sub(-5, s1)),
        ); // Q10
        l_tmp = l_add(
            l_tmp,
            l_shl(
                l_mult0(mult_r(tmp1_fx, tmp1_fx), ptr_lsf_fit_model[2][i]),
                sub(7, shl(s1, 1)),
            ),
        );
        l_tmp = l_add(
            l_tmp,
            l_shl(l_mult0(w_fft_fx[i], ptr_lsf_fit_model[3][i]), -12),
        ); // Q10

        let inverse = INVINTTABLE.get(i + 1).copied().unwrap_or(0);
        if l_sub(l_shl(l_tmp, 5), i32::from(inverse)) < 0 {
            w[i] = shr(inverse, 7);
        } else if norm_l(l_tmp) < 14 {
            w[i] = i16::MAX;
        } else {
            w[i] = extract_l(l_shr(l_tmp, 2));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ramp_lsf() -> [i16; 16] {
        let mut lsf = [0i16; 16];
        for (i, value) in lsf.iter_mut().enumerate() {
            *value = 900 * (i as i16 + 1);
        }
        lsf
    }

    #[test]
    fn weights_are_positive_for_a_flat_spectrum() {
        let bins = [1 << 20; 128];
        for (narrow_band, sr_core) in [(1, 12800), (0, 12800), (0, 16000)] {
            let mut w = [0i16; 16];
            unified_weighting(&bins, 8, &ramp_lsf(), &mut w, narrow_band, 0, sr_core, 16);
            assert!(
                w.iter().all(|&weight| weight > 0),
                "{narrow_band} {sr_core}: {w:?}"
            );
        }
    }

    #[test]
    fn the_unvoiced_table_changes_the_weights() {
        let bins: Vec<i32> = (0..128).map(|i| 1000 + 5000 * i).collect();
        let (mut voiced, mut unvoiced) = ([0i16; 16], [0i16; 16]);
        unified_weighting(&bins, 8, &ramp_lsf(), &mut voiced, 0, 0, 12800, 16);
        unified_weighting(&bins, 8, &ramp_lsf(), &mut unvoiced, 0, 1, 12800, 16);
        assert_ne!(voiced, unvoiced);
    }

    #[test]
    fn an_lsf_past_the_last_bin_does_not_panic() {
        let bins = [5000; 128];
        let mut lsf = ramp_lsf();
        lsf[15] = 16384;
        let mut w = [0i16; 16];
        unified_weighting(&bins, 8, &lsf, &mut w, 0, 0, 12800, 16);
    }
}
