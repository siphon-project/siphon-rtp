//! TS 26.442 `lib_enc/scale_enc_fx.c`: signal and memory rescaling of the encoder front end.

use crate::evs::cnst::{
    ACELP_LOOK_NS, DELAY_FIR_RESAMPL_NS, DELAY_SWB_TBE_16K_NS, E_MIN_FXQ15, L_EXC_MEM, L_FFT,
    L_FRAME, L_INP_MEM, L_INTERPOL, L_WSP_MEM, M, NB_BANDS, OPL_DECIM, PIT16K_MAX, QSCALE,
    UNVOICED,
};
use crate::evs::com::tools::{minimum, scale_sig, scale_sig32};
use crate::evs::macros::ns2sa;
use crate::itu::basic_ops::{
    abs_s, add, extract_h, l_abs, l_add, l_msu, l_mult, l_shl, l_shr, l_shr_r, norm_s, round_word,
    shl, shr, sub,
};

/// `Q_MAX`: the largest scaling `Preemph_scaled` allows (`cnst_fx.h`).
const Q_MAX: i16 = crate::evs::cnst::Q_MAX;

/// `Scale_wsp`: find the scaling factor of the weighted speech input `wsp[wsp_at..wsp_at +
/// len_p_look]`, scale it and the weighted speech memories, and copy the 12.8 kHz memory
/// `old_wsp12k8` in front of it (`wsp[-L_WSP_MEM..0]`, so `wsp_at >= L_WSP_MEM`).
pub fn scale_wsp(
    wsp: &mut [i16],
    wsp_at: usize,
    old_wsp_max: &mut i16,
    shift: &mut i16,
    q_exp: &mut i16,
    old_wsp_shift: &mut i16,
    old_wsp: &mut [i16],
    mem_decim2: &mut [i16],
    old_wsp12k8: &mut [i16],
    len_p_look: i16,
) {
    // find maximum value on wsp[] for 12 bits scaling
    let mut max: i16 = 0;
    for &sample in &wsp[wsp_at..wsp_at + len_p_look.max(0) as usize] {
        max = max.max(abs_s(sample));
    }
    let tmp = (*old_wsp_max).max(max);
    *old_wsp_max = max;

    *shift = sub(norm_s(tmp), 3);
    *shift = (*shift).min(0); // shift = 0..-3

    scale_sig(&mut wsp[wsp_at..], len_p_look, *shift);
    // scale old_wsp (warning: exp must be Q_new-Q_old)
    *q_exp = add(*q_exp, sub(*shift, *old_wsp_shift));
    *old_wsp_shift = *shift;
    scale_sig(old_wsp12k8, L_WSP_MEM, *q_exp); // Already scaled with premphasis
    scale_sig(old_wsp, (L_WSP_MEM - L_INTERPOL) / OPL_DECIM, *q_exp);
    scale_sig(mem_decim2, 3, *q_exp);

    // Now memory and wsp vector have the same scaling
    let memory = L_WSP_MEM as usize;
    wsp[wsp_at - memory..wsp_at].copy_from_slice(&old_wsp12k8[..memory]);
}

/// `Preemph_scaled`: find the scaled pre-emphasis vector `new_speech[0..lframe]` (in place) and
/// its scaling factor `q_new`. `q_max` holds the last `l_q_mem` limits, `search_scaling == 1`
/// enables the search of a proper scaling factor.
pub fn preemph_scaled(
    new_speech: &mut [i16],
    q_new: &mut i16,
    mem_preemph: &mut i16,
    q_max: &mut [i16],
    preemph_factor: i16,
    bits: i16,
    bit1: i16,
    l_q_mem: i16,
    lframe: i16,
    last_coder_type: i16,
    search_scaling: i16,
) {
    // Perform fixed preemphasis through 1 - g z^-1
    // Scale signal to get maximum of precision in filtering
    let q_val = shl(1, sub(15, bits));
    let mu = shr(preemph_factor, bits); // Q15 --> Q(15-bits)
    let lframe_samples = lframe.max(0) as usize;

    if sub(search_scaling, 1) == 0 {
        // get max of new preemphased samples (L_FRAME+L_FILT)
        let mut l_tmp = l_mult(new_speech[0], q_val);
        l_tmp = l_msu(l_tmp, *mem_preemph, mu);
        let mut l_maxloc = l_abs(l_tmp);

        for i in 1..lframe_samples {
            // Equivalent to tmp = max((abs(x[i] - mu*x[i-1]),tmp)
            // finds the max of preemphasized signal
            l_tmp = l_mult(new_speech[i], q_val);
            l_tmp = l_msu(l_tmp, new_speech[i - 1], mu);
            l_tmp = l_abs(l_tmp);
            l_maxloc = l_maxloc.max(l_tmp);
        }

        // get scaling factor for new and previous samples
        // limit scaling to Q_MAX to keep dynamic for ringing in low signal
        // limit scaling to Q_MAX also to avoid a[0]<1 in syn_filt_32
        let tmp_fixed = extract_h(l_maxloc).max(1);

        // output on 14 bits: needed unless the resampling itself removes 1 bit
        let mut shift = sub(norm_s(tmp_fixed), add(bits, bit1));
        shift = shift.max(0);
        shift = shift.min(Q_MAX);

        let mut q_min = 0;
        minimum(q_max, l_q_mem, &mut q_min);
        *q_new = shift.min(q_min);

        if tmp_fixed == 0 && sub(last_coder_type, UNVOICED) != 0 {
            *q_new = (*q_new).min(1);
        }

        for i in (1..l_q_mem.max(1) as usize).rev() {
            q_max[i] = q_max[i - 1];
        }
        q_max[0] = shift;
    }

    // preemphasis with scaling (L_FRAME+L_FILT)
    // now do the actual preemphasis, since we have the proper scaling factor.
    // Done backwards to save storage space
    let tmp_fixed = new_speech[lframe_samples - 1];

    for i in (1..lframe_samples).rev() {
        let mut l_tmp = l_mult(new_speech[i], q_val);
        l_tmp = l_msu(l_tmp, new_speech[i - 1], mu);
        l_tmp = l_shl(l_tmp, *q_new);
        new_speech[i] = round_word(l_tmp);
    }

    let mut l_tmp = l_mult(new_speech[0], q_val);
    l_tmp = l_msu(l_tmp, *mem_preemph, mu);
    l_tmp = l_shl(l_tmp, *q_new);
    new_speech[0] = round_word(l_tmp);

    *mem_preemph = tmp_fixed;
}

/// `Scale_mem_pre_proc`: rescale the memories of the pre-processing (`old_speech` when present,
/// `mem_wsp` and, per `ini_frame`, the noise estimation spectra) by `q_exp`. Returns the minimum
/// energy in the new scaling.
pub fn scale_mem_pre_proc(
    ini_frame: i16,
    q_exp: i16,
    q_new: &mut i16,
    old_speech: Option<&mut [i16]>,
    mem_wsp: &mut i16,
    enr_o: &mut [i32],
    bckr: &mut [i32],
    ave_enr: &mut [i32],
    ave_enr2: &mut [i32],
    st_fr_bands1: &mut [i32],
    st_fr_bands2: &mut [i32],
    st_bin_e_old: &mut [i32],
) -> i32 {
    let e_min_scaled = l_shr_r(
        l_add(
            l_shr(i32::from(E_MIN_FXQ15), sub(14, add(*q_new, QSCALE))),
            1,
        ),
        1,
    );

    // scale previous samples and memory (Q_exp - Q_new - Q_old)
    if q_exp != 0 {
        if let Some(old_speech) = old_speech {
            scale_sig(old_speech, L_INP_MEM, q_exp);
        }
        scale_sig(std::slice::from_mut(mem_wsp), 1, q_exp);
        if ini_frame == 0 {
            // Scaling noise vectors if frame ==1
            scale_sig32(enr_o, NB_BANDS, *q_new);
            scale_sig32(bckr, NB_BANDS, *q_new);
            scale_sig32(ave_enr, NB_BANDS, *q_new);
            scale_sig32(ave_enr2, NB_BANDS, *q_new);
            scale_sig32(st_fr_bands1, NB_BANDS, *q_new);
            scale_sig32(st_fr_bands2, NB_BANDS, *q_new);
            scale_sig32(st_bin_e_old, L_FFT / 2, *q_new);
        } else {
            // Do scaling and valide minimum energy value
            for i in 0..NB_BANDS as usize {
                enr_o[i] = l_shl(enr_o[i], q_exp).max(e_min_scaled);
                bckr[i] = l_shl(bckr[i], q_exp).max(e_min_scaled);
                ave_enr[i] = l_shl(ave_enr[i], q_exp).max(e_min_scaled);
                ave_enr2[i] = l_shl(ave_enr2[i], q_exp).max(e_min_scaled);
                st_fr_bands1[i] = l_shl(st_fr_bands1[i], q_exp).max(e_min_scaled);
                st_fr_bands2[i] = l_shl(st_fr_bands2[i], q_exp).max(e_min_scaled);
            }
        }
    }
    e_min_scaled
}

/// `Scale_mem_enc`: rescale the encoder's speech, excitation and synthesis memories by `q_exp`.
pub fn scale_mem_enc(
    q_exp: i16,
    old_speech16k: &mut [i16],
    old_exc: &mut [i16],
    old_bwe_exc: &mut [i16],
    mem_w0: &mut i16,
    mem_syn: &mut [i16],
    mem_syn2: &mut [i16],
    mem_deemp_pre_q: &mut i16,
    last_exc_dct_in: &mut [i16],
    old_input_lp: &mut [i16],
) {
    // scale previous samples and memory (Q_exp - Q_new - Q_old)
    if q_exp != 0 {
        scale_sig(old_speech16k, L_INP_MEM, q_exp);
        scale_sig(std::slice::from_mut(mem_w0), 1, q_exp);
        // Scaling excitation
        scale_sig(old_exc, L_EXC_MEM, q_exp);
        scale_sig(old_bwe_exc, PIT16K_MAX * 2, q_exp);
        scale_sig(mem_syn, M, q_exp);
        scale_sig(mem_syn2, M, q_exp);
        scale_sig(last_exc_dct_in, L_FRAME, q_exp);
        scale_sig(std::slice::from_mut(mem_deemp_pre_q), 1, q_exp);
        scale_sig(
            old_input_lp,
            ns2sa(
                16000,
                ACELP_LOOK_NS + DELAY_SWB_TBE_16K_NS + DELAY_FIR_RESAMPL_NS,
            ),
            q_exp,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preemph_scaled_without_search_applies_the_given_scaling() {
        let mut speech = [100i16, 200, 300, 400];
        let mut q_new = 1;
        let mut mem = 50;
        let mut q_max = [3i16; 5];
        preemph_scaled(
            &mut speech,
            &mut q_new,
            &mut mem,
            &mut q_max,
            22282,
            0,
            1,
            5,
            4,
            0,
            0,
        );
        assert_eq!(q_max, [3; 5], "no search: the limits stay");
        assert_eq!(mem, 400, "the last input sample is the next memory");
        // x[i] - 0.68 * x[i-1], doubled by Q_new = 1; QVal = shl(1, 15) saturates to 32767
        assert_eq!(
            speech[1],
            round_word(l_shl(l_msu(l_mult(200, 32767), 100, 22282), 1))
        );
    }

    #[test]
    fn preemph_scaled_search_shifts_the_limit_history() {
        let mut speech = [10i16; 8];
        let mut q_new = 0;
        let mut mem = 0;
        let mut q_max = [12, 11, 10, 9, 8];
        preemph_scaled(
            &mut speech,
            &mut q_new,
            &mut mem,
            &mut q_max,
            22282,
            0,
            1,
            5,
            8,
            0,
            1,
        );
        assert_eq!(&q_max[1..], &[12, 11, 10, 9]);
        assert!(q_max[0] <= 12 && q_new <= 8);
    }

    #[test]
    fn scale_wsp_scales_the_signal_and_prepends_the_memory() {
        let wsp_at = L_WSP_MEM as usize;
        let mut wsp = vec![0i16; wsp_at + 16];
        wsp[wsp_at..].fill(2000);
        let mut old_wsp_max = 0;
        let (mut shift, mut q_exp, mut old_shift) = (0, 0, 0);
        let mut old_wsp = [0i16; ((L_WSP_MEM - L_INTERPOL) / OPL_DECIM) as usize];
        let mut mem_decim2 = [0i16; 3];
        let mut old_wsp12k8 = [7i16; L_WSP_MEM as usize];
        scale_wsp(
            &mut wsp,
            wsp_at,
            &mut old_wsp_max,
            &mut shift,
            &mut q_exp,
            &mut old_shift,
            &mut old_wsp,
            &mut mem_decim2,
            &mut old_wsp12k8,
            16,
        );
        assert_eq!(old_wsp_max, 2000);
        assert_eq!(shift, 0.min(sub(norm_s(2000), 3)));
        assert_eq!(&wsp[..wsp_at], &old_wsp12k8[..]);
    }

    #[test]
    fn scale_mem_pre_proc_leaves_everything_when_the_exponent_is_zero() {
        let mut q_new = 3;
        let mut mem_wsp = 5;
        let mut bands = [[9i32; 20]; 6];
        let mut bins = [9i32; 128];
        let [a, b, c, d, e, f] = &mut bands;
        let e_min = scale_mem_pre_proc(
            0,
            0,
            &mut q_new,
            None,
            &mut mem_wsp,
            a,
            b,
            c,
            d,
            e,
            f,
            &mut bins,
        );
        assert_eq!(mem_wsp, 5);
        assert_eq!(bands, [[9; 20]; 6]);
        assert_eq!(
            e_min,
            l_shr_r(
                l_add(l_shr(i32::from(E_MIN_FXQ15), sub(14, add(3, QSCALE))), 1),
                1
            )
        );
    }

    #[test]
    fn scale_mem_pre_proc_keeps_the_energy_floor_after_the_first_frame() {
        let mut q_new = 3;
        let mut mem_wsp = 5;
        let mut bands = [[1i32; 20]; 6];
        let mut bins = [1i32; 128];
        let [a, b, c, d, e, f] = &mut bands;
        let e_min = scale_mem_pre_proc(
            1,
            1,
            &mut q_new,
            None,
            &mut mem_wsp,
            a,
            b,
            c,
            d,
            e,
            f,
            &mut bins,
        );
        assert_eq!(mem_wsp, 10);
        assert!(bands.iter().flatten().all(|&value| value == e_min.max(2)));
        assert_eq!(
            bins, [1; 128],
            "the bin energies are only scaled in the first frame"
        );
    }
}
