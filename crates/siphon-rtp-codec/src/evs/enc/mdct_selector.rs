//! TS 26.442 `lib_enc/mdct_selector.c`: the MODE1 / MODE2 selection between TCX and the HQ core
//! from the tonality, sparseness and energy of the frame.
//!
//! `Overflow` and `Carry`: nothing here reads them.

use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{FB, HQ_CORE, L_FFT, MODE1, MODE2, NB, SWB, TCX_20_CORE, WB};
use crate::evs::com::log2::log2_norm_lc;
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{
    add, div_s, l_add, l_deposit_l, l_shl, l_shr, mult, mult_r, norm_l, norm_s, round_word, shl,
    shr, sub,
};
use crate::itu::oper_32b::mpy_32_16;

/// Significant spectral line threshold above Etot (dB): `2.85f*LOG_10` in Q7.
const MDCT_SW_SIG_LINE_THR: i16 = 840;
/// Significant peak threshold below Etot (dB): 36.0 in Q8.
const MDCT_SW_SIG_PEAK_THR: i16 = 9216;
/// Max. ratio of significant spectral lines for the spectrum to be considered sparse: 0.25 in
/// Q15.
const MDCT_SW_HI_SPARSE_THR: i16 = 8192;
/// Hi band low energy threshold (dB): 7.5 in Q8 (kept as the reference names it).
const MDCT_SW_HI_ENER_LO_THR: i16 = 1920;
/// `0.25f*0.8f` in Q15.
const MDCT_SW_SPARSE_THR: i16 = 6554;
/// Voicing threshold of MODE1: 0.9 in Q15.
const MDCT_SW_1_VOICING_THR: i16 = 29491;
/// `0.9f*0.8f` in Q15.
const MDCT_SW_1_VOICING_THR2: i16 = 23593;
/// Hi band high energy threshold of MODE1 (dB): 12.5 in Q8.
const MDCT_SW_1_HI_ENER_LO_THR: i16 = 3200;
/// High signal level threshold above noise floor of MODE1 (dB): 28.0 in Q8.
const MDCT_SW_1_SIG_HI_LEVEL_THR: i16 = 7168;
/// Low signal level threshold above noise floor of MODE1 (dB): 22.5 in Q8.
const MDCT_SW_1_SIG_LO_LEVEL_THR: i16 = 5760;
/// Threshold on cor_map_sum to indicate strongly tonal signal, MODE1: 80.0 in Q8.
const MDCT_SW_1_COR_THR: i16 = 20480;
/// `80.0f*0.8f` in Q8.
const MDCT_SW_1_COR_THR2: i16 = 16384;
/// Threshold on spectrum sparseness, MODE1: 0.65 in Q15.
const MDCT_SW_1_SPARSENESS_THR: i16 = 21299;
/// `0.65f*0.8f` in Q15.
const MDCT_SW_1_SPARSENESS_THR2: i16 = 17039;

/// Voicing threshold of MODE2: 0.6 in Q15.
const MDCT_SW_2_VOICING_THR: i16 = 19661;
/// `0.6f*0.8f` in Q15.
const MDCT_SW_2_VOICING_THR2: i16 = 15729;
/// Hi band low energy threshold of MODE2 (dB): 9.5 in Q8.
const MDCT_SW_2_HI_ENER_LO_THR: i16 = 2432;
/// High signal level threshold above noise floor of MODE2 (dB): 19.0 in Q8.
const MDCT_SW_2_SIG_HI_LEVEL_THR: i16 = 4864;
/// Low signal level threshold above noise floor of MODE2 (dB): 23.5 in Q8.
const MDCT_SW_2_SIG_LO_LEVEL_THR: i16 = 6016;
/// Threshold on cor_map_sum to indicate strongly tonal signal, MODE2: 62.5 in Q8.
const MDCT_SW_2_COR_THR: i16 = 16000;
/// `62.5f*0.8f` in Q8.
const MDCT_SW_2_COR_THR2: i16 = 12800;
/// Threshold on spectrum sparseness, MODE2: 0.4 in Q15.
const MDCT_SW_2_SPARSENESS_THR: i16 = 13107;
/// `0.4f*0.8f` in Q15.
const MDCT_SW_2_SPARSENESS_THR2: i16 = 10486;

/// `get_sparseness`: the sparseness measure (Q15) of the per-bin energies `bin_e` (dB, Q7) over
/// `n` bins: the share of bins that are not local peaks above the threshold `thr` (Q8).
fn get_sparseness(bin_e: &[i16], n: i16, thr: i16) -> i16 {
    // Convert to 10*log() domain from 10*log10() domain, and also to Q7
    let mut thr = add(thr, mult(thr, 4958));

    // Set an absolute minimum for close to silent signals
    thr = thr.max(384); // 3.0 in Q7

    let mut num_max: i16 = 0;

    let mut i: i16 = 1;
    while i < n - 1 {
        let iu = i as usize;
        if sub(bin_e[iu], bin_e[iu - 1].max(bin_e[iu + 1]).max(thr)) > 0 {
            num_max = add(num_max, 1);
        }
        i += 1;
    }

    let n = shr(sub(n, 2), 1);
    div_s(sub(n, num_max), n)
}

/// `get_mean_ener`: the mean energy in dB (Q8) of the `n` CLDFB energies `ener_buffer`
/// (exponent `ener_buffer_exp`).
fn get_mean_ener(ener_buffer: &[i32], ener_buffer_exp: i16, n: i16) -> i16 {
    let mut shift = sub(14, norm_s(n));
    if sub(shl(1, shift), n) < 0 {
        shift = add(shift, 1);
    }

    let mut l_tmp = l_deposit_l(0);
    for &value in &ener_buffer[..n.max(0) as usize] {
        l_tmp = l_add(l_tmp, l_shr(value, shift));
    }
    l_tmp = mult_32_16(l_tmp, div_s(1, n));

    // Log energy
    let mut exp_nrg = norm_l(l_tmp);
    let frac_nrg = log2_norm_lc(l_shl(l_tmp, exp_nrg));
    exp_nrg = sub(30, exp_nrg);
    exp_nrg = sub(add(exp_nrg, shift), sub(31, ener_buffer_exp));
    l_tmp = mpy_32_16(exp_nrg, frac_nrg, 9864); // log10(2) in Q15

    round_word(l_shl(l_tmp, 8))
}

/// `MDCT_selector`: select the core of the frame between TCX and the HQ core (`st.core`) from the
/// noise floor `sp_floor` (Q7), the total energy `etot` (Q8), the harmonicity `cor_map_sum` (Q8),
/// the voicing factors `voicing` (Q15) and the CLDFB energies `ener_buffer`; updates the
/// hysteresis memories `prev_hi_sparse` and `prev_hi_ener`.
pub fn mdct_selector(
    st: &mut EncoderState,
    sp_floor: i16,
    etot: i16,
    cor_map_sum: i16,
    voicing: &[i16],
    ener_buffer: &[i32],
    ener_buffer_exp: i16,
    vadflag: i16,
) {
    if st.mdct_sw_enable != MODE1 && st.mdct_sw_enable != MODE2 {
        return;
    }
    let sp_floor = shl(sp_floor, 1); // convert to Q8

    let (lob_cldfb, hib_cldfb, mut lob_fft, hib_fft): (i16, i16, i16, i16);
    if sub(st.bwidth, NB) == 0 {
        lob_cldfb = 3200 / 400;
        hib_cldfb = 4000 / 400;
        lob_fft = (L_FFT / 2) / 2; // 3.2 KHz
        hib_fft = (40 * (L_FFT / 2)) / 64; // 4.0 KHz
    } else if sub(st.bwidth, WB) == 0 {
        lob_cldfb = 4800 / 400;
        hib_cldfb = 8000 / 400;
        lob_fft = 3 * L_FFT / 2 / 4; // 4.8 KHz
        hib_fft = L_FFT / 2; // 6.4 KHz (should be 8 KHz)
    } else {
        lob_cldfb = 6400 / 400;
        hib_cldfb = if sub(st.bwidth, FB) == 0 {
            24000 / 400
        } else {
            16000 / 400
        };
        lob_fft = L_FFT / 2; // 6.4 KHz
        hib_fft = L_FFT / 2; // 6.4 KHz (should be 8 KHz)
    }

    // st->last_core_fx is reset to TCX_20_CORE in init_acelp() => fix it here
    let mut last_core = st.last_core;
    if sub(st.last_codec_mode, MODE1) == 0 && sub(last_core, TCX_20_CORE) == 0 {
        last_core = HQ_CORE;
    }

    // Voicing
    let frame_voicing = add(shr(voicing[0], 1), shr(voicing[1], 1));

    // Spectral sparseness
    let sparseness = get_sparseness(&st.lg_bin_e, lob_fft, sub(etot, MDCT_SW_SIG_PEAK_THR));

    // Hi band energy
    let hi_ener = get_mean_ener(
        &ener_buffer[lob_cldfb as usize..],
        ener_buffer_exp,
        sub(hib_cldfb, lob_cldfb),
    );

    // Hi band sparseness
    if sub(st.bwidth, SWB) >= 0 {
        // For SWB, assume hi band sparseness based on 4.8 KHz-6.4 KHz band
        lob_fft = 3 * L_FFT / 2 / 4; // 4.8 KHz
    }
    let mut peak_count: i16 = 0;
    let tmp = add(MDCT_SW_SIG_LINE_THR, shr(etot, 1)); // Q7
    let mut i = lob_fft;
    while i < hib_fft {
        if sub(st.lg_bin_e[i as usize], tmp) >= 0 {
            peak_count = add(peak_count, 1);
        }
        i += 1;
    }

    let mut hi_sparse: i16 = 0;
    if sub(
        peak_count,
        mult_r(sub(hib_fft, lob_fft), MDCT_SW_HI_SPARSE_THR),
    ) <= 0
    {
        hi_sparse = 1;
    }

    let mut sparse: i16 = 0;
    if sub(
        peak_count,
        mult_r(sub(hib_fft, lob_fft), MDCT_SW_SPARSE_THR),
    ) <= 0
    {
        sparse = 1;
    }

    // Hysteresis
    if st.prev_hi_sparse > 0
        && sparse > 0
        && sub(
            voicing[0].min(voicing[1]).min(voicing[2]),
            MDCT_SW_1_VOICING_THR,
        ) >= 0
    {
        hi_sparse = 1;
    }

    // Allowed switching point?
    let switching_point = (sub(last_core, HQ_CORE) != 0 && sub(last_core, TCX_20_CORE) != 0) // previous core was non-MDCT
        || (sub(st.prev_hi_ener, MDCT_SW_HI_ENER_LO_THR) <= 0
            || sub(hi_ener, MDCT_SW_HI_ENER_LO_THR) <= 0) // hi band is close to silent
        || (sub(last_core, HQ_CORE) == 0
            && (sub(st.mdct_sw_enable, MODE1) == 0
                || (hi_sparse > 0
                    && st.prev_hi_sparse >= 0
                    && sub(st.prev_hi_sparse, 1) <= 0))) // HQ_CORE and hi band became sparse
        || (sub(last_core, TCX_20_CORE) == 0 && (hi_sparse == 0 && st.prev_hi_sparse > 0)); // TCX and hi band became dense

    let (
        sig_lo_level_thr,
        sig_hi_level_thr,
        cor_thr,
        cor_thr2,
        voicing_thr,
        voicing_thr2,
        sparseness_thr,
        sparseness_thr2,
        hi_ener_lo_thr,
    ) = if sub(st.mdct_sw_enable, MODE1) == 0 {
        (
            MDCT_SW_1_SIG_LO_LEVEL_THR,
            MDCT_SW_1_SIG_HI_LEVEL_THR,
            MDCT_SW_1_COR_THR,
            MDCT_SW_1_COR_THR2,
            MDCT_SW_1_VOICING_THR,
            MDCT_SW_1_VOICING_THR2,
            MDCT_SW_1_SPARSENESS_THR,
            MDCT_SW_1_SPARSENESS_THR2,
            MDCT_SW_1_HI_ENER_LO_THR,
        )
    } else {
        // st->mdct_sw_enable == MODE2
        (
            MDCT_SW_2_SIG_LO_LEVEL_THR,
            MDCT_SW_2_SIG_HI_LEVEL_THR,
            MDCT_SW_2_COR_THR,
            MDCT_SW_2_COR_THR2,
            MDCT_SW_2_VOICING_THR,
            MDCT_SW_2_VOICING_THR2,
            MDCT_SW_2_SPARSENESS_THR,
            MDCT_SW_2_SPARSENESS_THR2,
            MDCT_SW_2_HI_ENER_LO_THR,
        )
    };

    let mut prefer_tcx = sub(sub(etot, sp_floor), sig_hi_level_thr) >= 0 // noise floor is low
        && (sub(cor_map_sum, cor_thr) >= 0
            || sub(frame_voicing, voicing_thr) >= 0
            || sub(sparseness, sparseness_thr) >= 0) // strong tonal components
        && (sub(hi_ener, hi_ener_lo_thr) <= 0 || hi_sparse > 0); // high freqs have low energy or are sparse

    let mut prefer_hq_core = sub(sub(etot, sp_floor), sig_lo_level_thr) < 0 // noise floor is very high
        || (sub(cor_map_sum, cor_thr2) < 0
            && sub(frame_voicing, voicing_thr2) < 0
            && sub(sparseness, sparseness_thr2) < 0) // too weak tonal components
        || (sub(st.mdct_sw_enable, MODE1) == 0
            && !prefer_tcx
            && sub(st.transient_detection.transient_detector.b_is_attack_present, 1) == 0);

    // Prefer HQ_CORE on transients
    if sub(st.mdct_sw_enable, MODE2) == 0
        && sub(
            st.transient_detection
                .transient_detector
                .b_is_attack_present,
            1,
        ) == 0
    {
        prefer_tcx = false;
        prefer_hq_core = true;
    }

    if switching_point && (prefer_tcx || prefer_hq_core) {
        if prefer_tcx {
            st.core = TCX_20_CORE;
        } else {
            // prefer_hq_core
            st.core = HQ_CORE;
        }
    } else if sub(last_core, HQ_CORE) == 0 || sub(last_core, TCX_20_CORE) == 0 {
        st.core = last_core;
    }

    // Prevent the usage of HQ_CORE on noisy-speech or inactive
    if sub(st.mdct_sw_enable, MODE2) == 0
        && sub(st.core, HQ_CORE) == 0
        && (sub(i16::from(st.flag_noisy_speech_snr), 1) == 0 || vadflag == 0)
    {
        st.core = TCX_20_CORE;
    }

    // Update memories
    st.prev_hi_sparse = add(st.prev_hi_sparse, hi_sparse);
    if hi_sparse <= 0 {
        st.prev_hi_sparse = hi_sparse;
    }
    st.prev_hi_sparse = st.prev_hi_sparse.min(2);
    st.prev_hi_ener = hi_ener;
}

/// `MDCT_selector_reset`: forget the high-energy and sparseness history.
pub fn mdct_selector_reset(st: &mut EncoderState) {
    st.prev_hi_ener = 0;
    st.prev_hi_sparse = -1;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resets_the_history() {
        let mut st = Box::new(EncoderState::zeroed());
        st.prev_hi_ener = 5;
        st.prev_hi_sparse = 5;
        mdct_selector_reset(&mut st);
        assert_eq!((st.prev_hi_ener, st.prev_hi_sparse), (0, -1));
    }

    #[test]
    fn a_frame_of_silence_keeps_the_last_mdct_core() {
        let mut st = Box::new(EncoderState::zeroed());
        st.mdct_sw_enable = MODE1;
        st.bwidth = SWB;
        st.last_core = HQ_CORE;
        st.core = 99;
        mdct_selector(&mut st, 0, 0, 0, &[0, 0, 0], &[0; 64], 0, 1);
        // The previous core is an MDCT core, the switching point is allowed (silent hi band) and
        // nothing is preferred strongly enough to flip it, but the hi band is close to silent:
        // prefer_hq_core (weak tonal components) wins and selects the HQ core.
        assert_eq!(st.core, HQ_CORE);
    }
}
