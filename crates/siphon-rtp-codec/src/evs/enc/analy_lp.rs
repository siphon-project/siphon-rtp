//! LP analysis of the AMR-WB IO encoder (TS 26.442 `lib_enc/analy_lp_fx.c`; AMR-WB TS 26.190
//! §5.2.1 to 5.2.4: windowing, autocorrelation, lag windowing, Levinson-Durbin, conversion to ISPs
//! and their interpolation).

#![allow(
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::mut_range_bound,
    clippy::needless_late_init
)] // the loops and initialisations mirror the reference's

use crate::evs::cnst::{INT_FS_FX, L_FRAME, L_LP, L_LP_16K, L_LP_AMR_WB, L_SUBFR, M};
use crate::evs::com::int_lsp::{int_lsp, int_lsp4};
use crate::evs::com::lag_wind::adapt_lag_wind;
use crate::evs::com::lpc_tools::{autocorr, e_lpc_a_lsf_isf_conversion, e_lpc_lev_dur};
use crate::evs::com::lsf_tools::{e_lpc_a_lsp_conversion, e_lpc_isf_isp_conversion};
use crate::evs::rom::{
    ASSYM_WINDOW_16K_FX, ASSYM_WINDOW_W16FX, HAMCOS_WINDOW, INTERPOL_ISP_AMR_WB_FX, STABLE_ISF_FX,
};
use crate::itu::basic_ops::{add, shl, shr, sub};
use crate::itu::oper_32b::{l_comp, l_extract};

/// `analy_lp_fx`: the LP analysis of one EVS frame (`l_frame` is `L_FRAME` or 16 kHz `L_FRAME16K`):
///
/// - autocorrelations (asymmetric window ending at the middle of the frame and at the end of the
///   look-ahead `l_look`) and lag windowing chosen from the open-loop pitch `top` / gain `tnc`,
/// - Levinson-Durbin to `a[0..=M]` with the residual energies per iteration in `eps_p_h` /
///   `eps_p_l` (`M + 1` each; the last one gives `ener`),
/// - conversion to LSPs `lsp_mid` (mid-frame) and `lsp_new`, interpolation of `lsp_old` against them
///   into the four (or five) subframe filters `a`, after which `lsp_old` takes `lsp_new`.
///
/// `speech[speech_at..]` is the current frame. `q_r[1 - i]` gets the scaling of the autocorrelations
/// of the first (`i = 0`, mid-frame) and second window.
#[allow(clippy::too_many_arguments)]
pub fn analy_lp(
    speech: &[i16],
    speech_at: usize,
    l_frame: i16,
    l_look: i16,
    ener: &mut i32,
    a: &mut [i16],
    eps_p_h: &mut [i16],
    eps_p_l: &mut [i16],
    lsp_new: &mut [i16],
    lsp_mid: &mut [i16],
    lsp_old: &mut [i16],
    top: &[i16],
    tnc: &[i16],
    core_sr: i32,
    q_new: i16,
    q_r: &mut [i16],
) {
    let mut r_h = [0i16; M as usize + 1]; // Autocorrelations of windowed speech MSB
    let mut r_l = [0i16; M as usize + 1]; // Autocorrelations of windowed speech LSB
    let mut l_eps_p = [0i32; M as usize + 1];

    let (wind_length, wind): (i16, &[i16]) = if sub(l_frame, L_FRAME) == 0 {
        (L_LP, &ASSYM_WINDOW_W16FX)
    } else {
        // L_frame == L_FRAME16k
        (L_LP_16K, &ASSYM_WINDOW_16K_FX)
    };

    let mut half_frame = shr(l_frame, 1);
    for i_subfr in 0..=1usize {
        // the window reaches back into the memory before the frame (a negative offset in the reference)
        let pt =
            (speech_at as isize + isize::from(sub(add(half_frame, l_look), wind_length))) as usize;
        half_frame = shl(half_frame, 1);

        // Autocorrelations
        autocorr(
            &speech[pt..],
            M,
            &mut r_h,
            &mut r_l,
            &mut q_r[1 - i_subfr],
            wind_length,
            wind,
            0,
            0,
        );

        // Lag windowing
        adapt_lag_wind(&mut r_h, &mut r_l, M, top[i_subfr], tnc[i_subfr], core_sr);

        // Levinson-Durbin
        e_lpc_lev_dur(&r_h, &r_l, a, Some(&mut l_eps_p), M, None);
        for i in 0..=M as usize {
            (eps_p_h[i], eps_p_l[i]) = l_extract(l_eps_p[i]);
        }

        // Q_r[... might not be needed from external...
        q_r[1 - i_subfr] = add(q_r[1 - i_subfr], shl(q_new, 1));

        // Conversion of A(z) to LSPs: the first window gives the mid-frame LSPs, the second the new
        if i_subfr == 0 {
            e_lpc_a_lsp_conversion(a, lsp_mid, lsp_old, M);
        } else {
            e_lpc_a_lsp_conversion(a, lsp_new, lsp_old, M);
        }
    }

    // LSP interpolation
    int_lsp4(l_frame, lsp_old, lsp_mid, lsp_new, a, M, 0);
    lsp_old[..M as usize].copy_from_slice(&lsp_new[..M as usize]);

    *ener = l_comp(eps_p_h[M as usize], eps_p_l[M as usize]);
}

/// `analy_lp_AMR_WB_fx`: the LP analysis of one AMR-WB IO frame.
///
/// - autocorrelations (Hamming-cosine window over the `L_LP_AMR_WB` samples ending at the end of
///   the look-ahead) and lag windowing chosen from the open-loop pitch `top` / gain `tnc`,
/// - Levinson-Durbin to `a[0..=M]` with the residual energies per iteration in `eps_p_h` /
///   `eps_p_l` (`M + 1` each) and the last of them as `ener`,
/// - conversion to ISFs `isf_new` and ISPs `isp_new`,
/// - interpolation of the ISPs against `isp_old` into the four subframe filters `a`
///   (`4 * (M + 1)` Q12 coefficients), after which `isp_old` takes `isp_new`.
///
/// `speech[speech_at..]` is the current frame; the window starts `L_SUBFR` samples before it (the
/// reference reads `speech - L_SUBFR`). `q_r[0]` gets the scaling of the autocorrelations.
#[allow(clippy::too_many_arguments)]
pub fn analy_lp_amr_wb(
    speech: &[i16],
    speech_at: usize,
    ener: &mut i32,
    a: &mut [i16],
    eps_p_h: &mut [i16],
    eps_p_l: &mut [i16],
    isp_new: &mut [i16],
    isp_old: &mut [i16],
    isf_new: &mut [i16],
    top: i16,
    tnc: i16,
    q_new: i16,
    q_r: &mut [i16],
) {
    let mut r_h = [0i16; M as usize + 1]; // Autocorrelations of windowed speech MSB
    let mut r_l = [0i16; M as usize + 1]; // Autocorrelations of windowed speech LSB
    let mut l_eps_p = [0i32; M as usize + 1];

    // Initialization
    let wind_length = L_LP_AMR_WB;
    let wind = &HAMCOS_WINDOW;

    // Autocorrelations
    autocorr(
        &speech[speech_at - L_SUBFR as usize..],
        M,
        &mut r_h,
        &mut r_l,
        &mut q_r[0],
        wind_length,
        wind,
        0,
        0,
    );

    // Lag windowing
    adapt_lag_wind(&mut r_h, &mut r_l, M, top, tnc, i32::from(INT_FS_FX));

    // Levinson-Durbin
    e_lpc_lev_dur(&r_h, &r_l, a, Some(&mut l_eps_p), M, None);
    for i in 0..=M as usize {
        (eps_p_h[i], eps_p_l[i]) = l_extract(l_eps_p[i]);
    }
    // Q_r[... might not be needed from external...
    q_r[0] = add(q_r[0], shl(q_new, 1));

    e_lpc_a_lsf_isf_conversion(a, isf_new, &STABLE_ISF_FX, M, 0);
    e_lpc_isf_isp_conversion(isf_new, isp_new, M);

    // ISP interpolation
    int_lsp(L_FRAME, isp_old, isp_new, a, M, &INTERPOL_ISP_AMR_WB_FX, 1);

    *ener = l_comp(eps_p_h[M as usize], eps_p_l[M as usize]);

    // updates
    isp_old[..M as usize].copy_from_slice(&isp_new[..M as usize]);
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A frame of a decaying resonance: 64 samples of history, the 256 of the frame and the 64 of
    /// look-ahead the window reaches.
    fn resonant_speech() -> Vec<i16> {
        let mut speech = vec![0i16; 64 + 256 + 64];
        let (mut y1, mut y2) = (0i32, 0i32);
        for (n, sample) in speech.iter_mut().enumerate() {
            let excitation = if n % 40 == 0 { 6000 } else { 0 };
            let y = excitation + ((y1 * 3) >> 1) - ((y2 * 3) >> 2) + ((n as i32 * 7919) % 41 - 20);
            y2 = y1;
            y1 = y.clamp(-16000, 16000);
            *sample = y1 as i16;
        }
        speech
    }

    #[test]
    fn a_resonant_frame_gives_a_stable_filter_with_ascending_isps() {
        let speech = resonant_speech();
        let mut ener = 0;
        let mut a = [0i16; 4 * (M as usize + 1)];
        let (mut eps_h, mut eps_l) = ([0i16; 17], [0i16; 17]);
        let (mut isp_new, mut isf_new) = ([0i16; 16], [0i16; 16]);
        let mut isp_old = [0i16; 16];
        let mut q_r = [0i16; 2];
        analy_lp_amr_wb(
            &speech,
            64,
            &mut ener,
            &mut a,
            &mut eps_h,
            &mut eps_l,
            &mut isp_new,
            &mut isp_old,
            &mut isf_new,
            100,
            20000,
            0,
            &mut q_r,
        );
        assert!(ener > 0);
        assert_eq!(isp_old, isp_new, "the ISPs are kept for the next frame");
        // ISFs ascend (the last one is the reflection coefficient, so it is left out)
        assert!(
            isf_new[..15].windows(2).all(|pair| pair[0] < pair[1]),
            "{isf_new:?}"
        );
        // the ISPs are cosines of them, so they descend
        assert!(
            isp_new[..15].windows(2).all(|pair| pair[0] > pair[1]),
            "{isp_new:?}"
        );
        // every subframe filter is scaled adaptively: a[0] carries the format, a power of two
        for subframe in 0..4 {
            assert!(
                (a[subframe * 17] as u16).is_power_of_two(),
                "subframe {subframe}: {}",
                a[subframe * 17]
            );
        }
        // the energy shrinks with each order of the recursion
        let energies: Vec<i32> = (0..17).map(|i| l_comp(eps_h[i], eps_l[i])).collect();
        assert!(energies.windows(2).all(|pair| pair[1] <= pair[0]));
    }

    #[test]
    fn an_evs_frame_gives_ascending_lsps_and_rolls_the_old_ones() {
        let mut speech = resonant_speech();
        speech.extend_from_slice(&resonant_speech());
        let mut ener = 0;
        let mut a = [0i16; 4 * (M as usize + 1)];
        let (mut eps_h, mut eps_l) = ([0i16; 17], [0i16; 17]);
        let (mut lsp_new, mut lsp_mid, mut lsp_old) = ([0i16; 16], [0i16; 16], [0i16; 16]);
        let mut q_r = [0i16; 2];
        analy_lp(
            &speech,
            128,
            256,
            80,
            &mut ener,
            &mut a,
            &mut eps_h,
            &mut eps_l,
            &mut lsp_new,
            &mut lsp_mid,
            &mut lsp_old,
            &[100, 100],
            &[20000, 20000],
            12800,
            0,
            &mut q_r,
        );
        assert!(
            lsp_new.windows(2).all(|pair| pair[0] > pair[1]),
            "{lsp_new:?}"
        );
        assert_eq!(lsp_old, lsp_new);
        assert!(ener > 0);
        assert!(a[0] > 0);
    }
}
