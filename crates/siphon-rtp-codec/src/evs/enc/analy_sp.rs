//! TS 26.442 `lib_enc/analy_sp.c`: spectral analysis of the 12.8 kHz input: the energy per
//! critical frequency band, the total energy and the per-bin spectra for both half-frames.

use crate::evs::cnst::{
    BIN, LG10, L_FFT, L_FRAME_12K8, L_SUBFR, NB_BANDS, NUM_STAGE_256, QSCALE, SIZE2_256, SIZE_256,
    VOIC_BAND_8K, VOIC_BINS,
};
use crate::evs::com::fft_rel::r_fft_fx_lc;
use crate::evs::com::log2::log2_norm_lc;
use crate::evs::com::tools::scale_sig;
use crate::evs::rom::{CRIT_BANDS, FFT_W128, SQRT_HAN_WINDOW};
use crate::itu::basic_ops::{
    add, div_s, extract_l, l_add, l_deposit_l, l_mac, l_msu, l_mult, l_shl, l_shr, l_sub, mult_r,
    negate, norm_l, norm_s, round_word, shl, sub,
};
use crate::itu::oper_32b::mpy_32;
use crate::itu::stl2009::mac_r;

/// Number of samples the FFT analysis reads before `speech_at` (`3 * (L_SUBFR / 2) - L_FFT / 2`
/// is negative: the window starts 32 samples before the frame).
const LOOK_BEHIND: usize = 32;
/// Number of samples it reads from `speech_at` on (the second window ends at `7 * 32 - 128 + 256`).
const LOOK_AHEAD: usize = 352;

/// `analy_sp`: spectral analysis of two windowed FFTs of the 12.8 kHz speech (`speech` from
/// `speech_at`, Q_new - preemph_bits; the analysis reads from 32 samples before it to 352 after).
///
/// Outputs: `fr_bands` the energy per critical band of both FFTs (`2 * NB_BANDS`, Q_new + QSCALE),
/// `lf_e` the per-bin energy of the first `VOIC_BINS` bins of each (`2 * VOIC_BINS`),
/// `etot` the total input energy (Q8), `scale_fac` the two FFT scale factors, `bin_e` the per-bin
/// energy spectra of both FFTs (`L_FFT`), `bin_e_old` the first half-frame's spectrum before the
/// last bin copy of the previous frame is lost, `ps` (optional) the per-bin energy of the
/// two-FFT average, `especdb` the per-bin log energy spectrum (Q7), `band_energies` the band
/// energies without the minimum noise floor (`2 * NB_BANDS`) and `fft_buff` the FFT
/// coefficients (`2 * L_FFT`).
///
/// A `speech` slice that does not hold the analysed samples leaves everything untouched: the
/// reference would read outside its buffer.
pub fn analy_sp(
    speech: &[i16],
    speech_at: usize,
    q_new: i16,
    fr_bands: &mut [i32],
    lf_e: &mut [i32],
    etot: &mut i16,
    min_band: i16,
    max_band: i16,
    e_min_scaled: i32,
    scale_fac: &mut [i16],
    bin_e: &mut [i32],
    bin_e_old: &mut [i32],
    ps: Option<&mut [i32]>,
    especdb: &mut [i16],
    band_energies: &mut [i32],
    fft_buff: &mut [i16],
) {
    if speech_at < LOOK_BEHIND || speech.len() < speech_at + LOOK_AHEAD {
        return;
    }
    let l_fft = L_FFT as usize;
    let half = l_fft / 2;
    let mut fft_temp = [0i16; L_FFT as usize];
    let mut l_etot = 0;

    // Compute spectrum, find energy per critical frequency band and total energy in dB
    for i_subfr in 0..=1usize {
        // pt = speech + 3*(L_SUBFR/2) - L_FFT/2, or speech + 7*(L_SUBFR/2) - L_FFT/2
        let mut start = speech_at + 3 * (L_SUBFR as usize / 2) - l_fft / 2;
        if i_subfr != 0 {
            start = speech_at + 7 * (L_SUBFR as usize / 2) - l_fft / 2;
        }
        let pt = &speech[start..start + l_fft];

        // Clear 1st value of 1st part, copy 1st value of 2nd part
        fft_temp[0] = 0;
        fft_temp[half] = pt[half];
        let mut max_val = fft_temp[0].max(fft_temp[half]);
        let mut min_val = fft_temp[0].min(fft_temp[half]);

        for i in 1..half {
            // 1st windowed part
            fft_temp[i] = mult_r(pt[i], SQRT_HAN_WINDOW[i]);
            if fft_temp[i] > 0 {
                max_val = max_val.max(fft_temp[i]);
            }
            if fft_temp[i] < 0 {
                min_val = min_val.min(fft_temp[i]);
            }

            // 2nd windowed part
            fft_temp[l_fft - i] = mult_r(pt[l_fft - i], SQRT_HAN_WINDOW[i]);
            if fft_temp[l_fft - i] > 0 {
                max_val = max_val.max(fft_temp[l_fft - i]);
            }
            if fft_temp[l_fft - i] < 0 {
                min_val = min_val.min(fft_temp[l_fft - i]);
            }
        }

        // Combine -Min_val and Max_val into one
        max_val = negate(min_val).max(max_val);

        scale_fac[i_subfr] = sub(norm_s(max_val), 1).min(6);
        let scale_fac2 = shl(scale_fac[i_subfr], 1);
        scale_sig(&mut fft_temp, L_FRAME_12K8, scale_fac[i_subfr]);

        let pt_fft = &mut fft_buff[i_subfr * l_fft..(i_subfr + 1) * l_fft];
        r_fft_fx_lc(
            &FFT_W128,
            SIZE_256,
            SIZE2_256,
            NUM_STAGE_256,
            &fft_temp,
            pt_fft,
            1,
        );

        // find energy per critical band
        find_enr(
            pt_fft,
            &mut fr_bands[i_subfr * NB_BANDS as usize..],
            &mut lf_e[i_subfr * VOIC_BINS as usize..],
            &mut l_etot,
            min_band,
            max_band,
            add(q_new, scale_fac2),
            e_min_scaled,
            &mut bin_e[i_subfr * half..],
            BIN,
            &mut band_energies[i_subfr * NB_BANDS as usize..],
        );
    }

    // Average total log energy over both half-frames
    let mut frac_etot = 0;
    let mut exp_etot = norm_l(l_etot);
    if l_etot != 0 {
        // Log2_norm_lc doesn't Support Input <= 0; deal with it here
        frac_etot = log2_norm_lc(l_shl(l_etot, exp_etot));
        exp_etot = sub(30, exp_etot);
    }
    exp_etot = sub(exp_etot, add(q_new, 1 + 3)); // remove scaling effect, 4 already removed
    let ltmp = mpy_32(exp_etot, frac_etot, LG10, 0);

    // Q8 Averaged the total energy over both half-frames in log10
    *etot = extract_l(l_shr(ltmp, 14 - 8));

    bin_e[half - 1] = bin_e[half - 2];
    bin_e[l_fft - 1] = bin_e[l_fft - 2];

    // Per-bin log-energy spectrum
    let exp2 = sub(31, add(q_new, QSCALE - 2));
    let l_tmp2 = l_mac(-56783, exp2, 28391);
    let mut ps = ps;
    for i in 0..half {
        bin_e_old[i] = bin_e[i];

        // tmp = (input[i] + input[i+Len]+0.001f)/2.0f
        let ltmp = l_add(l_shr(bin_e[i], 1), l_shr(bin_e[i + half], 1)).max(1);
        if let Some(ps) = ps.as_deref_mut() {
            ps[i] = ltmp;
        }

        // 10.0*log((float)tmp)
        // 10.0*Log(2)*Log2(L_tmp/2)
        // 6.93147*Log2(L_tmp/2)
        // 0.86643*(Log2(L_tmp)-1)*8
        // 0.86643*Log2(L_tmp)*8 - 6.93147
        // We'll put it in Q8
        let exp = norm_l(ltmp);
        let exp_frac = log2_norm_lc(l_shl(ltmp, exp));
        // -56783L is to substract 0.86643 in Q16
        // 28391 is 0.86643 in Q15
        // 1774 is (0.86643 in Q15) * 8 / 128 (/128 to go in Q7)
        especdb[i] = mac_r(l_shl(l_msu(l_tmp2, exp, 28391), 3 + 7), exp_frac, 887);
    }
}

/// `find_enr`: the input signal energy for each critical band and the first 74 low-frequency
/// bins, from one FFT (`data`: the real parts from index 1 up, the imaginary parts from the end
/// down). The energy is normalised by the number of frequency bins in a band.
///
/// `band` gets the per-band energy (Q_new + QSCALE, at least `e_min`), `band_energies` the same
/// without the floor, `pt_e` the per-bin energy of the low-frequency bins (Q_new + QSCALE - 2),
/// `bin_e` the per-bin energy of all bins, `l_etot` accumulates the total energy over the bands
/// `min_band..=max_band`.
fn find_enr(
    data: &[i16],
    band: &mut [i32],
    pt_e: &mut [i32],
    l_etot: &mut i32,
    min_band: i16,
    max_band: i16,
    q_new2: i16,
    e_min: i32,
    bin_e: &mut [i32],
    bin_freq_fx: i16,
    band_energies: &mut [i32],
) {
    let l_fft = L_FFT as usize;
    let mut ptr = 1usize; // first real
    let mut pti = l_fft - 1; // first imaginary

    // Scaling needed by band and ptE output
    // Wants all energies scaled by Q_new + QSCALE to maintain maximum precision on bckr noise in
    // clean speech. First shift left by Q_new + QSCALE than shift right by 2*Q_new-1
    // shift left (Q_new + QSCALE - (2*Q_new -1))
    // shift left (QSCALE - Q_new + 1) == shift left by (QSCALE+1) - Q_new
    let diff_scale_p1 = sub(QSCALE + 1 + 1, q_new2);
    let diff_scale_m2 = sub(QSCALE + 1 - 2, q_new2);

    let voic_band = VOIC_BAND_8K as usize;

    let mut etot: i32 = 0;
    let mut exp_etot: i16 = 0;

    // For low frequency bins, save per bin energy for the use in NS and find_tilt()
    let mut freq = bin_freq_fx;
    let mut bin = 0usize; // Bin_E - Bin_E at the start of the call
    let mut pt_e_index = 0usize;
    for (i, &crit_band) in CRIT_BANDS.iter().enumerate().take(voic_band) {
        let first_bin = bin;
        let mut ltmp1 = l_deposit_l(0);

        while freq <= crit_band {
            // *ptE = *ptR * *ptR + *ptI * *ptI   energy
            let mut ltmp = l_mult(data[pti], data[pti]);
            ltmp = l_mac(ltmp, data[ptr], data[ptr]);

            // *ptE *= 4.0 / (L_FFT*L_FFT)
            // normalization - corresponds to FFT normalization by 2/L_FFT
            // saturation seems to have no effect (tested by simulation)
            pt_e[pt_e_index] = l_shl(ltmp, diff_scale_m2); // scaled by Q_new + QSCALE - 2
            bin_e[bin] = pt_e[pt_e_index];
            bin += 1;
            ltmp1 = l_add(ltmp1, ltmp);

            pt_e_index += 1;
            ptr += 1;
            pti -= 1;
            freq = freq.wrapping_add(bin_freq_fx);
        }

        find_enr_band(
            i,
            ltmp1,
            (bin - first_bin) as i16,
            diff_scale_p1,
            min_band,
            max_band,
            e_min,
            band,
            band_energies,
            &mut etot,
            &mut exp_etot,
        );
    }

    if sub(bin_freq_fx, 50) == 0 {
        // Continue compute the E per critical band for high frequencies
        for (i, &crit_band) in CRIT_BANDS.iter().enumerate().skip(voic_band) {
            let first_bin = bin;
            let mut ltmp1 = l_deposit_l(0);

            while freq <= crit_band {
                // *ptE = *ptR * *ptR + *ptI * *ptI
                let mut ltmp = l_mult(data[pti], data[pti]);
                ltmp = l_mac(ltmp, data[ptr], data[ptr]);

                // *ptE *= 4.0 / (L_FFT*L_FFT)
                // normalization - corresponds to FFT normalization by 2/L_FFT
                bin_e[bin] = l_shl(ltmp, diff_scale_m2); // scaled by Q_new + QSCALE - 2
                bin += 1;
                ltmp1 = l_add(ltmp1, ltmp);

                ptr += 1;
                pti -= 1;
                freq = freq.wrapping_add(bin_freq_fx);
            }

            find_enr_band(
                i,
                ltmp1,
                (bin - first_bin) as i16,
                diff_scale_p1,
                min_band,
                max_band,
                e_min,
                band,
                band_energies,
                &mut etot,
                &mut exp_etot,
            );
        }
    }

    // Find the total energy over the input bandwidth
    etot = l_add(*l_etot, l_shl(etot, sub(exp_etot, 4)));

    *l_etot = etot;
}

/// `find_enr`, per critical band `i`: normalise the band's summed energy `ltmp1` by its number of
/// bins `cnt`, scale it into `band[i]` (and `band_energies[i]`, before the floor `e_min`), and,
/// inside `min_band..=max_band`, add it to the running total `etot` (exponent `exp_etot`).
fn find_enr_band(
    i: usize,
    ltmp1: i32,
    cnt: i16,
    diff_scale_p1: i16,
    min_band: i16,
    max_band: i16,
    e_min: i32,
    band: &mut [i32],
    band_energies: &mut [i32],
    etot: &mut i32,
    exp_etot: &mut i16,
) {
    let mut exp_band = sub(norm_l(ltmp1), 1); // divide by 2 to ensure band < cnt
    let mut wtmp = round_word(l_shl(ltmp1, exp_band));

    // band[i] /= cnt   normalization per frequency bin
    let shift_to_norm = norm_s(cnt);
    wtmp = div_s(wtmp, shl(cnt, shift_to_norm));
    let mut ltmp1 = l_deposit_l(wtmp);

    exp_band = sub(exp_band, shift_to_norm);
    exp_band = sub(diff_scale_p1, exp_band);
    // saturation seems to have no effect (tested by simulation)
    band[i] = l_shl(ltmp1, exp_band); // band scaled by Q_new + QSCALE

    if sub(i as i16, min_band) >= 0 && sub(i as i16, max_band) <= 0 {
        if l_sub(band[i], e_min) < 0 {
            ltmp1 = l_shl(e_min, 0);
            exp_band = 0;
        }

        let wtmp = sub(exp_band, *exp_etot);
        if wtmp > 0 {
            *etot = l_shr(*etot, wtmp);
        }
        *exp_etot = (*exp_etot).max(exp_band);
        *etot = l_add(*etot, l_shl(ltmp1, sub(exp_band, *exp_etot)));
    }

    band_energies[i] = band[i];

    band[i] = band[i].max(e_min);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_silent_frame_has_no_band_energy_and_the_floor_everywhere() {
        let speech = [0i16; 400];
        let e_min = 1841;
        let mut fr_bands = [7i32; 40];
        let mut lf_e = [7i32; 148];
        let mut etot = 7;
        let mut scale_fac = [7i16; 2];
        let mut bin_e = [7i32; 256];
        let mut bin_e_old = [7i32; 128];
        let mut especdb = [7i16; 128];
        let mut band_energies = [7i32; 40];
        let mut fft_buff = [7i16; 512];
        analy_sp(
            &speech,
            32,
            12,
            &mut fr_bands,
            &mut lf_e,
            &mut etot,
            0,
            19,
            e_min,
            &mut scale_fac,
            &mut bin_e,
            &mut bin_e_old,
            None,
            &mut especdb,
            &mut band_energies,
            &mut fft_buff,
        );
        // norm_s(0) - 1 = -1: the spectrum is scaled down by one bit, there is nothing to scale.
        assert_eq!(scale_fac, [-1, -1]);
        assert!(band_energies.iter().all(|&e| e == 0));
        assert!(fr_bands.iter().all(|&e| e == e_min));
        assert!(bin_e.iter().all(|&e| e == 0));
        assert!(especdb.iter().all(|&e| e == especdb[0]));
    }

    #[test]
    fn a_window_that_does_not_fit_the_buffer_leaves_the_outputs_alone() {
        let speech = [0i16; 100];
        let mut etot = 7;
        analy_sp(
            &speech,
            32,
            12,
            &mut [7; 40],
            &mut [7; 148],
            &mut etot,
            0,
            19,
            1,
            &mut [7; 2],
            &mut [7; 256],
            &mut [7; 128],
            None,
            &mut [7; 128],
            &mut [7; 40],
            &mut [7; 512],
        );
        assert_eq!(etot, 7);
    }

    #[test]
    fn a_tone_puts_its_energy_in_the_band_that_holds_it() {
        // 1 kHz at 12.8 kHz: a period of 12.8 samples.
        let mut speech = [0i16; 400];
        for (n, sample) in speech.iter_mut().enumerate() {
            let phase = 2.0 * std::f64::consts::PI * 1000.0 * n as f64 / 12800.0;
            *sample = (8000.0 * phase.sin()) as i16;
        }
        let mut fr_bands = [0i32; 40];
        let mut band_energies = [0i32; 40];
        let mut etot = 0;
        analy_sp(
            &speech,
            32,
            12,
            &mut fr_bands,
            &mut [0; 148],
            &mut etot,
            0,
            19,
            1,
            &mut [0; 2],
            &mut [0; 256],
            &mut [0; 128],
            None,
            &mut [0; 128],
            &mut band_energies,
            &mut [0; 512],
        );
        let strongest = (0..20).max_by_key(|&i| band_energies[i]).expect("bands");
        // CRIT_BANDS: 1 kHz lies in band 6 (900 to 1080 Hz? the table decides, not this test).
        assert!((4..=8).contains(&strongest), "strongest band {strongest}");
        assert!(etot > 0);
    }
}
