//! TS 26.442 `lib_enc/hf_cod_amrwb_fx.c`: AMR-WB IO high-band coding (initialisation).

use crate::evs::basop::mult_32_16;
use crate::evs::cnst::{FRAME_NO_DATA, L_FIR, L_SUBFR, L_SUBFR16K, M, SID_1K75};
use crate::evs::com::math_op::isqrt;
use crate::evs::com::syn_filt::syn_filt_s;
use crate::evs::com::tools::{copy, dot_prod_satcontr, fir, hp400_12k8, random_fill};
use crate::evs::com::weight_a::weight_a_lc;
use crate::evs::rom::{FIR_6K_8K_FX, GAMMA_19661_TBL_FX, HP_GAIN_FX};
use crate::itu::basic_ops::{
    abs_s, add, div_s, extract_h, l_add, l_mac, l_mult, l_shl, l_sub, round_word, shl, shr, sub,
};

/// `hf_cod_init_fx`: initialise the high-frequency coding memories.
pub fn hf_cod_init(
    mem_hp400_enc: &mut [i16],
    mem_hf1_enc: &mut [i16],
    mem_syn_hf_enc: &mut [i16],
    mem_hf2_enc: &mut [i16],
    gain_alpha: &mut i16,
) {
    mem_hp400_enc[..6].fill(0);
    mem_hf1_enc[..(L_FIR - 1) as usize].fill(0);
    mem_syn_hf_enc[..M as usize].fill(0);
    mem_hf2_enc[..(L_FIR - 1) as usize].fill(0);
    *gain_alpha = 16384;
}

/// `hf_cod_fx`: the AMR-WB IO high-band gain index (`hf_gain`) for the 4 kHz..8 kHz part of the
/// frame: a white-noise excitation scaled to the energy of `exc` and shaped by `1/A(z/0.6)` is
/// band-passed to 6..7 kHz and compared with the same band of the original `speech16k`. `synth`
/// (the 12.8 kHz synthesis, `L_SUBFR` samples) is high-passed in place.
pub fn hf_cod(
    core_brate: i32,
    speech16k: &[i16],
    aq: &[i16],
    exc: &[i16],
    synth: &mut [i16],
    seed2_enc: &mut i16,
    mem_hp400_enc: &mut [i16],
    mem_syn_hf_enc: &mut [i16],
    mem_hf1_enc: &mut [i16],
    mem_hf2_enc: &mut [i16],
    dtx_hangover_count: i16,
    gain_alpha: &mut i16,
    hf_gain: &mut i16,
    q_exc: i16,
    q_syn: i16,
) {
    let mut q1: i16 = 0;
    let mut q2: i16 = 0;
    let mut ap = [0i16; M as usize + 1];
    let mut hf_sp = [0i16; L_SUBFR16K as usize];
    let mut hf = [0i16; L_SUBFR16K as usize];
    let mut hf_syn = [0i16; L_SUBFR16K as usize];

    // Original speech signal as reference for high band gain quantisation
    copy(speech16k, &mut hf_sp, L_SUBFR16K);

    // generate white noise vector
    random_fill(seed2_enc, L_SUBFR16K, &mut hf, 3); // Q(-3)

    // calculate energy scaling factor so that white noise would have the same energy as exc12k8
    let ener_exc = dot_prod_satcontr(exc, exc, q_exc, q_exc, &mut q1, L_SUBFR);
    let mut ener_hf = dot_prod_satcontr(&hf, &hf, -3, -3, &mut q2, L_SUBFR16K);

    let mut scale = div_s(shl(1, 14), ener_exc); // Q(29-q1)
    let mut l_tmp = l_mult(ener_hf, scale); // 30-q1+q2
    q2 = sub(q1, q2); // 30-q2
    scale = round_word(isqrt(l_shl(l_tmp, sub(q2, 26)))); // Q13

    for value in &mut hf {
        *value = round_word(l_shl(l_mult(*value, scale), 5)); // Q0
    }

    // calculate energy scaling factor to respect tilt of synth12k8 (tilt: 1=voiced, -1=unvoiced)
    hp400_12k8(synth, L_SUBFR, mem_hp400_enc); // synth: Q(Q_syn-4)

    let ener = dot_prod_satcontr(
        &synth[1..],
        &synth[1..],
        sub(q_syn, 4),
        sub(q_syn, 4),
        &mut q1,
        sub(L_SUBFR, 1),
    );
    let mut tmp = dot_prod_satcontr(
        &synth[1..],
        synth,
        sub(q_syn, 4),
        sub(q_syn, 4),
        &mut q2,
        sub(L_SUBFR, 1),
    );

    if sub(abs_s(tmp), ener) >= 0 {
        tmp = shr(tmp, 1);
        q2 = sub(q2, 1);
    }

    let mut sign = false;
    if tmp < 0 {
        tmp = abs_s(tmp);
        sign = true;
    }

    let mut fac = div_s(tmp, ener); // Q(15+q2-q1)
    let shift = sub(q1, add(q2, 5));
    fac = shl(fac, shift); // Q10
    if sign {
        fac ^= -1;
    }

    let mut hf_est_gain = sub(1024, fac); // Q12

    if l_sub(core_brate, i32::from(SID_1K75)) == 0 || core_brate == i32::from(FRAME_NO_DATA) {
        hf_est_gain = round_word(l_shl(l_mult(hf_est_gain, 20480), 1)); // Q10
    }

    hf_est_gain = hf_est_gain.max(102);
    hf_est_gain = hf_est_gain.min(1024);

    // synthesis of noise: 4.8kHz..5.6kHz --> 6kHz..7kHz
    weight_a_lc(aq, &mut ap, &GAMMA_19661_TBL_FX, M);
    syn_filt_s(0, &ap, M, &hf, &mut hf_syn, L_SUBFR16K, mem_syn_hf_enc, 1); // Q0

    // high pass filtering (0.9375ms of delay = 15 samples@16k); the reference filters in place,
    // `fir` reads a copy of its input
    let input = hf_syn;
    fir(
        &input,
        &FIR_6K_8K_FX,
        &mut hf_syn,
        mem_hf1_enc,
        L_SUBFR16K,
        L_FIR - 1,
        1,
        0,
    );
    let input = hf_sp;
    fir(
        &input,
        &FIR_6K_8K_FX,
        &mut hf_sp,
        mem_hf2_enc,
        L_SUBFR16K,
        L_FIR - 1,
        1,
        0,
    );

    // check the gain difference
    ener_hf = dot_prod_satcontr(&hf_syn, &hf_syn, 0, 0, &mut q2, L_SUBFR16K);
    let ener_input = dot_prod_satcontr(&hf_sp, &hf_sp, 0, 0, &mut q1, L_SUBFR16K);

    let mut hf_calc_gain = div_s(shl(1, 14), ener_input); // Q(29-q1)
    l_tmp = l_mult(ener_hf, hf_calc_gain); // 30-q1+q2
    q2 = sub(q1, q2); // 30-q2
    hf_calc_gain = round_word(isqrt(l_shl(l_tmp, sub(q2, 20)))); // Q10

    // set energy of HF synthesis to energy of original HF: cross-fade between HF levels in
    // active and inactive frame in hangover period
    if sub(4, dtx_hangover_count) > 0 {
        *gain_alpha = 16384;
    } else {
        l_tmp = l_shl(l_mult(sub(10, dtx_hangover_count), 4681), 15); // Q31
        l_tmp = mult_32_16(l_tmp, *gain_alpha); // Q30
        *gain_alpha = round_word(l_tmp); // Q14
    }
    l_tmp = l_mult(sub(16384, *gain_alpha), hf_est_gain); // Q25
    l_tmp = l_mac(l_tmp, *gain_alpha, hf_calc_gain); // Q25
    if l_sub(l_tmp, 67108863) >= 0 {
        l_tmp = 67108863;
    }
    l_tmp = l_shl(l_tmp, 5);
    let hf_corr_gain = extract_h(l_tmp); // Q14; HF_corr_gain/2 in Q15

    // Quantize the correction gain
    let mut dist_min: i32 = 2147483647;
    let mut hf_gain_ind: i16 = 0;
    for (i, &entry) in HP_GAIN_FX.iter().enumerate() {
        let dist = l_mult(sub(hf_corr_gain, entry), sub(hf_corr_gain, entry));
        if l_sub(dist_min, dist) > 0 {
            dist_min = l_add(dist, 0);
            hf_gain_ind = i as i16;
        }
    }
    *hf_gain = hf_gain_ind;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_frame_gives_a_gain_index_of_the_sixteen_entry_table() {
        let speech: [i16; 80] = core::array::from_fn(|i| ((i as i16 * 211) % 2000) - 1000);
        let mut aq = [0i16; 17];
        aq[0] = 4096;
        aq[1] = -2000;
        let exc: [i16; 64] = core::array::from_fn(|i| ((i as i16 * 97) % 800) - 400);
        let mut synth: [i16; 64] = core::array::from_fn(|i| ((i as i16 * 53) % 3000) - 1500);
        let (mut seed, mut gain_alpha, mut hf_gain) = (21845, 16384, -1);
        let (mut hp400, mut hf1, mut syn, mut hf2) =
            ([0i16; 6], [0i16; 30], [0i16; 16], [0i16; 30]);
        hf_cod(
            12650,
            &speech,
            &aq,
            &exc,
            &mut synth,
            &mut seed,
            &mut hp400,
            &mut syn,
            &mut hf1,
            &mut hf2,
            0,
            &mut gain_alpha,
            &mut hf_gain,
            0,
            0,
        );
        assert!((0..16).contains(&hf_gain));
        // outside the hangover the cross-fade gain is reset
        assert_eq!(gain_alpha, 16384);
        // the noise generator advanced
        assert_ne!(seed, 21845);
    }

    #[test]
    fn clears_the_memories_and_sets_the_smoothing_gain() {
        let mut hp400 = [1i16; 6];
        let mut hf1 = [1i16; 30];
        let mut syn = [1i16; 16];
        let mut hf2 = [1i16; 30];
        let mut gain = 0;
        hf_cod_init(&mut hp400, &mut hf1, &mut syn, &mut hf2, &mut gain);
        assert!(hp400
            .iter()
            .chain(&hf1)
            .chain(&syn)
            .chain(&hf2)
            .all(|&v| v == 0));
        assert_eq!(gain, 16384);
    }
}
