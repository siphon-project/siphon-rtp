//! TS 26.442 `lib_enc/sig_clas.c`: the signal classification state machine for FEC and the
//! selection of the transition coding (TC) frames (`signal_clas_fx`).
//!
//! `Overflow` and `Carry`: nothing in this function reads them.

#![allow(
    clippy::needless_range_loop,
    clippy::explicit_counter_loop,
    clippy::mut_range_bound,
    clippy::needless_late_init
)] // the loops and initialisations mirror the reference's

use crate::evs::basop::l_extract_lc;
use crate::evs::cnst::{
    ACELP_24K40, ACELP_8K00, ACELP_9K60, GENERIC, LG10, L_FRAME, MODE1, NB, ONSET, TRANSITION,
    UNVOICED, UNVOICED_CLAS, UNVOICED_TRANSITION, VOICED, VOICED_CLAS, VOICED_TRANSITION,
};
use crate::evs::com::log2::log2_norm_lc;
use crate::evs::enc::state::EncoderState;
use crate::itu::basic_ops::{
    abs_s, add, extract_l, l_deposit_l, l_mac, l_mult, l_shl, l_sub, mult_r, norm_l, round_word,
    shr, sub,
};
use crate::itu::oper_32b::mpy_32_16;
use crate::itu::stl2009::{l_msu0, mac_r};

const K_COR_FX: i16 = 23405; // Q13    2.857
const C_COR_FX: i16 = -10535; // Q13   -1.286
const K_EE_FX: i16 = 1365; // Q15  0.04167
const C_EE_FX: i32 = 0;
const K_ZC_FX: i16 = -1311; // Q15   -0.04
const C_ZC_FX: i16 = 19661; // Q13    2.4
const K_RELE_FX: i16 = 1638; // Q15    0.05
const C_RELE_FX: i16 = 14746; // Q15    0.45
const K_PC_FX: i16 = -2341; // Q15 -0.07143
const C_PC_FX: i16 = 30425; // Q1   1.857
/// 251.077 => (10^(1/(K_EE*10)))  Q11
const THRES_EEN: i32 = 514206;

/// `signal_clas_fx`: the classification of the current frame for FEC (`UNVOICED_CLAS`, ...,
/// `VOICED_CLAS`), from the average voicing, the spectral tilt `ee` (two half-frames), the zero
/// crossing rate of `speech[speech_at + l_look - 1 ..]` (`L_FRAME + 1` samples), the pitch
/// stability and the relative energy `rel_e`. Also selects the coder type of MODE1 (the unvoiced
/// and TC modifications), updates the TC counter and gives the temporary class `uc_clas` the
/// speech/music classifier uses.
#[allow(clippy::too_many_arguments)]
pub fn signal_clas(
    st: &mut EncoderState,
    coder_type: &mut i16,
    voicing: &[i16],
    speech: &[i16],
    speech_at: usize,
    local_vad: i16,
    pit: &[i16],
    ee: &[i32],
    rel_e: i16,
    l_look: i16,
    uc_clas: &mut i16,
) -> i16 {
    // Calculate average voicing, average spectral tilt, zero-crossing rate and pitch stability

    // average voicing on second half-frame and look-ahead
    let l_tmp = l_mult(voicing[1], 16384);
    let mean_voi2 = mac_r(l_tmp, voicing[2], 16384);

    // average spectral tilt in dB
    // L_Extract_lc returns (hi, lo): the reference's `lo = L_Extract_lc(ee, &hi)`
    let (hi, lo) = l_extract_lc(ee[0]);
    let (hi2, lo2) = l_extract_lc(ee[1]);
    let mut l_tmp = l_mult(lo, lo2); // Q5*Q5->Q11

    let een: i16;
    if l_sub(l_tmp, 2048) < 0 {
        een = 0;
    } else if l_sub(l_tmp, THRES_EEN) > 0 || hi > 0 || hi2 > 0 {
        een = 512;
    } else {
        // mean_ee2 = 0.5 * 20 * log10(tmp); een = K_EE_ENC * mean_ee2 + C_EE_ENC
        let exp_ee = norm_l(l_tmp);
        let frac_ee = log2_norm_lc(l_shl(l_tmp, exp_ee));
        let exp_ee = sub(30 - 11, exp_ee);
        l_tmp = mpy_32_16(exp_ee, frac_ee, LG10); // Q14
        let e = round_word(l_shl(l_tmp, 16 - 5)); // Q14 -> Q9
        een = mac_r(C_EE_FX, e, K_EE_FX);
    }

    // compute zero crossing rate
    let mut pt1 = speech_at + (l_look - 1) as usize;
    let mut tmp_s = shr(speech[pt1], 15); // sets tmpS to -1 if *pt1 < 0
    l_tmp = l_deposit_l(0);
    for _ in 0..L_FRAME {
        let tmp16 = add(1, tmp_s);
        pt1 += 1;
        tmp_s = shr(speech[pt1], 15); // pt1 >= 0 ---> 0 OTHERWISE -1
        l_tmp = l_msu0(l_tmp, tmp_s, tmp16);
    }
    let zc = extract_l(l_tmp);

    // compute pitch stability
    let pc = add(abs_s(sub(pit[1], pit[0])), abs_s(sub(pit[2], pit[1])));

    // Transform parameters to the range <0:1>, compute the merit function

    // corn = K_COR * mean_voi2 + C_COR
    l_tmp = l_mult(C_COR_FX, 32767);
    let mut corn = round_word(l_shl(l_mac(l_tmp, mean_voi2, K_COR_FX), -4)); // Q13+Q13*Q15 =>Q13->Q9
    corn = corn.max(0);
    corn = corn.min(512);

    l_tmp = l_mult(C_ZC_FX, 4); // Q13*Q2 -> Q16
    let mut zcn = round_word(l_shl(l_mac(l_tmp, zc, K_ZC_FX), 16 - 7)); // Q0*Q15 + Q16
    zcn = zcn.max(0);
    zcn = zcn.min(512);

    l_tmp = l_mult(C_RELE_FX, 256); // Q15 -> Q24
    let mut rel_en = round_word(l_shl(l_mac(l_tmp, rel_e, K_RELE_FX), 1)); // relE in Q8 but relEn in Q9
    rel_en = rel_en.max(256); // Limit [0.5, 1]
    rel_en = rel_en.min(512);

    l_tmp = l_mult(C_PC_FX, 2); // Q14*Q1 -> Q16
    let mut pcn = round_word(l_shl(l_mac(l_tmp, pc, K_PC_FX), 16 - 7)); // Q16 + Q0*Q15
    pcn = pcn.max(0);
    pcn = pcn.min(512);

    l_tmp = l_mult(een, 10923);
    l_tmp = l_mac(l_tmp, corn, 21845);
    l_tmp = l_mac(l_tmp, zcn, 10923);
    l_tmp = l_mac(l_tmp, rel_en, 10923);
    l_tmp = l_mac(l_tmp, pcn, 10923);
    let fmerit1 = round_word(l_shl(l_tmp, 16 - 10 - 1)); // fmerit1 -> Q15

    // FEC classification, onset classification
    let clas: i16;
    if local_vad == 0 || sub(*coder_type, UNVOICED) == 0 || sub(rel_e, -1536) < 0 {
        clas = UNVOICED_CLAS;
    } else {
        match st.last_clas {
            c if c == VOICED_CLAS || c == ONSET || c == VOICED_TRANSITION => {
                if sub(fmerit1, 16056) < 0 {
                    // 0.49
                    clas = UNVOICED_CLAS;
                } else if sub(fmerit1, 21626) < 0 {
                    // 0.66
                    clas = VOICED_TRANSITION;
                } else {
                    clas = VOICED_CLAS;
                }
            }
            c if c == UNVOICED_CLAS || c == UNVOICED_TRANSITION => {
                if sub(fmerit1, 20643) > 0 {
                    // 0.63
                    clas = ONSET;
                } else if sub(fmerit1, 19169) > 0 {
                    // 0.585
                    clas = UNVOICED_TRANSITION;
                } else {
                    clas = UNVOICED_CLAS;
                }
            }
            _ => clas = UNVOICED_CLAS,
        }
    }

    // set flag for unvoiced class, it will be used in sp/mus classifier
    *uc_clas = clas;

    if (sub(*coder_type, UNVOICED) == 0
        || (sub(st.input_bwidth, NB) != 0 && sub(fmerit1, 13435) < 0 && sub(st.mold_corr, 21299) > 0) // WB case
        || (sub(st.input_bwidth, NB) == 0
            && sub(mult_r(fmerit1, 28836), 13435) < 0
            && sub(st.mold_corr, 18022) > 0)) // NB case
        && sub(rel_e, -3840) > 0
        && sub(st.lt_dec_thres, 768) < 0
    {
        // to compute unvoiced on frame that tends to speech
        *uc_clas = UNVOICED_CLAS;
    }

    // Onset classification
    // tc_cnt == -1: frame after TC frame in continuous block of GC/VC frames
    // tc_cnt ==  0: UC frame
    // tc_cnt ==  1: onset/transition frame, coded by GC mode
    // tc_cnt ==  2: frame after onset/transition frame, coded by TC mode
    if sub(clas, UNVOICED_CLAS) == 0 {
        st.tc_cnt = 0;
    }
    if sub(clas, VOICED_TRANSITION) >= 0 && st.tc_cnt >= 0 {
        st.tc_cnt = add(st.tc_cnt, 1);
    }
    if sub(st.tc_cnt, 2) > 0 {
        st.tc_cnt = -1;
    }

    if sub(st.codec_mode, MODE1) == 0 {
        // Coder type modification: prevent UC mode in certain conditions, prevent VC mode in
        // certain conditions, select TC mode in appropriate frames

        // At higher rates, use GC coding instead of UC coding to improve quality
        if l_sub(st.total_brate, i32::from(ACELP_9K60)) > 0 && sub(*coder_type, UNVOICED) == 0 {
            *coder_type = GENERIC;
        }

        // Prevent UC coding on mixed content at 9.6 kb/s
        if l_sub(st.total_brate, i32::from(ACELP_9K60)) == 0
            && sub(*coder_type, UNVOICED) == 0
            && st.audio_frame_cnt != 0
        {
            *coder_type = GENERIC;
        }

        let unmod_coder_type = *coder_type;

        // Enforce GC mode on inactive signal (this can be later overwritten to INACTIVE)
        if local_vad == 0
            && ((sub(*coder_type, UNVOICED) == 0
                && (st.opt_sc_vbr == 0
                    || (st.opt_sc_vbr == 1
                        && st.vbr_generic_ho == 0
                        && sub(st.last_coder_type, UNVOICED) > 0)))
                || sub(*coder_type, TRANSITION) == 0
                || sub(*coder_type, VOICED) == 0)
        {
            *coder_type = GENERIC;
        }

        if sub(*coder_type, GENERIC) == 0
            && sub(unmod_coder_type, UNVOICED) == 0
            && st.opt_sc_vbr == 1
        {
            st.vbr_generic_ho = 1;
        }

        if sub(*coder_type, UNVOICED) > 0 && st.opt_sc_vbr == 1 {
            st.vbr_generic_ho = 0;
        }

        st.last_7k2_coder_type = *coder_type;
        if local_vad == 0 && sub(*coder_type, UNVOICED) == 0 {
            st.last_7k2_coder_type = GENERIC;
        }

        // Select TC mode for appropriate frames, in general VOICED_TRANSITION, VOICED_CLAS or
        // MODE1_ONSET frames following UNVOICED_CLAS frames
        if local_vad != 0 && sub(st.tc_cnt, 1) >= 0 {
            // TC mode is allowed only in active signal
            // frame after onset/transition frame is coded by TC mode
            *coder_type = TRANSITION;
            if sub(st.tc_cnt, 1) == 0 {
                // onset/transition frame is always coded using GC mode
                *coder_type = GENERIC;
            }
        }

        // At higher rates and with 16kHz core, allow only GC and TC mode
        if l_sub(st.total_brate, i32::from(ACELP_24K40)) >= 0
            && sub(*coder_type, GENERIC) != 0
            && sub(*coder_type, TRANSITION) != 0
        {
            *coder_type = GENERIC;
        }

        // Patch for certain low-level signals for which the gain quantizer sometimes goes out of
        // its dynamic range
        if sub(*coder_type, VOICED) == 0
            && sub(st.input_bwidth, NB) == 0
            && sub(rel_e, -2560) < 0
            && l_sub(st.total_brate, i32::from(ACELP_8K00)) <= 0
        {
            *coder_type = GENERIC;
        }
    }

    clas
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(st: &mut EncoderState, coder_type: &mut i16, rel_e: i16, vad: i16) -> (i16, i16) {
        let speech = [100i16; 400];
        let mut uc = -1;
        let clas = signal_clas(
            st,
            coder_type,
            &[20000, 20000, 20000],
            &speech,
            0,
            vad,
            &[100, 100, 100],
            &[3000, 3000],
            rel_e,
            80,
            &mut uc,
        );
        (clas, uc)
    }

    #[test]
    fn an_inactive_frame_is_classified_unvoiced_and_resets_the_tc_counter() {
        let mut st = Box::new(EncoderState::zeroed());
        st.tc_cnt = 2;
        let mut coder_type = GENERIC;
        let (clas, uc) = run(&mut st, &mut coder_type, 0, 0);
        assert_eq!((clas, uc), (UNVOICED_CLAS, UNVOICED_CLAS));
        assert_eq!(st.tc_cnt, 0);
    }

    #[test]
    fn a_high_rate_replaces_unvoiced_coding_by_generic() {
        let mut st = Box::new(EncoderState::zeroed());
        st.codec_mode = MODE1;
        st.total_brate = 13200;
        let mut coder_type = UNVOICED;
        run(&mut st, &mut coder_type, 0, 1);
        assert_eq!(coder_type, GENERIC);
    }
}
