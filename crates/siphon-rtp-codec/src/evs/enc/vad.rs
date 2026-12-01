//! TS 26.442 `lib_enc/vad_fx.c`: the AMR-WB / EVS voice activity detector (`wb_vad_fx`, its
//! DTX hangover, the per-band SNR helpers and the initialisation).

use crate::evs::basop::{madd_32_16, msub_32_16, mult_32_16};
use crate::evs::cnst::{AMR_WB_CORE, LG10, NB, NB_BANDS, UNVOICED, WB};
use crate::evs::com::log2::log2_norm_lc;
use crate::evs::enc::state::EncoderState;
use crate::evs::rom::{HANGOVER_HD_TBL_FX, HANGOVER_SF_TBL_FX};
use crate::itu::basic_ops::{
    abs_s, add, div_s, extract_h, l_add, l_deposit_l, l_mac, l_mult, l_shl, l_shr, l_sub, mult,
    mult_r, norm_l, round_word, shl, shr, sub,
};
use crate::itu::oper_32b::mpy_32_16;
use crate::itu::stl2009::{l_mac0, mac_r};

/// `HANGOVER_LONG_FX`: hangover for CNG.
const HANGOVER_LONG_FX: i16 = 10;
/// `HANGOVER_LONG_MUSIC_FX`: hangover of CNG for music.
const HANGOVER_LONG_MUSIC_FX: i16 = 20;
/// `ACTIVE_FRAMES_FX`: consecutive active speech frames necessary to trigger the hangover.
const ACTIVE_FRAMES_FX: i16 = 3;

/// `wb_vad_init_fx`: initialise the VAD's long-term variables.
pub fn wb_vad_init(
    nb_active_frames: &mut i16,
    hangover_cnt: &mut i16,
    lp_speech: &mut i16,
    nb_active_frames_he: &mut i16,
    hangover_cnt_he: &mut i16,
    bcg_flux: &mut i16,
    soft_hangover: &mut i16,
    voiced_burst: &mut i16,
    bcg_flux_init: &mut i16,
    nb_active_frames_he1: &mut i16,
    hangover_cnt_he1: &mut i16,
    l_vad_flag_reg_h: &mut i32,
    l_vad_flag_reg_l: &mut i32,
    l_vad_prim_reg: &mut i32,
    vad_flag_cnt_50: &mut i16,
    vad_prim_cnt_16: &mut i16,
    hangover_cnt_dtx: &mut i16,
    hangover_cnt_music: &mut i16,
) {
    *hangover_cnt = 0;
    *nb_active_frames = ACTIVE_FRAMES_FX; // is set to max (-> start with hangover)
    *lp_speech = 11520;
    *l_vad_flag_reg_h = 0;
    *l_vad_flag_reg_l = 0;
    *l_vad_prim_reg = 0;
    *vad_flag_cnt_50 = 0;
    *vad_prim_cnt_16 = 0;
    *hangover_cnt_dtx = HANGOVER_LONG_FX;
    *hangover_cnt_music = HANGOVER_LONG_MUSIC_FX;
    *hangover_cnt_he = 0;
    *nb_active_frames_he = ACTIVE_FRAMES_FX;
    *bcg_flux = 1120;
    *soft_hangover = 0;
    *voiced_burst = 0;
    *bcg_flux_init = 50;
    *nb_active_frames_he1 = ACTIVE_FRAMES_FX;
    *hangover_cnt_he1 = 0;
}

/// `HANGOVER_LONG_HE_FX`: hangover of CNG (high-energy SAD).
const HANGOVER_LONG_HE_FX: i16 = 20;
/// `HANGOVER_LONG_NB_FX`: hangover for CNG, narrowband input.
const HANGOVER_LONG_NB_FX: i16 = 8;
/// `TH16_2_FX` (Q8, 35): long-term SNR separating the clean and noisy speech curves, WB input.
const TH16_2_FX: i16 = 8960;
/// `TH8_1_FX` (Q8, 20): the same for NB input.
const TH8_1_FX: i16 = 5120;
/// `TH16_2_NFLAG_FX` (Q8, 35).
const TH16_2_NFLAG_FX: i16 = 8960;
/// `TH8_1_NFLAG_FX` (Q8, 35).
const TH8_1_NFLAG_FX: i16 = 8960;
/// `ONE_LG10`: `1.0 * log10(2)` in Q13.
const ONE_LG10: i16 = 2466;
/// `INV_OUTLIER_THR_1_FX`: 1/10 in Q15.
const INV_OUTLIER_THR_1_FX: i16 = 3277;
/// `INV_OUTLIER_THR_2_FX`: 1/6 in Q15.
const INV_OUTLIER_THR_2_FX: i16 = 5461;
/// `MAX_SNR_OUTLIER_IND_FX`.
const MAX_SNR_OUTLIER_IND_FX: i16 = 17;
/// `MAX_SNR_OUTLIER_1_FX` (Q4, 10).
const MAX_SNR_OUTLIER_1_FX: i32 = 160;
/// `MAX_SNR_OUTLIER_2_FX` (Q4, 25).
const MAX_SNR_OUTLIER_2_FX: i32 = 400;
/// `MAX_SNR_OUTLIER_3_FX` (Q4, 50).
const MAX_SNR_OUTLIER_3_FX: i32 = 800;

/// `vad_snr_log_fx`: `scale * log10(L_snr)` in Q8 for a Q4 `L_snr` and a Q13 `scale`
/// (`10.0 * log10(2)` or `1.0 * log10(2)`).
pub fn vad_snr_log(l_snr: i32, scale: i16) -> i16 {
    let mut e_snr = norm_l(l_snr);
    let f_snr = log2_norm_lc(l_shl(l_snr, e_snr));
    e_snr = sub(30 - 4, e_snr);
    let l_tmp = mpy_32_16(e_snr, f_snr, scale);
    round_word(l_shl(l_tmp, 10)) // Q8
}

/// `sign_thr_snr_acc_fx`: accumulate `L_snr` into `l_snr_sum` (Q4) when it reaches the
/// significance threshold, `min_snr` otherwise. The reference marks the sum as one that may
/// saturate in BASOP (`BASOP_SATURATE_WARNING_OFF`), and `L_add` does.
pub fn sign_thr_snr_acc(l_snr_sum: &mut i32, l_snr: i32, sign_thr: i16, min_snr: i16) {
    let mut l_tmp = l_deposit_l(min_snr);
    if l_sub(l_snr, l_deposit_l(sign_thr)) >= 0 {
        l_tmp = l_add(l_snr, 0);
    }
    *l_snr_sum = l_add(*l_snr_sum, l_tmp); // Q4
}

/// `dtx_hangover_addition_fx`: the DTX decision with its hangover, from the primary VAD decision
/// `vad_flag` (`local_vad` is the one without hangover). `lp_snr` is Q8, `cldfb_subtraction` the
/// number of DTX hangover frames the CLDFB VAD wants to remove. `vad_hover_flag` is set (never
/// cleared) when the hangover alone keeps a frame active.
pub fn dtx_hangover_addition(
    st: &mut EncoderState,
    local_vad: i16,
    vad_flag: i16,
    lp_snr: i16,
    cldfb_subtraction: i16,
    vad_hover_flag: &mut i16,
) -> i16 {
    let mut flag_dtx = 0;

    // Determine initial hangover length
    let mut hangover_short_dtx: i16 = 2;

    if (sub(lp_snr, 16 * 256) < 0 && sub(st.input_bwidth, NB) != 0)
        || sub(st.prim_act_he, 31130) > 0
    {
        // .95 * Q15
        hangover_short_dtx = 3;
    }

    // Adjust hangover according to activity history
    if sub(st.vad_prim_cnt_16, 12) > 0 {
        // 12 requires roughly > 80% primary activity
        hangover_short_dtx = add(hangover_short_dtx, 2);
    }

    if sub(st.vad_flag_cnt_50, 40) > 0 {
        // 40 requires roughtly > 80% flag activity
        hangover_short_dtx = add(hangover_short_dtx, 5);
    }

    // Keep hangover_short lower than maximum hangover count
    if sub(hangover_short_dtx, HANGOVER_LONG_FX - 1) > 0 {
        hangover_short_dtx = HANGOVER_LONG_FX - 1;
    }

    // Only allow short HO if not sufficient active frames in clean speech
    let mut tmp: i16 = 3; // default for EVS
    if sub(st.core, AMR_WB_CORE) == 0 {
        tmp = 2; // default for AMRWBIO
    }

    // need to be a bit stricter with the DTXHO in very clean WB, SWB cond for EVS12k8VAD section
    if sub(st.input_bwidth, NB) != 0 // WB or SWB or FB
        && sub(st.core, AMR_WB_CORE) != 0
        && sub(lp_snr, 25 * 256) > 0
    {
        tmp = 2;
    }

    // limit dtx hangover addition up to "tmp" frames in clean cond
    if tmp != 0
        && sub(hangover_short_dtx, tmp) > 0
        && (sub(st.vad_prim_cnt_16, 7) < 0
            || (sub(lp_snr, 16 * 256) > 0 && sub(st.prim_act_he, 27853) < 0))
    {
        // 0.85f * 2^15
        hangover_short_dtx = tmp;
    }

    // hangover adjustment from combined FFT+CLDFBVAD
    if sub(st.core, AMR_WB_CORE) != 0 {
        hangover_short_dtx = sub(hangover_short_dtx, cldfb_subtraction);
        hangover_short_dtx = hangover_short_dtx.max(0);
    }

    if vad_flag != 0 {
        // Speech present
        flag_dtx = 1;

        // Add hangover after sufficient # of active frames or sufficient activity during last second
        if sub(st.nb_active_frames, ACTIVE_FRAMES_FX) >= 0 || sub(st.vad_flag_cnt_50, 45) > 0 {
            // 45 requires roughly > 90% flag activity
            st.hangover_cnt_dtx = 0;
        }

        // inside HO period
        if sub(st.hangover_cnt_dtx, HANGOVER_LONG_FX) < 0 && st.hangover_cnt_dtx != 0 {
            st.hangover_cnt_dtx = add(st.hangover_cnt_dtx, 1);
        }
        st.hangover_terminate_flag = 0; // float fix FIX_HO_TERMINATE

        // Music hangover when music detected
        if sub(st.prim_act_he, 31129) > 0
            && sub(st.etot_lp, 40 * 256) > 0
            && sub(st.vad_prim_cnt_16, 14) > 0
            && sub(st.vad_flag_cnt_50, 48) > 0
        {
            // 45 requires roughly > 95% flag activity
            st.hangover_cnt_music = 0;
        }

        // inside Music HO period
        if sub(st.hangover_cnt_music, HANGOVER_LONG_MUSIC_FX) < 0 && st.hangover_cnt_music != 0 {
            st.hangover_cnt_music = add(st.hangover_cnt_music, 1);
        }
    } else {
        // Reset the counter of speech frames necessary to start hangover algorithm
        if sub(st.hangover_cnt_dtx, HANGOVER_LONG_FX) < 0 {
            // inside HO period
            st.hangover_cnt_dtx = add(st.hangover_cnt_dtx, 1);
        }
        if sub(st.hangover_cnt_music, HANGOVER_LONG_MUSIC_FX) < 0 {
            // inside HO period
            st.hangover_cnt_music = add(st.hangover_cnt_music, 1);
        }

        // fast terminate DTX hangover if st->hangover_terminate_flag is set
        if st.hangover_terminate_flag != 0 {
            st.hangover_cnt = HANGOVER_LONG_FX;
            st.hangover_cnt_dtx = HANGOVER_LONG_FX;
            st.hangover_terminate_flag = 0;
            // Only shorten music hangover when low energy frames
            if sub(st.etot_lp, 20 * 256) < 0 {
                st.hangover_cnt_music = HANGOVER_LONG_MUSIC_FX;
            }
        }

        if sub(st.hangover_cnt_dtx, hangover_short_dtx) <= 0 {
            // "hard" hangover
            flag_dtx = 1;
        }

        if sub(st.hangover_cnt_music, 15) <= 0 {
            // "hard" hangover music
            flag_dtx = 1;
        }
    }

    if flag_dtx != 0 && local_vad == 0 {
        *vad_hover_flag = 1;
    }

    flag_dtx
}

/// The SNR threshold constants `wb_vad_fx` picks by input bandwidth.
struct SnrThresholds {
    nk: i16,
    nc: i16,
    nv: i16,
    nv_ofs: i16,
    th_clean: i16,
    sign_thr: i16,
    min_snr: i16,
    sign_thr_he_sad: i16,
    min_snr_he_sad: i16,
}

/// The first part of `wb_vad_fx`: the band range of the input bandwidth (into the state) and the
/// SNR thresholds that go with it.
fn wb_vad_thresholds(st: &mut EncoderState, vad_bwidth: i16) -> SnrThresholds {
    if sub(vad_bwidth, NB) == 0 {
        st.min_band = 1;
        st.max_band = 16;
    } else {
        st.min_band = 0;
        st.max_band = 19;
    }

    // set SNR thresholds depending on the input bandwitdh
    if sub(st.max_band, 19) == 0 {
        // WB input, or SWB input
        let tmp = sub(vad_bwidth, WB);
        SnrThresholds {
            nk: 3277,                                 // 0.1 Q15
            nc: 4122,                                 // 16.1 Q8
            nv: 525,                                  // 2.05 Q8
            nv_ofs: 422,                              // 1.65 Q8
            th_clean: TH16_2_FX,                      // 35 Q8
            sign_thr: if tmp != 0 { 28 } else { 21 }, // 1.3 Q4 WB, 1.75 Q4 SWB
            min_snr: if tmp != 0 { 4 } else { 13 },   // 0.8 Q4 WB, 0.25 Q4 SWB
            sign_thr_he_sad: 40,                      // 2.5 Q4
            min_snr_he_sad: 3,                        // 0.2 Q4
        }
    } else {
        // NB input
        SnrThresholds {
            nk: 3277,            // 0.1 Q15
            nc: 4096,            // 16.0 Q8
            nv: 1024,            // 4.0 Q8
            nv_ofs: 294,         // 1.15 Q8
            th_clean: TH8_1_FX,  // 20 Q8
            sign_thr: 28,        // 1.75 Q4
            min_snr: 4,          // .25 Q4
            sign_thr_he_sad: 42, // 2.65 Q4
            min_snr_he_sad: 1,   // 0.05 Q4
        }
    }
}

/// What the per-band SNR loop of `wb_vad_fx` accumulates.
struct BandSnr {
    l_mssnr: i32,
    l_mssnr_hov: i32,
    l_snr_sum: i32,
    l_snr_sum_he_sad: i32,
    snr_sumt: i16,
    l_snr18: i32,
    l_snr19: i32,
    l_msnr18: i32,
    l_msnr19: i32,
    nb_sig_snr: i16,
    l_accum_ener_l: i32,
    l_accum_ener_h: i32,
    l_snr_outlier: i32,
    snr_outlier_index: i16,
}

/// The SNR-dependent constants of `wb_vad_fx`: the number of multiplications of the SNR measure
/// (`stmp`), the per-region offsets (`delta1` to `delta4`, Q13) and the VAD threshold (Q13).
struct SnrCurve {
    snr_idx: i16,
    stmp: i16,
    delta1: i16,
    delta2: i16,
    delta3: i16,
    delta4: i16,
    l_vad_thr: i32,
}

/// `snr = num / den` in Q4 for the per-band SNR of `wb_vad_fx`: `den == 0` stands for the
/// reference's approximation with the background noise at `2^-(31 + |Q_new|)`.
fn snr_ratio(l_num: i32, l_den: i32, q_new: i16) -> i32 {
    let e_num = norm_l(l_num);
    let mut m_num = extract_h(l_shl(l_num, e_num));
    let (e_noise, m_noise) = if l_den != 0 {
        let e_noise = norm_l(l_den);
        (e_noise, extract_h(l_shl(l_den, e_noise)))
    } else {
        // if bckr[i] == 0; approx. L_snr
        (add(30 + 1, abs_s(q_new)), 32767)
    };
    m_num = shr(m_num, 1);
    let shift_snr = add(sub(e_num, e_noise), 15 - 4);
    let snr_tmp = div_s(m_num, m_noise);
    l_shr(i32::from(snr_tmp), shift_snr) // Q4
}

/// `wb_vad_fx`, from the long-term SNR to the curve constants.
fn wb_vad_snr_curve(lp_snr: i16) -> SnrCurve {
    let mut snr_idx: i16 = 2;
    if sub(lp_snr, 4608) > 0 {
        // 18.0 Q8
        snr_idx = 1;
    }
    if sub(lp_snr, 6144) > 0 {
        // 24.0 Q8
        snr_idx = 0;
    }

    if snr_idx == 0 {
        // vad_thr = 2.4f*lp_snr - 42.2f; vad_thr = min(vad_thr, 80);
        let mut l_vad_thr = -345_702; // -42.2 Q13
        l_vad_thr = l_mac0(l_vad_thr, 77, lp_snr); // (2.4)Q5*(lp_snr)Q8
        l_vad_thr = l_vad_thr.min(80 * (1 << 13));
        SnrCurve {
            snr_idx,
            stmp: 6,
            delta1: 0, // 0.0f in Q13
            delta2: 0,
            delta3: 0,
            delta4: 0,
            l_vad_thr,
        }
    } else if sub(snr_idx, 1) == 0 {
        // vad_thr = 2.4f*lp_snr - 40.2f; vad_thr = min(vad_thr, 80);
        let mut l_vad_thr = -329_318; // -40.2 Q13
        l_vad_thr = l_mac0(l_vad_thr, 77, lp_snr);
        l_vad_thr = l_vad_thr.min(80 * (1 << 13));
        SnrCurve {
            snr_idx,
            stmp: 6,
            delta1: 819,  // 0.1f in Q13
            delta2: 1638, // 0.2f in Q13
            delta3: 1638,
            delta4: 1638,
            l_vad_thr,
        }
    } else {
        // vad_thr = 2.5f*lp_snr - 10.0f; vad_thr = max(vad_thr, 1);
        let mut l_vad_thr = -81_920; // -10 Q13
        l_vad_thr = l_mac0(l_vad_thr, 80, lp_snr); // (2.5)Q5*(lp_snr)Q8
        l_vad_thr = l_vad_thr.max(1 << 13);
        SnrCurve {
            snr_idx,
            stmp: 9,
            delta1: 1638, // 0.2f in Q13
            delta2: 3277, // 0.4f in Q13
            delta3: 2458, // 0.3f in Q13
            delta4: 3277, // 0.4f in Q13
            l_vad_thr,
        }
    }
}

/// `wb_vad_fx`: the per-band SNR loop. The reference walks `fr_bands`, its second vector and
/// `bckr` with pointers that start at band 0 whatever the first band `min_band` is, while it
/// indexes `enrO` and `bckr` (for the recomputed SNR) by band: for NB input (`min_band` = 1) the
/// two differ by one, and are kept apart here the same way.
fn wb_vad_band_loop(
    st: &EncoderState,
    fr_bands: &[i32],
    q_new: i16,
    thresholds: &SnrThresholds,
    curve: &SnrCurve,
) -> BandSnr {
    let mut acc = BandSnr {
        l_mssnr: 0,
        l_mssnr_hov: 0,
        l_snr_sum: 0,
        l_snr_sum_he_sad: 0,
        snr_sumt: 0,
        l_snr18: 0,
        l_snr19: 0,
        l_msnr18: 8192, // 1.0 Q13
        l_msnr19: 8192, // 1.0 Q13
        nb_sig_snr: 20,
        l_accum_ener_l: 0,
        l_accum_ener_h: 0,
        l_snr_outlier: 0,
        snr_outlier_index: 0,
    };
    for (pointer, i) in (st.min_band..=st.max_band).enumerate() {
        let band = i as usize;
        let ftmp = l_add(fr_bands[pointer], 0);
        let ftmp1 = l_add(fr_bands[NB_BANDS as usize + pointer], 0);
        let ftmp2 = l_add(st.bckr[pointer], 0);

        // fr_enr = ( 0.2f * st->enrO[i] + 0.4f * ftmp + 0.4f * ftmp1 );
        let l_tmp = mult_32_16(st.enr_o[band], 13107);
        let mut l_tmp1 = madd_32_16(l_tmp, ftmp, 26214); // 26214 = .4 in Q16
        l_tmp1 = madd_32_16(l_tmp1, ftmp1, 26214); // L_tmp1 re_used a bit later for final snr[i]

        let mut l_tmp2 = madd_32_16(l_tmp, ftmp, 19661); // 19661 = 0.3 in Q16
        l_tmp2 = msub_32_16(l_tmp2, ftmp1, -32768); // -32768 = -0.5 in Q16

        let mut l_snr = if l_sub(ftmp, ftmp1) > 0 {
            // snr[i] = ( 0.2f * st->enrO[i] + 0.4f * ftmp + 0.4f * ftmp1 ) / ftmp2
            snr_ratio(l_tmp1, ftmp2, q_new)
        } else {
            // snr[i] = ( 0.2f * st->enrO[i] + 0.3f * ftmp + 0.5f * ftmp1 ) / ftmp2
            snr_ratio(l_tmp2, ftmp2, q_new)
        };

        if l_sub(l_snr, 2 * (1 << 4)) < 0 {
            acc.nb_sig_snr = sub(acc.nb_sig_snr, 1); // nb_sig_snr--;
        }
        l_snr = l_snr.max(1 << 4); // if ( snr[i] < 1 ){snr[i] = 1;}

        // snr[i] = (float)log10(snr[i]);
        let snr = vad_snr_log(l_snr, ONE_LG10);

        // snr_sumt += snr[i];
        acc.snr_sumt = add(acc.snr_sumt, shr(snr, 4)); // Q4

        let mut tmp = shl(snr, 5); // Q8 -> Q13
        if sub(i, 2) < 0 {
            tmp = add(tmp, curve.delta1);
        } else if sub(i, 7) < 0 {
            tmp = add(tmp, curve.delta2);
        } else if sub(i, 18) < 0 {
            tmp = add(tmp, curve.delta3);
        } else {
            tmp = add(tmp, curve.delta4);
        }

        let mut tmp1 = tmp; // ftmp1 = ftmp;
        if i < 7 {
            tmp1 = add(tmp, 3277); // .4 in Q13  ftmp1 = ftmp + 0.4f;
        }

        tmp = tmp.min(16384); // Q13, ftmp = min(ftmp, 2.0f);
        tmp1 = tmp1.min(16384); // Q13, ftmp1 = min(ftmp1, 2.0f);

        let mut l_msnr = l_deposit_l(tmp); // msnr = 1*tmp;
        for _ in 1..curve.stmp {
            // Q13*Q13 +1 -16 +2 = Q13
            l_msnr = l_shl(mult_32_16(l_msnr, tmp), 2); // msnr *= ftmp;
        }
        acc.l_mssnr = l_add(acc.l_mssnr, l_msnr); // Q13 mssnr += msnr;

        if sub(i, 18) == 0 {
            acc.l_msnr18 = l_add(l_msnr, 0); // Q13 msnr18 = msnr;
        }

        if sub(i, 19) == 0 {
            acc.l_msnr19 = l_add(l_msnr, 0); // Q13, msnr19 = msnr;
        }

        l_msnr = l_deposit_l(tmp1); // Q13, msnr = 1*tmp1;
        for _ in 1..curve.stmp {
            l_msnr = l_shl(mult_32_16(l_msnr, tmp1), 2); // Q13 msnr *= ftmp1;
        }
        acc.l_mssnr_hov = l_add(acc.l_mssnr_hov, l_msnr); // Q13 mssnr_hov += msnr;

        // recompute after he1 modifications
        // snr[i] = fr_enr / st->bckr[i] = L_tmp1/st->bckr[i];
        l_snr = snr_ratio(l_tmp1, st.bckr[band], q_new);

        // conditional snrsum, snr_sum = snr_sum + snr[i];
        sign_thr_snr_acc(
            &mut acc.l_snr_sum_he_sad,
            l_snr,
            thresholds.sign_thr_he_sad,
            thresholds.min_snr_he_sad,
        );
        sign_thr_snr_acc(
            &mut acc.l_snr_sum,
            l_snr,
            thresholds.sign_thr,
            thresholds.min_snr,
        );

        l_snr = l_snr.max(16); // Q4, if( snr[i] < 1.0f ) { snr[i] = 1.0f;}

        // float saves all snrs in an snr[] vector, in fix we only save two bands
        if sub(i, 18) == 0 {
            acc.l_snr18 = l_add(l_snr, 0); // Q4
        }
        if sub(i, 19) == 0 {
            acc.l_snr19 = l_add(l_snr, 0); // Q4
        }

        // accumulate background noise energy in bands [0-2] and in bands [3-19]
        if sub(i, 3) < 0 {
            acc.l_accum_ener_l = l_add(acc.l_accum_ener_l, st.bckr[band]); // Q_new+QSCALE
        } else {
            acc.l_accum_ener_h = l_add(acc.l_accum_ener_h, st.bckr[band]); // Q_new+QSCALE
        }

        // Identify the outlier band
        if l_sub(l_snr, acc.l_snr_outlier) > 0 {
            acc.l_snr_outlier = l_add(l_snr, 0); // Q4
            acc.snr_outlier_index = i;
        }
    } // end of band loop
    acc
}

/// `wb_vad_fx`, after the band loop: the SNR measure `mssnr` boost, the outlier modification of
/// the SNR sum and the smoothed SNR sum of the state. Returns `snr_sum_ol` (Q8 log) and
/// `snr_sum_he_sad`.
fn wb_vad_snr_sums(
    st: &mut EncoderState,
    acc: &mut BandSnr,
    curve: &SnrCurve,
    lp_snr: i16,
) -> (i16, i16) {
    if sub(st.max_band, 19) == 0
        && l_sub(acc.l_snr18, 5 * (1 << 4)) > 0
        && l_sub(acc.l_snr19, 5 * (1 << 4)) > 0
    {
        // mssnr = (mssnr + 3*(msnr18 + msnr19)) * 0.77f;
        // mssnr = (mssnr*.77f + 2.31f*(msnr18 + msnr19));
        let l_tmp1 = mult_32_16(acc.l_mssnr, 25231); // Q13+Q15+1-16 --> Q13
        let mut l_tmp = mult_32_16(l_shl(l_add(acc.l_msnr18, acc.l_msnr19), 2), 18924); // Q(13+2)+Q(15-2)+1-16 --> Q13
        l_tmp = l_add(l_tmp1, l_tmp);
        if l_sub(l_tmp, acc.l_mssnr) > 0 {
            acc.l_mssnr = l_tmp;
        }
    } else if curve.snr_idx != 0 && sub(acc.nb_sig_snr, 13) > 0 {
        let mut l_tmp = -126_976; // -15.5 Q13
        l_tmp = l_mac0(l_tmp, 80, lp_snr); // 2.5f(Q5)*lp_snr(Q8) - 15.5f
        if l_tmp > 0 {
            // 2.5f*lp_snr - 15.5f > 0
            acc.l_mssnr = l_add(acc.l_mssnr, l_tmp); // mssnr += 2.5f*lp_snr - 15.5f;
        }
    }

    // Separated SNR_SUM outlier modification
    let mut l_snr_sum_ol = acc.l_snr_sum; // snr_sum_ol = snr_sum;

    if sub(st.max_band, 19) == 0
        && l_sub(acc.l_snr_outlier, MAX_SNR_OUTLIER_3_FX) < 0
        && sub(acc.snr_outlier_index, 3) > 0
        && sub(acc.snr_outlier_index, MAX_SNR_OUTLIER_IND_FX) < 0
    {
        // Update the total SNR only for WB signals
        if l_sub(
            acc.l_accum_ener_h,
            mult_32_16(acc.l_accum_ener_l, INV_OUTLIER_THR_1_FX),
        ) < 0
            || l_sub(acc.l_snr_outlier, MAX_SNR_OUTLIER_1_FX) < 0
        {
            // as weight1 is 1.0 we do not need to multiply here, i.e. no need to loose any precisison
            l_snr_sum_ol = l_sub(l_snr_sum_ol, acc.l_snr_outlier); // Q4
        } else if l_sub(
            acc.l_accum_ener_h,
            mult_32_16(acc.l_accum_ener_l, INV_OUTLIER_THR_2_FX),
        ) < 0
            || l_sub(acc.l_snr_outlier, MAX_SNR_OUTLIER_2_FX) < 0
        {
            // L_snr_sum = SNR_OUTLIER_WGHT_2 * (snr_sum - snr_outlier);
            // 1.01*x -> (1*x + 0.01*x) to not drop down to Q3
            let l_tmp = l_sub(l_snr_sum_ol, acc.l_snr_outlier);
            let l_tmp2 = mult_32_16(l_tmp, 20972); // 0.01(in Q21)= 20972 Q4*Q21+1-16 -> Q10
            l_snr_sum_ol = l_add(l_tmp, l_shr(l_tmp2, 6)); // Q4
        } else {
            // L_snr_sum = SNR_OUTLIER_WGHT_3 * (snr_sum - snr_outlier);
            // 1.02*x -> (1*x + 0.02*x) to not drop down to Q3
            let l_tmp = l_sub(l_snr_sum_ol, acc.l_snr_outlier);
            let l_tmp2 = mult_32_16(l_tmp, 20972); // 0.02(in Q20)= 20972 Q4*Q20+1-16 -> Q9
            l_snr_sum_ol = l_add(l_tmp, l_shr(l_tmp2, 5)); // Q4
        }
    }
    // st->snr_sum_vad = 0.5f * st->snr_sum_vad + 0.5f * snr_sum_ol;
    st.l_snr_sum_vad = l_shr(l_add(st.l_snr_sum_vad, l_snr_sum_ol), 1); // Q4

    // snr_sum_ol = 10.0f * (float)log10( snr_sum_ol );
    let snr_sum_ol = vad_snr_log(l_snr_sum_ol, LG10);

    // snr_sum_HE_SAD = 10.0f * (float)log10( snr_sum_HE_SAD );
    let snr_sum_he_sad = vad_snr_log(acc.l_snr_sum_he_sad, LG10);
    (snr_sum_ol, snr_sum_he_sad)
}

/// `wb_vad_fx`: the threshold `thr1` of the SAD decision, from the long-term SNR and the signal
/// dynamics. `lp_snr` is recomputed (Q8), and returned with it.
fn wb_vad_thr1(st: &EncoderState, thresholds: &SnrThresholds) -> (i16, i16) {
    let mut lp_snr = sub(st.lp_speech, st.lp_noise); // Q8

    if sub(lp_snr, st.sign_dyn_lp) < 0 {
        lp_snr = add(lp_snr, 1 << 8); // lp_snr += 1;

        if sub(lp_snr, st.sign_dyn_lp) > 0 {
            lp_snr = st.sign_dyn_lp;
        }
    }

    // thr1 = nk * lp_snr + nc*1.0 + nv * ( st->Etot_v_h2 - nv_ofs);   Linear function for noisy speech
    let mut l_tmp = l_shl(
        l_mult(sub(st.etot_v_h2, thresholds.nv_ofs), thresholds.nv),
        7,
    ); // Q8+Q8+1 +7 --> Q24
    l_tmp = l_mac(l_tmp, thresholds.nc, 32767); // Q8+Q15+1 = Q24
    let mut thr1 = mac_r(l_tmp, lp_snr, thresholds.nk); // Q8+Q15+1 - 16 --> Q8

    if sub(lp_snr, 20 * (1 << 8)) > 0 {
        // if (lp_snr > 20.0f )
        // thr1 = thr1 + 0.3f * (lp_snr - 20.0f);
        thr1 = add(thr1, mult(9830, sub(lp_snr, 20 * (1 << 8)))); // Q15*Q8+1 -16 --> Q8

        if sub(st.max_band, 16) == 0
            && sub(lp_snr, 40 * 256) > 0
            && sub(thr1, 6600) > 0
            && sub(st.lp_speech, 11520) < 0
        {
            thr1 = 6600;
        }
    }
    (thr1, lp_snr)
}

/// What the WB / SWB decision of `wb_vad_fx` hands back besides the flag.
struct WbDecision {
    flag: i16,
    local_vad: i16,
    noisy_speech_ho: i16,
    clean_speech_ho: i16,
    local_vad_he_sad: i16,
}

/// `wb_vad_fx`, WB / SWB / FB input: outlier modification of `thr1` and the SNR sum, the HE1
/// decision with its hangovers, the background stationarity and the final decision with the
/// hangover. `thr1` and `snr_sum` are updated in place.
#[allow(clippy::too_many_arguments)]
fn wb_vad_decide_wb(
    st: &mut EncoderState,
    acc: &BandSnr,
    curve: &SnrCurve,
    thresholds: &SnrThresholds,
    lp_snr: i16,
    snr_sum_ol: i16,
    snr_sum_he_sad: i16,
    thr1: &mut i16,
    snr_sum: &mut i16,
) -> WbDecision {
    // Outlier Detection first calculates thr1_ol and snr_sum_ol instead of modyfying thr1 and snr_sum
    let mut snr_sum_ol = snr_sum_ol;
    let mut thr1_ol = *thr1;
    let mut hangover_short: i16 = 3;

    if sub(lp_snr, thresholds.th_clean) < 0 {
        hangover_short = 4;

        // In this section the modified nk, and nc are used
        let coder_type_high = |coder_type: i16| sub(coder_type, UNVOICED) > 0;
        if (sub(acc.snr_outlier_index, 4) <= 0
            && coder_type_high(st.last_coder_type)
            && st.opt_sc_vbr != 0)
            || (sub(acc.snr_outlier_index, 4) <= 0
                && coder_type_high(st.last_7k2_coder_type)
                && st.opt_sc_vbr == 0)
        {
            thr1_ol = sub(thr1_ol, 1 << 8); // thr1_ol = thr1 - 1.0f;
                                            // snr_sum_ol = 10.0f * (float)log10( st->L_snr_sum_vad );
            snr_sum_ol = vad_snr_log(st.l_snr_sum_vad, LG10); // snr in Q8
        } else if (!coder_type_high(st.last_coder_type)
            && l_sub(acc.l_snr_outlier, MAX_SNR_OUTLIER_2_FX) < 0
            && st.opt_sc_vbr != 0)
            || (!coder_type_high(st.last_7k2_coder_type)
                && l_sub(acc.l_snr_outlier, MAX_SNR_OUTLIER_2_FX) < 0
                && st.opt_sc_vbr == 0)
        {
            // thr1_ol = thr1 + (float)(1.0f - 0.04f * snr_outlier);
            let l_tmp2 = msub_32_16(1 << (24 - 16), acc.l_snr_outlier, 20972); // (1.0)Q24(Q8 in high 32bit word) - Q4*Q19+1
            let tmp2 = round_word(l_shl(l_tmp2, 16)); // high word is in Q8
            thr1_ol = add(thr1_ol, tmp2); // (Q8 , Q8)
        } else {
            // thr1_ol = thr1 + max(0, (float)(0.6f - 0.01f * L_snr_outlier));
            thr1_ol = *thr1;
            let l_tmp2 = msub_32_16(614, acc.l_snr_outlier, 20972); // 0.6 Q26(Q10 in high word) - Q4*Q21+1
            let tmp2 = round_word(l_shl(l_tmp2, 14)); // Q10(high word)+ 14 -16 --> Q8
            if l_tmp2 > 0 {
                thr1_ol = add(thr1_ol, tmp2); // Q24 >>16 + Q8
            }
        }
    }

    // apply outlier modification
    *snr_sum = snr_sum_ol; // NB: no outlier modification
    *thr1 = thr1_ol;

    // DTX HANGOVER is in pre_proc_fx()
    let flag_he1 = wb_vad_he1(st, acc, curve);

    // Calculate background stationarity
    if flag_he1 == 0 && st.first_noise_updt > 0 {
        wb_vad_bcg_flux(st, acc.snr_sumt);
    }

    let mut flag: i16 = 0;
    let mut local_vad: i16 = 0;
    let mut noisy_speech_ho: i16 = 0;
    let mut clean_speech_ho: i16 = 0;
    // if ( snr_sum > thr1 && flag_he1 == 1 )  Speech present
    if sub(*snr_sum, *thr1) > 0 && sub(flag_he1, 1) == 0 {
        flag = 1;
        local_vad = 1;

        st.nb_active_frames = add(st.nb_active_frames, 1); // Counter of consecutive active speech frames

        if sub(st.nb_active_frames, ACTIVE_FRAMES_FX) >= 0 {
            st.nb_active_frames = ACTIVE_FRAMES_FX;
            st.hangover_cnt = 0; // Reset the counter of hangover frames after at least "active_frames" speech frames
        }

        // inside HO period
        if sub(st.hangover_cnt, HANGOVER_LONG_FX) < 0 && st.hangover_cnt != 0 {
            st.hangover_cnt = add(st.hangover_cnt, 1);
        }
    } else {
        // Reset the counter of speech frames necessary to start hangover algorithm
        st.nb_active_frames = 0;

        if sub(st.hangover_cnt, HANGOVER_LONG_FX) < 0 {
            // inside HO period
            st.hangover_cnt = add(st.hangover_cnt, 1);
        }

        if sub(st.hangover_cnt, hangover_short) <= 0 {
            // "hard" hangover
            if sub(lp_snr, thresholds.th_clean) < 0
                && st.opt_sc_vbr != 0
                && sub(st.hangover_cnt, 2) >= 0
            {
                noisy_speech_ho = 1;
            }
            if sub(lp_snr, thresholds.th_clean) >= 0
                && st.opt_sc_vbr != 0
                && sub(st.hangover_cnt, 2) >= 0
            {
                clean_speech_ho = 1;
            }
            flag = 1; // HO
        }
    }

    // localVAD and vad_flag for HE-SAD - in parallel with normal localVAD and vad_flag
    let mut local_vad_he_sad: i16 = 0;
    if sub(snr_sum_he_sad, *thr1) > 0 && sub(flag_he1, 1) == 0 {
        // Speech present
        local_vad_he_sad = 1;
    }

    WbDecision {
        flag,
        local_vad,
        noisy_speech_ho,
        clean_speech_ho,
        local_vad_he_sad,
    }
}

/// `wb_vad_fx`, WB / SWB / FB input: the HE1 primary decision and its two hangovers (the counter
/// of active frames, then the "soft" hangover driven by `mssnr_hov`). Returns `flag_he1`.
fn wb_vad_he1(st: &mut EncoderState, acc: &BandSnr, curve: &SnrCurve) -> i16 {
    let mut flag_he1: i16 = 0;

    if l_sub(acc.l_mssnr, curve.l_vad_thr) > 0 {
        flag_he1 = 1; // he1 primary decision
        st.nb_active_frames_he1 = add(st.nb_active_frames_he1, 1); // Counter of consecutive active speech frames

        if sub(st.nb_active_frames_he1, ACTIVE_FRAMES_FX) >= 0 {
            st.nb_active_frames_he1 = ACTIVE_FRAMES_FX;
            st.hangover_cnt_he1 = 0; // Reset the counter of hangover frames after at least "active_frames" speech frames
        }

        // inside HO period
        if sub(st.hangover_cnt_he1, HANGOVER_LONG_HE_FX) < 0 && st.hangover_cnt_he1 != 0 {
            st.hangover_cnt_he1 = add(st.hangover_cnt_he1, 1);
        }

        if st.soft_hangover > 0 {
            st.soft_hangover = sub(st.soft_hangover, 1);
        }
    } else {
        // Reset the counter of speech frames necessary to start hangover algorithm
        st.nb_active_frames_he1 = 0;
    }

    let snr_idx = curve.snr_idx as usize;
    if sub(st.voiced_burst, 3) > 0 {
        if sub(st.bcg_flux, 640) < 0 {
            // Q4
            st.soft_hangover = HANGOVER_SF_TBL_FX[add(curve.snr_idx, 3) as usize];
        } else {
            st.soft_hangover = HANGOVER_SF_TBL_FX[snr_idx];
        }
    }

    let mut hangover_hd = HANGOVER_HD_TBL_FX[snr_idx];

    if sub(st.bcg_flux, 640) < 0 {
        hangover_hd = add(shr(hangover_hd, 1), 1);
    }

    // VAD hangover for he1
    if flag_he1 == 0 && st.soft_hangover > 0 {
        if l_sub(acc.l_mssnr_hov, curve.l_vad_thr) > 0 {
            flag_he1 = 1;
            st.soft_hangover = sub(st.soft_hangover, 1);
        } else {
            st.soft_hangover = 0;
        }

        if st.soft_hangover < 0 {
            st.soft_hangover = 0;
        }
    }

    if flag_he1 == 0 && sub(st.hangover_cnt_he1, hangover_hd) < 0 && st.soft_hangover == 0 {
        flag_he1 = 1;
        st.hangover_cnt_he1 = add(st.hangover_cnt_he1, 1);
    }
    flag_he1
}

/// `wb_vad_fx`, WB / SWB / FB input: the long-term background fluctuation `bcg_flux` follows the
/// SNR sum `snr_sumt` (Q4), quickly during the initialisation period and slowly after it.
fn wb_vad_bcg_flux(st: &mut EncoderState, snr_sumt: i16) {
    if sub(snr_sumt, st.bcg_flux) > 0 {
        let initial = st.bcg_flux_init > 0;
        st.bcg_flux_init = st.bcg_flux_init.wrapping_sub(1); // st->bcg_flux_init-- > 0
        if initial {
            if sub(snr_sumt, add(st.bcg_flux, 800)) > 0 {
                // st->bcg_flux = 0.9f * st->bcg_flux + (1-0.9f)*(st->bcg_flux+50);
                st.bcg_flux = mac_r(l_mult(st.bcg_flux, 29491), add(st.bcg_flux, 800), 3277);
            // Q4
            } else {
                // st->bcg_flux = 0.9f * st->bcg_flux + (1-0.9f)*snr_sumt
                st.bcg_flux = mac_r(l_mult(st.bcg_flux, 29491), snr_sumt, 3277);
                // Q4
            }
        } else if sub(snr_sumt, add(st.bcg_flux, 160)) > 0 {
            // st->bcg_flux = 0.99f * st->bcg_flux + (1-0.99f)*(st->bcg_flux+10);
            st.bcg_flux = mac_r(l_mult(st.bcg_flux, 32440), add(st.bcg_flux, 160), 328);
        // Q4
        } else {
            // st->bcg_flux = 0.99f * st->bcg_flux + (1-0.99f)*snr_sumt;
            st.bcg_flux = mac_r(l_mult(st.bcg_flux, 32440), snr_sumt, 328); // Q4
        }
    } else {
        let initial = st.bcg_flux_init > 0;
        st.bcg_flux_init = st.bcg_flux_init.wrapping_sub(1); // st->bcg_flux_init-- > 0
        if initial {
            if sub(snr_sumt, sub(st.bcg_flux, 480)) < 0 {
                // st->bcg_flux = 0.95f * st->bcg_flux + (1-0.95f)*(st->bcg_flux-30);
                st.bcg_flux = mac_r(l_mult(st.bcg_flux, 31130), sub(st.bcg_flux, 480), 1638);
            // Q4
            } else {
                // st->bcg_flux = 0.95f * st->bcg_flux + (1-0.95f)*snr_sumt;
                st.bcg_flux = mac_r(l_mult(st.bcg_flux, 31130), snr_sumt, 1638);
                // Q4
            }
        } else if sub(snr_sumt, sub(st.bcg_flux, 160)) < 0 {
            // st->bcg_flux = 0.9992f * st->bcg_flux + (1-0.9992f)*(st->bcg_flux-10);
            st.bcg_flux = mac_r(l_mult(st.bcg_flux, 32742), sub(st.bcg_flux, 160), 26);
        // Q4
        } else {
            // st->bcg_flux = 0.9992f * st->bcg_flux + (1-0.9992f)*snr_sumt;
            st.bcg_flux = mac_r(l_mult(st.bcg_flux, 32742), snr_sumt, 26); // Q4
        }
    }

    st.bcg_flux_init = st.bcg_flux_init.max(0);
}

/// What the NB decision of `wb_vad_fx` hands back besides the flag, with the threshold it used.
struct NbDecision {
    flag: i16,
    local_vad: i16,
    nb_speech_ho: i16,
    local_vad_he_sad: i16,
    thr1: i16,
}

/// `wb_vad_fx`, NB input: the decision with the low-SNR threshold lowering and the hangover of
/// `HANGOVER_LONG_NB_FX` frames.
fn wb_vad_decide_nb(
    st: &mut EncoderState,
    thresholds: &SnrThresholds,
    lp_snr: i16,
    snr_sum: i16,
    snr_sum_he_sad: i16,
    thr1: i16,
) -> NbDecision {
    // Add localVAD_HE_SAD also for NB operation for use with speech music classifier
    let mut local_vad_he_sad: i16 = 0;
    if sub(snr_sum_he_sad, thr1) > 0 {
        local_vad_he_sad = 1;
    }

    let mut local_vad: i16 = 0; // safety inits for fx
    if sub(snr_sum, thr1) > 0 {
        // Speech present, possibly in hangover
        st.nb_active_frames = add(st.nb_active_frames, 1); // Counter of consecutive active speech frames
        if sub(st.nb_active_frames, ACTIVE_FRAMES_FX) >= 0 {
            st.nb_active_frames = ACTIVE_FRAMES_FX;
            st.hangover_cnt = 0; // Reset the counter of hangover frames after at least "active_frames" speech frames
        }

        local_vad = 1;
    } else {
        st.nb_active_frames = 0; // Reset the counter of speech frames necessary to start hangover algorithm
    }

    let mut thr1_nb_mod = thr1; // thr1 may be adjusted after this point
    if sub(st.hangover_cnt, HANGOVER_LONG_NB_FX) < 0 {
        st.hangover_cnt = add(st.hangover_cnt, 1);

        if sub(lp_snr, 4864) < 0 {
            // 19.0f Q8, very low SNR
            thr1_nb_mod = sub(thr1_nb_mod, 1331); // thr1 -= 5.2f;
        } else if sub(lp_snr, 8960) < 0 {
            // 35 in Q8, low SNR
            thr1_nb_mod = sub(thr1_nb_mod, 512); // thr1 -= 2.0f;
        }
    }

    let mut thr2 = sub(thr1_nb_mod, 384); // thr2 = thr1 - 1.5f; , clean speech

    // -dtx condition dependency in noisy speech
    let mut tmp: i16 = 333; // 1.3f;
    if st.opt_dtx_on == 0 {
        tmp = 282; // 1.10f;
    }
    if sub(lp_snr, thresholds.th_clean) < 0 {
        thr2 = sub(thr1_nb_mod, tmp); // thr2 = thr1 - [ 1.10 || 1.3 ];
    }

    let mut flag: i16 = 0;
    if sub(snr_sum, thr1_nb_mod) > 0 {
        // Speech assumed present, even though lowered thr1
        flag = 1;
    }

    let mut nb_speech_ho: i16 = 0;
    if sub(snr_sum, thr1_nb_mod) < 0 && sub(snr_sum, thr2) > 0 {
        // Speech present
        flag = 1;
        local_vad = 0;
        nb_speech_ho = 1;
    }
    NbDecision {
        flag,
        local_vad,
        nb_speech_ho,
        local_vad_he_sad,
        thr1: thr1_nb_mod, // needed for st->vadnoise update below
    }
}

/// `wb_vad_fx`, the updates after the decision: the primary activity trackers and the registers
/// of the last 50 decisions and the last 16 primary decisions.
fn wb_vad_updates(st: &mut EncoderState, flag: i16, local_vad: i16, local_vad_he_sad: i16) {
    st.prim_act_quick = mult_r(26214, st.prim_act_quick); // Q15

    if local_vad != 0 {
        st.prim_act_quick = add(6554, st.prim_act_quick); // Q15
    }

    st.prim_act_slow = mult_r(32440, st.prim_act_slow); // Q15

    if local_vad != 0 {
        st.prim_act_slow = add(328, st.prim_act_slow); // Q15
    }

    let mut tmp = st.prim_act_slow;
    if sub(st.prim_act_quick, st.prim_act_slow) <= 0 {
        tmp = st.prim_act_quick;
    }
    // st->prim_act = 0.1f * tmp + (1.0f-0.1f)* st->prim_act;
    st.prim_act = mac_r(l_mult(3277, tmp), 29491, st.prim_act);

    st.prim_act_quick_he = mult_r(26214, st.prim_act_quick_he); // Q15
    if local_vad_he_sad != 0 {
        st.prim_act_quick_he = add(6554, st.prim_act_quick_he); // Q15
    }

    st.prim_act_slow_he = mult_r(32440, st.prim_act_slow_he); // Q15
    if local_vad_he_sad != 0 {
        st.prim_act_slow_he = add(328, st.prim_act_slow_he); // Q15
    }

    tmp = st.prim_act_slow_he;
    if sub(st.prim_act_quick_he, st.prim_act_slow_he) <= 0 {
        tmp = st.prim_act_quick_he;
    }
    st.prim_act_he = mac_r(l_mult(3277, tmp), 29491, st.prim_act_he);

    if st.l_vad_flag_reg_h & 0x40000 != 0 {
        // 0x4000L = 0x01L << 18
        st.vad_flag_cnt_50 = sub(st.vad_flag_cnt_50, 1);
    }

    st.l_vad_flag_reg_h = l_shl(st.l_vad_flag_reg_h & 0x3fff_ffff, 1);

    if st.l_vad_flag_reg_l & 0x4000_0000 != 0 {
        st.l_vad_flag_reg_h |= 0x01;
    }

    st.l_vad_flag_reg_l = l_shl(st.l_vad_flag_reg_l & 0x3fff_ffff, 1);

    if flag != 0 {
        // should not include the extra DTX hangover
        st.l_vad_flag_reg_l |= 0x01;
        st.vad_flag_cnt_50 = add(st.vad_flag_cnt_50, 1);
    }

    if st.l_vad_prim_reg & 0x8000 != 0 {
        // 0x8000L = 1L << 15
        st.vad_prim_cnt_16 = sub(st.vad_prim_cnt_16, 1);
    }

    st.l_vad_prim_reg = l_shl(st.l_vad_prim_reg & 0x3fff_ffff, 1);

    if local_vad != 0 {
        st.l_vad_prim_reg |= 0x01;
        st.vad_prim_cnt_16 = add(st.vad_prim_cnt_16, 1);
    }
}

/// `wb_vad_fx`: the primary voice activity decision of the 12.8 kHz FFT analysis. `fr_bands`
/// holds the two half-frames' band energies (`2 * NB_BANDS`, Q_new + QSCALE). Returns the flag
/// (with hangover); `local_vad` is the decision without it, `local_vad_he_sad` the HE-SAD one.
/// `st.flag_noisy_speech_snr` is the reference's `flag_noisy_speech_snr` output (the only caller
/// passes the state's own field).
pub fn wb_vad(
    st: &mut EncoderState,
    fr_bands: &[i32],
    local_vad: &mut i16,
    noisy_speech_ho: &mut i16,
    clean_speech_ho: &mut i16,
    nb_speech_ho: &mut i16,
    snr_sum_he: &mut i16,
    local_vad_he_sad: &mut i16,
    q_new: i16,
) -> i16 {
    let vad_bwidth = st.input_bwidth;
    let thresholds = wb_vad_thresholds(st, vad_bwidth);

    *noisy_speech_ho = 0;
    *clean_speech_ho = 0;
    *nb_speech_ho = 0;

    // compute SNR for each band & total
    let lp_snr = sub(st.lp_speech, st.lp_noise); // Q8
    let curve = wb_vad_snr_curve(lp_snr);

    *snr_sum_he = 0;
    let mut acc = wb_vad_band_loop(st, fr_bands, q_new, &thresholds, &curve);
    let (snr_sum_ol, snr_sum_he_sad) = wb_vad_snr_sums(st, &mut acc, &curve, lp_snr);
    let mut snr_sum = snr_sum_ol; // note for NB no outlier modification
    *snr_sum_he = snr_sum_he_sad;

    // compute thr1 for SAD decision
    let (mut thr1, lp_snr) = wb_vad_thr1(st, &thresholds);

    let flag;
    if sub(vad_bwidth, NB) != 0 {
        // WB input: SNR threshold computing, hangover control & final VAD decision
        let decision = wb_vad_decide_wb(
            st,
            &acc,
            &curve,
            &thresholds,
            lp_snr,
            snr_sum_ol,
            snr_sum_he_sad,
            &mut thr1,
            &mut snr_sum,
        );
        flag = decision.flag;
        *local_vad = decision.local_vad;
        *noisy_speech_ho = decision.noisy_speech_ho;
        *clean_speech_ho = decision.clean_speech_ho;
        *local_vad_he_sad = decision.local_vad_he_sad;
    } else {
        // NB input
        let decision = wb_vad_decide_nb(st, &thresholds, lp_snr, snr_sum, snr_sum_he_sad, thr1);
        flag = decision.flag;
        *local_vad = decision.local_vad;
        *nb_speech_ho = decision.nb_speech_ho;
        *local_vad_he_sad = decision.local_vad_he_sad;
        thr1 = decision.thr1;
    }

    st.flag_noisy_speech_snr = 0;
    if vad_bwidth != NB {
        if sub(lp_snr, TH16_2_NFLAG_FX) < 0 {
            // now 27, original threshold: 35dB
            st.flag_noisy_speech_snr = 1;
        }
    } else if sub(lp_snr, TH8_1_NFLAG_FX) < 0 {
        // now 20.0
        st.flag_noisy_speech_snr = 1;
    }

    // SC-VBR
    st.vadsnr = snr_sum; // for ppp, voiced_enc
    st.vadnoise = thr1; // used in nb for find_uv

    // Updates
    wb_vad_updates(st, flag, *local_vad, *local_vad_he_sad);

    flag
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn starts_with_the_hangover_active_and_the_registers_clear() {
        let mut v = [7i16; 15];
        let mut r = [7i32; 3];
        let [a, b, c, d, e, f, g, h, i, j, k, l, m, n, o] = &mut v;
        let [r0, r1, r2] = &mut r;
        wb_vad_init(a, b, c, d, e, f, g, h, i, j, k, r0, r1, r2, l, m, n, o);
        assert_eq!(r, [0; 3]);
        assert_eq!((v[0], v[1]), (ACTIVE_FRAMES_FX, 0));
        assert_eq!(v[2], 11520);
    }

    #[test]
    fn the_snr_in_db_is_a_base_ten_logarithm_in_q8() {
        // Known answers of the reference: 10 * log10(10.0) = 10 dB and 10 * log10(100.0) = 20 dB
        // for a Q4 energy ratio, in Q8; the unit ratio is 0 whatever the scale.
        assert_eq!(vad_snr_log(16, ONE_LG10), 0);
        assert_eq!(vad_snr_log(160, LG10), 2560);
        assert_eq!(vad_snr_log(1600, LG10), 5120);
    }

    #[test]
    fn a_band_snr_counts_in_full_only_from_the_significance_threshold() {
        let mut sum = 100;
        sign_thr_snr_acc(&mut sum, 40, 28, 4);
        assert_eq!(sum, 140);
        sum = 100;
        sign_thr_snr_acc(&mut sum, 20, 28, 4);
        assert_eq!(sum, 104);
    }

    fn quiet_state() -> Box<EncoderState> {
        let mut st = Box::new(EncoderState::zeroed());
        st.input_bwidth = WB;
        st.bckr = [1000; 20];
        st.enr_o = [1000; 20];
        st.nb_active_frames = ACTIVE_FRAMES_FX;
        st.lp_speech = 11520;
        st.hangover_cnt_dtx = HANGOVER_LONG_FX;
        st.hangover_cnt_music = HANGOVER_LONG_MUSIC_FX;
        st.nb_active_frames_he1 = ACTIVE_FRAMES_FX;
        st.bcg_flux = 1120;
        st
    }

    #[test]
    fn a_signal_at_the_background_level_ends_in_inactive_frames() {
        let mut st = quiet_state();
        let bands = [1000i32; 40];
        let mut flags = Vec::new();
        for _ in 0..16 {
            let (mut local, mut noisy, mut clean, mut nb, mut sum_he, mut he_sad) =
                (7, 7, 7, 7, 7, 7);
            let flag = wb_vad(
                &mut st,
                &bands,
                &mut local,
                &mut noisy,
                &mut clean,
                &mut nb,
                &mut sum_he,
                &mut he_sad,
                10,
            );
            assert_eq!((local, he_sad), (0, 0));
            flags.push(flag);
        }
        // The first frames ride the hangover of the initial state, the last ones are inactive.
        assert_eq!(flags[0], 1);
        assert_eq!(flags[15], 0);
        assert_eq!(st.hangover_cnt, HANGOVER_LONG_FX);
    }

    #[test]
    fn speech_far_above_the_background_is_active_and_resets_the_hangover() {
        let mut st = quiet_state();
        st.hangover_cnt = HANGOVER_LONG_FX;
        let bands = [4_000_000i32; 40];
        let mut last = 0;
        for _ in 0..6 {
            let (mut local, mut noisy, mut clean, mut nb, mut sum_he, mut he_sad) =
                (0, 0, 0, 0, 0, 0);
            last = wb_vad(
                &mut st,
                &bands,
                &mut local,
                &mut noisy,
                &mut clean,
                &mut nb,
                &mut sum_he,
                &mut he_sad,
                10,
            );
            assert_eq!(local, last);
        }
        assert_eq!(last, 1);
        assert_eq!(st.nb_active_frames, ACTIVE_FRAMES_FX);
        assert_eq!(st.hangover_cnt, 0);
    }

    #[test]
    fn the_dtx_hangover_follows_the_activity_history() {
        let mut st = Box::new(EncoderState::zeroed());
        st.core = AMR_WB_CORE;
        st.input_bwidth = WB;
        st.nb_active_frames = ACTIVE_FRAMES_FX;
        st.hangover_cnt_dtx = 4;
        st.hangover_terminate_flag = 1;
        let mut hover = 0;
        // An active frame with enough active frames before it: speech, the hangover restarts.
        assert_eq!(dtx_hangover_addition(&mut st, 1, 1, 0, 0, &mut hover), 1);
        assert_eq!(
            (st.hangover_cnt_dtx, st.hangover_terminate_flag, hover),
            (0, 0, 0)
        );
        // An inactive frame inside the short hangover is still coded active, and is flagged as a
        // hangover frame when the plain VAD said inactive.
        st.hangover_cnt_music = HANGOVER_LONG_MUSIC_FX;
        assert_eq!(dtx_hangover_addition(&mut st, 0, 0, 0, 0, &mut hover), 1);
        assert_eq!((st.hangover_cnt_dtx, hover), (1, 1));
    }
}
