//! TS 26.442 `lib_enc/comvad_decision.c`: the decision of the CLDFB-domain VAD (SNR against a
//! threshold, hangover, adaptation of the foreground/background energy models) and the harmonised
//! hangover `cldfb_addition` for the primary VAD.

// Index loops mirror the reference's `for (i = ...)` over several arrays at once.
#![allow(clippy::needless_range_loop)]

use crate::evs::basop::mpy_32_16_1;
use crate::evs::cnst::{CLDFBVAD_NB_ID, CLDFBVAD_SWB_ID, CLDFBVAD_WB_ID, SILENCE, UNKNOWN_NOISE};
use crate::evs::com::basop_util::limit_scale32;
use crate::evs::enc::snr_calc::construct_snr_thresh;
use crate::evs::enc::state::TCldfbVadState;
use crate::evs::enc::vad_basop::{vad_l_add, vad_l_cmp};
use crate::evs::rom::{LS_MIN_SILENCE_SNR, LT_MIN_SILENCE_SNR};
use crate::itu::basic_ops::{add, extract_h, l_add, l_deposit_l, l_shl, l_shr, l_sub, norm_l, sub};
use crate::itu::stl2009::div_l;

/// `comvad_hangover` for the super-wideband (and full-band) detector.
fn comvad_hangover_swb(
    lt_snr_org: i32,
    snr: i32,
    snr_flux: i32,
    vad_flag: i16,
    pre_res_hang_num: i16,
    continuous_speech_num2: i16,
    noisy_type: i16,
) -> i16 {
    let mut speech_flag = pre_res_hang_num;
    if vad_flag != 0 {
        speech_flag = 4;
        if l_sub(lt_snr_org, 117_440_509) > 0 {
            // 3.5 Q25
            speech_flag = 3;
        }

        if sub(continuous_speech_num2, 8) < 0 && l_sub(lt_snr_org, 134_217_724) < 0 {
            // 4.0 Q25
            speech_flag = sub(8, continuous_speech_num2);
        } else if l_sub(snr_flux, 26_843_545) > 0 && sub(continuous_speech_num2, 24) > 0 {
            // 0.8 Q25
            if l_sub(lt_snr_org, 120_795_952) > 0 {
                // 3.6 Q25
                speech_flag = 3;
            } else if l_sub(lt_snr_org, 87_241_521) > 0 {
                // 2.6 Q25
                speech_flag = 3;
            } else if l_sub(lt_snr_org, 53_687_090) > 0 {
                // 1.6 Q25
                speech_flag = 4;
            } else {
                speech_flag = 5;
            }
            speech_flag = sub(speech_flag, 1);
        }

        if sub(continuous_speech_num2, 120) < 0 {
            if l_sub(snr, 50_331_647) > 0 {
                // 1.5 Q25
                speech_flag = 9;
            } else if l_sub(snr, 33_554_431) > 0 && sub(speech_flag, 7) < 0 {
                // 1.0 Q25
                speech_flag = 7;
            } else if sub(speech_flag, 3) < 0 {
                speech_flag = 3;
            }
            if sub(speech_flag, 3) > 0 {
                speech_flag = sub(speech_flag, 2);
            }
        } else if l_sub(lt_snr_org, 120_795_952) > 0 {
            // 3.6 Q25
            speech_flag = 1;
        } else if l_sub(lt_snr_org, 100_663_293) > 0 {
            // 3.0 Q25
            speech_flag = 2;
        } else if l_sub(lt_snr_org, 83_886_078) > 0 {
            // 2.5 Q25
            speech_flag = 3;
        } else if l_sub(lt_snr_org, 67_108_862) > 0 {
            // 2.0 Q25
            speech_flag = 3;
        } else if l_sub(lt_snr_org, 50_331_647) > 0 {
            // 1.5 Q25
            speech_flag = 4;
        } else {
            speech_flag = 5;
        }

        if sub(noisy_type, SILENCE) == 0 {
            speech_flag = 6;
        }
    }
    speech_flag
}

/// `comvad_hangover` for the wideband detector.
fn comvad_hangover_wb(
    lt_snr_org: i32,
    snr: i32,
    snr_flux: i32,
    vad_flag: i16,
    pre_res_hang_num: i16,
    continuous_speech_num2: i16,
    noisy_type: i16,
) -> i16 {
    let mut speech_flag = pre_res_hang_num;
    if vad_flag != 0 {
        if l_sub(lt_snr_org, 117_440_509) > 0 {
            // 3.5 Q25
            speech_flag = 1;
        } else {
            speech_flag = 2;
        }

        if sub(continuous_speech_num2, 8) < 0 && l_sub(lt_snr_org, 134_217_724) < 0 {
            // 4.0 Q25
            speech_flag = sub(8, continuous_speech_num2);
        } else if l_sub(snr_flux, 30_198_988) > 0 && sub(continuous_speech_num2, 50) > 0 {
            // 0.9 Q25
            if l_sub(lt_snr_org, 120_795_952) > 0 {
                // 3.6 Q25
                speech_flag = 1;
            } else if l_sub(lt_snr_org, 87_241_521) > 0 {
                // 2.6 Q25
                speech_flag = 5;
            } else if l_sub(lt_snr_org, 53_687_090) > 0 {
                // 1.6 Q25
                speech_flag = 6;
            } else {
                speech_flag = 7;
            }
            if sub(speech_flag, 1) > 0 {
                speech_flag = sub(speech_flag, 1);
            }
        }

        if sub(continuous_speech_num2, 120) < 0 {
            if l_sub(snr, 50_331_647) > 0 {
                // 1.5 Q25
                speech_flag = 6;
            } else if l_sub(snr, 33_554_431) > 0 && sub(speech_flag, 5) < 0 {
                // 1.0 Q25
                speech_flag = 5;
            } else if l_sub(snr, 26_843_545) > 0
                && l_sub(lt_snr_org, 67_108_862) < 0
                && sub(speech_flag, 4) < 0
            {
                // 0.8 Q25, 2.0 Q25
                speech_flag = 4;
            } else if sub(speech_flag, 3) < 0 {
                speech_flag = 3;
            }
        } else if l_sub(lt_snr_org, 120_795_952) > 0 {
            // 3.6 Q25
            speech_flag = 1;
        } else if l_sub(lt_snr_org, 100_663_293) > 0 {
            // 3.0 Q25
            speech_flag = 2;
        } else if l_sub(lt_snr_org, 83_886_078) > 0 {
            // 2.5 Q25
            speech_flag = 2;
        } else if l_sub(lt_snr_org, 67_108_862) > 0 {
            // 2.0 Q25
            speech_flag = 3;
        } else {
            speech_flag = 3;
        }

        if sub(noisy_type, SILENCE) == 0 {
            speech_flag = 6;
        }
    }
    speech_flag
}

/// `comvad_hangover` for the narrowband detector.
fn comvad_hangover_nb(
    lt_snr_org: i32,
    snr: i32,
    l_snr: i32,
    snr_flux: i32,
    vad_flag: i16,
    pre_res_hang_num: i16,
    continuous_speech_num2: i16,
    noisy_type: i16,
) -> i16 {
    let mut speech_flag = pre_res_hang_num;
    if vad_flag != 0 {
        let l_snr_add = l_add(0x0199_999a, mpy_32_16_1(l_snr, 0x0ccd));

        if l_sub(lt_snr_org, 117_440_509) > 0 {
            // 3.5 Q25
            speech_flag = 3;
        } else {
            speech_flag = 4;
        }

        if sub(continuous_speech_num2, 8) < 0 && l_sub(lt_snr_org, 134_217_724) < 0 {
            // 4.0 Q25
            speech_flag = sub(8, continuous_speech_num2);
        } else if l_sub(snr_flux, l_snr_add) > 0 && sub(continuous_speech_num2, 24) > 0 {
            if l_sub(lt_snr_org, 120_795_952) > 0 {
                // 3.6 Q25
                speech_flag = 3;
            } else if l_sub(lt_snr_org, 87_241_521) > 0 {
                // 2.6 Q25
                speech_flag = 8;
            } else if l_sub(lt_snr_org, 40_265_317) > 0 {
                // 1.2 Q25
                speech_flag = 10;
            } else {
                speech_flag = 12;
            }

            if sub(speech_flag, 2) > 0 {
                speech_flag = sub(speech_flag, 2);
            }
        }

        if sub(continuous_speech_num2, 120) < 0 {
            if l_sub(snr, 50_331_647) > 0 {
                // 1.5 Q25
                speech_flag = 10;
            } else if l_sub(snr, 33_554_431) > 0 && sub(speech_flag, 7) < 0 {
                // 1.0 Q25
                speech_flag = 7;
            } else if sub(speech_flag, 3) < 0 && sub(continuous_speech_num2, 12) > 0 {
                speech_flag = 3;
            }
        } else if l_sub(lt_snr_org, 120_795_952) > 0 {
            // 3.6 Q25
            speech_flag = 2;
        } else if l_sub(lt_snr_org, 100_663_293) > 0 {
            // 3.0 Q25
            speech_flag = 2;
        } else if l_sub(lt_snr_org, 83_886_078) > 0 {
            // 2.5 Q25
            speech_flag = 3;
        } else if l_sub(lt_snr_org, 67_108_862) > 0 {
            // 2.0 Q25
            speech_flag = 3;
        } else if l_sub(lt_snr_org, 50_331_647) > 0 {
            // 1.5 Q25
            speech_flag = 4;
        } else {
            speech_flag = 4;
        }

        if sub(noisy_type, SILENCE) == 0 {
            speech_flag = 2;
        }
    }
    speech_flag
}

/// `comvad_hangover`: the number of hangover frames after the current decision `vad_flag`,
/// chosen by bandwidth from the long-time SNR, the SNR flux and the run of speech frames.
pub fn comvad_hangover(
    lt_snr_org: i32,
    snr: i32,
    l_snr: i32,
    snr_flux: i32,
    bw_index: i16,
    vad_flag: i16,
    pre_res_hang_num: i16,
    continuous_speech_num2: i16,
    noisy_type: i16,
) -> i16 {
    let mut speech_flag = if sub(bw_index, CLDFBVAD_SWB_ID) == 0 {
        comvad_hangover_swb(
            lt_snr_org,
            snr,
            snr_flux,
            vad_flag,
            pre_res_hang_num,
            continuous_speech_num2,
            noisy_type,
        )
    } else if sub(bw_index, CLDFBVAD_WB_ID) == 0 {
        comvad_hangover_wb(
            lt_snr_org,
            snr,
            snr_flux,
            vad_flag,
            pre_res_hang_num,
            continuous_speech_num2,
            noisy_type,
        )
    } else {
        // NB
        comvad_hangover_nb(
            lt_snr_org,
            snr,
            l_snr,
            snr_flux,
            vad_flag,
            pre_res_hang_num,
            continuous_speech_num2,
            noisy_type,
        )
    };

    if sub(vad_flag, 1) == 0 {
        if sub(noisy_type, SILENCE) != 0 {
            speech_flag = speech_flag.wrapping_sub(1);
        } else {
            speech_flag = sub(speech_flag, 3);
        }
        speech_flag = speech_flag.max(0);
    }

    speech_flag
}

/// Adds the current frame to the foreground energy sum when it is louder than the background
/// (`comvad_decision`'s `frameloop > 25` block). Returns the new `fg_energy`.
fn comvad_update_foreground(
    st: &mut TCldfbVadState,
    mut fg_energy: i32,
    bg_energy: i32,
    frame_energy: i32,
    frame_energy_q: i16,
) -> i32 {
    if sub(st.fg_energy_count, 512) == 0 {
        fg_energy = mpy_32_16_1(fg_energy, 0x6000);
        st.fg_energy_count = 384;
    }

    let mut frame_energy_mult_fix32 = mpy_32_16_1(frame_energy, st.bg_energy_count);
    let frame_energy_mult_q = sub(frame_energy_q, 15);

    let mut bg_energy_mult_fix32 = mpy_32_16_1(bg_energy, 6);
    let bg_energy_mult_q = sub(st.bg_energy_scale, 15);

    if sub(frame_energy_mult_q, bg_energy_mult_q) > 0 {
        frame_energy_mult_fix32 = l_shr(
            frame_energy_mult_fix32,
            sub(frame_energy_mult_q, bg_energy_mult_q),
        );
    }
    if sub(frame_energy_mult_q, bg_energy_mult_q) < 0 {
        bg_energy_mult_fix32 = l_shr(
            bg_energy_mult_fix32,
            limit_scale32(sub(bg_energy_mult_q, frame_energy_mult_q)),
        );
    }

    if l_sub(frame_energy_mult_fix32, bg_energy_mult_fix32) > 0 {
        let fg_energy_scale = st.fg_energy_scale;
        fg_energy = vad_l_add(
            fg_energy,
            fg_energy_scale,
            frame_energy,
            frame_energy_q,
            &mut st.fg_energy_scale,
        );
        st.fg_energy_count = add(st.fg_energy_count, 1);
    }
    fg_energy
}

/// Raise `vad_flag` when the SNR flux is high for the bandwidth (the three flux/spectral-centre
/// rules of `comvad_decision`). The constants are per bandwidth: `(add, mul)` of the flux
/// threshold `add + lt_snr * mul`, then three `(flux, centre)` pairs.
fn comvad_flux_rules(
    st: &TCldfbVadState,
    snr_flux: i32,
    lt_snr: i32,
    lt_snr_org_cmp: i32,
    mut vad_flag: i16,
) -> i16 {
    // (flux threshold constant, multiplier, [(snr_flux limit, sp_center[3] limit); 3])
    let (lt_snr_add, rules): (i32, [(i32, i16); 3]) = if sub(st.bw_index, CLDFBVAD_NB_ID) == 0 {
        (
            l_add(0x03cc_cccd, mpy_32_16_1(lt_snr, 0x23d7)),
            [
                (50_331_647, 1637), // 1.5 Q25, 1.6 Q10
                (40_265_317, 1944), // 1.2 Q25, 1.9 Q10
                (33_554_431, 3274), // 1.0 Q25, 3.2 Q10
            ],
        )
    } else if sub(st.bw_index, CLDFBVAD_WB_ID) == 0 {
        (
            l_add(0x0433_3333, mpy_32_16_1(lt_snr, 0x1eb8)),
            [
                (53_687_090, 2558), // 1.6 Q25, 2.5 Q10
                (40_265_317, 2864), // 1.2 Q25, 2.8 Q10
                (33_554_431, 4604), // 1.0 Q25, 4.5 Q10
            ],
        )
    } else {
        (
            l_add(0x0433_3333, mpy_32_16_1(lt_snr, 0x28f5)),
            [
                (56_371_444, 2823), // 1.68 Q25, 2.76 Q10
                (41_607_494, 2987), // 1.24 Q25, 2.92 Q10
                (36_909_874, 4706), // 1.10 Q25, 4.6 Q10
            ],
        )
    };

    if l_sub(snr_flux, lt_snr_add) > 0 {
        vad_flag = 1;
    }
    for (flux_limit, centre_limit) in rules {
        if l_sub(snr_flux, flux_limit) > 0
            && sub(st.sp_center[3], centre_limit) > 0
            && lt_snr_org_cmp < 0
        {
            vad_flag = 1;
        }
    }
    vad_flag
}

/// The combination with the primary VAD's decision `vada_flag` (`comvad_decision`'s bandwidth
/// switch after the hangover).
fn comvad_merge_primary(
    st: &TCldfbVadState,
    snr: i32,
    snr_flux: i32,
    music_backgound_f: i16,
    noisy_type: i16,
    vada_flag: i16,
    mut vad_flag: i16,
) -> i16 {
    if sub(st.bw_index, CLDFBVAD_SWB_ID) == 0 || sub(st.bw_index, CLDFBVAD_WB_ID) == 0 {
        // SWB: flux 2.5 / 2.0 Q25; WB: flux 2.2 / 1.7 Q25
        let (flux_high, flux_run) = if sub(st.bw_index, CLDFBVAD_SWB_ID) == 0 {
            (83_886_078, 67_108_862)
        } else {
            (73_819_748, 57_042_532)
        };
        if sub(SILENCE, noisy_type) == 0 && l_sub(snr, 6_710_886) > 0 && vad_flag == 0 {
            // 0.2 Q25
            vad_flag = vada_flag;
        } else if l_sub(st.lf_snr_smooth, 352_321_526) < 0 || sub(SILENCE, noisy_type) != 0 {
            // 10.5 Q25
            if l_sub(snr_flux, flux_high) > 0
                || (st.continuous_speech_num2 > 40 && l_sub(snr_flux, flux_run) > 0)
                || music_backgound_f == 1
            {
                vad_flag |= vada_flag;
            } else if sub(SILENCE, noisy_type) == 0 {
                vad_flag = vada_flag;
            }
        }
    } else if sub(SILENCE, noisy_type) == 0 {
        if l_sub(st.lf_snr_smooth, 419_430_388) > 0 && music_backgound_f == 0 {
            // 12.5 Q25
            vad_flag = vada_flag;
        }
    } else if l_sub(snr_flux, 67_108_862) > 0
        || (st.continuous_speech_num2 > 30 && l_sub(snr_flux, 50_331_647) > 0)
        || music_backgound_f == 1
    {
        // 2.0 Q25, 1.5 Q25
        vad_flag |= vada_flag;
    }
    vad_flag
}

/// `comvad_decision`: the decision of the CLDFB-domain VAD for the current frame. Returns the
/// final `vad_flag` (with the warm-up hangover); `st.vad_flag_for_bk_update` receives the flag
/// before it, and `cldfb_addition` the amount the primary VAD's hangover is harmonised by.
pub fn comvad_decision(
    st: &mut TCldfbVadState,
    l_snr: i32,
    lt_snr_org: i32,
    lt_snr: i32,
    snr_flux: i32,
    snr: i32,
    tsnr: i32,
    frame_energy: i32,
    music_backgound_f: i16,
    frame_energy_q: i16,
    cldfb_addition: &mut i16,
    vada_flag: i16,
) -> i16 {
    // avoid overflows in the following if conditions
    let tsnr = l_shr(tsnr, 1);

    let mut noisy_type = UNKNOWN_NOISE;
    let mut speech_flag = st.speech_flag;
    let mut fg_energy = l_add(st.fg_energy, 0);
    let mut bg_energy = l_add(st.bg_energy, 0);

    let mut qnorm_silence: i16 = 0;
    let mut qnorm_silence_count: i16 = 0;

    let band_index = (st.bw_index - CLDFBVAD_NB_ID) as usize;
    if l_sub(st.lf_snr_smooth, LS_MIN_SILENCE_SNR[band_index]) > 0
        && l_sub(lt_snr_org, LT_MIN_SILENCE_SNR[band_index]) > 0
    {
        noisy_type = SILENCE;
    }

    let tmp_snr = construct_snr_thresh(
        &st.sp_center,
        snr_flux,
        lt_snr,
        l_snr,
        i32::from(st.continuous_speech_num),
        st.continuous_noise_num,
        st.fg_energy_est_start,
        st.bw_index,
    );

    let mut vad_flag: i16 = 0;
    if l_sub(snr, tmp_snr) > 0 {
        vad_flag = 1;
    }

    if l_sub(tsnr, 67_108_862) > 0 {
        // 4.0/2.0 Q25
        vad_flag = 1;
    }

    if sub(st.frameloop, 25) > 0 && sub(vad_flag, 1) == 0 && l_sub(st.fg_energy_est_start, 1) == 0 {
        fg_energy =
            comvad_update_foreground(st, fg_energy, bg_energy, frame_energy, frame_energy_q);
    }

    if music_backgound_f != 0 {
        vad_flag = 1;
    }

    if sub(vad_flag, 1) == 0 {
        let snr_div_fix: i16 = if st.l_silence_snr == 0 {
            0
        } else {
            qnorm_silence = sub(norm_l(st.l_silence_snr), 1);
            qnorm_silence_count = norm_l(st.l_silence_snr_count);
            let l_silence_snr = l_shl(st.l_silence_snr, qnorm_silence);
            let l_silence_snr_count = l_shl(st.l_silence_snr_count, qnorm_silence_count);
            div_l(l_silence_snr, extract_h(l_silence_snr_count))
        };
        let snr_sub = l_sub(snr, 0x0300_0000);
        let mut snr_div_fix32 = l_deposit_l(snr_div_fix);
        snr_div_fix32 = l_shr(
            snr_div_fix32,
            add(6, sub(qnorm_silence, qnorm_silence_count)),
        );

        if l_sub(snr_sub, snr_div_fix32) > 0 {
            if l_sub(st.l_speech_snr_count, 512) == 0 {
                st.l_speech_snr = l_add(mpy_32_16_1(st.l_speech_snr, 0x6000), l_shr(snr, 9));
                st.l_speech_snr_count = l_deposit_l(384 + 1);
            } else {
                st.l_speech_snr = l_add(st.l_speech_snr, l_shr(snr, 9));
                st.l_speech_snr_count = l_add(st.l_speech_snr_count, 1);
            }
        }
    }

    let lt_snr_org_cmp = l_sub(lt_snr_org, 117_440_509); // 3.5 Q25

    vad_flag = comvad_flux_rules(st, snr_flux, lt_snr, lt_snr_org_cmp, vad_flag);

    if st.fg_energy_est_start == 0 {
        let tmpout = vad_l_cmp(frame_energy, frame_energy_q, 50, 0);

        if sub(st.ltd_stable_rate[0], 2621) > 0 && sub(vad_flag, 1) == 0 && tmpout > 0 {
            // 0.08 Q15
            st.fg_energy_est_start = l_deposit_l(1);
        }
    }

    speech_flag = comvad_hangover(
        lt_snr_org,
        snr,
        l_snr,
        snr_flux,
        st.bw_index,
        vad_flag,
        speech_flag,
        st.continuous_speech_num2,
        noisy_type,
    );

    if vad_flag == 0 && speech_flag > 0 {
        speech_flag = sub(speech_flag, 1);
        vad_flag = 1;
    }
    let vadb_flag = vad_flag;

    vad_flag = comvad_merge_primary(
        st,
        snr,
        snr_flux,
        music_backgound_f,
        noisy_type,
        vada_flag,
        vad_flag,
    );

    if vad_flag == 0 {
        if l_sub(st.l_silence_snr_count, 512) == 0 {
            st.l_silence_snr = l_add(mpy_32_16_1(st.l_silence_snr, 0x6000), l_shr(snr, 9));
            st.l_silence_snr_count = l_deposit_l(384 + 1);
        } else if l_sub(snr, 26_843_545) < 0 {
            // 0.8 Q25
            st.l_silence_snr = l_add(st.l_silence_snr, l_shr(snr, 9));
            st.l_silence_snr_count = l_add(st.l_silence_snr_count, 1);
        }
    }

    if vad_flag == 0 {
        if sub(st.bg_energy_count, 512) == 0 {
            bg_energy = mpy_32_16_1(bg_energy, 0x6000);
            st.bg_energy_count = 384;
        }

        if l_sub(tsnr, 16_777_216) < 0 {
            // 1.0/2.0 Q25
            let bg_energy_scale = st.bg_energy_scale;
            bg_energy = vad_l_add(
                bg_energy,
                bg_energy_scale,
                frame_energy,
                frame_energy_q,
                &mut st.bg_energy_scale,
            );
            st.bg_energy_count = add(st.bg_energy_count, 1);
        }
    }

    st.vad_flag_for_bk_update = vad_flag;
    if sub(st.update_count, 12) < 0 && sub(vadb_flag, 1) == 0 {
        st.warm_hang_num = 20.max(speech_flag);
    }
    if vad_flag == 0 && st.warm_hang_num > 0 {
        st.warm_hang_num = sub(st.warm_hang_num, 1);
        vad_flag = 1;
    }

    st.lt_snr_org = lt_snr_org;
    st.fg_energy = fg_energy;
    st.bg_energy = bg_energy;

    st.speech_flag = speech_flag;

    if sub(noisy_type, SILENCE) == 0 && sub(st.bw_index, CLDFBVAD_NB_ID) != 0 {
        *cldfb_addition = 2;
    } else {
        *cldfb_addition = 0;

        if sub(st.bw_index, CLDFBVAD_WB_ID) == 0 {
            *cldfb_addition = 3;
        }
        if sub(st.bw_index, CLDFBVAD_SWB_ID) == 0 {
            *cldfb_addition = 1;
        }
        if sub(st.bw_index, CLDFBVAD_NB_ID) == 0 {
            *cldfb_addition = 1;
        }
    }

    vad_flag
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_inactive_frame_keeps_the_previous_hangover() {
        for bandwidth in [1, 2, 3, 4] {
            assert_eq!(
                comvad_hangover(0, 0, 0, 0, bandwidth, 0, 5, 0, UNKNOWN_NOISE),
                5
            );
        }
    }

    #[test]
    fn a_short_speech_burst_gets_the_longest_hangover_minus_one() {
        // fewer than 8 consecutive speech frames and a low long-time SNR: 8 - run, then the
        // active frame consumes one
        for bandwidth in [1, 2] {
            assert_eq!(
                comvad_hangover(0, 0, 0, 0, bandwidth, 1, 0, 2, UNKNOWN_NOISE),
                sub(8, 2) - 1,
                "bandwidth {bandwidth}"
            );
        }
        // the super-wideband detector takes two off a hangover above 3 before the decrement
        assert_eq!(comvad_hangover(0, 0, 0, 0, 3, 1, 0, 2, UNKNOWN_NOISE), 3);
    }

    #[test]
    fn silence_shortens_the_hangover_by_three_instead_of_one() {
        // in the NB detector a silence background forces 2, then 3 are taken off, floored at 0
        assert_eq!(comvad_hangover(0, 0, 0, 0, 1, 1, 0, 130, SILENCE), 0);
        // in the WB detector it forces 6, then 3 are taken off
        assert_eq!(comvad_hangover(0, 0, 0, 0, 2, 1, 0, 130, SILENCE), 3);
    }

    #[test]
    fn music_background_forces_the_decision_active_and_reports_the_cldfb_addition() {
        let mut st = TCldfbVadState::zeroed();
        st.bw_index = 2;
        st.fg_energy_est_start = 1;
        st.fg_energy = 1 << 30;
        st.bg_energy = 1 << 30;
        st.l_silence_snr_count = 1;
        st.l_speech_snr_count = 1;
        st.fg_energy_count = 16;
        st.bg_energy_count = 16;
        let mut addition = -1;
        let flag = comvad_decision(&mut st, 0, 0, 0, 0, 0, 0, 1, 1, 30, &mut addition, 0);
        assert_eq!(flag, 1);
        assert_eq!(st.vad_flag_for_bk_update, 1);
        assert_eq!(addition, 3);
    }
}
